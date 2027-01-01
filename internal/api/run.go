// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/approval"
	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/auditfwd"
	"github.com/ffl-labs/tailvault/internal/authn"
	"github.com/ffl-labs/tailvault/internal/authn/human"
	"github.com/ffl-labs/tailvault/internal/backup"
	"github.com/ffl-labs/tailvault/internal/broker"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/egress"
	"github.com/ffl-labs/tailvault/internal/hardening"
	"github.com/ffl-labs/tailvault/internal/identity"
	"github.com/ffl-labs/tailvault/internal/keyd"
	"github.com/ffl-labs/tailvault/internal/lease"
	"github.com/ffl-labs/tailvault/internal/lease/pg"
	"github.com/ffl-labs/tailvault/internal/lease/sshca"
	"github.com/ffl-labs/tailvault/internal/lease/static"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/store"
	"github.com/ffl-labs/tailvault/internal/tailnet"
	"github.com/ffl-labs/tailvault/internal/unseal"
	"github.com/ffl-labs/tailvault/internal/updatecheck"
)

// Notification environment variables (optional approval notifiers).
const (
	EnvNtfyServer       = "TAILVAULT_NTFY_SERVER"
	EnvNtfyTopic        = "TAILVAULT_NTFY_TOPIC"
	EnvNtfyToken        = "TAILVAULT_NTFY_TOKEN"
	EnvWebhookURL       = "TAILVAULT_WEBHOOK_URL"
	EnvWebhookSecret    = "TAILVAULT_WEBHOOK_SECRET"
	EnvBrokerHTTP       = "TAILVAULT_BROKER_HTTP"
	EnvListen           = "TAILVAULT_LISTEN"
	defaultDataDir      = "/var/lib/tailvault"
	dbFileName          = "vault.db"
	shutdownGrace       = 10 * time.Second
	auditTick           = time.Minute
	secretReconcileTick = 30 * time.Second
	enrollSweepTick     = 30 * time.Second
	readHeaderTimeout   = 10 * time.Second
	// readTimeout bounds reading a whole request (headers and body) so a slow
	// body cannot hold a connection and its buffer open indefinitely
	// (INPUT-5). There is no WriteTimeout, so SSE responses still stream;
	// long-lived streams clear the read deadline themselves (broker.streamRedacted).
	readTimeout = 30 * time.Second
)

// Options is the `tailvault server` configuration.
type Options struct {
	DataDir    string
	Listen     string // HTTPS, default :8443
	BrokerHTTP string // plain-HTTP broker, default :8080; "off" disables
	TSSocket   string // tailscaled LocalAPI socket (sidecar mode)
	// Tailnet selects sidecar (default) or embedded tsnet; see internal/tailnet.
	Tailnet tailnet.Config
	KeydURL string
	// KeydPin is the optional SHA-256 SPKI pin of an https keyd
	// (env TAILVAULT_KEYD_PIN). InsecureKeyd skips peer authentication when
	// neither WhoIs nor a pin is available (tests only).
	KeydPin      string
	Operators    []string
	InsecureKeyd bool
	// AllowNonTailnet (--allow-non-tailnet, TESTS ONLY) serves requests from any
	// source address and lets a listen address bind every interface.
	AllowNonTailnet bool
	Version         string
	Commit          string
	Log             *slog.Logger
	Stdout          io.Writer

	// SecretMoveGrace is how long the old path of a moved secret keeps working
	// (--secret-move-grace). Zero means secretmove.DefaultGrace (7 days).
	SecretMoveGrace time.Duration
	// TrashRetention is how long a deleted secret waits in the trash
	// (--trash-retention). Zero turns the trash off.
	TrashRetention time.Duration
	// Init performs first-boot setup (generate MK, wrap it under keyd and a
	// recovery identity) and prints the recovery kit once, then returns.
	Init bool

	// MountMCP builds the /mcp handler (internal/mcp imports api, so the
	// import cannot go the other way). cmd/tailvault sets it. nil = no /mcp.
	MountMCP func(MCPParts) (http.Handler, error)

	NtfyServer, NtfyTopic, NtfyToken string
	WebhookURL, WebhookSecret        string
	// Notify holds the Telegram, SMTP and audit-syslog settings.
	Notify NotifyOptions

	// Backup enables scheduled snapshots taken inside this process (nil =
	// off). Build it with backup.ScheduleFromEnv, which fails closed.
	Backup *backup.ScheduleConfig
}

// OptionsFromEnv fills unset fields from TAILVAULT_* variables.
func OptionsFromEnv(o Options) Options {
	set := func(dst *string, env string) {
		if *dst == "" {
			*dst = os.Getenv(env)
		}
	}
	set(&o.DataDir, contract.EnvData)
	set(&o.TSSocket, contract.EnvTSSocket)
	set(&o.KeydURL, contract.EnvKeydURL)
	set(&o.KeydPin, keyd.EnvKeydPin)
	set(&o.Listen, EnvListen)
	set(&o.BrokerHTTP, EnvBrokerHTTP)
	set(&o.NtfyServer, EnvNtfyServer)
	set(&o.NtfyTopic, EnvNtfyTopic)
	set(&o.NtfyToken, EnvNtfyToken)
	set(&o.WebhookURL, EnvWebhookURL)
	set(&o.WebhookSecret, EnvWebhookSecret)
	o.Notify.fromEnv()
	if len(o.Operators) == 0 {
		for _, l := range strings.Split(os.Getenv(contract.EnvOperators), ",") {
			if l = strings.TrimSpace(l); l != "" {
				o.Operators = append(o.Operators, l)
			}
		}
	}
	if o.Log == nil {
		o.Log = defaultLogger(os.Getenv(contract.EnvLogLevel))
	}
	if o.DataDir == "" {
		o.DataDir = defaultDataDir
	}
	if o.Listen == "" {
		o.Listen = contract.DefaultListen
	}
	if o.BrokerHTTP == "" {
		o.BrokerHTTP = contract.DefaultBrokerHTTP
	}
	return o
}

// defaultLogger is a JSON handler on stderr at the given level (debug, info,
// warn, error; empty or unknown means info).
func defaultLogger(level string) *slog.Logger {
	var lv slog.Level
	if err := lv.UnmarshalText([]byte(strings.TrimSpace(level))); err != nil || strings.TrimSpace(level) == "" {
		lv = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lv}))
}

// Deps are the externally provided pieces of the server. Run builds real ones;
// tests substitute fakes.
type Deps struct {
	Store    contract.Store
	LocalAPI identity.LocalAPI
	Keyd     contract.KeyService
	Clock    contract.Clock
	// Dialer and Resolver, when set (tsnet mode), carry outbound broker and
	// lease traffic through the embedded tailnet node; the host has no route
	// into the tailnet and cannot resolve MagicDNS names.
	Dialer   egress.Dialer
	Resolver egress.Resolver
	// RPID and Origins are the WebAuthn relying party (the MagicDNS name).
	RPID    string
	Origins []string
	BaseURL string
}

// MCPParts are the pieces the /mcp handler is built from.
type MCPParts struct {
	Auth    contract.Authenticator
	Agents  AgentService
	Policy  contract.PolicyEngine
	Broker  *broker.Broker
	Version string
	Log     *slog.Logger
	// Inner builds the in-process REST handler around the given agent
	// service (which must trust only a Caller placed in the request context).
	Inner func(AgentService) (http.Handler, error)
}

// Wired is the assembled server.
type Wired struct {
	API       *Server
	Seal      *unseal.Manager
	Audit     *audit.Log
	Leases    *lease.Manager
	Keyring   *crypto.Keyring
	Engine    *policy.Engine
	Approvals *approval.Service
	Identity  *identity.Resolver
	// Egress is the broker's upstream guard and Providers the lease
	// providers; exposed so wiring tests can observe which network they use.
	Egress    *egress.Guard
	Providers []contract.LeaseProvider
	// Forwarder streams the audit log to a syslog collector (nil if unset).
	Forwarder *auditfwd.Forwarder
	// Backup runs scheduled in-server snapshots (nil if not configured).
	Backup *backup.Scheduler
	// Updates is the background release check (always set).
	Updates *updatecheck.Checker
}

// Wire connects every module (SPEC §2). It does not start goroutines or
// listeners; see Wired.Start.
func Wire(ctx context.Context, d Deps, o Options) (*Wired, error) {
	log := o.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	clock := d.Clock
	if clock == nil {
		clock = contract.SystemClock{}
	}
	if len(o.Operators) == 0 {
		return nil, errors.New("api: no operators configured (set --operators or " + contract.EnvOperators + ")")
	}
	ring := crypto.NewKeyring()
	idr := identity.New(d.LocalAPI)
	alog := audit.New(d.Store, ring, d.Keyd, clock)
	alog.OnError = func(err error) { log.Warn("audit checkpoint", "err", err) }
	warn := &audit.WarnLimiter{Log: log, Interval: WitnessWarnInterval}
	alog.OnWitness = warn.Observe
	var sched *backup.Scheduler
	var schedStatus interface{ Status() contract.BackupStatus }
	if o.Backup != nil {
		tg, err := backup.ParseTarget(o.Backup.Target, nil)
		if err != nil {
			return nil, err
		}
		// The snapshot header carries the stored wrapped keys, exactly as for
		// `tailvault backup`; the keyring is this process's unsealed one.
		b, err := backup.New(backup.Config{Store: d.Store, Deriver: ring, Target: tg, Clock: clock, Keep: o.Backup.Keep, Retention: o.Backup.Retention, Interval: o.Backup.Every, Log: log})
		if err != nil {
			return nil, err
		}
		sched = backup.NewScheduler(b, o.Backup.Every)
		schedStatus = sched
	}
	seal := unseal.New(unseal.Config{Backup: schedStatus, KeyService: d.Keyd, Store: d.Store, Keyring: ring, Log: log, Version: o.Version, Commit: o.Commit, Audit: alog,
		// Compare the database with keyd's witnessed head once after
		// each unseal, so a rolled-back database shows in status at start
		// instead of at the next checkpoint push.
		OnUnsealed: func() { alog.CheckRollback(ctx) }})
	engine := policy.NewEngine()
	if doc, err := d.Store.LatestPolicyDoc(ctx); err == nil {
		if _, legacy, err := engine.LoadStored(ctx, doc.YAML); err != nil {
			log.Error("stored policy does not compile; running deny-all", "version", doc.Version, "err", err)
		} else if legacy != 0 {
			log.Warn("stored policy uses a pre-schema revision number as `version`; loaded as schema version 1. Set `version: 1` the next time you apply it", "stored_version_key", legacy, "revision", doc.Version)
		}
	} else if !errors.Is(err, contract.ErrNotFound) {
		return nil, fmt.Errorf("api: load policy: %w", err)
	}

	enrollTag, enrollTTL := enrollEnv(log)
	agents, err := authn.NewAgentAuth(authn.AgentConfig{Store: d.Store, Identity: idr, Policy: engine, Clock: clock, Audit: alog,
		EnrollTag: enrollTag, VaultURL: d.BaseURL})
	if err != nil {
		return nil, err
	}
	ops := o.Operators

	apprv := &approval.Service{Store: d.Store, Clock: clock, Audit: alog, BaseURL: d.BaseURL + "/ui",
		OnNotifyError: func(err error) { log.Warn("approval notifier", "err", err) }}
	nts, err := buildNotifiers(o, outboundDial(d.Dialer, d.Resolver), alog)
	if err != nil {
		return nil, err
	}
	apprv.Notifiers = nts

	hum, err := human.New(human.Config{
		Store: d.Store, Identity: idr, Operators: func() []string { return ops },
		RPID: d.RPID, RPName: contract.ProductName, Origins: d.Origins, Clock: clock,
		// SEC-7: passkey audit events, ntfy/webhook alerts and kit-gated recovery.
		Audit: alog, Notify: apprv.AnnounceSecurity, VerifyKit: seal.VerifyRecoveryKit, Log: log,
	})
	if err != nil {
		return nil, err
	}

	guard := &egress.Guard{Dialer: d.Dialer, Resolver: d.Resolver}
	brk := broker.New(broker.Config{
		Auth: WithEnrollmentHints(agents, d.Store, idr), Policy: engine, Approvals: apprv, Audit: alog, Store: d.Store,
		Keyring: ring, Upstream: guard, Clock: clock, Log: log,
	})

	providers := []contract.LeaseProvider{
		pg.New(d.Store, ring, clock, pg.Options{Dialer: d.Dialer, Resolver: d.Resolver, ResolveSecret: func(_ context.Context, name string) (string, bool) {
			return dynamicLeaseSecret(engine.Current(), name)
		}}),
		sshca.New(d.Store, ring, clock, sshca.Options{}),
		static.New(d.Store, ring, clock, apprv, alog),
	}
	leases := lease.NewManager(d.Store, clock, alog, providers...)
	leases.Log = log

	updates, err := updatecheck.New(updatecheck.Config{Store: d.Store, Clock: clock, Dial: updatecheck.Dial(outboundDial(d.Dialer, d.Resolver)), Log: log})
	if err != nil {
		return nil, err
	}

	cfg := Config{
		Updates: updates, KeydVersion: func() string { return seal.Status().KeydVersion },
		Store: d.Store, Agents: agents, Operators: hum, Identity: idr, Policy: engine,
		Approvals: apprv, Audit: alog, Keyring: ring, Leases: leases,
		Providers: providers,
		Broker:    brk, Clock: clock,
		PasskeyRoutes: hum.Handler(),
		PasskeyPatterns: append([]string{
			human.RouteRegisterBegin, human.RouteRegisterFinish, human.RouteLoginBegin, human.RouteLoginFinish,
			human.RouteStepUpBegin, human.RouteStepUpFinish, human.RouteLogout,
		}, human.ManagementRoutes...),
		System: seal, Rewrap: seal, Gate: func(h http.Handler) http.Handler { return seal.Gate(h) },
		BaseURL: d.BaseURL, OnAccessRequest: apprv.AnnounceAccessRequest, OnSecurityEvent: apprv.AnnounceSecurity, Version: o.Version, Log: log, AllowNonTailnet: o.AllowNonTailnet, MoveGrace: o.SecretMoveGrace, TrashRetention: o.TrashRetention,
		Port: atoiPort(o.Listen), BrokerPort: atoiPort(o.BrokerHTTP), BrokerOff: o.BrokerHTTP == "off",
		DownloadDir: downloadDirFromEnv(),
		Enroll:      &EnrollOptions{Tag: enrollTag, TTL: enrollTTL, Operators: func() []string { return ops }, Notify: apprv.AnnounceSecurity},
	}
	jb, err := newTailscaleJoin(d.Store, ring, alog, guard, enrollTag, apprv.AnnounceSecurity, log)
	if err != nil {
		return nil, err
	}
	cfg.Enroll.Join, cfg.Enroll.JoinAdmin = jb, jb
	if o.MountMCP != nil {
		inner := func(a AgentService) (http.Handler, error) {
			ic := cfg
			ic.Agents = a
			ic.Gate, ic.PasskeyRoutes, ic.PasskeyPatterns, ic.Enroll = nil, nil, nil, nil
			srv, err := New(ic)
			if err != nil {
				return nil, err
			}
			return srv.Handler(), nil
		}
		h, err := o.MountMCP(MCPParts{Auth: WithEnrollmentHints(agents, d.Store, idr), Agents: agents, Policy: engine,
			Broker: brk, Version: o.Version, Log: log, Inner: inner})
		if err != nil {
			return nil, fmt.Errorf("api: mcp: %w", err)
		}
		cfg.MCP = h
	}
	api, err := New(cfg)
	if err != nil {
		return nil, err
	}
	return &Wired{API: api, Seal: seal, Audit: alog, Leases: leases, Keyring: ring, Engine: engine, Approvals: apprv, Identity: idr, Egress: guard, Providers: providers,
		Forwarder: buildForwarder(o, outboundDial(d.Dialer, d.Resolver), alog), Backup: sched, Updates: updates}, nil
}

// dynamicLeaseSecret finds the admin-DSN secret for a dynamic lease name. If
// profiles disagree on the secret it refuses (ok=false) rather than guess.
func dynamicLeaseSecret(p contract.Policy, name string) (string, bool) {
	var found string
	names := make([]string, 0, len(p.Profiles))
	for n := range p.Profiles {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		l, ok := p.Profiles[n].Leases[name]
		if !ok || l.Mode != contract.LeaseDynamic || l.Secret == "" {
			continue
		}
		if found != "" && found != l.Secret {
			return "", false
		}
		found = l.Secret
	}
	return found, found != ""
}

// Start launches the background loops (unseal retry, audit checkpoints, lease
// reaper); they stop when ctx ends.
func (w *Wired) Start(ctx context.Context) {
	go w.Seal.Run(ctx)
	go w.Audit.Run(ctx, auditTick)
	go w.Leases.Run(ctx)
	if w.Backup != nil {
		go w.Backup.Run(ctx)
	}
	if w.Forwarder != nil {
		go w.Forwarder.Run(ctx)
	}
	go w.Updates.Run(ctx)
	go w.API.RunAccessRequestSweep(ctx, enrollSweepTick)
	go w.API.RunTrashReaper(ctx, trashReapTick)
	if es := w.API.Enrollments(); es != nil {
		go es.Run(ctx, enrollSweepTick)
	}
	if sw := w.API.Secrets(); sw != nil {
		go sw.Run(ctx, secretReconcileTick)
	}
}

// Run is `tailvault server`: open the store, join the tailnet via LocalAPI,
// terminate TLS with the MagicDNS certificate on o.Listen and serve the
// broker over plain HTTP on o.BrokerHTTP. It blocks until ctx ends.
func Run(ctx context.Context, o Options) error {
	o = OptionsFromEnv(o)
	// CRYPTO-7: no core dumps / same-uid memory reads once MK is loaded.
	if err := hardening.Apply(); err != nil {
		o.Log.Warn("process hardening incomplete", "err", err)
	}
	warnTestOnlyFlags(o.Log, o)
	if o.Backup == nil {
		// Fail closed: a half-set or invalid schedule stops the start instead
		// of running without the backups the operator asked for.
		sc, err := backup.ScheduleFromEnv(os.Getenv)
		if err != nil {
			return err
		}
		o.Backup = sc
	}
	if o.KeydURL == "" {
		return errors.New("api: --keyd-url (or " + contract.EnvKeydURL + ") is required")
	}
	if err := os.MkdirAll(o.DataDir, 0o700); err != nil {
		return fmt.Errorf("api: data dir: %w", err)
	}
	st, err := store.Open(ctx, filepath.Join(o.DataDir, dbFileName))
	if err != nil {
		return err
	}
	defer st.Close()

	o.Tailnet.TSSocket, o.Tailnet.DataDir, o.Tailnet.Log = o.TSSocket, o.DataDir, o.Log
	node, err := tailnet.Start(ctx, o.Tailnet)
	if err != nil {
		return err
	}
	defer node.Close()
	lc := node.LC
	idr := identity.New(lc)
	domain, err := idr.CertDomain(ctx)
	if err != nil {
		return fmt.Errorf("api: tailscale cert domain (is tailscaled up with HTTPS enabled?): %w", err)
	}
	port := portOf(o.Listen)
	origin := "https://" + domain
	if port != "" && port != "443" {
		origin += ":" + port
	}
	// SUPPLY-7 client side: keyd must prove to be tag:tailvault-keyd (LocalAPI
	// WhoIs on the dialled address) before any request is sent.
	netw := chooseNet(node.Mode, node, lc, o.TSSocket, o.InsecureKeyd)
	keydClient, err := keyd.NewAuthenticatedClient(netw.keydConfig(o))
	if err != nil {
		return err
	}
	w, err := Wire(ctx, netw.deps(Deps{
		Store: st, LocalAPI: lc,
		Keyd: keydClient,
		RPID: domain, Origins: []string{origin}, BaseURL: origin,
	}), o)
	if err != nil {
		return err
	}
	if o.Init {
		return initVault(ctx, w, st, o)
	}
	w.Start(ctx)

	tlsCfg := idr.TLSConfig(domain)
	tlsCfg.MinVersion = tls.VersionTLS12
	apiLns, brokerLns, err := openListeners(o, node.Mode == tailnet.ModeTSNet, node.Listen,
		func() ([]netip.Addr, error) { return listenHosts(ctx, idr, o) })
	if err != nil {
		return err
	}
	srv := newHTTPServer(o.Listen, w.API.Handler(), tlsCfg)
	servers := []*http.Server{srv}
	errc := make(chan error, len(apiLns)+len(brokerLns))
	for _, ln := range apiLns {
		go func() { errc <- srv.ServeTLS(ln, "", "") }()
	}
	if len(brokerLns) > 0 {
		bs := newHTTPServer(o.BrokerHTTP, w.API.BrokerHandler(), nil)
		servers = append(servers, bs)
		for _, ln := range brokerLns {
			go func() { errc <- bs.Serve(ln) }()
		}
	}
	select {
	case err = <-errc:
	case <-ctx.Done():
		err = nil
	}
	sctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	var wg sync.WaitGroup
	for _, s := range servers {
		wg.Add(1)
		go func() { defer wg.Done(); _ = s.Shutdown(sctx) }()
	}
	wg.Wait()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func initVault(ctx context.Context, w *Wired, st contract.Store, o Options) error {
	out := o.Stdout
	if out == nil {
		out = os.Stdout
	}
	kit, err := w.Seal.Initialize(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "Tailvault initialised. Store this recovery kit offline. It is shown ONCE and is not saved anywhere:")
	fmt.Fprintln(out)
	fmt.Fprintln(out, kit.Text())
	// One-time setup code for the first passkey: only its hash is stored.
	code, err := human.IssueSetupCode(ctx, st)
	if err != nil {
		return fmt.Errorf("api: issue setup code: %w", err)
	}
	fmt.Fprintln(out, "One-time setup code for the first passkey (also shown once, not saved; the console asks for it when you register):")
	fmt.Fprintln(out)
	fmt.Fprintln(out, "  "+code)
	fmt.Fprintln(out)
	if qr, err := kit.QR(); err == nil {
		fmt.Fprintln(out, qr)
	}
	return nil
}

func portOf(listen string) string {
	if i := strings.LastIndex(listen, ":"); i >= 0 {
		return listen[i+1:]
	}
	return ""
}

// atoiPort is the numeric port of a listen address, 0 if there is none.
func atoiPort(listen string) int {
	n, _ := strconv.Atoi(portOf(listen))
	return n
}

// Environment for one-request enrollment (docs/configuration.md).
const (
	envEnrollTag = "TAILVAULT_ENROLL_TAG" // tag whose grant carries only {"enroll": true}
	envEnrollTTL = "TAILVAULT_ENROLL_TTL" // request lifetime, 1m to 24h (default 15m)
)

// enrollEnv reads the enrollment tag and TTL. Bad values fall back to the
// defaults with a warning rather than stopping the vault.
func enrollEnv(log *slog.Logger) (string, time.Duration) {
	tag := os.Getenv(envEnrollTag)
	if tag != "" {
		if err := contract.ValidateTag(tag); err != nil {
			log.Warn("ignoring "+envEnrollTag, "err", err)
			tag = ""
		}
	}
	var ttl time.Duration
	if v := os.Getenv(envEnrollTTL); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < contract.EnrollTTLMin || d > contract.EnrollTTLMax {
			log.Warn("ignoring " + envEnrollTTL + ": want a duration between 1m and 24h")
		} else {
			ttl = d
		}
	}
	return tag, ttl
}

// warnTestOnlyFlags logs loudly when a flag that exists for tests only is on:
// release binaries carry these flags too, so a production start that enables
// one must not pass unnoticed.
func warnTestOnlyFlags(log *slog.Logger, o Options) {
	if log == nil {
		return
	}
	if o.InsecureKeyd {
		log.Warn("INSECURE: --insecure-keyd is set; keyd is not authenticated (no WhoIs tag, no TLS pin). Tests only: never use this against a real vault")
	}
	if o.AllowNonTailnet {
		log.Warn("INSECURE: --allow-non-tailnet is set; requests from any source address are served and every interface is bound. Tests only: never use this against a real vault")
	}
}

// WitnessWarnInterval is the minimum gap between repeated "audit witness
// still failing" log lines (the first failure and the recovery always log).
const WitnessWarnInterval = 10 * time.Minute
