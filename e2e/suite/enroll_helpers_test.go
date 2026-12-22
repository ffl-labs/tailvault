// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package suite

// Helpers for the one-step enrollment e2e (enroll_test.go). The real CLI
// (`tailvault enroll <url>`), the real server (store, audit chain, policy engine,
// enrollment service, agent authn, broker) and the real private-node supervisor
// (internal/hostnode) run in-process. Stand-ins: the tailnet (a listener per node
// identity rewrites RemoteAddr, which is what WhoIs keys on), the Tailscale join
// broker (it seals a canary key to the request's age recipient), tailscaled itself
// (hostnodetest.Daemon) and the operator passkey layer (a cookie with or without a
// fresh step-up; the real WebAuthn ceremony is covered by the Playwright journey,
// ui/e2e-journey/enrollment-journey.spec.ts).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/enrollment"
	"github.com/ffl-labs/tailvault/internal/hostnode"
	"github.com/ffl-labs/tailvault/internal/hostnode/hostnodetest"
)

const (
	enNodeLaptop   = "100.64.0.130" // the operator's own device: user-owned, untagged (path B)
	enNodeFresh    = "100.64.0.131" // the private agent node a path-B host creates
	enNodeTagged   = "100.64.0.132" // already carries tag:tailvault-agent + {"enroll": true} (path A)
	enNodeTagged2  = "100.64.0.133"
	enNodeMallory  = "100.64.0.134" // untagged, owned by someone who is not an operator
	enNodeNoGrant  = "100.64.0.135" // tagged, but without the enroll grant
	enNodeLegacy   = "100.64.0.136" // legacy agent node (tag:agent-test + profiles grant)
	enOperatorMail = "me@example.com"

	// canaries: none of these may appear in CLI output, server logs, the audit chain or agent files.
	e2eJoinKey = "tskey-auth-E2ECANARY-9f1c2a7b3d4e5f60"
)

// e2eClock is one movable clock shared by the server, the CLI and the test.
type e2eClock struct{ off atomic.Int64 }

func (c *e2eClock) Now() time.Time          { return time.Now().Add(time.Duration(c.off.Load())) }
func (c *e2eClock) Advance(d time.Duration) { c.off.Add(int64(d)) }

// enrollOp is the operator stand-in: "op-fresh" has just passed a passkey step-up,
// "op-stale" is signed in but its last assertion is older than the step-up window.
type enrollOp struct{ clk contract.Clock }

func (o enrollOp) Authenticate(r *http.Request) (contract.Caller, error) {
	ck, err := r.Cookie(contract.OperatorCookie)
	if err != nil || (ck.Value != "op-fresh" && ck.Value != "op-stale") {
		return contract.Caller{}, contract.NewProblem(contract.CodeSessionExpired, "no operator session")
	}
	c := contract.Caller{Kind: contract.CallerOperator, OperatorID: "op_1", NodeID: "nOp", NodeName: "laptop", Login: enOperatorMail}
	if ck.Value == "op-fresh" {
		c.StepUpAt = o.clk.Now().Unix()
	}
	return c, nil
}

func (o enrollOp) RequireStepUp(c contract.Caller) error {
	if c.Kind != contract.CallerOperator || c.StepUpAt == 0 || o.clk.Now().Sub(time.Unix(c.StepUpAt, 0)) > contract.StepUpTTL {
		return contract.NewProblem(contract.CodeStepUpRequired, "fresh passkey assertion needed")
	}
	return nil
}

// e2eBroker is the Tailscale join broker stand-in: it seals e2eJoinKey to the request's
// age recipient exactly as the real broker seals a minted key (armored age).
type e2eBroker struct {
	mu     sync.Mutex
	claims int
}

func (b *e2eBroker) Available() bool { return true }
func (b *e2eBroker) Claim(_ context.Context, rec contract.EnrollmentRecord) (contract.EnrollmentJoin, error) {
	b.mu.Lock()
	b.claims++
	b.mu.Unlock()
	//lint:ignore SA1019 the ADR fixes the join recipient format as age X25519
	rcp, err := age.ParseX25519Recipient(rec.JoinRecip)
	if err != nil {
		return contract.EnrollmentJoin{}, err
	}
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	ew, err := age.Encrypt(aw, rcp)
	if err != nil {
		return contract.EnrollmentJoin{}, err
	}
	_, _ = io.WriteString(ew, e2eJoinKey)
	_ = ew.Close()
	_ = aw.Close()
	return contract.EnrollmentJoin{SealedKey: buf.String(), ExpiresAt: time.Now().Add(15 * time.Minute).UTC(), Tags: []string{contract.DefaultTagEnroll}}, nil
}

func (b *e2eBroker) Claims() int { b.mu.Lock(); defer b.mu.Unlock(); return b.claims }

// syncBuf is a goroutine-safe log sink.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// enrollEnv is the throwaway vault of one enrollment test.
type enrollEnv struct {
	*env
	clk    *e2eClock
	url    string // the vault URL an agent is told (its authority is what requests are signed for)
	logs   *syncBuf
	broker *e2eBroker
	cur    atomic.Value // string: node address the host-network listener answers as
	privLn net.Listener // a path-B host's private node, as the vault sees it (enNodeFresh)
}

const hermesProfile = `  hermes:
    tailnet: { tags: [tag:agent-test] }
    enrollment: approve
    services:
      echo:
        allow:
          - { methods: [GET, POST], paths: ["/**"] }
        approve:
          - { methods: [DELETE], paths: ["/**"] }
        rate: 100000/h
    secrets:
      use:
        operator_paths: ["api/key"]
`

type enrollOpt func(*enrollEnvCfg)
type enrollEnvCfg struct{ noJoin bool }

func withoutJoinBroker() enrollOpt { return func(c *enrollEnvCfg) { c.noJoin = true } }

func newEnrollEnv(t *testing.T, opts ...enrollOpt) *enrollEnv {
	t.Helper()
	var oc enrollEnvCfg
	for _, o := range opts {
		o(&oc)
	}
	clk := &e2eClock{}
	hostLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	privLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ee := &enrollEnv{clk: clk, logs: &syncBuf{}, broker: &e2eBroker{}, url: "http://" + hostLn.Addr().String(), privLn: privLn}
	ee.cur.Store(enNodeLaptop)
	logger := slog.New(slog.NewTextHandler(ee.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ee.env = newEnvClock(t, clk, func(c *api.Config) {
		c.BaseURL = ee.url
		c.Operators = enrollOp{clk: clk}
		c.Log = logger
		eo := &api.EnrollOptions{Operators: func() []string { return []string{enOperatorMail} }}
		if !oc.noJoin {
			var jb enrollment.JoinBroker = ee.broker
			eo.Join = jb
		}
		c.Enroll = eo
	})
	enrollGrant := func() map[string][]json.RawMessage {
		b, _ := json.Marshal(contract.CapAgentGrant{Enroll: true})
		return map[string][]json.RawMessage{contract.CapAgent: {b}}
	}
	set := func(addr string, c contract.Caller) { ee.idr.Set(netip.MustParseAddr(addr), c) }
	set(enNodeLaptop, contract.Caller{NodeID: "n-laptop", NodeName: "owner-laptop", Login: enOperatorMail})
	set(enNodeFresh, contract.Caller{NodeID: "n-fresh", NodeName: "tailvault-e2e-devbox", Tags: []string{contract.DefaultTagEnroll}, Caps: enrollGrant()})
	set(enNodeTagged, contract.Caller{NodeID: "n-tagged", NodeName: "tagged-1", Tags: []string{contract.DefaultTagEnroll}, Caps: enrollGrant()})
	set(enNodeTagged2, contract.Caller{NodeID: "n-tagged2", NodeName: "tagged-2", Tags: []string{contract.DefaultTagEnroll}, Caps: enrollGrant()})
	set(enNodeMallory, contract.Caller{NodeID: "n-mallory", NodeName: "mallory-pc", Login: "mallory@example.net"})
	set(enNodeNoGrant, contract.Caller{NodeID: "n-nogrant", NodeName: "ungranted-1", Tags: []string{"tag:ungranted"}})
	set(enNodeLegacy, contract.Caller{NodeID: "n-legacy", NodeName: "legacy-1", Tags: []string{"tag:agent-test"}, Caps: grant("hermes")})

	serve := func(ln net.Listener, addr func() string) {
		srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.RemoteAddr = addr() + ":40000"
			ee.h.ServeHTTP(w, r)
		})}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
	}
	serve(hostLn, func() string { return ee.cur.Load().(string) })
	serve(privLn, func() string { return enNodeFresh })

	// Policy: the seeded one plus a "hermes" profile that may use one operator secret.
	cur := ee.op("GET", "/v1/policy", nil)
	if cur.Code != 200 {
		t.Fatalf("read policy: %d %s", cur.Code, cur.Body)
	}
	doc := cur.Body.String()
	i := strings.Index(doc, "\nservices:\n  echo:")
	if i < 0 {
		t.Fatalf("policy has no top-level services block:\n%s", doc)
	}
	doc = doc[:i+1] + hermesProfile + doc[i+1:]
	if rec := ee.putPolicy([]byte(doc)); rec.Code != 200 {
		t.Fatalf("add hermes profile: %d %s", rec.Code, rec.Body)
	}
	return ee
}

// opAs performs an operator request with the given session cookie.
func (ee *enrollEnv) opAs(cookie, method, target string, body []byte, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, bytes.NewReader(body))
	r.AddCookie(&http.Cookie{Name: contract.OperatorCookie, Value: cookie})
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	return ee.serve(nodeOperator, r)
}

func decodeJSON[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %d %q: %v", rec.Code, rec.Body.String(), err)
	}
	return v
}

// pending waits until n pending requests are listed in the console and returns them.
func (ee *enrollEnv) pending(n int) []contract.EnrollmentAdminView {
	ee.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		rec := ee.opAs("op-fresh", "GET", "/v1/enrollments?status=pending", nil)
		if rec.Code != 200 {
			ee.t.Fatalf("list enrollments: %d %s", rec.Code, rec.Body)
		}
		if v := decodeJSON[[]contract.EnrollmentAdminView](ee.t, rec); len(v) == n && n > 0 || (n == 0 && len(v) == 0) {
			return v
		}
		if time.Now().After(deadline) {
			ee.t.Fatalf("timed out waiting for %d pending request(s): %s", n, rec.Body)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (ee *enrollEnv) listAll(status string) []contract.EnrollmentAdminView {
	ee.t.Helper()
	rec := ee.opAs("op-fresh", "GET", "/v1/enrollments?status="+status, nil)
	if rec.Code != 200 {
		ee.t.Fatalf("list %s: %d %s", status, rec.Code, rec.Body)
	}
	return decodeJSON[[]contract.EnrollmentAdminView](ee.t, rec)
}

func (ee *enrollEnv) preview(id, query string) contract.EnrollmentPlan {
	ee.t.Helper()
	rec := ee.opAs("op-fresh", "GET", "/v1/enrollments/"+id+"/plan"+query, nil)
	if rec.Code != 200 {
		ee.t.Fatalf("preview: %d %s", rec.Code, rec.Body)
	}
	return decodeJSON[contract.EnrollmentPlan](ee.t, rec)
}

func (ee *enrollEnv) approve(cookie, id string, p contract.EnrollmentPlan) *httptest.ResponseRecorder {
	ee.t.Helper()
	body, _ := json.Marshal(contract.EnrollmentApproval{PlanDigest: p.PlanDigest, PolicyVersion: p.PolicyVersion, PolicySHA256: p.PolicySHA256,
		Mode: p.Mode, ExcludeServices: p.ExcludeServices, AccessOverride: p.AccessOverride})
	return ee.opAs(cookie, "POST", "/v1/enrollments/"+id+"/approve", body)
}

func (ee *enrollEnv) reject(id, reason string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"reason": reason})
	return ee.opAs("op-fresh", "POST", "/v1/enrollments/"+id+"/reject", body)
}

func (ee *enrollEnv) policy() (doc, etag string) {
	rec := ee.opAs("op-fresh", "GET", "/v1/policy", nil)
	return rec.Body.String(), rec.Header().Get("ETag")
}

// events returns "action:decision" for every audit event, oldest first, plus the raw events.
func (ee *enrollEnv) events() ([]string, []contract.Event) {
	evs, err := ee.readAudit()
	if err != nil {
		ee.t.Fatal(err)
	}
	var out []string
	for _, ev := range evs {
		out = append(out, ev.Action+":"+ev.Decision)
	}
	return out, evs
}

// wantAudit requires the listed "action:decision" events to appear in this order (others may interleave).
func (ee *enrollEnv) wantAudit(want ...string) {
	ee.t.Helper()
	got, _ := ee.events()
	i := 0
	for _, g := range got {
		if i < len(want) && g == want[i] {
			i++
		}
	}
	if i != len(want) {
		ee.t.Errorf("audit chain lacks %q in order\n got: %v", want[i], got)
	}
}

func (ee *enrollEnv) auditJSON() string {
	_, evs := ee.events()
	b, _ := json.Marshal(evs)
	return string(b)
}

// ---- the agent host -------------------------------------------------------

// enHost is one machine running the real CLI with its own config and state dirs.
type enHost struct {
	ee     *enrollEnv
	t      *testing.T
	addr   string // the tailnet identity its host network presents
	home   string
	cfgDir string
	state  string
	env    map[string]string
	d      *hostnodetest.Daemon
	json   bool

	mu  sync.Mutex
	log strings.Builder // everything the CLI printed, for the secret scan
}

// newHost makes a clean host: no key, no config, no state, no private node.
func (ee *enrollEnv) newEnrollHost(addr string) *enHost {
	ee.t.Helper()
	home := ee.t.TempDir()
	// A short state dir: the fake daemon listens on a unix socket under it.
	sd, err := os.MkdirTemp("", "tve")
	if err != nil {
		ee.t.Fatal(err)
	}
	ee.t.Cleanup(func() { _ = os.RemoveAll(sd) })
	h := &enHost{ee: ee, t: ee.t, addr: addr, home: home, cfgDir: filepath.Join(home, ".config", "tailvault"), state: filepath.Join(sd, "tailvault"), d: hostnodetest.New()}
	h.env = map[string]string{
		contract.EnvConfigDir: h.cfgDir, cli.EnvStateDir: h.state, cli.EnvKeystore: "file",
		"HOME": home, "PATH": "/usr/bin",
		"TS_AUTHKEY": "must-not-be-forwarded", // an auth key in the environment must never be used or passed on
	}
	h.d.DialTo = func(string, uint16) (net.Conn, error) { return net.Dial("tcp", ee.privLn.Addr().String()) }
	for _, p := range []string{h.cfgDir, h.state} {
		if _, err := os.Stat(p); err == nil {
			ee.t.Fatalf("host is not clean: %s exists", p)
		}
	}
	return h
}

// run executes one CLI command as this host and returns stdout, stderr and the exit status
// the process would end with.
func (h *enHost) run(fn func(*cli.Env, []string) error, args ...string) (string, string, int) {
	h.t.Helper()
	h.ee.cur.Store(h.addr)
	var out, errb bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	e := &cli.Env{
		Ctx: ctx, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, JSON: h.json,
		Getenv:  func(k string) string { return h.env[k] },
		Environ: func() []string { return []string{"PATH=" + os.Getenv("PATH")} },
		Now:     h.ee.clk.Now,
		// Each wait is a poll: move the shared clock past the server's 2 s poll limit and yield briefly.
		Sleep: func(ctx context.Context, _ time.Duration) {
			h.ee.clk.Advance(2100 * time.Millisecond)
			select {
			case <-ctx.Done():
			case <-time.After(15 * time.Millisecond):
			}
		},
		NodeHook: func(n *hostnode.Node) {
			n.Binary, n.Spawn, n.Open = "/fake/tailscaled", h.d.Spawn, h.d.Open
			n.Sleep, n.StartTimeout = func(time.Duration) {}, time.Second
		},
	}
	err := fn(e, args)
	code := 0
	if err != nil {
		var p *contract.Problem
		var xe *cli.ExitError
		switch {
		case errors.As(err, &p):
			code = p.Code.ExitCode()
		case errors.As(err, &xe):
			code = xe.Code
		default:
			code = 1
		}
		if xe == nil || !xe.Silent {
			errb.WriteString(err.Error() + "\n")
		}
	}
	h.mu.Lock()
	h.log.WriteString(out.String() + errb.String())
	h.mu.Unlock()
	return out.String(), errb.String(), code
}

type enrollResult struct {
	out, err string
	code     int
}

// enrollAsync starts `tailvault enroll <url> args...` and returns a channel with its result.
// The command waits for the operator, so the test acts as the operator meanwhile.
func (h *enHost) enrollAsync(args ...string) <-chan enrollResult {
	ch := make(chan enrollResult, 1)
	go func() {
		o, e, c := h.run(cli.RunEnroll, append([]string{h.ee.url}, args...)...)
		ch <- enrollResult{o, e, c}
	}()
	return ch
}

func (h *enHost) await(ch <-chan enrollResult) enrollResult {
	h.t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(45 * time.Second):
		h.t.Fatal("enroll did not finish")
		return enrollResult{}
	}
}

func (h *enHost) printed() string { h.mu.Lock(); defer h.mu.Unlock(); return h.log.String() }

// tree returns the concatenated content of every regular file under dir.
func treeText(dir string) string {
	var sb strings.Builder
	_ = filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() || fi.Mode()&os.ModeSocket != 0 {
			return nil
		}
		b, _ := os.ReadFile(p)
		sb.WriteString(p + "\n" + string(b) + "\n")
		return nil
	})
	return sb.String()
}

func (h *enHost) agentState() cli.AgentState {
	h.t.Helper()
	var st cli.AgentState
	b, err := os.ReadFile(filepath.Join(h.cfgDir, "agent.json"))
	if err != nil {
		h.t.Fatalf("read agent.json: %v", err)
	}
	if err := json.Unmarshal(b, &st); err != nil {
		h.t.Fatal(err)
	}
	return st
}

// agentKey returns the host's private key file content (it exists only after enroll).
func (h *enHost) agentKey() string {
	b, err := os.ReadFile(filepath.Join(h.cfgDir, "agent.key"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
