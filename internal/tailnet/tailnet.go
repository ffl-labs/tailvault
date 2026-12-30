// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package tailnet selects how the vault attaches to the tailnet: through an
// external tailscaled sidecar (LocalAPI socket, shared netns) or by embedding
// tailscale.com/tsnet so the vault is its own tailnet node.
//
// Either way the rest of the server sees the same three things: an
// identity.LocalAPI (WhoIs, CertPair, Status), a net.Listener factory, and a
// dialer for outbound tailnet connections (keyd).
package tailnet

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

// Mode is the --tailnet-mode value.
type Mode string

const (
	ModeSidecar Mode = "sidecar" // external tailscaled over its LocalAPI socket (today's behaviour)
	ModeTSNet   Mode = "tsnet"   // embedded tsnet.Server
)

// Environment variables (tsnet mode).
const (
	EnvMode        = "TAILVAULT_TAILNET_MODE"
	EnvStateDir    = "TAILVAULT_TS_STATE_DIR"
	EnvAuthKey     = "TAILVAULT_TS_AUTHKEY"      // tskey-auth-XXXX
	EnvAuthKeyFile = "TAILVAULT_TS_AUTHKEY_FILE" // file holding the auth key (preferred: keeps it out of the environment)
	EnvControlURL  = "TAILVAULT_TS_CONTROL_URL"  // e.g. a Headscale URL
	EnvHostname    = "TAILVAULT_TS_HOSTNAME"
	EnvEphemeral   = "TAILVAULT_TS_EPHEMERAL"
	EnvTags        = "TAILVAULT_TS_TAGS" // comma-separated, e.g. tag:tailvault
)

// envTSSocket mirrors contract.EnvTSSocket (tailnet cannot import contract).
const envTSSocket = "TAILVAULT_TS_SOCKET"

// DefaultMode is the mode used when none is configured: an embedded tsnet
// node. Existing sidecar deployments must set TAILVAULT_TAILNET_MODE=sidecar,
// or set a tailscaled socket (--ts-socket / TAILVAULT_TS_SOCKET), which implies
// sidecar when no mode is given (see docs/decisions/tsnet-default.md).
const DefaultMode = ModeTSNet

// Config configures a Node. Zero values mean "read the environment, then use
// defaults".
type Config struct {
	Mode        Mode
	TSSocket    string // sidecar: LocalAPI socket ("" = tailscale default)
	StateDir    string // tsnet: persisted node state (default <data>/tsnet)
	AuthKey     string // tsnet: first-boot auth key; never logged
	AuthKeyFile string
	ControlURL  string   // tsnet: alternative control server (Headscale)
	Hostname    string   // tsnet: default "tailvault"
	Tags        []string // tsnet: tags to request
	Ephemeral   bool     // tsnet: register as an ephemeral node
	DataDir     string
	Log         *slog.Logger
}

// FromEnv fills unset fields from TAILVAULT_* variables.
func (c Config) FromEnv() Config {
	set := func(dst *string, env string) {
		if *dst == "" {
			*dst = os.Getenv(env)
		}
	}
	m := string(c.Mode)
	set(&m, EnvMode)
	c.Mode = Mode(strings.ToLower(strings.TrimSpace(m)))
	if c.Mode == "" {
		// Zero-touch upgrade: a configured tailscaled socket is only meaningful
		// for sidecar mode, so it implies sidecar when no mode is chosen.
		if c.TSSocket != "" || os.Getenv(envTSSocket) != "" {
			c.Mode = ModeSidecar
		} else {
			c.Mode = DefaultMode
		}
	}
	set(&c.StateDir, EnvStateDir)
	set(&c.AuthKey, EnvAuthKey)
	set(&c.AuthKeyFile, EnvAuthKeyFile)
	set(&c.ControlURL, EnvControlURL)
	set(&c.Hostname, EnvHostname)
	if len(c.Tags) == 0 {
		c.Tags = SplitTags(os.Getenv(EnvTags))
	}
	if !c.Ephemeral {
		switch strings.ToLower(os.Getenv(EnvEphemeral)) {
		case "1", "true", "yes":
			c.Ephemeral = true
		}
	}
	return c
}

// Validate reports configuration errors without touching the network.
func (c Config) Validate() error {
	switch c.Mode {
	case ModeSidecar, ModeTSNet:
	default:
		return fmt.Errorf("tailnet: unknown mode %q (want %q or %q)", c.Mode, ModeSidecar, ModeTSNet)
	}
	if c.Mode == ModeSidecar && (c.AuthKey != "" || c.AuthKeyFile != "" || c.ControlURL != "") {
		return errors.New("tailnet: auth key / control URL apply to --tailnet-mode=tsnet only; configure them on the tailscale sidecar instead")
	}
	return nil
}

// authKey returns the auth key from the file (preferred) or the literal value.
func (c Config) authKey() (string, error) {
	if c.AuthKeyFile != "" {
		b, err := os.ReadFile(c.AuthKeyFile)
		if err != nil {
			return "", fmt.Errorf("tailnet: read auth key file: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return strings.TrimSpace(c.AuthKey), nil
}

// hasNodeState reports whether dir already holds a tsnet node identity.
func hasNodeState(dir string) bool {
	fi, err := os.Stat(filepath.Join(dir, "tailscaled.state"))
	return err == nil && fi.Mode().IsRegular() && fi.Size() > 0
}

// authKeyFor is authKey with one allowance: a key file that is gone is not an
// error when dir already holds node state, because the auth key is only used
// for the first join (tsnet ignores it afterwards). The operator deleted it
// as the docs advise; log a warning and continue. With no stored state a
// missing file stays an error.
func (c Config) authKeyFor(dir string, log *slog.Logger) (string, error) {
	key, err := c.authKey()
	if err != nil && errors.Is(err, fs.ErrNotExist) && hasNodeState(dir) {
		if log != nil {
			log.Warn("tailnet: auth key file not found; continuing with the stored tsnet node state (the key is only needed for the first join). Remove "+EnvAuthKeyFile+" from the environment to silence this", "state_dir", dir)
		}
		return "", nil
	}
	return key, err
}

// Node is the vault's attachment to the tailnet.
type Node struct {
	Mode Mode
	// LC serves WhoIs / CertPair / Status. In sidecar mode it talks to the
	// tailscaled socket; in tsnet mode to the embedded node's LocalAPI.
	LC *local.Client

	ts   *tsnet.Server
	once sync.Once
}

// Start attaches to the tailnet. In tsnet mode it blocks until the node is up
// (or ctx ends). If the node needs an interactive login (no stored state and
// no auth key, or an expired stored node key) it fails fast with an error
// naming the settings, instead of waiting for a login nobody will perform.
func Start(ctx context.Context, c Config) (*Node, error) {
	c = c.FromEnv()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if c.Mode == ModeSidecar {
		if c.StateDir != "" || c.Hostname != "" || c.Ephemeral || len(c.Tags) > 0 {
			if c.Log != nil {
				c.Log.Warn("tailnet: state dir, hostname, tags and ephemeral apply to --tailnet-mode=tsnet only; configure them on the tailscale sidecar")
			}
		}
		lc := &local.Client{}
		if c.TSSocket != "" {
			lc = &local.Client{Socket: c.TSSocket}
		}
		return &Node{Mode: ModeSidecar, LC: lc}, nil
	}

	dir := c.StateDir
	if dir == "" {
		if c.DataDir == "" {
			return nil, errors.New("tailnet: tsnet needs a state dir (--ts-state-dir or " + EnvStateDir + ")")
		}
		dir = c.DataDir + "/tsnet"
	}
	log := c.Log
	if log == nil {
		log = slog.Default()
	}
	key, err := c.authKeyFor(dir, log)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("tailnet: state dir: %w", err)
	}
	host := c.Hostname
	if host == "" {
		host = "tailvault"
	}
	s := &tsnet.Server{
		Dir: dir, Hostname: host, AuthKey: key, ControlURL: c.ControlURL, Ephemeral: c.Ephemeral, AdvertiseTags: c.Tags,
		// The auth key must never reach a log line. tsnet's own logs do not
		// print it, but silence backend chatter by default and route user-facing
		// messages (e.g. login URLs) through slog at debug.
		Logf:     func(string, ...any) {},
		UserLogf: func(f string, a ...any) { log.Debug("tsnet", "msg", redact(fmt.Sprintf(f, a...), key)) },
	}
	if err := s.Start(); err != nil {
		return nil, fmt.Errorf("tailnet: start tsnet: %w", err)
	}
	lc, err := s.LocalClient()
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	st, err := waitUp(ctx, s, lc, key != "")
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	log.Info("tsnet node up", "hostname", host, "state_dir", dir, "tailnet_ips", len(st.TailscaleIPs))
	return &Node{Mode: ModeTSNet, LC: lc, ts: s}, nil
}

// pollInterval is how often waitUp checks the backend state.
const pollInterval = 250 * time.Millisecond

// waitUp blocks until the node is Running. tsnet's Up never returns while the
// node sits in NeedsLogin, so the state is polled alongside it; with no auth
// key configured, NeedsLogin is a configuration error and fails fast.
func waitUp(ctx context.Context, s *tsnet.Server, lc *local.Client, haveKey bool) (*ipnstate.Status, error) {
	upCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type res struct {
		st  *ipnstate.Status
		err error
	}
	done := make(chan res, 1)
	go func() {
		st, err := s.Up(upCtx)
		done <- res{st, err}
	}()
	tick := time.NewTicker(pollInterval)
	defer tick.Stop()
	for {
		select {
		case r := <-done:
			if r.err != nil {
				return nil, fmt.Errorf("tailnet: tsnet node did not come up: %w", r.err)
			}
			return r.st, nil
		case <-tick.C:
			if haveKey {
				continue
			}
			st, err := lc.StatusWithoutPeers(upCtx)
			if err == nil && st.BackendState == ipn.NeedsLogin.String() {
				cancel()
				<-done
				return nil, fmt.Errorf("tailnet: tsnet node needs login (no stored state and no auth key, or the stored node key expired); set %s or %s and restart", EnvAuthKeyFile, EnvAuthKey)
			}
		}
	}
}

func redact(s, secret string) string {
	if secret == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "[REDACTED]")
}

// Listen listens on the tailnet (tsnet) or the shared network namespace
// (sidecar). In tsnet mode only the node's tailnet addresses accept
// connections, and accepted conns carry the peer's real tailnet source address.
func (n *Node) Listen(network, addr string) (net.Listener, error) {
	if n.ts != nil {
		return n.ts.Listen(network, addr)
	}
	return net.Listen(network, addr)
}

// Dial dials outbound; in tsnet mode through the tailnet (the host has no
// route into it).
func (n *Node) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if n.ts != nil {
		return n.ts.Dial(ctx, network, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// DialContext makes *Node an egress.Dialer.
func (n *Node) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return n.Dial(ctx, network, addr)
}

// LookupNetIP resolves host for outbound dials. In tsnet mode the host has no
// MagicDNS, so tailnet node names (short or FQDN) are answered from the node's
// peer list and anything else falls back to the system resolver. In sidecar
// mode the shared netns already resolves MagicDNS.
func (n *Node) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if n.ts == nil {
		return net.DefaultResolver.LookupNetIP(ctx, network, host)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	if st, err := n.LC.Status(ctx); err == nil {
		want := strings.TrimSuffix(strings.ToLower(host), ".")
		nodes := []*ipnstate.PeerStatus{st.Self}
		for _, p := range st.Peer {
			nodes = append(nodes, p)
		}
		for _, p := range nodes {
			if p == nil {
				continue
			}
			fq := strings.TrimSuffix(strings.ToLower(p.DNSName), ".")
			if want != fq && (strings.Contains(want, ".") || !strings.HasPrefix(fq, want+".")) {
				continue
			}
			var out []netip.Addr
			for _, a := range p.TailscaleIPs {
				if (network == "ip4" && !a.Is4()) || (network == "ip6" && !a.Is6()) {
					continue
				}
				out = append(out, a)
			}
			if len(out) > 0 {
				return out, nil
			}
		}
	}
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

// Close shuts the embedded node down (no-op in sidecar mode).
func (n *Node) Close() error {
	var err error
	n.once.Do(func() {
		if n.ts != nil {
			err = n.ts.Close()
		}
	})
	return err
}

// SplitTags parses a comma-separated tag list.
func SplitTags(s string) []string {
	var out []string
	for _, t := range strings.Split(s, ",") {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, t)
		}
	}
	return out
}
