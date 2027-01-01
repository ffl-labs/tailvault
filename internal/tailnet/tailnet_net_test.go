// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package tailnet

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/egress"
	"github.com/ffl-labs/tailvault/internal/identity"
	"github.com/ffl-labs/tailvault/internal/keyd"
)

// newControl starts an in-process tailnet control plane (plus DERP/STUN) with
// placeholder names only.
func newControl(t *testing.T, requireAuth bool) *testcontrol.Server {
	t.Helper()
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	derp := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control := &testcontrol.Server{
		DERPMap:        derp,
		DNSConfig:      &tailcfg.DNSConfig{Proxied: true},
		MagicDNSDomain: "example-tailnet.ts.net",
		RequireAuth:    requireAuth,
		TagOwners:      map[string][]string{"tag:agent-test": nil, "tag:tailvault": nil, "tag:tailvault-keyd": nil},
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	return control
}

func startPeer(t *testing.T, ctx context.Context, control *testcontrol.Server, dir, host, tag string) *tsnet.Server {
	t.Helper()
	p := &tsnet.Server{
		Dir: filepath.Join(dir, host), Hostname: host, ControlURL: control.HTTPTestServer.URL,
		AdvertiseTags: []string{tag}, Ephemeral: true, Logf: logger.Discard, UserLogf: logger.Discard,
	}
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	if _, err := p.Up(ctx); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestStartFailsFastWithoutAuthKey: a first boot with no stored state and no
// auth key must return a named-setting error promptly, not hang in tsnet.Up
// waiting for an interactive login.
func TestStartFailsFastWithoutAuthKey(t *testing.T) {
	control := newControl(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dir := t.TempDir()
	start := time.Now()
	n, err := Start(ctx, Config{Mode: ModeTSNet, StateDir: filepath.Join(dir, "s"), ControlURL: control.HTTPTestServer.URL, DataDir: dir})
	if err == nil {
		n.Close()
		t.Fatal("Start succeeded without an auth key against a control server that requires auth")
	}
	if el := time.Since(start); el > 30*time.Second {
		t.Fatalf("Start took %v; must fail fast", el)
	}
	for _, want := range []string{"needs login", "no stored state", EnvAuthKey} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
	if ctx.Err() != nil {
		t.Fatal("returned only because the context expired")
	}
}

// TestKeydOverTSNet drives keyd's SUPPLY-7 client path in tsnet mode: dial
// through the embedded node and verify the peer's tag with the node's own
// LocalAPI. A peer with the keyd tag is accepted; a peer with another tag is
// refused before any request byte is sent.
func TestKeydOverTSNet(t *testing.T) {
	control := newControl(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	dir := t.TempDir()
	vault, err := Start(ctx, Config{
		Mode: ModeTSNet, StateDir: filepath.Join(dir, "vault"), ControlURL: control.HTTPTestServer.URL,
		Hostname: "tailvault", AuthKey: "tskey-auth-XXXX", Tags: []string{"tag:tailvault"}, DataDir: dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()

	for _, tc := range []struct {
		name, tag string
		accept    bool
	}{
		{"keyd-good", contract.TagKeyd, true},
		{"not-keyd", "tag:agent-test", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := startPeer(t, ctx, control, dir, tc.name, tc.tag)
			ln, err := peer.Listen("tcp", ":8081")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			var reqs atomic.Int32
			go func() {
				_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					reqs.Add(1)
					_, _ = io.WriteString(w, `{"ok":true,"version":"`+keyd.LocalVersion+`"}`)
				}))
			}()
			st, err := peer.LocalClient()
			if err != nil {
				t.Fatal(err)
			}
			pst, err := st.StatusWithoutPeers(ctx)
			if err != nil || len(pst.TailscaleIPs) == 0 {
				t.Fatalf("peer status: %v", err)
			}
			cl, err := keyd.NewAuthenticatedClient(keyd.ClientConfig{
				URL: "http://" + net.JoinHostPort(pst.TailscaleIPs[0].String(), "8081"), Tag: contract.TagKeyd,
				Resolver: keyd.NewClientResolver(vault.LC), Dial: vault.Dial, Timeout: 5 * time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			var herr error
			if !tc.accept {
				// Wait until the vault resolves the peer, so the refusal below
				// is a tag mismatch and not a not-yet-converged WhoIs failure.
				addr := net.JoinHostPort(pst.TailscaleIPs[0].String(), "8081")
				for i := 0; i < 30; i++ {
					if _, err := vault.LC.WhoIs(ctx, addr); err == nil {
						break
					}
					time.Sleep(time.Second)
				}
				if who, err := vault.LC.WhoIs(ctx, addr); err != nil || who.Node.Tags[0] != tc.tag {
					t.Fatalf("vault cannot see the peer with tag %s: %v", tc.tag, err)
				}
				if herr = cl.Health(ctx); herr == nil {
					t.Fatal("wrong-tag peer accepted")
				}
				if n := reqs.Load(); n != 0 {
					t.Fatalf("wrong-tag peer received %d requests; verification must precede any request", n)
				}
				return
			}
			for i := 0; i < 30; i++ { // wait for the peer map to converge
				if herr = cl.Health(ctx); herr == nil {
					break
				}
				time.Sleep(time.Second)
			}
			if herr != nil {
				t.Fatalf("keyd-tagged peer refused: %v", herr)
			}
		})
	}
}

// TestEgressViaNode: the node is usable as the egress dialer/resolver, so a
// MagicDNS name and a tailnet address both reach an internal upstream that the
// host network cannot.
func TestEgressViaNode(t *testing.T) {
	control := newControl(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	dir := t.TempDir()
	vault, err := Start(ctx, Config{
		Mode: ModeTSNet, StateDir: filepath.Join(dir, "vault"), ControlURL: control.HTTPTestServer.URL,
		Hostname: "tailvault", AuthKey: "tskey-auth-XXXX", DataDir: dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	peer := startPeer(t, ctx, control, dir, "internal-svc", "tag:agent-test")
	ln, err := peer.Listen("tcp", ":8082")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "internal-ok") }))
	}()

	var ips []string
	for i := 0; i < 30; i++ { // wait for the peer map to converge
		if got, err := vault.LookupNetIP(ctx, "ip4", "internal-svc"); err == nil && len(got) > 0 && identity.IsTailnetAddr(got[0]) {
			ips = []string{got[0].String()}
			break
		}
		time.Sleep(time.Second)
	}
	if len(ips) == 0 {
		t.Fatal("MagicDNS short name did not resolve to a tailnet address via the node")
	}
	fq, err := vault.LookupNetIP(ctx, "ip4", "internal-svc.example-tailnet.ts.net.")
	if err != nil || len(fq) == 0 || fq[0].String() != ips[0] {
		t.Fatalf("FQDN lookup = %v, %v; want %s", fq, err, ips[0])
	}
	hc := &http.Client{Transport: &http.Transport{DialContext: vault.DialContext}, Timeout: 10 * time.Second}
	resp, err := hc.Get("http://" + net.JoinHostPort(ips[0], "8082") + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "internal-ok" {
		t.Fatalf("body = %q", b)
	}
}

// TestEgressGuardViaNode: the production wiring, egress.Guard{Dialer: node,
// Resolver: node}. With internal:true a MagicDNS short name reaches a tsnet
// peer; the same host with internal:false is refused by the SSRF check (a
// tailnet address is internal-only), so the guard really is in the path.
func TestEgressGuardViaNode(t *testing.T) {
	control := newControl(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	dir := t.TempDir()
	vault, err := Start(ctx, Config{
		Mode: ModeTSNet, StateDir: filepath.Join(dir, "vault"), ControlURL: control.HTTPTestServer.URL,
		Hostname: "tailvault", AuthKey: "tskey-auth-XXXX", DataDir: dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	peer := startPeer(t, ctx, control, dir, "internal-svc", "tag:agent-test")
	ln, err := peer.Listen("tcp", ":8083")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "guard-ok") }))
	}()
	g := &egress.Guard{Dialer: vault, Resolver: vault, Timeout: 10 * time.Second}
	target := "http://internal-svc:8083/"

	var body string
	var last error
	for i := 0; i < 30; i++ { // wait for the peer map to converge
		resp, err := g.Client(contract.ServiceSpec{Internal: true}).Get(target)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body = string(b)
			break
		}
		last = err
		time.Sleep(time.Second)
	}
	if body != "guard-ok" {
		t.Fatalf("internal:true did not reach the tsnet peer by MagicDNS short name: body=%q err=%v", body, last)
	}

	resp, err := g.Client(contract.ServiceSpec{Internal: false}).Get(target)
	if err == nil {
		resp.Body.Close()
		t.Fatal("internal:false reached a tailnet address; the SSRF check must refuse it")
	}
	if p := contract.AsProblem(err); p.Code != contract.CodeUpstreamBlocked {
		t.Fatalf("internal:false failed with %v, want the %s SSRF refusal", err, contract.CodeUpstreamBlocked)
	}
}

// TestStoredTagsReadFromRealState runs a real embedded node with tags, then
// checks that the stored-prefs reader sees them in the state tsnet wrote, that
// the same tags start again, and that empty tags are refused.
func TestStoredTagsReadFromRealState(t *testing.T) {
	control := newControl(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dir := t.TempDir()
	state := filepath.Join(dir, "s")
	cfg := Config{Mode: ModeTSNet, StateDir: state, ControlURL: control.HTTPTestServer.URL, DataDir: dir, Hostname: "tags-test", Tags: []string{"tag:tailvault"}}
	n, err := Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	n.Close()
	got, err := storedAdvertiseTags(state)
	if err != nil || len(got) != 1 || got[0] != "tag:tailvault" {
		t.Fatalf("stored tags = %v, err = %v; want [tag:tailvault]", got, err)
	}
	n, err = Start(ctx, cfg)
	if err != nil {
		t.Fatalf("restart with the same tags: %v", err)
	}
	n.Close()
	cfg.Tags = nil
	if n, err = Start(ctx, cfg); err == nil {
		n.Close()
		t.Fatal("restart with empty tags succeeded")
	} else if !strings.Contains(err.Error(), EnvTags) {
		t.Fatalf("error %q does not name %s", err, EnvTags)
	}
}

// TestStartLoggedOutNodeSaysStoredState starts a node, then restarts it from
// its stored state against a control server that does not know it and wants a
// login. With no auth key, Start must fail fast with the stored-state message,
// not the first-join one.
func TestStartLoggedOutNodeSaysStoredState(t *testing.T) {
	control := newControl(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dir := t.TempDir()
	cfg := Config{Mode: ModeTSNet, StateDir: filepath.Join(dir, "s"), ControlURL: control.HTTPTestServer.URL, DataDir: dir, Hostname: "logout-test", Tags: []string{"tag:tailvault"}}
	n, err := Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	n.Close()
	cfg.ControlURL = newControl(t, true).HTTPTestServer.URL
	n, err = Start(ctx, cfg)
	if err == nil {
		n.Close()
		t.Fatal("restart without a login succeeded")
	}
	for _, want := range []string{"stored state", "logged out", EnvTags} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "no stored state") {
		t.Errorf("error %q claims there is no stored state", err)
	}
}
