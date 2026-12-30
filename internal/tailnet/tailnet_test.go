// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package tailnet

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/identity"
)

func TestValidate(t *testing.T) {
	if err := (Config{Mode: "bogus"}).Validate(); err == nil {
		t.Fatal("unknown mode accepted")
	}
	if err := (Config{Mode: ModeSidecar, AuthKey: "tskey-auth-XXXX"}).Validate(); err == nil {
		t.Fatal("auth key accepted in sidecar mode")
	}
	if err := (Config{Mode: ModeTSNet}).Validate(); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvMode, "")
	t.Setenv(envTSSocket, "")
	if got := (Config{}).FromEnv().Mode; got != ModeTSNet {
		t.Fatalf("default mode = %q, want tsnet", got)
	}
	// A tailscaled socket with no mode implies sidecar (zero-touch upgrade).
	if got := (Config{TSSocket: "/run/tailscale/tailscaled.sock"}).FromEnv().Mode; got != ModeSidecar {
		t.Fatalf("socket field without mode = %q, want sidecar", got)
	}
	t.Setenv(envTSSocket, "/run/tailscale/tailscaled.sock")
	if got := (Config{}).FromEnv().Mode; got != ModeSidecar {
		t.Fatalf("socket env without mode = %q, want sidecar", got)
	}
	// An explicit mode always wins over the socket.
	if got := (Config{Mode: ModeTSNet}).FromEnv().Mode; got != ModeTSNet {
		t.Fatalf("explicit tsnet with socket = %q, want tsnet", got)
	}
	t.Setenv(EnvMode, "tsnet")
	if got := (Config{}).FromEnv().Mode; got != ModeTSNet {
		t.Fatalf("env tsnet with socket = %q, want tsnet", got)
	}
}

func TestAuthKeyFileWinsAndIsTrimmed(t *testing.T) {
	f := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(f, []byte("tskey-auth-XXXX\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := (Config{AuthKey: "tskey-auth-OTHER", AuthKeyFile: f}).authKey()
	if err != nil || k != "tskey-auth-XXXX" {
		t.Fatalf("got %q, %v", k, err)
	}
	if got := redact("login with tskey-auth-XXXX now", k); strings.Contains(got, k) {
		t.Fatalf("auth key leaked: %q", got)
	}
}

// TestTSNetWhoIs runs the vault as an embedded tsnet node against an
// in-process test control server, connects a tagged "agent" node to it and
// checks that identity.Resolver, fed the accepted connection's real source
// address, returns the agent's node name, tags and tailvault capability.
func TestTSNetWhoIs(t *testing.T) {
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	derp := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control := &testcontrol.Server{
		DERPMap:        derp,
		DNSConfig:      &tailcfg.DNSConfig{Proxied: true},
		MagicDNSDomain: "example-tailnet.ts.net",
		TagOwners:      map[string][]string{"tag:agent-test": nil, "tag:tailvault": nil},
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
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

	agent := &tsnet.Server{
		Dir: filepath.Join(dir, "agent"), Hostname: "agent-one", ControlURL: control.HTTPTestServer.URL,
		AdvertiseTags: []string{"tag:agent-test"}, Ephemeral: true,
		Logf: logger.Discard, UserLogf: logger.Discard,
	}
	if err := os.MkdirAll(agent.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	_, err = agent.Up(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// App capabilities arrive as grants in the packet filter (not as node
	// attributes); SetGlobalAppCaps models {src:*, dst:*, app:{...}}.
	control.SetGlobalAppCaps(tailcfg.PeerCapMap{
		"tailvault.local/cap/agent": {tailcfg.RawMessage(`{"profiles":["demo-profile"]}`)},
		"example.com/other":         {tailcfg.RawMessage(`{}`)}, // must be filtered out
	})

	ln, err := vault.Listen("tcp", ":8080")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type seen struct {
		ap  netip.AddrPort
		err error
	}
	got := make(chan seen, 8)
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ap, err := netip.ParseAddrPort(r.RemoteAddr)
			got <- seen{ap, err}
			_, _ = io.WriteString(w, "ok")
		}))
	}()

	vst, err := vault.LC.StatusWithoutPeers(ctx)
	if err != nil || len(vst.TailscaleIPs) == 0 {
		t.Fatalf("vault status: %v %+v", err, vst)
	}
	hc := agent.HTTPClient()
	var resp *http.Response
	for i := 0; i < 30; i++ { // wait for the peer map to converge
		resp, err = hc.Get("http://" + vst.TailscaleIPs[0].String() + ":8080/")
		if err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	s := <-got
	if s.err != nil {
		t.Fatal(s.err)
	}
	if !identity.IsTailnetAddr(s.ap.Addr()) {
		t.Fatalf("source %v is not a tailnet address (tsnet must expose the peer's real address)", s.ap)
	}

	// The capability map reaches the vault node asynchronously (control push).
	var c contract.Caller
	for i := 0; i < 20; i++ {
		if c, err = identity.New(vault.LC).Resolve(ctx, s.ap); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	b, _ := json.Marshal(c.Caps)
	t.Logf("WhoIs(%s) -> node=%q tags=%v caps=%s", s.ap, c.NodeName, c.Tags, b)
	if !strings.HasPrefix(c.NodeName, "agent-one") {
		t.Errorf("node name = %q", c.NodeName)
	}
	if len(c.Tags) != 1 || c.Tags[0] != "tag:agent-test" {
		t.Errorf("tags = %v", c.Tags)
	}
	if len(c.Caps["tailvault.local/cap/agent"]) != 1 || len(c.Caps) != 1 {
		t.Errorf("caps = %s (want only tailvault.local/cap/agent)", b)
	}
}

func TestAuthKeyFileMissing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "gone")
	var buf strings.Builder
	log := slog.New(slog.NewTextHandler(&buf, nil))

	// Stored node state: warn and continue without a key.
	state := t.TempDir()
	if err := os.WriteFile(filepath.Join(state, "tailscaled.state"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := (Config{AuthKeyFile: missing}).authKeyFor(state, log)
	if err != nil || k != "" {
		t.Fatalf("with stored state: key=%q err=%v, want no error", k, err)
	}
	if !strings.Contains(buf.String(), "level=WARN") || !strings.Contains(buf.String(), EnvAuthKeyFile) {
		t.Fatalf("no warning logged: %q", buf.String())
	}

	// No stored state (also an empty state file): still the clear error.
	for _, dir := range []string{t.TempDir(), filepath.Join(t.TempDir(), "absent")} {
		_, err = (Config{AuthKeyFile: missing}).authKeyFor(dir, log)
		if err == nil || !strings.Contains(err.Error(), "read auth key file") {
			t.Fatalf("no state (%s): err=%v, want read auth key file error", dir, err)
		}
	}

	// Other read failures are not masked even with stored state.
	if _, err := (Config{AuthKeyFile: t.TempDir()}).authKeyFor(state, log); err == nil {
		t.Fatal("unreadable key file with state must still fail")
	}
}
