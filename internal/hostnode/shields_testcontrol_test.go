// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package hostnode_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"

	"github.com/ffl-labs/tailvault/internal/hostnode"
)

var (
	tsdOnce sync.Once
	tsdPath string
	tsdErr  error
	tsdDir  string
)

// TestMain removes the built tailscaled (43 MB) when the test binary exits.
func TestMain(m *testing.M) {
	code := m.Run()
	if tsdDir != "" {
		os.RemoveAll(tsdDir)
	}
	os.Exit(code)
}

// buildTailscaled builds the tailscaled pinned in go.mod (the same source as
// the testcontrol server it is tested against) once per test binary. It is
// built without -race on purpose: the product's tailscaled is not.
func buildTailscaled(t *testing.T) string {
	t.Helper()
	tsdOnce.Do(func() {
		dir, err := os.MkdirTemp("", "tvtsd")
		if err != nil {
			tsdErr = err
			return
		}
		tsdDir = dir
		tsdPath = filepath.Join(dir, "tailscaled")
		goBin, err := exec.LookPath("go")
		if err != nil {
			tsdErr = err
			return
		}
		if out, err := exec.Command(goBin, "build", "-o", tsdPath, "tailscale.com/cmd/tailscaled").CombinedOutput(); err != nil {
			tsdErr = fmt.Errorf("%w\n%s", err, out)
		}
	})
	if tsdErr != nil {
		t.Fatalf("build tailscaled: %v", tsdErr)
	}
	return tsdPath
}

// TestShieldsUpRefusesTailnetPeersToHostLoopback is ADR T15 / B1 (§7.3, §10).
//
// In userspace mode tailscaled's netstack forwards every inbound TCP connection
// to the node's own tailnet IP onto 127.0.0.1:<port> of the HOST. The only
// thing between a tailnet peer and the host's loopback services is ShieldsUp.
// This test runs the private daemon exactly as `tailvault enroll` does
// (hostnode.Join), against an in-process control server and DERP, with a peer
// the packet filter allows to reach it (testcontrol sends allow-all: the worst
// case the ADR names). It goes red if ShieldsUp is dropped from Join or from
// the readback check in Ensure.
//
// It is deliberately not gated: control, DERP and STUN run in-process and the
// tailscaled binary is built from the pinned module. Only -short skips it.
func TestShieldsUpRefusesTailnetPeersToHostLoopback(t *testing.T) {
	if testing.Short() {
		t.Skip("builds tailscaled; skipped with -short")
	}
	bin := buildTailscaled(t)

	derpMap := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control := &testcontrol.Server{DERPMap: derpMap, Logf: logger.WithPrefix(t.Logf, "testcontrol: ")}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	controlURL := control.HTTPTestServer.URL

	// A service on the agent host's loopback: the thing that must stay private.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var accepted atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_, _ = c.Write([]byte("LOCAL-SERVICE\n"))
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	// The agent node: the real supervisor, the real tailscaled, the real Join.
	home := shortDir(t)
	newNode := func() *hostnode.Node {
		return &hostnode.Node{
			Layout: hostnode.Layout{Root: filepath.Join(home, "tailvault")}, Binary: bin, Hostname: "tailvault-shields",
			Tag: "tag:tailvault-agent", ControlURL: controlURL, StartTimeout: 60 * time.Second,
			Getenv: func(k string) string {
				if k == "HOME" {
					return home
				}
				return os.Getenv(k)
			},
		}
	}
	node := newNode()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	t.Cleanup(func() { _, _ = node.Leave(context.Background()) })
	if err := node.Join(ctx, "tskey-auth-testcontrol-not-a-secret"); err != nil {
		b, _ := os.ReadFile(node.Layout.LogFile())
		t.Fatalf("Join: %v\ndaemon log:\n%s", err, b)
	}
	api, err := node.Ensure(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prefs, err := api.GetPrefs(ctx)
	if err != nil || !prefs.ShieldsUp {
		t.Fatalf("after Join the private node is not shields-up: err=%v prefs=%+v", err, prefs)
	}
	st, err := api.StatusWithoutPeers(ctx)
	if err != nil || len(st.TailscaleIPs) == 0 {
		t.Fatalf("agent node has no tailnet IP: %v %+v", err, st)
	}
	agentIP := st.TailscaleIPs[0]
	target := net.JoinHostPort(agentIP.String(), strconv.Itoa(port))

	// The peer: another tailnet node that the control plane lets reach the agent.
	peer := &tsnet.Server{
		Dir: shortDir(t), Hostname: "peer", AuthKey: "tskey-auth-peer-not-a-secret", ControlURL: controlURL,
		Ephemeral: true, Logf: logger.Discard, UserLogf: logger.Discard,
	}
	t.Cleanup(func() { peer.Close() })
	if _, err := peer.Up(ctx); err != nil {
		t.Fatalf("peer up: %v", err)
	}
	lc, err := peer.LocalClient()
	if err != nil {
		t.Fatal(err)
	}

	// Connectivity is proven independently of the packet filter: a disco ping is
	// answered even by a shielded node. Without this, a refusal could just mean
	// "the peer never found the agent".
	var pinged bool
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline) && ctx.Err() == nil; time.Sleep(500 * time.Millisecond) {
		pctx, pc := context.WithTimeout(ctx, 5*time.Second)
		res, err := lc.Ping(pctx, agentIP, tailcfg.PingDisco)
		pc()
		if err == nil && res.Err == "" {
			pinged = true
			break
		}
	}
	if !pinged {
		t.Fatal("the peer could not reach the agent node at all (test setup, not the property under test)")
	}

	dial := func(d time.Duration) (net.Conn, error) {
		dctx, dc := context.WithTimeout(ctx, d)
		defer dc()
		return peer.Dial(dctx, "tcp", target)
	}
	mustRefuse := func(when string) {
		t.Helper()
		if c, err := dial(8 * time.Second); err == nil {
			b := make([]byte, 32)
			n, _ := c.Read(b)
			c.Close()
			t.Fatalf("%s: a tailnet peer reached the agent host's 127.0.0.1:%d through %s: %q", when, port, target, b[:n])
		}
	}

	// 1. As the supervisor left it: the loopback service is unreachable.
	mustRefuse("after Join")
	if n := accepted.Load(); n != 0 {
		t.Fatalf("the loopback service saw %d connection(s) from the tailnet", n)
	}

	// 2. Positive control, so step 1 cannot pass for the wrong reason: with
	// shields down the same peer, path and port DO reach the loopback service
	// (the vulnerability the ADR describes).
	if _, err := api.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{ShieldsUp: false}, ShieldsUpSet: true}); err != nil {
		t.Fatalf("lower shields for the control: %v", err)
	}
	var reached bool
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline) && ctx.Err() == nil; time.Sleep(500 * time.Millisecond) {
		c, err := dial(5 * time.Second)
		if err != nil {
			continue
		}
		// A completed dial is not proof: require the service's banner.
		_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
		b := make([]byte, len("LOCAL-SERVICE\n"))
		_, rerr := io.ReadFull(c, b)
		c.Close()
		if rerr == nil && string(b) == "LOCAL-SERVICE\n" {
			reached = true
			break
		}
	}
	// accepted is bumped by the listener goroutine after Accept returns.
	for end := time.Now().Add(3 * time.Second); accepted.Load() == 0 && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
	}
	if !reached || accepted.Load() == 0 {
		t.Fatalf("control failed: with shields down the peer should reach the loopback service (reached=%v accepted=%d); the test proves nothing", reached, accepted.Load())
	}

	// 3. A restarted supervisor re-verifies and re-raises the shields (Ensure runs
	// on every agent command): refused again, and the readback says so.
	before := accepted.Load()
	again := newNode()
	api2, err := again.Ensure(ctx)
	if err != nil {
		t.Fatalf("Ensure on a shields-down node: %v", err)
	}
	if p, err := api2.GetPrefs(ctx); err != nil || !p.ShieldsUp {
		t.Fatalf("Ensure did not restore ShieldsUp: %v %+v", err, p)
	}
	mustRefuse("after Ensure")
	if n := accepted.Load(); n != before {
		t.Fatalf("the loopback service saw a connection after shields were restored (%d -> %d)", before, n)
	}
}
