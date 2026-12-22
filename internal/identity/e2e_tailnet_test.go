// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package identity_test

// Real-tailnet acceptance tests. Skipped unless TAILVAULT_E2E_TAILNET=1.
// Human run steps: docs/tailscale-sidecar.md ("Running the live checks").

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"tailscale.com/client/local"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/identity"
)

func e2eResolver(t *testing.T) *identity.Resolver {
	t.Helper()
	if os.Getenv("TAILVAULT_E2E_TAILNET") != "1" {
		t.Skip("set TAILVAULT_E2E_TAILNET=1 to run real-tailnet tests (see docs/tailscale-sidecar.md)")
	}
	lc := &local.Client{}
	if s := os.Getenv("TAILVAULT_E2E_SOCKET"); s != "" {
		lc.Socket = s
		lc.UseSocketOnly = true
	}
	return identity.New(lc)
}

func e2eEnv(t *testing.T, k string) string {
	t.Helper()
	v := os.Getenv(k)
	if v == "" {
		t.Skipf("%s not set", k)
	}
	return v
}

// Tagged peer that holds the grant: tags + caps are resolved.
// TAILVAULT_E2E_GRANTED_ADDR = tailnet IP of a node tagged TAILVAULT_E2E_TAG
// (default tag:agent-claude) with a tailvault.local/cap/agent grant for
// TAILVAULT_E2E_PROFILE (default claude-code-builder), targeting this node.
func TestE2ETaggedNodeResolvesTagsAndCaps(t *testing.T) {
	r := e2eResolver(t)
	addr := netip.MustParseAddr(e2eEnv(t, "TAILVAULT_E2E_GRANTED_ADDR"))
	tag := envOr("TAILVAULT_E2E_TAG", "tag:agent-claude")
	profile := envOr("TAILVAULT_E2E_PROFILE", "claude-code-builder")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := r.Resolve(ctx, netip.AddrPortFrom(addr, 40000))
	if err != nil {
		t.Fatal(err)
	}
	if !c.HasTag(tag) {
		t.Fatalf("want tag %s, got %v", tag, c.Tags)
	}
	if c.Login != "" || c.NodeID == "" || c.NodeName == "" {
		t.Fatalf("bad caller: %+v", c)
	}
	found := false
	for _, p := range c.GrantedProfiles() {
		found = found || p == profile
	}
	if !found {
		t.Fatalf("profile %s not in granted %v (caps %v)", profile, c.GrantedProfiles(), c.Caps)
	}
}

// Peer on the tailnet that has network access but NO tailvault grant.
func TestE2EMissingGrantIsNotGranted(t *testing.T) {
	r := e2eResolver(t)
	addr := netip.MustParseAddr(e2eEnv(t, "TAILVAULT_E2E_UNGRANTED_ADDR"))
	_, err := r.Resolve(context.Background(), netip.AddrPortFrom(addr, 40000))
	var p *contract.Problem
	if !errors.As(err, &p) || p.Code != contract.CodeNotGranted {
		t.Fatalf("want not_granted, got %v", err)
	}
}

// User-owned peer (untagged): resolves with Login set; TAILVAULT_E2E_OPERATOR
// is the expected login.
func TestE2EUserOwnedNodeIsOperator(t *testing.T) {
	r := e2eResolver(t)
	addr := netip.MustParseAddr(e2eEnv(t, "TAILVAULT_E2E_USER_ADDR"))
	op := e2eEnv(t, "TAILVAULT_E2E_OPERATOR")
	c, err := r.Resolve(context.Background(), netip.AddrPortFrom(addr, 40000))
	if err != nil {
		t.Fatal(err)
	}
	if c.Tagged() || !identity.IsOperatorNode(c, []string{op}) {
		t.Fatalf("not an operator node: %+v", c)
	}
	if identity.IsOperatorNode(c, []string{"someone-else@example.com"}) {
		t.Fatal("matched wrong operator")
	}
}

// Sidecar network-mode check. Run INSIDE the app container that shares the
// tailscale sidecar's netns (network_mode: service:tailscale). Waits for one
// inbound TCP connection on TAILVAULT_E2E_LISTEN (e.g. :18443) from a tailnet
// peer and inspects the source address the kernel reports.
//
//	TAILVAULT_E2E_SIDECAR_MODE=kernel    -> source MUST be a 100.x address and
//	                                        WhoIs MUST resolve it.
//	TAILVAULT_E2E_SIDECAR_MODE=userspace -> logs the observed source and the raw
//	                                        LocalAPI WhoIs result (tailscaled's
//	                                        ProxyMapper may resolve loopback
//	                                        ip:port); Tailvault still refuses it.
func TestE2ESidecarSourceAddr(t *testing.T) {
	r := e2eResolver(t)
	mode := e2eEnv(t, "TAILVAULT_E2E_SIDECAR_MODE")
	ln, err := net.Listen("tcp", e2eEnv(t, "TAILVAULT_E2E_LISTEN"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(120 * time.Second))
	t.Logf("waiting up to 120s for a tailnet peer to connect to %s", ln.Addr())
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	remote := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
	t.Logf("observed source address: %s (mode=%s)", remote, mode)
	switch mode {
	case "kernel":
		if !identity.IsTailnetAddr(remote.Addr()) {
			t.Fatalf("kernel mode must expose a 100.x source, got %s", remote.Addr())
		}
		c, err := r.Resolve(context.Background(), remote)
		if err != nil {
			t.Fatalf("WhoIs on real source failed: %v", err)
		}
		t.Logf("resolved: node=%s tags=%v caps=%d", c.NodeName, c.Tags, len(c.Caps))
	case "userspace":
		// Document, do not assert: ask tailscaled itself (raw LocalAPI, not
		// our fail-closed Resolve) whether it can map this source.
		lc := &local.Client{}
		if s := os.Getenv("TAILVAULT_E2E_SOCKET"); s != "" {
			lc.Socket = s
			lc.UseSocketOnly = true
		}
		resp, werr := lc.WhoIs(context.Background(), remote.String())
		if werr != nil {
			t.Logf("userspace: raw WhoIs(%s) error: %v", remote, werr)
		} else if resp != nil && resp.Node != nil {
			t.Logf("userspace: raw WhoIs(%s) -> node=%s tags=%v caps=%d", remote, resp.Node.Name, resp.Node.Tags, len(resp.CapMap))
		} else {
			t.Logf("userspace: raw WhoIs(%s) -> empty response", remote)
		}
		// Tailvault itself must still refuse a non-tailnet source.
		if !identity.IsTailnetAddr(remote.Addr()) {
			if _, err := r.Resolve(context.Background(), remote); !errors.Is(err, identity.ErrNotTailnetAddr) {
				t.Fatalf("want ErrNotTailnetAddr for non-tailnet source %s, got %v", remote, err)
			}
		}
	default:
		t.Fatalf("TAILVAULT_E2E_SIDECAR_MODE must be kernel or userspace, got %q", mode)
	}
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
