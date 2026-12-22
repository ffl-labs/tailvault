// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"tailscale.com/client/tailscale/apitype"

	"github.com/ffl-labs/tailvault/internal/keyd"
	"github.com/ffl-labs/tailvault/internal/tailnet"
)

type recNet struct {
	mu      sync.Mutex
	dials   []string
	lookups []string
}

func (r *recNet) DialContext(_ context.Context, _, addr string) (net.Conn, error) {
	r.mu.Lock()
	r.dials = append(r.dials, "dialcontext:"+addr)
	r.mu.Unlock()
	return nil, errors.New("recorded")
}
func (r *recNet) Dial(_ context.Context, _, addr string) (net.Conn, error) {
	r.mu.Lock()
	r.dials = append(r.dials, "dial:"+addr)
	r.mu.Unlock()
	return nil, errors.New("recorded")
}
func (r *recNet) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	r.lookups = append(r.lookups, host)
	r.mu.Unlock()
	return nil, errors.New("recorded")
}

type noWhoIs struct{}

func (noWhoIs) WhoIs(context.Context, string) (*apitype.WhoIsResponse, error) {
	return nil, errors.New("unused")
}

// Run's tsnet-vs-sidecar outbound choices (covers Deps.Dialer/Resolver and
// keydCfg.Dial/Resolver in Run).
func TestChooseNet(t *testing.T) {
	t.Run("tsnet", func(t *testing.T) {
		n := &recNet{}
		c := chooseNet(tailnet.ModeTSNet, n, noWhoIs{}, "/nonexistent.sock", false)
		if d := c.deps(Deps{}); d.Dialer != any(n) || d.Resolver != any(n) {
			t.Fatal("Deps dialer/resolver are not the node")
		}
		kc := c.keydConfig(Options{KeydURL: "https://keyd.example-tailnet.ts.net"})
		if kc.Dial == nil || kc.URL == "" {
			t.Fatal("keyd dial not routed through the node")
		}
		_, _ = kc.Dial(context.Background(), "tcp", "100.64.0.9:8081")
		if len(n.dials) != 1 || n.dials[0] != "dial:100.64.0.9:8081" {
			t.Fatalf("keyd dial did not reach node.Dial: %v", n.dials)
		}
		if kc.Resolver == nil {
			t.Fatal("keyd peer resolver missing in tsnet mode")
		}
		if _, ok := kc.Resolver.(*keyd.LocalAPIResolver); ok {
			t.Fatal("tsnet mode must not use the tailscaled socket resolver")
		}
		// It asks the supplied LocalAPI client (noWhoIs), not a socket.
		if _, err := kc.Resolver.Resolve(context.Background(), netip.MustParseAddrPort("100.64.0.9:1")); err == nil || !strings.Contains(err.Error(), "unused") {
			t.Fatalf("tsnet keyd resolver did not use the node's LocalAPI client: %v", err)
		}
	})
	t.Run("sidecar", func(t *testing.T) {
		n := &recNet{}
		c := chooseNet(tailnet.ModeSidecar, n, noWhoIs{}, "/nonexistent.sock", false)
		kc := c.keydConfig(Options{})
		if d := c.deps(Deps{}); d.Dialer != nil || d.Resolver != nil || kc.Dial != nil {
			t.Fatal("sidecar must keep host defaults")
		}
		if kc.Resolver == nil {
			t.Fatal("sidecar keyd resolver missing")
		}
		if _, ok := kc.Resolver.(*keyd.LocalAPIResolver); !ok {
			t.Fatalf("sidecar keyd resolver is %T, want the LocalAPI socket resolver", kc.Resolver)
		}
	})
	t.Run("insecure-keyd", func(t *testing.T) {
		for _, m := range []tailnet.Mode{tailnet.ModeTSNet, tailnet.ModeSidecar} {
			if c := chooseNet(m, &recNet{}, noWhoIs{}, "", true); c.keydConfig(Options{}).Resolver != nil {
				t.Fatalf("%s: --insecure-keyd must leave the peer resolver unset", m)
			}
		}
	})
}

type fakeLn struct {
	net.Listener
	addr   string
	closed bool
}

func (f *fakeLn) Close() error { f.closed = true; return nil }

// INPUT-4 vs tsnet listener selection.
func TestOpenListeners(t *testing.T) {
	var asked []string
	var made []*fakeLn
	tsListen := func(_, addr string) (net.Listener, error) {
		asked = append(asked, addr)
		l := &fakeLn{addr: addr}
		made = append(made, l)
		return l, nil
	}
	noHosts := func() ([]netip.Addr, error) {
		t.Fatal("listenHosts must not be consulted in tsnet mode")
		return nil, nil
	}
	reset := func() { asked, made = nil, nil }

	t.Run("tsnet takes both from the node", func(t *testing.T) {
		reset()
		api, br, err := openListeners(Options{Listen: ":8443", BrokerHTTP: ":8080"}, true, tsListen, noHosts)
		if err != nil || len(api) != 1 || len(br) != 1 {
			t.Fatalf("%d %d %v", len(api), len(br), err)
		}
		if strings.Join(asked, ",") != ":8443,:8080" {
			t.Fatalf("node.Listen asked for %v", asked)
		}
	})
	t.Run("tsnet broker off", func(t *testing.T) {
		reset()
		api, br, err := openListeners(Options{Listen: ":8443", BrokerHTTP: "off"}, true, tsListen, noHosts)
		if err != nil || len(api) != 1 || len(br) != 0 || len(asked) != 1 {
			t.Fatalf("%d %d %v %v", len(api), len(br), asked, err)
		}
	})
	t.Run("tsnet accepts an explicit tailnet IP", func(t *testing.T) {
		reset()
		if _, _, err := openListeners(Options{Listen: "100.64.0.1:8443", BrokerHTTP: "off"}, true, tsListen, noHosts); err != nil {
			t.Fatal(err)
		}
	})
	for name, o := range map[string]Options{
		"allow-non-tailnet": {Listen: ":8443", BrokerHTTP: "off", AllowNonTailnet: true},
		"explicit host":     {Listen: "0.0.0.0:8443", BrokerHTTP: "off"},
		"broker host":       {Listen: ":8443", BrokerHTTP: "127.0.0.1:8080"},
		"dns host":          {Listen: "vault.example-tailnet.ts.net:8443", BrokerHTTP: "off"},
	} {
		t.Run("tsnet refuses "+name, func(t *testing.T) {
			reset()
			if _, _, err := openListeners(o, true, tsListen, noHosts); err == nil {
				t.Fatal("accepted")
			}
			if len(asked) != 0 {
				t.Fatalf("listened despite refusal: %v", asked)
			}
		})
	}
	t.Run("tsnet closes the API listener when the broker listen fails", func(t *testing.T) {
		reset()
		failing := func(_, addr string) (net.Listener, error) {
			if addr == ":8080" {
				return nil, errors.New("boom")
			}
			return tsListen("tcp", addr)
		}
		if _, _, err := openListeners(Options{Listen: ":8443", BrokerHTTP: ":8080"}, true, failing, noHosts); err == nil {
			t.Fatal("no error")
		}
		if len(made) != 1 || !made[0].closed {
			t.Fatal("API listener leaked")
		}
	})

	t.Run("sidecar keeps INPUT-4: hostless binds the tailnet IPs with host listeners", func(t *testing.T) {
		reset()
		hosts := func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil }
		tsFail := func(_, _ string) (net.Listener, error) {
			t.Fatal("node.Listen must not be used in sidecar mode")
			return nil, nil
		}
		api, br, err := openListeners(Options{Listen: ":0", BrokerHTTP: ":0"}, false, tsFail, hosts)
		if err != nil || len(api) != 1 || len(br) != 1 {
			t.Fatalf("%d %d %v", len(api), len(br), err)
		}
		defer api[0].Close()
		defer br[0].Close()
		for _, ln := range append(api, br...) {
			if ap := ln.Addr().(*net.TCPAddr); !ap.IP.IsLoopback() {
				t.Fatalf("hostless address bound to %v, not the node IP list", ap)
			}
		}
	})
	t.Run("sidecar surfaces a SelfAddrs failure", func(t *testing.T) {
		hosts := func() ([]netip.Addr, error) { return nil, errors.New("no self addrs") }
		if _, _, err := openListeners(Options{Listen: ":0"}, false, nil, hosts); err == nil {
			t.Fatal("no error")
		}
	})
	t.Run("sidecar explicit host is used as is", func(t *testing.T) {
		api, br, err := openListeners(Options{Listen: "127.0.0.1:0", BrokerHTTP: "off"}, false, nil,
			func() ([]netip.Addr, error) { return nil, nil })
		if err != nil || len(api) != 1 || len(br) != 0 {
			t.Fatalf("%d %d %v", len(api), len(br), err)
		}
		api[0].Close()
	})
}
