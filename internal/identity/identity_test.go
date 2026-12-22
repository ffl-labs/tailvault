// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package identity_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/identity"
)

// fakeLocalAPI is an HTTP server speaking the subset of the tailscaled
// LocalAPI that identity uses, wired into a real local.Client via Dial so the
// production client code path (URL building, status handling, decoding) runs.
type fakeLocalAPI struct {
	mu     sync.Mutex
	whois  map[string]*apitype.WhoIsResponse // key: IP (no port)
	status *ipnstate.Status
	cert   []byte // body for type=pair
	asked  []string
	srv    *httptest.Server
}

func newFake(t *testing.T) (*fakeLocalAPI, *identity.Resolver) {
	t.Helper()
	f := &fakeLocalAPI{whois: map[string]*apitype.WhoIsResponse{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	lc := &local.Client{
		UseSocketOnly: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", f.srv.Listener.Addr().String())
		},
	}
	return f, identity.New(lc)
}

func (f *fakeLocalAPI) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.Path == "/localapi/v0/whois":
		q := r.URL.Query().Get("addr")
		f.asked = append(f.asked, q)
		ap, err := netip.ParseAddrPort(q)
		if err != nil {
			http.Error(w, "bad addr", 400)
			return
		}
		resp, ok := f.whois[ap.Addr().String()]
		if !ok {
			http.Error(w, "no match for IP:port", 404)
			return
		}
		_ = json.NewEncoder(w).Encode(resp)
	case r.URL.Path == "/localapi/v0/status":
		_ = json.NewEncoder(w).Encode(f.status)
	case strings.HasPrefix(r.URL.Path, "/localapi/v0/cert/"):
		if f.cert == nil {
			http.Error(w, "no cert", 500)
			return
		}
		_, _ = w.Write(f.cert)
	default:
		http.NotFound(w, r)
	}
}

func caps(kv ...string) tailcfg.PeerCapMap {
	m := tailcfg.PeerCapMap{}
	for i := 0; i < len(kv); i += 2 {
		m[tailcfg.PeerCapability(kv[i])] = append(m[tailcfg.PeerCapability(kv[i])], tailcfg.RawMessage(kv[i+1]))
	}
	return m
}

func taggedNode(id, name string, tags ...string) *tailcfg.Node {
	return &tailcfg.Node{StableID: tailcfg.StableNodeID(id), Name: name + ".tail1234.ts.net.", Tags: tags}
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func TestResolveTaggedNodeTagsAndCaps(t *testing.T) {
	f, r := newFake(t)
	f.whois["100.64.0.7"] = &apitype.WhoIsResponse{
		Node: taggedNode("nABC", "agent-box", "tag:agent-claude"),
		// tagged nodes: UserProfile is the tag-owner pseudo user; Login must stay empty
		UserProfile: &tailcfg.UserProfile{LoginName: "tagged-devices"},
		CapMap: caps(
			contract.CapAgent, `{"profiles":["claude-code-builder"]}`,
			contract.CapAgent, `{"profiles":["ci"]}`,
			"tailscale.com/cap/other", `{"x":1}`, // must be filtered out
		),
	}
	c, err := r.Resolve(context.Background(), ap("100.64.0.7:51234"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Kind != contract.CallerAnonymous || c.NodeID != "nABC" || c.NodeName != "agent-box.tail1234.ts.net" {
		t.Fatalf("bad caller: %+v", c)
	}
	if !c.HasTag("tag:agent-claude") || !c.Tagged() || c.Login != "" {
		t.Fatalf("tags/login wrong: %+v", c)
	}
	if c.Addr != netip.MustParseAddr("100.64.0.7") {
		t.Fatalf("addr: %v", c.Addr)
	}
	if _, leaked := c.Caps["tailscale.com/cap/other"]; leaked || len(c.Caps) != 1 {
		t.Fatalf("caps not filtered: %v", c.Caps)
	}
	got := c.GrantedProfiles()
	if len(got) != 2 || got[0] != "claude-code-builder" || got[1] != "ci" {
		t.Fatalf("profiles: %v", got)
	}
	// WhoIs must have been asked for the real source addr:port.
	if len(f.asked) != 1 || f.asked[0] != "100.64.0.7:51234" {
		t.Fatalf("whois asked %v", f.asked)
	}
}

func TestResolveKeydCap(t *testing.T) {
	f, r := newFake(t)
	f.whois["100.64.0.9"] = &apitype.WhoIsResponse{
		Node:   taggedNode("nSRV", "vault", contract.TagServer),
		CapMap: caps(contract.CapKeyd, `{"unwrap":true}`),
	}
	c, err := r.Resolve(context.Background(), ap("100.64.0.9:1"))
	if err != nil {
		t.Fatal(err)
	}
	g, err := contract.CapValues[contract.CapKeydGrant](c, contract.CapKeyd)
	if err != nil || len(g) != 1 || !g[0].Unwrap {
		t.Fatalf("keyd grant: %v %v", g, err)
	}
}

func TestResolveMissingGrantIsNotGranted(t *testing.T) {
	f, r := newFake(t)
	// Tagged node, no caps at all; and tagged node with only foreign caps.
	f.whois["100.64.0.8"] = &apitype.WhoIsResponse{Node: taggedNode("n1", "a", "tag:agent-claude")}
	f.whois["100.64.0.10"] = &apitype.WhoIsResponse{
		Node: taggedNode("n2", "b", "tag:agent-claude"), CapMap: caps("example.com/cap/x", `{}`),
	}
	for _, a := range []string{"100.64.0.8:1", "100.64.0.10:1"} {
		_, err := r.Resolve(context.Background(), ap(a))
		var p *contract.Problem
		if !errors.As(err, &p) || p.Code != contract.CodeNotGranted {
			t.Fatalf("%s: want not_granted problem, got %v", a, err)
		}
	}
}

func TestResolveUserOwnedNodeIsOperatorCandidate(t *testing.T) {
	f, r := newFake(t)
	f.whois["100.64.0.20"] = &apitype.WhoIsResponse{
		Node:        &tailcfg.Node{StableID: "nU", Name: "laptop.tail1234.ts.net."},
		UserProfile: &tailcfg.UserProfile{LoginName: "Alice@Example.com"},
	}
	c, err := r.Resolve(context.Background(), ap("100.64.0.20:443"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Tagged() || c.Login != "Alice@Example.com" || len(c.Caps) != 0 {
		t.Fatalf("%+v", c)
	}
	if !identity.IsOperatorNode(c, []string{"bob@example.com", " alice@example.com "}) {
		t.Fatal("alice should be operator")
	}
	if identity.IsOperatorNode(c, []string{"bob@example.com"}) || identity.IsOperatorNode(c, nil) {
		t.Fatal("non-operator accepted")
	}
}

func TestIsOperatorNodeRejectsTaggedAndEmptyLogin(t *testing.T) {
	ops := []string{"alice@example.com", ""}
	if identity.IsOperatorNode(contract.Caller{Login: "alice@example.com", Tags: []string{"tag:x"}}, ops) {
		t.Fatal("tagged node accepted as operator")
	}
	if identity.IsOperatorNode(contract.Caller{}, ops) {
		t.Fatal("empty login matched empty operator entry")
	}
}

func TestResolveFailsClosed(t *testing.T) {
	f, r := newFake(t)
	f.whois["100.64.0.30"] = &apitype.WhoIsResponse{} // no Node
	f.whois["127.0.0.1"] = &apitype.WhoIsResponse{Node: taggedNode("n", "evil", "tag:agent-claude"),
		CapMap: caps(contract.CapAgent, `{"profiles":["p"]}`)}

	cases := []struct {
		name string
		addr string
		want error
	}{
		{"unknown peer", "100.64.0.99:1", identity.ErrUnknownPeer},
		{"empty node", "100.64.0.30:1", identity.ErrUnknownPeer},
		// Userspace-mode symptom: the app sees loopback. Must be refused
		// before WhoIs is even asked, even if the fake would answer.
		{"loopback", "127.0.0.1:5555", identity.ErrNotTailnetAddr},
		{"lan", "192.168.1.5:5555", identity.ErrNotTailnetAddr},
		{"just below cgnat", "100.63.255.255:1", identity.ErrNotTailnetAddr},
		{"just above cgnat", "100.128.0.0:1", identity.ErrNotTailnetAddr},
		{"other ula", "[fd7a:115c:a1e1::1]:1", identity.ErrNotTailnetAddr},
	}
	for _, tc := range cases {
		_, err := r.Resolve(context.Background(), ap(tc.addr))
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, err)
		}
		var p *contract.Problem
		if errors.As(err, &p) {
			t.Errorf("%s: must not be a Problem (not_granted is only for known nodes)", tc.name)
		}
	}
	if _, err := r.Resolve(context.Background(), netip.AddrPort{}); !errors.Is(err, identity.ErrNotTailnetAddr) {
		t.Errorf("zero AddrPort: %v", err)
	}
	for _, a := range f.asked {
		if strings.HasPrefix(a, "127.") || strings.HasPrefix(a, "192.") {
			t.Errorf("WhoIs was asked about non-tailnet addr %s", a)
		}
	}
}

func TestResolveIPv4MappedAndIPv6(t *testing.T) {
	f, r := newFake(t)
	resp := &apitype.WhoIsResponse{Node: taggedNode("n", "a", "tag:agent-claude"), CapMap: caps(contract.CapAgent, `{"profiles":["p"]}`)}
	f.whois["100.64.0.5"] = resp
	f.whois["fd7a:115c:a1e0::5"] = resp
	for _, a := range []string{"[::ffff:100.64.0.5]:80", "[fd7a:115c:a1e0::5]:80"} {
		c, err := r.Resolve(context.Background(), ap(a))
		if err != nil {
			t.Fatalf("%s: %v", a, err)
		}
		if c.Tagged() == false {
			t.Fatalf("%s: %+v", a, c)
		}
	}
}

func TestResolveAccessDenied(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "access denied", http.StatusForbidden)
	}))
	defer srv.Close()
	r := identity.New(&local.Client{UseSocketOnly: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}})
	_, err := r.Resolve(context.Background(), ap("100.64.0.1:1"))
	if err == nil || errors.Is(err, identity.ErrUnknownPeer) {
		t.Fatalf("want distinct access-denied error, got %v", err)
	}
	var p *contract.Problem
	if errors.As(err, &p) {
		t.Fatalf("access denied must not look like not_granted")
	}
}

func TestFilterCapsCopiesAndDropsInvalid(t *testing.T) {
	in := caps(contract.CapAgent, `{"profiles":["a"]}`, contract.CapAgent, `{bad`, contract.CapKeyd, `nope`, "tailvault.local", `{}`, "TAILVAULT.LOCAL/cap/agent", `{}`)
	out := identity.FilterCaps(in)
	if len(out) != 1 || len(out[contract.CapAgent]) != 1 || string(out[contract.CapAgent][0]) != `{"profiles":["a"]}` {
		t.Fatalf("%v", out)
	}
	if identity.FilterCaps(nil) != nil || identity.FilterCaps(tailcfg.PeerCapMap{}) != nil {
		t.Fatal("empty should be nil")
	}
}

func TestIsTailnetAddr(t *testing.T) {
	for a, want := range map[string]bool{
		"100.64.0.0": true, "100.127.255.255": true, "100.100.100.100": true,
		"100.63.255.255": false, "100.128.0.0": false, "10.0.0.1": false, "127.0.0.1": false,
		"fd7a:115c:a1e0::1": true, "fd7a:115c:a1e1::1": false, "::1": false,
		"::ffff:100.64.0.1": true,
	} {
		if got := identity.IsTailnetAddr(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: got %v want %v", a, got, want)
		}
	}
}

func selfSigned(t *testing.T, host string) (certPEM, keyPEM []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

func TestMagicDNSCert(t *testing.T) {
	f, r := newFake(t)
	const dom = "tailvault.tail1234.ts.net"
	certPEM, keyPEM := selfSigned(t, dom)
	// tailscaled format for type=pair: key block first, then cert blocks.
	f.cert = append(append([]byte{}, keyPEM...), certPEM...)
	f.status = &ipnstate.Status{CertDomains: []string{dom}}

	gotDom, err := r.CertDomain(context.Background())
	if err != nil || gotDom != dom {
		t.Fatalf("CertDomain: %q %v", gotDom, err)
	}
	c, k, err := r.CertPair(context.Background(), dom)
	if err != nil || string(c) != string(certPEM) || string(k) != string(keyPEM) {
		t.Fatalf("CertPair mismatch: %v", err)
	}

	cfg := r.TLSConfig(dom)
	cert, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: dom})
	if err != nil || len(cert.Certificate) != 1 {
		t.Fatalf("GetCertificate: %v", err)
	}
	if _, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "evil.example.com"}); err == nil {
		t.Fatal("served cert for foreign SNI")
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		t.Fatal("min TLS version too low")
	}
}

func TestCertDomainMissing(t *testing.T) {
	f, r := newFake(t)
	f.status = &ipnstate.Status{}
	if _, err := r.CertDomain(context.Background()); err == nil {
		t.Fatal("expected error with no cert domains")
	}
	f.cert = nil
	if _, _, err := r.CertPair(context.Background(), "x.ts.net"); err == nil {
		t.Fatal("expected cert error")
	}
}

// Pins the contract: Resolve succeeding is NOT a grant.
func TestResolveSuccessIsNotAGrant(t *testing.T) {
	f, r := newFake(t)
	f.whois["100.64.0.30"] = &apitype.WhoIsResponse{
		Node:        &tailcfg.Node{StableID: "nU2", Name: "phone.tail1234.ts.net."},
		UserProfile: &tailcfg.UserProfile{LoginName: "carol@example.com"},
	}
	f.whois["100.64.0.31"] = &apitype.WhoIsResponse{
		Node:   taggedNode("n3", "c", "tag:agent-claude"),
		CapMap: caps("tailvault.local/other", `{"x":1}`),
	}
	c, err := r.Resolve(context.Background(), ap("100.64.0.30:1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.GrantedProfiles()) != 0 || identity.IsOperatorNode(c, []string{"alice@example.com"}) {
		t.Fatalf("user-owned non-operator must have no grants: %+v", c)
	}
	c, err = r.Resolve(context.Background(), ap("100.64.0.31:1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.GrantedProfiles()) != 0 {
		t.Fatalf("unrelated cap granted profiles: %v", c.GrantedProfiles())
	}
}

// OSS-5: with a custom capability prefix the filter keeps only that namespace.
func TestFilterCapsHonoursConfiguredPrefix(t *testing.T) {
	contract.SetNetNames(contract.NetNames{CapPrefix: "example.com/vault/cap"})
	t.Cleanup(func() { contract.SetNetNames(contract.NetNames{}) })
	in := caps("example.com/vault/cap/agent", `{"profiles":["a"]}`,
		"tailvault.local/cap/agent", `{"profiles":["b"]}`,
		"example.com/other/cap", `{}`)
	out := identity.FilterCaps(in)
	if len(out) != 1 || len(out["example.com/vault/cap/agent"]) != 1 {
		t.Fatalf("got %v", out)
	}
}

// A tagged node holding only default-namespace caps is refused when a custom
// prefix is configured, and accepted with the matching cap.
func TestResolveHonoursConfiguredPrefix(t *testing.T) {
	contract.SetNetNames(contract.NetNames{CapPrefix: "example.com/vault/cap"})
	t.Cleanup(func() { contract.SetNetNames(contract.NetNames{}) })
	f, r := newFake(t)
	f.whois["100.64.0.7"] = &apitype.WhoIsResponse{
		Node:   taggedNode("nA", "old", "tag:agent-example"),
		CapMap: caps("tailvault.local/cap/agent", `{"profiles":["p"]}`),
	}
	f.whois["100.64.0.8"] = &apitype.WhoIsResponse{
		Node:   taggedNode("nB", "new", "tag:agent-example"),
		CapMap: caps("example.com/vault/cap/agent", `{"profiles":["p"]}`),
	}
	if _, err := r.Resolve(context.Background(), ap("100.64.0.7:1")); err == nil {
		t.Fatal("default-namespace cap accepted under a custom prefix")
	}
	c, err := r.Resolve(context.Background(), ap("100.64.0.8:1"))
	if err != nil || len(c.GrantedProfiles()) != 1 {
		t.Fatalf("custom cap refused: %v %+v", err, c)
	}
}
