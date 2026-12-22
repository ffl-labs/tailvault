// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package egress

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

type fakeResolver struct {
	mu    sync.Mutex
	seq   map[string][][]string // host -> answers per successive lookup
	calls map[string]int
}

func (r *fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.calls == nil {
		r.calls = map[string]int{}
	}
	answers := r.seq[host]
	if len(answers) == 0 {
		return nil, errors.New("nxdomain")
	}
	i := r.calls[host]
	r.calls[host]++
	if i >= len(answers) {
		i = len(answers) - 1
	}
	var out []netip.Addr
	for _, s := range answers[i] {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

// recDialer records the addresses it is asked to dial and connects to target.
type recDialer struct {
	mu     sync.Mutex
	addrs  []string
	target string
}

func (d *recDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, addr)
	d.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, network, d.target)
}

func isBlocked(err error) bool {
	var p *contract.Problem
	return errors.As(err, &p) && p.Code == contract.CodeUpstreamBlocked
}

func TestDNSRebindingSecondAnswerRefused(t *testing.T) {
	res := &fakeResolver{seq: map[string][][]string{"evil.test": {{"169.254.169.254"}}}}
	d := &recDialer{target: "127.0.0.1:1"}
	g := &Guard{Resolver: res, Dialer: d}
	if _, err := g.DialContext(context.Background(), "tcp", "evil.test:443"); !isBlocked(err) {
		t.Fatalf("want upstream_blocked, got %v", err)
	}
	if len(d.addrs) != 0 {
		t.Fatalf("dialer reached: %v", d.addrs)
	}
}

func TestDNSRebindingSingleLookupPerDial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer srv.Close()
	res := &fakeResolver{seq: map[string][][]string{"evil.test": {{"93.184.216.34"}, {"10.0.0.1"}}}}
	d := &recDialer{target: srv.Listener.Addr().String()}
	g := &Guard{Resolver: res, Dialer: d}
	conn, err := g.DialContext(context.Background(), "tcp", "evil.test:80")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if res.calls["evil.test"] != 1 {
		t.Fatalf("lookups=%d, want exactly 1", res.calls["evil.test"])
	}
	if len(d.addrs) != 1 || d.addrs[0] != "93.184.216.34:80" {
		t.Fatalf("dial addrs=%v", d.addrs)
	}
	// The rebound answer is refused on the next dial.
	if _, err := g.DialContext(context.Background(), "tcp", "evil.test:80"); !isBlocked(err) {
		t.Fatalf("rebind not refused: %v", err)
	}
}

func TestMixedAnswersRefused(t *testing.T) {
	res := &fakeResolver{seq: map[string][][]string{"mix.test": {{"93.184.216.34", "10.0.0.1"}}}}
	d := &recDialer{target: "127.0.0.1:1"}
	g := &Guard{Resolver: res, Dialer: d}
	if _, err := g.DialContext(context.Background(), "tcp", "mix.test:443"); !isBlocked(err) {
		t.Fatalf("got %v", err)
	}
	if len(d.addrs) != 0 {
		t.Fatal("dialer reached")
	}
}

func TestDeniedRanges(t *testing.T) {
	deny := []string{
		"169.254.169.254", "169.254.1.1", "127.0.0.1", "127.5.5.5", "::1", "10.1.2.3", "172.16.0.1", "172.31.255.255",
		"192.168.1.1", "100.64.0.1", "100.127.255.255", "fc00::1", "fd12:3456::1", "fe80::1", "0.0.0.0", "::",
		"::ffff:169.254.169.254", "::ffff:10.0.0.1", "::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe", "224.0.0.1", "fd7a:115c:a1e0::1",
	}
	g := &Guard{Resolver: &fakeResolver{}, Dialer: &recDialer{target: "127.0.0.1:1"}}
	for _, ip := range deny {
		addr := net.JoinHostPort(ip, "443")
		if _, err := g.DialContext(context.Background(), "tcp", addr); !isBlocked(err) {
			t.Errorf("%s: want blocked, got %v", ip, err)
		}
	}
	// Metadata/link-local/loopback stay denied even for internal services.
	ictx := WithInternal(context.Background(), true)
	for _, ip := range []string{"169.254.169.254", "169.254.1.1", "127.0.0.1", "::1", "fe80::1", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe"} {
		if _, err := g.DialContext(ictx, "tcp", net.JoinHostPort(ip, "443")); !isBlocked(err) {
			t.Errorf("internal %s: want blocked, got %v", ip, err)
		}
	}
}

func TestMetadataByHostnameBlocked(t *testing.T) {
	res := &fakeResolver{seq: map[string][][]string{"metadata.test": {{"169.254.169.254"}}}}
	g := &Guard{Resolver: res, Dialer: &recDialer{target: "127.0.0.1:1"}}
	if _, err := g.DialContext(context.Background(), "tcp", "metadata.test:80"); !isBlocked(err) {
		t.Fatalf("got %v", err)
	}
	svc := contract.ServiceSpec{Upstream: "https://169.254.169.254", Hosts: []string{"169.254.169.254"}}
	u, _ := url.Parse("https://169.254.169.254/latest/meta-data/")
	if err := g.CheckURL(u, svc); !isBlocked(err) {
		t.Fatalf("CheckURL: %v", err)
	}
}

func TestInternalFlagAllows100xOnlyWhenSet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	for _, ip := range []string{"100.64.1.2", "100.100.99.1", "10.0.0.5", "192.168.1.9"} {
		d := &recDialer{target: srv.Listener.Addr().String()}
		g := &Guard{Resolver: &fakeResolver{seq: map[string][][]string{"ts.test": {{ip}}}}, Dialer: d}
		if _, err := g.DialContext(context.Background(), "tcp", "ts.test:80"); !isBlocked(err) {
			t.Errorf("%s non-internal: want blocked, got %v", ip, err)
		}
		c, err := g.DialContext(WithInternal(context.Background(), true), "tcp", "ts.test:80")
		if err != nil {
			t.Errorf("%s internal: %v", ip, err)
			continue
		}
		c.Close()
		if len(d.addrs) != 1 || d.addrs[0] != ip+":80" {
			t.Errorf("pinned dial %v", d.addrs)
		}
	}
	// Via CheckURL: plain http and 100.x literal need internal.
	g := &Guard{}
	svcExt := contract.ServiceSpec{Upstream: "https://100.64.1.2", Hosts: []string{"100.64.1.2"}}
	svcInt := svcExt
	svcInt.Internal = true
	u, _ := url.Parse("https://100.64.1.2/x")
	if err := g.CheckURL(u, svcExt); !isBlocked(err) {
		t.Errorf("external 100.x CheckURL: %v", err)
	}
	if err := g.CheckURL(u, svcInt); err != nil {
		t.Errorf("internal 100.x CheckURL: %v", err)
	}
	uh, _ := url.Parse("http://100.64.1.2/x")
	if err := g.CheckURL(uh, svcExt); !isBlocked(err) {
		t.Errorf("http external: %v", err)
	}
	svcHTTP := svcInt
	svcHTTP.Upstream = "http://100.64.1.2"
	if err := g.CheckURL(uh, svcHTTP); err != nil {
		t.Errorf("http internal: %v", err)
	}
}

func TestCheckURL(t *testing.T) {
	g := &Guard{}
	svc := contract.ServiceSpec{Upstream: "https://api.github.com", Hosts: []string{"api.github.com", "uploads.github.com"}}
	ok := []string{"https://api.github.com/x", "https://UPLOADS.github.com/y"}
	bad := []string{"http://api.github.com/x", "https://evil.com/", "ftp://api.github.com/", "https://api.github.com@evil.com/", "https://user:p@api.github.com/", "file:///etc/passwd", "https:///x"}
	for _, s := range ok {
		u, _ := url.Parse(s)
		if err := g.CheckURL(u, svc); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range bad {
		u, _ := url.Parse(s)
		if err := g.CheckURL(u, svc); !isBlocked(err) {
			t.Errorf("%s: want blocked, got %v", s, err)
		}
	}
	// default host = upstream host
	svc2 := contract.ServiceSpec{Upstream: "https://api.github.com"}
	u, _ := url.Parse("https://api.github.com/")
	if err := g.CheckURL(u, svc2); err != nil {
		t.Error(err)
	}
}

// internalSetup serves h on a local listener and exposes it as "api.test"
// (resolving to private 10.0.0.5) for an internal service.
func internalSetup(t *testing.T, h http.Handler, mod func(*Guard)) (*Guard, contract.ServiceSpec, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	g := &Guard{
		Resolver: &fakeResolver{seq: map[string][][]string{"api.test": {{"10.0.0.5"}}, "other.test": {{"10.0.0.6"}}}},
		Dialer:   &recDialer{target: srv.Listener.Addr().String()},
	}
	if mod != nil {
		mod(g)
	}
	svc := contract.ServiceSpec{
		Upstream: "http://api.test", Internal: true,
		Hosts:  []string{"api.test", "other.test"},
		Inject: contract.InjectSpec{Header: "X-Api-Key", Format: "{{secret}}"},
	}
	return g, svc, srv
}

func get(t *testing.T, g *Guard, svc contract.ServiceSpec, rawurl string, hdr map[string]string) (*http.Response, error) {
	t.Helper()
	req, _ := http.NewRequest("GET", rawurl, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return g.Do(req, svc)
}

func TestCrossHostRedirectBlocked(t *testing.T) {
	var hits int
	var mu sync.Mutex
	g, svc, _ := internalSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		http.Redirect(w, r, "http://other.test/steal", http.StatusFound) // other.test is even an allowed service host
	}), nil)
	_, err := get(t, g, svc, "http://api.test/start", map[string]string{"X-Api-Key": "s3cret"})
	if !isBlocked(err) {
		t.Fatalf("want upstream_blocked, got %v", err)
	}
	if hits != 1 {
		t.Fatalf("hits=%d, redirect was followed", hits)
	}
}

func TestSameHostRedirectStripsCredentialsAndLimit(t *testing.T) {
	var seen []http.Header
	var queries []string
	var mu sync.Mutex
	g, svc, _ := internalSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Clone())
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()
		switch r.URL.Path {
		case "/a":
			http.Redirect(w, r, "/b?k=1", http.StatusFound)
		case "/b":
			http.Redirect(w, r, "/c", http.StatusFound)
		default:
			io.WriteString(w, "done")
		}
	}), nil)
	svc.Inject = contract.InjectSpec{Header: "X-Api-Key", Format: "{{secret}}"}
	resp, err := get(t, g, svc, "http://api.test/a", map[string]string{"X-Api-Key": "s3cret", "Authorization": "Bearer s3cret", "Cookie": "a=b"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "done" || len(seen) != 3 {
		t.Fatalf("body=%q hops=%d", b, len(seen))
	}
	if seen[0].Get("X-Api-Key") != "s3cret" || seen[0].Get("Authorization") == "" {
		t.Fatal("first hop should carry credentials")
	}
	for i, h := range seen[1:] {
		for _, k := range []string{"X-Api-Key", "Authorization", "Cookie"} {
			if h.Get(k) != "" {
				t.Errorf("hop %d leaked %s", i+1, k)
			}
		}
	}
}

func TestQueryCredentialStrippedOnRedirect(t *testing.T) {
	var q []string
	g, svc, _ := internalSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q = append(q, r.URL.RawQuery)
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b?api_key=s3cret&x=1", http.StatusFound)
			return
		}
	}), nil)
	svc.Inject = contract.InjectSpec{Query: "api_key", Format: "{{secret}}"}
	resp, err := get(t, g, svc, "http://api.test/a?api_key=s3cret", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(q) != 2 || strings.Contains(q[1], "s3cret") || !strings.Contains(q[1], "x=1") {
		t.Fatalf("queries=%v", q)
	}
}

func TestTooManyRedirects(t *testing.T) {
	var hits int
	g, svc, _ := internalSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, "/loop", http.StatusFound)
	}), nil)
	_, err := get(t, g, svc, "http://api.test/loop", nil)
	if !isBlocked(err) {
		t.Fatalf("got %v", err)
	}
	if hits != 4 { // original + 3 redirects
		t.Fatalf("hits=%d, want 4", hits)
	}
}

func TestRedirectDowngradeAndNonInternalHTTPBlocked(t *testing.T) {
	g := &Guard{}
	svc := contract.ServiceSpec{Upstream: "https://api.test"}
	req, _ := http.NewRequest("GET", "http://api.test/", nil)
	if _, err := g.Do(req, svc); !isBlocked(err) {
		t.Fatalf("plain http for non-internal: %v", err)
	}
}

func TestResponseSizeCap(t *testing.T) {
	g, svc, _ := internalSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/chunked" {
			f := w.(http.Flusher)
			for i := 0; i < 10; i++ {
				io.WriteString(w, strings.Repeat("x", 100))
				f.Flush()
			}
			return
		}
		io.WriteString(w, strings.Repeat("x", 1000))
	}), func(g *Guard) { g.MaxResponseBytes = 500 })
	// Content-Length known: refused up front.
	if _, err := get(t, g, svc, "http://api.test/big", nil); !isBlocked(err) {
		t.Fatalf("content-length: %v", err)
	}
	// Unknown length: read fails past the cap, at most cap bytes delivered.
	resp, err := get(t, g, svc, "http://api.test/chunked", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !errors.Is(err, ErrTooLarge) || len(b) != 500 {
		t.Fatalf("n=%d err=%v", len(b), err)
	}
}

func TestResponseExactlyAtCapOK(t *testing.T) {
	g, svc, _ := internalSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, strings.Repeat("x", 500))
	}), func(g *Guard) { g.MaxResponseBytes = 500 })
	resp, err := get(t, g, svc, "http://api.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || len(b) != 500 {
		t.Fatalf("n=%d err=%v", len(b), err)
	}
}

func TestRequestSizeCap(t *testing.T) {
	g, svc, _ := internalSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
	}), func(g *Guard) { g.MaxRequestBytes = 100 })
	req, _ := http.NewRequest("POST", "http://api.test/", strings.NewReader(strings.Repeat("x", 200)))
	if _, err := g.Do(req, svc); !isBlocked(err) {
		t.Fatalf("known length: %v", err)
	}
	// Unknown length streaming body.
	pr, pw := io.Pipe()
	go func() { pw.Write([]byte(strings.Repeat("x", 300))); pw.Close() }()
	req2, _ := http.NewRequest("POST", "http://api.test/", pr)
	req2.ContentLength = -1
	if resp, err := g.Do(req2, svc); err == nil {
		resp.Body.Close()
		t.Fatal("oversized streaming body accepted")
	}
	req3, _ := http.NewRequest("POST", "http://api.test/", strings.NewReader(strings.Repeat("x", 100)))
	resp, err := g.Do(req3, svc)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func TestTimeout(t *testing.T) {
	g, svc, _ := internalSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}), func(g *Guard) { g.Timeout = 100 * time.Millisecond })
	start := time.Now()
	if _, err := get(t, g, svc, "http://api.test/", nil); err == nil {
		t.Fatal("expected timeout")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("timeout not enforced")
	}
	if (&Guard{}).timeout() != 60*time.Second {
		t.Fatal("default timeout must be 60s")
	}
}
