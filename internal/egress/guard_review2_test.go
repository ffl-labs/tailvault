// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package egress

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// IPv6 encodings of denied IPv4 space (a9fe:a9fe is the metadata address).
func TestDeniedIPv6Encodings(t *testing.T) {
	deny := []string{
		"::a9fe:a9fe", "::127.0.0.1", "::a00:1", "64:ff9b:1::a9fe:a9fe", "64:ff9b:1::1",
		"2002:a9fe:a9fe::1", "2002:7f00:1::1", "::ffff:0:a9fe:a9fe", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
	}
	g := &Guard{Resolver: &fakeResolver{}, Dialer: &recDialer{target: "127.0.0.1:1"}}
	for _, internal := range []bool{false, true} {
		ctx := WithInternal(context.Background(), internal)
		for _, ip := range deny {
			if _, err := g.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443")); !isBlocked(err) {
				t.Errorf("internal=%v %s: want blocked, got %v", internal, ip, err)
			}
		}
	}
}

func TestTransportReusedNoGoroutineLeak(t *testing.T) {
	g, svc, _ := internalSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}), nil)
	before := runtime.NumGoroutine()
	for i := 0; i < 50; i++ {
		resp, err := get(t, g, svc, "http://api.test/x", nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	time.Sleep(100 * time.Millisecond)
	if after := runtime.NumGoroutine(); after-before > 20 {
		t.Fatalf("goroutines grew %d -> %d over 50 calls: transport not reused", before, after)
	}
	tr1, tr2 := g.transport(true), g.transport(true)
	if tr1 != tr2 || tr1 == g.transport(false) {
		t.Fatal("transport must be cached per Internal value")
	}
	if g.transport(true).IdleConnTimeout == 0 {
		t.Fatal("IdleConnTimeout must be set")
	}
}

type failDialer struct{}

func (failDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("connection refused")
}

func TestErrorsDoNotLeakQuerySecret(t *testing.T) {
	const secret = "SUPERSECRET"
	svc := contract.ServiceSpec{Upstream: "http://api.test", Internal: true, Inject: contract.InjectSpec{Query: "api_key"}}
	res := &fakeResolver{seq: map[string][][]string{"api.test": {{"10.0.0.5"}}}}
	g := &Guard{Resolver: res, Dialer: failDialer{}}
	_, err := get(t, g, svc, "http://api.test/x?api_key="+secret, nil)
	if err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "api_key") {
		t.Fatalf("dial failure leaks URL: %v", err)
	}
	if p := contract.AsProblem(err); p.Code != contract.CodeUpstreamError {
		t.Fatalf("want upstream_error, got %v", err)
	}

	g2, svc2, _ := internalSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}), func(g *Guard) { g.Timeout = 100 * time.Millisecond })
	svc2.Inject.Query = "api_key"
	_, err = get(t, g2, svc2, "http://api.test/x?api_key="+secret, nil)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("timeout leaks URL: %v", err)
	}
	if p := contract.AsProblem(err); p.Code != contract.CodeUpstreamError {
		t.Fatalf("want upstream_error, got %v", err)
	}
}

func TestRedirectHTTPSToHTTPDowngradeBlocked(t *testing.T) {
	// Both ports are allowed, so only the downgrade check can stop this.
	svc := contract.ServiceSpec{Upstream: "https://api.test", Internal: true, Hosts: []string{"api.test:443", "api.test:80"}}
	g := &Guard{}
	first, _ := http.NewRequest("GET", "https://api.test/a", nil)
	next, _ := http.NewRequest("GET", "http://api.test/b", nil)
	if err := g.Client(svc).CheckRedirect(next, []*http.Request{first}); !isBlocked(err) {
		t.Fatalf("downgrade redirect: want blocked, got %v", err)
	}
	same, _ := http.NewRequest("GET", "https://api.test/b", nil)
	if err := g.Client(svc).CheckRedirect(same, []*http.Request{first}); err != nil {
		t.Fatalf("https->https same host should pass: %v", err)
	}
}

func TestCheckURLPortPinned(t *testing.T) {
	g := &Guard{}
	svc := contract.ServiceSpec{Upstream: "https://api.github.com", Hosts: []string{"api.github.com", "alt.github.com:8443"}}
	cases := map[string]bool{
		"https://api.github.com/x":     true,
		"https://api.github.com:443/x": true,
		"https://api.github.com:22/":   false,
		"https://api.github.com:6379/": false,
		"https://alt.github.com:8443/": true,
		"https://alt.github.com/":      false,
		"https://alt.github.com:443/":  false,
	}
	for s, want := range cases {
		u, _ := url.Parse(s)
		err := g.CheckURL(u, svc)
		if want && err != nil || !want && !isBlocked(err) {
			t.Errorf("%s: want ok=%v, got %v", s, want, err)
		}
	}
	custom := contract.ServiceSpec{Upstream: "https://svc.example:8443"}
	u, _ := url.Parse("https://svc.example:8443/x")
	if err := g.CheckURL(u, custom); err != nil {
		t.Errorf("upstream's own port: %v", err)
	}
	u, _ = url.Parse("https://svc.example/x")
	if err := g.CheckURL(u, custom); !isBlocked(err) {
		t.Errorf("default port on custom-port upstream: %v", err)
	}
}
