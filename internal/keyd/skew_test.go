// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

func TestCheckSkew(t *testing.T) {
	cases := []struct {
		server, keyd string
		want         Skew
	}{
		{"1.4.0", "1.4.0", SkewOK},
		{"1.4.7", "1.4.2", SkewOK},
		{"v1.5.0", "1.4.9", SkewOK},
		{"1.5.0-rc1", "1.4.0", SkewOK},
		{"1.6.0", "1.4.0", SkewServerFar},
		{"1.4.0", "1.5.0", SkewKeydAhead},
		{"2.0.0", "1.9.0", SkewMajor},
		{"1.0.0", "2.0.0", SkewMajor},
		{"dev", "1.4.0", SkewUnknown},
		{"1.4.0", "", SkewUnknown}, // old keyd that reports no version
		{"1.x", "1.4.0", SkewUnknown},
	}
	for _, c := range cases {
		if got := CheckSkew(c.server, c.keyd); got != c.want {
			t.Errorf("CheckSkew(%q,%q)=%v want %v", c.server, c.keyd, got, c.want)
		}
		if (c.want == SkewOK) != (SkewMessage(c.want, c.server, c.keyd) == "") {
			t.Errorf("SkewMessage mismatch for %v", c)
		}
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func setLocal(t *testing.T, v string) {
	old := LocalVersion
	LocalVersion = v
	t.Cleanup(func() { LocalVersion = old })
}

// A server that is too far ahead of keyd makes the client warn once, and
// Health still succeeds (warning only, never a hard failure).
func TestClientWarnsOnUnsupportedKeydSkew(t *testing.T) {
	setLocal(t, "1.6.0")
	var logs syncBuf
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(VersionHeader) != "1.6.0" {
			t.Errorf("missing %s header", VersionHeader)
		}
		_, _ = w.Write([]byte(`{"ok":true,"version":"1.4.0"}`))
	}))
	defer hs.Close()
	c := NewClient(hs.URL, nil)
	for range 3 {
		if err := c.Health(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	out := logs.String()
	if n := strings.Count(out, "unsupported version skew"); n != 1 {
		t.Fatalf("want exactly 1 warning, got %d:\n%s", n, out)
	}
}

func TestClientQuietWhenSupportedOrLegacyKeyd(t *testing.T) {
	setLocal(t, "1.5.0")
	var logs syncBuf
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	for _, body := range []string{`{"ok":true,"version":"1.4.3"}`} {
		hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
		if err := NewClient(hs.URL, nil).Health(context.Background()); err != nil {
			t.Fatal(err)
		}
		hs.Close()
	}
	if strings.Contains(logs.String(), "skew") {
		t.Fatalf("unexpected warning:\n%s", logs.String())
	}
}

// keyd reports its version in /v1/health and warns when the calling server is
// newer by more than one minor.
func TestKeydReportsVersionAndWarnsOnServerSkew(t *testing.T) {
	setLocal(t, "1.4.0")
	var logs syncBuf
	id := fakes.NewIdentityResolver()
	id.Set(loopback, caller([]string{contract.TagServer}, grant(true)))
	srv, err := New(Config{KEK: bytes.Repeat([]byte{7}, KEKSize), Identity: id,
		Log: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv)
	defer hs.Close()
	for range 2 {
		req, _ := http.NewRequest(http.MethodGet, hs.URL+"/v1/health", nil)
		req.Header.Set(VersionHeader, "1.7.0")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		_, _ = b.ReadFrom(resp.Body)
		resp.Body.Close()
		if !strings.Contains(b.String(), `"version":"1.4.0"`) {
			t.Fatalf("health body %q lacks version", b.String())
		}
	}
	if n := strings.Count(logs.String(), "unsupported version skew"); n != 1 {
		t.Fatalf("want 1 warning, got %d:\n%s", n, logs.String())
	}
}

// An unauthenticated peer must not be able to write skew state or warnings.
func TestKeydIgnoresVersionFromUnauthorisedPeer(t *testing.T) {
	setLocal(t, "1.4.0")
	var logs syncBuf
	srv, err := New(Config{KEK: bytes.Repeat([]byte{7}, KEKSize), Identity: fakes.NewIdentityResolver(),
		Log: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv)
	defer hs.Close()
	for i := range 50 {
		req, _ := http.NewRequest(http.MethodGet, hs.URL+"/v1/health", nil)
		req.Header.Set(VersionHeader, "1."+strings.Repeat("9", i+1)+".0")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status %d, want 403", resp.StatusCode)
		}
	}
	if strings.Contains(logs.String(), "unsupported version skew") {
		t.Fatalf("unauthorised request produced a skew warning:\n%s", logs.String())
	}
	if n := len(srv.peers.seen); n != 0 {
		t.Fatalf("peer set has %d entries, want 0", n)
	}
}

func TestPeerNotesKeyedAndCapped(t *testing.T) {
	var p peerNotes
	if !p.first("1.2.3") || p.first("v1.2.9-rc1") {
		t.Fatal("same major.minor must be recorded once")
	}
	if !p.first("garbage") || p.first("") || p.first("dev") {
		t.Fatal("all unparsable versions share one slot, warned once")
	}
	for i := range 1000 {
		p.first("1." + strconv.Itoa(i) + ".0")
	}
	if len(p.seen) > maxPeerNotes {
		t.Fatalf("set grew to %d, cap %d", len(p.seen), maxPeerNotes)
	}
}

// An old keyd that reports no version, or an unstamped ("dev") server, is
// warned about once and exposed through PeerVersion; it is never skipped.
func TestClientWarnsOnceWhenKeydReportsNoVersion(t *testing.T) {
	setLocal(t, "1.5.0")
	var logs syncBuf
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"ok":true}`)) }))
	defer hs.Close()
	c := NewClient(hs.URL, nil)
	if _, seen := c.PeerVersion(); seen {
		t.Fatal("no health check yet")
	}
	for range 3 {
		if err := c.Health(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if v, seen := c.PeerVersion(); !seen || v != "" {
		t.Fatalf("PeerVersion = %q, %v", v, seen)
	}
	if n := strings.Count(logs.String(), "version skew cannot be checked"); n != 1 {
		t.Fatalf("want exactly 1 warning, got %d:\n%s", n, logs.String())
	}
}
