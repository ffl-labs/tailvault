// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package ui

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func get(t *testing.T, h http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

func TestIndexAndSPAFallback(t *testing.T) {
	h := Handler()
	for _, p := range []string{"/ui/", "/ui/login", "/ui/secrets", "/ui/audit/some/deep/route"} {
		rec := get(t, h, "GET", p)
		if rec.Code != 200 {
			t.Fatalf("%s: status %d", p, rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `<div id="root">`) || !strings.Contains(body, "Tailvault") {
			t.Fatalf("%s: not the app shell: %.200s", p, body)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
			t.Fatalf("%s: index must revalidate, got %q", p, cc)
		}
	}
}

func TestBuiltAssetsServedImmutable(t *testing.T) {
	h := Handler()
	index := get(t, h, "GET", "/ui/").Body.String()
	m := regexp.MustCompile(`/ui/assets/[^"]+\.js`).FindString(index)
	if m == "" {
		t.Fatal("index.html references no hashed js bundle")
	}
	rec := get(t, h, "GET", m)
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "javascript") {
		t.Fatalf("asset: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("asset cache: %q", rec.Header().Get("Cache-Control"))
	}
}

func TestMissingAssetIs404NotIndex(t *testing.T) {
	rec := get(t, Handler(), "GET", "/ui/assets/nope-123.js")
	if rec.Code != 404 {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestNoTraversalOrPrefixEscape(t *testing.T) {
	h := Handler()
	for _, p := range []string{"/ui/../go.mod", "/ui/%2e%2e/go.mod", "/ui/assets/../../ui.go", "/ui/..%2fui.go"} {
		rec := get(t, h, "GET", p)
		body := rec.Body.String()
		if strings.Contains(body, "package ui") || strings.Contains(body, "module github.com") {
			t.Fatalf("%s leaked a file outside dist", p)
		}
	}
	if rec := get(t, h, "GET", "/other"); rec.Code != 404 {
		t.Fatalf("outside prefix: %d", rec.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	rec := get(t, Handler(), "GET", "/ui/")
	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{"script-src 'self';", "frame-ancestors 'none'", "default-src 'self'", "object-src 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP missing %q: %s", want, csp)
		}
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Error("missing nosniff / frame deny")
	}
}

func TestIndexHasNoInlineScript(t *testing.T) {
	// The CSP forbids inline scripts, so the shell must not rely on one.
	b, err := fs.ReadFile(dist, "dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range regexp.MustCompile(`<script[^>]*>`).FindAllString(string(b), -1) {
		if !strings.Contains(tag, "src=") {
			t.Fatalf("index.html contains an inline script: %s", tag)
		}
	}
}

func TestOnlyReadMethods(t *testing.T) {
	if rec := get(t, Handler(), "POST", "/ui/"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", rec.Code)
	}
	if rec := get(t, Handler(), "HEAD", "/ui/"); rec.Code != 200 {
		t.Fatalf("HEAD: %d", rec.Code)
	}
}

func TestMountRedirectsBareUI(t *testing.T) {
	mux := http.NewServeMux()
	Mount(mux)
	rec := get(t, mux, "GET", "/ui")
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/ui/" {
		t.Fatalf("/ui: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := get(t, mux, "GET", "/ui/login"); rec.Code != 200 {
		t.Fatalf("/ui/login: %d", rec.Code)
	}
}
