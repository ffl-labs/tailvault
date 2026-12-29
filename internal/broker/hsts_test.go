// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"net/http"
	"testing"
)

// F-04: an upstream's HSTS policy is about the upstream's host. Relayed, it
// would set policy (includeSubDomains, preload) for the vault's own name.
func TestUpstreamHSTSIsNotRelayed(t *testing.T) {
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=1; includeSubDomains; preload")
	})
	resp, _ := e.do(t, "GET", "/b/api/x", nil, "")
	if v := resp.Header.Values("Strict-Transport-Security"); len(v) != 0 {
		t.Fatalf("upstream HSTS relayed: %q", v)
	}
}

// Relayed upstream bodies must not be sniffable or script-capable in a browser.
func TestUpstreamBodyServedNoSniffSandboxed(t *testing.T) {
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<script>alert(1)</script>"))
	})
	resp, _ := e.do(t, "GET", "/b/api/x", nil, "")
	if v := resp.Header.Get("X-Content-Type-Options"); v != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", v)
	}
	if v := resp.Header.Get("Content-Security-Policy"); v != "sandbox" {
		t.Fatalf("Content-Security-Policy = %q", v)
	}
}
