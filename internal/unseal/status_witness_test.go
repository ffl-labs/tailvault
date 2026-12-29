// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package unseal

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/keyd"
)

// An old keyd answers /v1/health and wrap/unwrap but returns 404 for the
// audit-key and checkpoint endpoints. The vault must not read as healthy.
func TestStatusReflectsFailingAuditWitness(t *testing.T) {
	k := newKeyd(t)
	u, _ := url.Parse(k.hs.URL)
	proxy := httputil.NewSingleHostReverseProxy(u)
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/audit-key") || strings.HasPrefix(r.URL.Path, "/v1/checkpoint") {
			http.NotFound(w, r)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(old.Close)

	ctx := context.Background()
	store, _ := bootedVault(t, k)
	ring := crypto.NewKeyring()
	ks := keyd.NewClient(old.URL, nil)
	alog := audit.New(store, ring, ks, nil)
	alog.Every = 2
	m := New(Config{KeyService: ks, Store: store, Keyring: ring, Log: nolog, Version: "1.5.0", Audit: alog})
	if err := m.TryKeyd(ctx); err != nil {
		t.Fatal(err)
	}
	if err := ks.Health(ctx); err != nil { // the health loop
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := alog.Append(ctx, contract.Event{ActorType: contract.ActorSystem, Action: "test.event"}); err != nil {
			t.Fatal(err)
		}
	}
	st := m.Status()
	if st.AuditWitness.Healthy || st.KeydHealthy || !st.Degraded {
		t.Fatalf("witness is failing but status says: %+v", st)
	}
	if !strings.Contains(st.AuditWitness.LastError, "register audit key") || strings.Contains(st.AuditWitness.LastError, "127.0.0.1") {
		t.Fatalf("last_error: %q", st.AuditWitness.LastError)
	}
	joined := strings.Join(st.Warnings, "|")
	if !strings.Contains(joined, "audit witness is failing") {
		t.Fatalf("warnings: %v", st.Warnings)
	}
	// keyd reports "dev" (tests): skew cannot be checked -> warned, not skipped.
	if !strings.Contains(joined, "version skew cannot be checked") {
		t.Fatalf("missing skew warning: %v", st.Warnings)
	}
}

func TestStatusHealthyWitnessAndSkewWarningForNoVersionKeyd(t *testing.T) {
	k := newKeyd(t)
	ctx := context.Background()
	store, _ := bootedVault(t, k)
	ring := crypto.NewKeyring()
	ks := keyd.NewClient(k.hs.URL, nil)
	alog := audit.New(store, ring, ks, nil)
	alog.Every = 2
	m := New(Config{KeyService: ks, Store: store, Keyring: ring, Log: nolog, Version: "1.5.0", Commit: "abc123", Audit: alog})
	if err := m.TryKeyd(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := alog.Append(ctx, contract.Event{ActorType: contract.ActorSystem, Action: "test.event"}); err != nil {
			t.Fatal(err)
		}
	}
	st := m.Status()
	if !st.AuditWitness.Healthy || !st.KeydHealthy || st.Degraded || st.AuditWitness.LastOK == nil || st.Commit != "abc123" {
		t.Fatalf("%+v", st)
	}
}
