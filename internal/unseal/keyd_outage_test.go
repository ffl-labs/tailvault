// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package unseal

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/keyd"
)

// An unsealed vault keeps serving while keyd is down, says so in status after
// the next probe, and recovers without a restart when keyd answers again.
func TestUnsealedVaultKeepsServingWhileKeydDown(t *testing.T) {
	k := newKeyd(t)
	store, _ := bootedVault(t, k)
	rt := &flipTransport{next: http.DefaultTransport}
	m := newManager(keyd.NewClient(k.hs.URL, &http.Client{Transport: rt, Timeout: time.Second}), store, crypto.NewKeyring())
	m.probeEvery = 20 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go m.Run(ctx)
	h := routeMux(m)

	status := func() contract.SystemStatus {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", PathStatus, nil))
		var st contract.SystemStatus
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &st) != nil {
			t.Fatalf("status: %d %s", rec.Code, rec.Body)
		}
		return st
	}
	waitFor := func(what string, ok func(contract.SystemStatus) bool) contract.SystemStatus {
		t.Helper()
		for end := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if st := status(); ok(st) {
				return st
			}
			if time.Now().After(end) {
				t.Fatalf("timed out waiting for %s: %+v", what, status())
			}
		}
	}
	read := func() {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/whoami", nil))
		if rec.Code != 200 || rec.Body.String() != "handler ran" {
			t.Fatalf("read while keyd down: %d %s", rec.Code, rec.Body)
		}
	}

	waitFor("unsealed and healthy", func(s contract.SystemStatus) bool { return !s.Sealed && s.KeydHealthy })
	rt.set(true) // keyd goes away
	st := waitFor("degraded", func(s contract.SystemStatus) bool { return s.Degraded })
	if st.Sealed || st.KeydHealthy {
		t.Fatalf("keyd down under an unsealed vault: %+v", st)
	}
	if !strings.Contains(strings.Join(st.Warnings, "|"), "the vault keeps serving but will stay sealed if it restarts") {
		t.Fatalf("warnings: %v", st.Warnings)
	}
	read()
	time.Sleep(100 * time.Millisecond) // several more failed probes: still never sealed
	read()
	if m.Sealed() {
		t.Fatal("vault resealed while keyd was down")
	}

	rt.set(false) // keyd returns
	st = waitFor("recovered", func(s contract.SystemStatus) bool { return !s.Degraded && s.KeydHealthy })
	if st.Sealed || strings.Contains(strings.Join(st.Warnings, "|"), "keyd is unreachable") {
		t.Fatalf("after recovery: %+v", st)
	}
	read()
}
