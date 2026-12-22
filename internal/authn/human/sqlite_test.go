// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/store"
)

// Runs the full flow against the real SQLite store (Tx + session rewrite).
func TestFlowOnSQLiteStore(t *testing.T) {
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "tv.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e := newEnvWith(t, st)
	k1, k2, uid := e.setup()
	_, ck := e.login(k1, uid, aliceAddr)
	if ck == nil {
		t.Fatal("login failed")
	}
	e.clk.Advance(6 * time.Minute)
	c, err := e.auth(aliceAddr, ck)
	if err != nil || contract.CodeOf(e.svc.RequireStepUp(c)) != contract.CodeStepUpRequired {
		t.Fatalf("want step-up required: %v", err)
	}
	e.stepUp(k2, uid, ck)
	c, err = e.auth(aliceAddr, ck)
	if err != nil || e.svc.RequireStepUp(c) != nil {
		t.Fatalf("step-up not recorded: %v", err)
	}
	// Idle slide rewrites the row.
	e.clk.Advance(time.Hour)
	if _, err := e.auth(aliceAddr, ck); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(IdleTimeout - time.Minute)
	if _, err := e.auth(aliceAddr, ck); err != nil {
		t.Fatalf("slide not persisted: %v", err)
	}
}
