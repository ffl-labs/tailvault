// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package unseal

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/keyd"
)

// witnessed makes keyd witness a few audit checkpoints from a vault that is
// ahead of the database under test, and returns that keyd.
func witnessed(t *testing.T) *keydRig {
	t.Helper()
	k := newKeyd(t)
	store, _ := bootedVault(t, k)
	ring := crypto.NewKeyring()
	ks := keyd.NewClient(k.hs.URL, nil)
	m := newManager(ks, store, ring)
	if err := m.TryKeyd(context.Background()); err != nil {
		t.Fatal(err)
	}
	alog := audit.New(store, ring, ks, nil)
	alog.Every = 2
	for i := 0; i < 6; i++ {
		if _, err := alog.Append(context.Background(), contract.Event{ActorType: contract.ActorSystem, Action: "test.event"}); err != nil {
			t.Fatal(err)
		}
	}
	if cp, err := ks.LatestCheckpoint(context.Background()); err != nil || cp.Seq < 4 {
		t.Fatalf("setup: keyd witnessed %+v, %v", cp, err)
	}
	return k
}

// waitStatus polls Status until f is true (the check runs after unseal, off
// the unseal path).
func waitStatus(t *testing.T, m *Manager, f func(contract.SystemStatus) bool) contract.SystemStatus {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := m.Status()
		if f(st) {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("status never matched: %+v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// An older database (shorter audit log than keyd's witnessed head) shows in the
// status warnings and degraded right after unseal, and unseal itself succeeds.
func TestStatusWarnsOfRolledBackDatabaseAfterUnseal(t *testing.T) {
	k := witnessed(t)
	old, _ := bootedVault(t, k) // a vault on the same keyd with an empty audit log
	ring := crypto.NewKeyring()
	ks := keyd.NewClient(k.hs.URL, nil)
	alog := audit.New(old, ring, ks, nil)
	m := New(Config{KeyService: ks, Store: old, Keyring: ring, Log: nolog, Audit: alog,
		OnUnsealed: func() { alog.CheckRollback(context.Background()) }})
	if err := m.TryKeyd(context.Background()); err != nil {
		t.Fatalf("a rolled-back database must still unseal and serve: %v", err)
	}
	st := waitStatus(t, m, func(s contract.SystemStatus) bool { return s.AuditWitness.Rollback != "" })
	if st.Sealed || !st.Degraded || !strings.Contains(strings.Join(st.Warnings, "|"), "possible database rollback") || st.AuditWitness.Rollback == "" {
		t.Fatalf("%+v", st)
	}
	if !strings.Contains(st.AuditWitness.Rollback, "witnessed checkpoint") {
		t.Fatalf("rollback text: %q", st.AuditWitness.Rollback)
	}
}

// A different chain of the same or greater length diverges from the witnessed
// checkpoint and is reported as well; the matching database is not.
func TestStatusRollbackDivergedAndCleanCases(t *testing.T) {
	k := witnessed(t)
	other, _ := bootedVault(t, k)
	ks := keyd.NewClient(k.hs.URL, nil)
	ring := crypto.NewKeyring()
	// Build a different chain on `other` without keyd, so nothing is pushed.
	if err := newManager(ks, other, ring).TryKeyd(context.Background()); err != nil {
		t.Fatal(err)
	}
	plain := audit.New(other, ring, nil, nil)
	for i := 0; i < 8; i++ {
		if _, err := plain.Append(context.Background(), contract.Event{ActorType: contract.ActorSystem, Action: "other.event"}); err != nil {
			t.Fatal(err)
		}
	}
	chk := audit.New(other, ring, ks, nil)
	chk.CheckRollback(context.Background())
	if r := chk.WitnessStatus().Rollback; !strings.Contains(r, "different event") {
		t.Fatalf("diverged chain not reported: %q", r)
	}

	// A fresh keyd that has witnessed nothing: no warning.
	k2 := newKeyd(t)
	s2, _ := bootedVault(t, k2)
	ks2 := keyd.NewClient(k2.hs.URL, nil)
	l2 := audit.New(s2, crypto.NewKeyring(), ks2, nil)
	l2.CheckRollback(context.Background())
	if r := l2.WitnessStatus().Rollback; r != "" {
		t.Fatalf("clean vault flagged: %q", r)
	}
}

// keyd unreachable at check time: retried, no false rollback warning.
func TestCheckRollbackRetriesWhenKeydUnreachable(t *testing.T) {
	k := newKeyd(t)
	store := fakes.NewStore()
	ks := keyd.NewClient(k.hs.URL, nil)
	k.hs.Close()
	l := audit.New(store, crypto.NewKeyring(), ks, nil)
	l.RollbackRetry = time.Millisecond
	var errs int
	l.OnError = func(error) { errs++ }
	l.CheckRollback(context.Background())
	if l.WitnessStatus().Rollback != "" || errs != 1 {
		t.Fatalf("rollback=%q reports=%d", l.WitnessStatus().Rollback, errs)
	}
}
