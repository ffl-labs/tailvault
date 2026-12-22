// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

func envOf(t *testing.T) contract.Envelope {
	t.Helper()
	ct, dek := make([]byte, 64), make([]byte, 60)
	_, _ = rand.Read(ct)
	_, _ = rand.Read(dek)
	return contract.Envelope{Version: 1, KeyID: "k", WrappedDEK: dek, Nonce: make([]byte, 12), Ciphertext: ct}
}

var reapBase = time.Unix(1700000000, 0).UTC()

func day(n int) time.Time { return reapBase.Add(time.Duration(n) * 24 * time.Hour) }

func reapVersion(t *testing.T, id string, n int, at time.Time) contract.SecretVersion {
	t.Helper()
	return contract.SecretVersion{SecretID: id, Version: n, Envelope: envOf(t), AADHash: []byte("h"), CreatedBy: "op", CreatedAt: at, Status: contract.VersionActive}
}

func versionsOf(t *testing.T, s *Store, id string) []int {
	t.Helper()
	vs, err := s.ListSecretVersions(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	var got []int
	for _, x := range vs {
		got = append(got, x.Version)
	}
	return got
}

func sameInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// STORE-3: the reaper removes only versions whose rollback window
// (rotated_at + window) is over, never the current or a pending one, and
// secure_delete wipes the reaped ciphertext from the file.
func TestReapSupersededVersions(t *testing.T) {
	s, path := openTest(t)
	ctx := context.Background()
	v1 := reapVersion(t, "sec_r", 1, day(0))
	if err := s.CreateSecret(ctx, contract.Secret{ID: "sec_r", Path: "r/x", Kind: contract.SecretGeneric, CreatedAt: day(0)}, v1); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{2, 3} {
		if err := s.AddSecretVersion(ctx, reapVersion(t, "sec_r", n, day(n-1))); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AddPendingSecretVersion(ctx, reapVersion(t, "sec_r", 4, day(3))); err != nil {
		t.Fatal(err)
	}
	// rotated_at is day 2 (v3 activated): cutoff day 1 is inside the window of everything.
	if n, err := s.ReapSupersededVersions(ctx, day(1)); err != nil || n != 0 {
		t.Fatalf("reaped %d inside the window, %v; want 0", n, err)
	}
	// Cutoff after rotated_at: v1 and v2 go; current v3 and pending v4 stay.
	if n, err := s.ReapSupersededVersions(ctx, day(3)); err != nil || n != 2 {
		t.Fatalf("reaped %d, %v; want 2", n, err)
	}
	if got := versionsOf(t, s, "sec_r"); !sameInts(got, []int{3, 4}) {
		t.Fatalf("remaining versions %v, want [3 4]", got)
	}
	// A far-future cutoff still keeps the current and the pending version.
	if _, err := s.ReapSupersededVersions(ctx, day(1000)); err != nil {
		t.Fatal(err)
	}
	if got := versionsOf(t, s, "sec_r"); !sameInts(got, []int{3, 4}) {
		t.Fatalf("after full reap: %v", got)
	}
	// The -wal file must not keep the purged envelope either (checked live,
	// before Close folds and truncates it).
	for _, p := range []string{path, path + "-wal"} {
		raw, _ := os.ReadFile(p)
		if bytes.Contains(raw, v1.Envelope.Ciphertext) || bytes.Contains(raw, v1.Envelope.WrappedDEK) {
			t.Fatalf("reaped version's envelope is still in %s while the store is open", p)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, v1.Envelope.Ciphertext) || bytes.Contains(raw, v1.Envelope.WrappedDEK) {
		t.Fatal("reaped version's envelope is still in the database file")
	}
}

// After a rollback the window restarts at the rollback (rotated_at, as the
// API's can_rollback / rollbackSecret use it): a version that was superseded
// only recently must not be reaped just because a higher version is old.
func TestReapHonoursRollbackWindowAfterRollback(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	if err := s.CreateSecret(ctx, contract.Secret{ID: "sec_b", Path: "r/b", Kind: contract.SecretGeneric, CreatedAt: day(0)}, reapVersion(t, "sec_b", 1, day(0))); err != nil {
		t.Fatal(err)
	}
	if err := s.AddSecretVersion(ctx, reapVersion(t, "sec_b", 2, day(10))); err != nil {
		t.Fatal(err)
	}
	if err := s.ActivateSecretVersion(ctx, "sec_b", 1, day(29)); err != nil { // rollback to v1
		t.Fatal(err)
	}
	if err := s.AddSecretVersion(ctx, reapVersion(t, "sec_b", 3, day(50))); err != nil {
		t.Fatal(err)
	}
	// Day 51 with a 30 day window: cutoff = day 21. v1 was superseded on day
	// 50 and is still rollbackable until day 80; v2 is in the same window.
	if n, err := s.ReapSupersededVersions(ctx, day(21)); err != nil || n != 0 {
		t.Fatalf("reaped %d versions still inside the rollback window, %v", n, err)
	}
	if got := versionsOf(t, s, "sec_b"); !sameInts(got, []int{1, 2, 3}) {
		t.Fatalf("versions %v, want [1 2 3]", got)
	}
	// Day 81: window over for both.
	if n, err := s.ReapSupersededVersions(ctx, day(51)); err != nil || n != 2 {
		t.Fatalf("reaped %d after the window, %v; want 2", n, err)
	}
	if got := versionsOf(t, s, "sec_b"); !sameInts(got, []int{3}) {
		t.Fatalf("versions %v, want [3]", got)
	}
}

func TestReplaceSecretEnvelope(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	sv := contract.SecretVersion{SecretID: "sec_e", Version: 1, Envelope: envOf(t), AADHash: []byte("h"), CreatedBy: "op", CreatedAt: reapBase, Fingerprint: "fp:old"}
	if err := s.CreateSecret(ctx, contract.Secret{ID: "sec_e", Path: "e/x", Kind: contract.SecretGeneric, CreatedAt: reapBase}, sv); err != nil {
		t.Fatal(err)
	}
	ne := envOf(t)
	ne.KeyID = "k2"
	if err := s.ReplaceSecretEnvelope(ctx, "sec_e", 1, ne, "fp:new"); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetSecretVersion(ctx, "sec_e", 1)
	if got.Envelope.KeyID != "k2" || !bytes.Equal(got.Envelope.Ciphertext, ne.Ciphertext) || got.Fingerprint != "fp:new" || got.CreatedBy != "op" {
		t.Fatalf("%+v", got)
	}
	if err := s.ReplaceSecretEnvelope(ctx, "sec_e", 9, ne, ""); err == nil {
		t.Fatal("unknown version accepted")
	}
}

// A rejected path must be refused before the process guard touches the disk:
// no <path>.lock may be left behind (":memory:.lock" is not a valid Windows
// file name).
func TestRejectedPathLeavesNoLockFile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	for _, p := range []string{":memory:", "file:x.db?mode=memory", ""} {
		if _, err := Open(ctx, p); err == nil {
			t.Fatalf("Open(%q) succeeded", p)
		}
		if _, err := OpenExclusive(ctx, p); err == nil {
			t.Fatalf("OpenExclusive(%q) succeeded", p)
		}
	}
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) != 0 {
		t.Fatalf("rejected paths left files behind: %v %v", ents, err)
	}
}

// The guard keys on the real file: a symlink to the database shares the lock.
func TestOpenExclusiveRefusedThroughSymlink(t *testing.T) {
	s, path := openTest(t)
	defer s.Close()
	link := filepath.Join(t.TempDir(), "alias.db")
	if err := os.Symlink(path, link); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	_, err := OpenExclusive(context.Background(), link)
	if p := contract.AsProblem(err); err == nil || p.Code != contract.CodeConflict {
		t.Fatalf("OpenExclusive via symlink while open: %v", err)
	}
}

// The process guard: an open Store blocks OpenExclusive with a typed
// conflict; once closed, OpenExclusive works and blocks plain Open.
func TestOpenExclusiveRefusedWhileOpen(t *testing.T) {
	s, path := openTest(t)
	ctx := context.Background()
	_, err := OpenExclusive(ctx, path)
	if p := contract.AsProblem(err); err == nil || p.Code != contract.CodeConflict || p.Retryable {
		t.Fatalf("OpenExclusive while open: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	ex, err := OpenExclusive(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, path); err == nil {
		t.Fatal("Open succeeded while a rotation holds the database")
	}
	if err := ex.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("lock not released by Close: %v", err)
	}
	_ = again.Close()
}
