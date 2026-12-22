// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// SEC-10: the backup container mounts /data read-only. OpenReadOnly must open
// a vault.db in a read-only directory (as the server left it), read it, take a
// VACUUM INTO snapshot, and refuse every write.
func TestOpenReadOnlyReadsAndSnapshotsButNeverWrites(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutSystem(ctx, "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	// Keep the server's handle open, as in the compose deployment: its -wal/-shm exist.
	defer s.Close()

	// The mounted volume: file and directory not writable (uid 65532, :ro).
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	ro, err := OpenReadOnly(ctx, path)
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	defer ro.Close()
	if v, err := ro.GetSystem(ctx, "k"); err != nil || string(v) != "v" {
		t.Fatalf("read: %q %v", v, err)
	}
	if err := ro.PutSystem(ctx, "x", []byte("y")); err == nil {
		t.Fatal("write through a read-only store succeeded")
	}
	snap := filepath.Join(t.TempDir(), "snap.db")
	if err := ro.Backup(ctx, snap); err != nil {
		t.Fatalf("snapshot from read-only store: %v", err)
	}
	if _, err := os.Stat(snap); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSystem(ctx, "x"); err == nil {
		t.Fatal("the rejected write reached the database")
	}
}

func TestOpenReadOnlyRefusesMissingDatabase(t *testing.T) {
	ctx := context.Background()
	if _, err := OpenReadOnly(ctx, filepath.Join(t.TempDir(), "absent.db")); err == nil {
		t.Fatal("missing database opened (and must not be created)")
	}
}
