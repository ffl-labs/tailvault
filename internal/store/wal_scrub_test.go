// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package store

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Deleting several secrets in one transaction leaves nothing of their
// ciphertext in the -wal file once the transaction has committed.
func TestBulkDeleteInTxEmptiesWAL(t *testing.T) {
	s, path := openTest(t)
	ctx := context.Background()
	var envs []contract.Envelope
	for _, id := range []string{"sec_w1", "sec_w2", "sec_w3"} {
		v := reapVersion(t, id, 1, day(0))
		envs = append(envs, v.Envelope)
		if err := s.CreateSecret(ctx, contract.Secret{ID: id, Path: "wal/" + id, Kind: contract.SecretGeneric, CreatedAt: day(0)}, v); err != nil {
			t.Fatal(err)
		}
	}
	err := s.Tx(ctx, func(tx contract.Store) error {
		for _, id := range []string{"sec_w1", "sec_w2", "sec_w3"} {
			if err := tx.DeleteSecret(ctx, id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Checked live, before Close would fold the log.
	if fi, err := os.Stat(path + "-wal"); err == nil && fi.Size() != 0 {
		t.Fatalf("-wal is %d bytes after a bulk delete; want 0", fi.Size())
	}
	for _, p := range []string{path, path + "-wal"} {
		raw, _ := os.ReadFile(p)
		for _, env := range envs {
			if bytes.Contains(raw, env.Ciphertext) || bytes.Contains(raw, env.WrappedDEK) {
				t.Fatalf("deleted envelope still in %s", p)
			}
		}
	}
}

// A rolled-back transaction owes nothing.
func TestRolledBackTxDoesNotScrub(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	if err := s.CreateSecret(ctx, contract.Secret{ID: "sec_rb", Path: "wal/rb", Kind: contract.SecretGeneric, CreatedAt: day(0)}, reapVersion(t, "sec_rb", 1, day(0))); err != nil {
		t.Fatal(err)
	}
	_ = s.Tx(ctx, func(tx contract.Store) error {
		if err := tx.DeleteSecret(ctx, "sec_rb"); err != nil {
			return err
		}
		return context.Canceled
	})
	if _, err := s.GetSecret(ctx, "sec_rb"); err != nil {
		t.Fatalf("rolled back delete took effect: %v", err)
	}
}
