// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

// TestSecretMoveAndAliases runs the same contract against SQLite and the fake:
// MoveSecret renames in place (id, versions, rotation state stay), refuses a taken
// path, ReplaceSecretEnvelopeAAD swaps the envelope and AAD hash only, aliases are
// keyed by old path and follow the secret, and all of it rolls back with its Tx.
func TestSecretMoveAndAliases(t *testing.T) {
	ctx := context.Background()
	impls := map[string]func(t *testing.T) contract.Store{
		"sqlite": func(t *testing.T) contract.Store { s, _ := openTest(t); return s },
		"fake":   func(t *testing.T) contract.Store { return fakes.NewStore() },
	}
	for name, open := range impls {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			mk := func(id, path string) {
				must(s.CreateSecret(ctx, contract.Secret{ID: id, Path: path, Kind: contract.SecretAPIKey, CreatedAt: t0},
					contract.SecretVersion{SecretID: id, Version: 1, CreatedBy: "op", CreatedAt: t0, Status: contract.VersionActive, AADVersion: 2, AADHash: []byte("old-hash"),
						Envelope: contract.Envelope{Version: 1, KeyID: "k1", WrappedDEK: []byte("dek"), Nonce: []byte("nonce"), Ciphertext: []byte("ct-old")}, Fingerprint: "fp"}))
			}
			mk("sec_a", "old/a/KEY")
			mk("sec_b", "old/b/KEY")

			// MoveSecret: in place, id and versions stay; a taken path is a conflict; unknown id not found.
			must(s.MoveSecret(ctx, "sec_a", "new/a/KEY"))
			got, err := s.GetSecretByPath(ctx, "new/a/KEY")
			if err != nil || got.ID != "sec_a" || got.CurrentVersion != 1 {
				t.Fatalf("after move: %+v %v", got, err)
			}
			if _, err := s.GetSecretByPath(ctx, "old/a/KEY"); !errors.Is(err, contract.ErrNotFound) {
				t.Fatalf("old path still resolves: %v", err)
			}
			if vs, err := s.ListSecretVersions(ctx, "sec_a"); err != nil || len(vs) != 1 {
				t.Fatalf("versions after move: %d %v", len(vs), err)
			}
			if err := s.MoveSecret(ctx, "sec_a", "old/b/KEY"); !errors.Is(err, contract.ErrConflict) {
				t.Fatalf("move onto a taken path: %v", err)
			}
			if err := s.MoveSecret(ctx, "sec_nope", "x/y/z"); !errors.Is(err, contract.ErrNotFound) {
				t.Fatalf("move of an unknown id: %v", err)
			}

			// ReplaceSecretEnvelopeAAD: envelope, fingerprint and aad_hash; nothing else.
			env := contract.Envelope{Version: 1, KeyID: "k1", WrappedDEK: []byte("dek2"), Nonce: []byte("nonce2"), Ciphertext: []byte("ct-new")}
			must(s.ReplaceSecretEnvelopeAAD(ctx, "sec_a", 1, env, "fp2", []byte("new-hash")))
			v, err := s.GetSecretVersion(ctx, "sec_a", 1)
			must(err)
			if string(v.Envelope.Ciphertext) != "ct-new" || string(v.AADHash) != "new-hash" || v.Fingerprint != "fp2" ||
				v.CreatedBy != "op" || v.AADVersion != 2 || v.Status != contract.VersionActive || !v.CreatedAt.Equal(t0) {
				t.Fatalf("version after re-seal: %+v", v)
			}
			if err := s.ReplaceSecretEnvelopeAAD(ctx, "sec_a", 9, env, "x", nil); !errors.Is(err, contract.ErrNotFound) {
				t.Fatalf("unknown version: %v", err)
			}

			// Aliases.
			exp := t0.Add(7 * 24 * time.Hour)
			must(s.PutSecretAlias(ctx, contract.SecretAlias{OldPath: "old/a/KEY", SecretID: "sec_a", MovedBy: "op_1", CreatedAt: t0, ExpiresAt: exp}))
			a, err := s.GetSecretAlias(ctx, "old/a/KEY")
			if err != nil || a.SecretID != "sec_a" || a.MovedBy != "op_1" || !a.ExpiresAt.Equal(exp) || !a.Live(t0.Add(time.Hour)) || a.Live(exp) {
				t.Fatalf("alias: %+v %v", a, err)
			}
			if err := s.PutSecretAlias(ctx, contract.SecretAlias{OldPath: "x/y/z", SecretID: "sec_nope", CreatedAt: t0, ExpiresAt: exp}); err == nil {
				t.Fatal("an alias for an unknown secret was stored")
			}
			must(s.PutSecretAlias(ctx, contract.SecretAlias{OldPath: "old/a/KEY", SecretID: "sec_a", MovedBy: "op_2", CreatedAt: t0, ExpiresAt: exp.Add(time.Hour)})) // upsert
			if as, err := s.ListSecretAliases(ctx); err != nil || len(as) != 1 || as[0].MovedBy != "op_2" {
				t.Fatalf("list after upsert: %+v %v", as, err)
			}
			if _, err := s.GetSecretAlias(ctx, "nope"); !errors.Is(err, contract.ErrNotFound) {
				t.Fatalf("unknown alias: %v", err)
			}

			// Everything rolls back with its transaction.
			boom := errors.New("boom")
			err = s.Tx(ctx, func(tx contract.Store) error {
				if err := tx.MoveSecret(ctx, "sec_b", "new/b/KEY"); err != nil {
					return err
				}
				if err := tx.PutSecretAlias(ctx, contract.SecretAlias{OldPath: "old/b/KEY", SecretID: "sec_b", CreatedAt: t0, ExpiresAt: exp}); err != nil {
					return err
				}
				if err := tx.ReplaceSecretEnvelopeAAD(ctx, "sec_b", 1, env, "fpX", []byte("h")); err != nil {
					return err
				}
				return boom
			})
			if !errors.Is(err, boom) {
				t.Fatalf("tx: %v", err)
			}
			b, err := s.GetSecretByPath(ctx, "old/b/KEY")
			if err != nil || b.ID != "sec_b" {
				t.Fatalf("move not rolled back: %+v %v", b, err)
			}
			if bv, _ := s.GetSecretVersion(ctx, "sec_b", 1); string(bv.Envelope.Ciphertext) != "ct-old" || bv.Fingerprint != "fp" {
				t.Fatalf("re-seal not rolled back: %+v", bv)
			}
			if _, err := s.GetSecretAlias(ctx, "old/b/KEY"); !errors.Is(err, contract.ErrNotFound) {
				t.Fatalf("alias not rolled back: %v", err)
			}

			// Delete: the alias goes with its secret; DeleteSecretAlias is not-found aware.
			must(s.DeleteSecret(ctx, "sec_a"))
			if _, err := s.GetSecretAlias(ctx, "old/a/KEY"); !errors.Is(err, contract.ErrNotFound) {
				t.Fatalf("alias outlived its secret: %v", err)
			}
			if err := s.DeleteSecretAlias(ctx, "old/a/KEY"); !errors.Is(err, contract.ErrNotFound) {
				t.Fatalf("delete of an absent alias: %v", err)
			}
		})
	}
}
