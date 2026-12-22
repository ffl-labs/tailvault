// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package unseal

import (
	"context"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/keyd"
)

// checkpointVault initializes a vault, writes one audit event plus a signed
// checkpoint, and clears mk_check to look like a pre-CRYPTO-1 vault.
func checkpointVault(t *testing.T, k *keydRig) (*fakes.Store, *crypto.Keyring) {
	t.Helper()
	ctx := context.Background()
	store := fakes.NewStore()
	ring := crypto.NewKeyring()
	if _, err := newManager(keyd.NewClient(k.hs.URL, nil), store, ring).Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	lg := audit.New(store, ring, nil, k.clock)
	if _, err := lg.Append(ctx, contract.Event{Action: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := lg.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LatestCheckpoint(ctx); err != nil {
		t.Fatalf("checkpoint not stored: %v", err)
	}
	if err := store.PutSystem(ctx, SysMKCheck, nil); err != nil {
		t.Fatal(err)
	}
	return store, ring
}

func assertCheckpointProofGates(t *testing.T, k *keydRig, store *fakes.Store) {
	t.Helper()
	ctx := context.Background()
	im := newImpostor(t)
	ringBad := crypto.NewKeyring()
	mBad := newManager(keyd.NewClient(im.URL, nil), store, ringBad)
	if err := mBad.TryKeyd(ctx); err == nil || !mBad.Sealed() || !ringBad.Sealed() {
		t.Fatalf("impostor MK accepted via checkpoint path: %v", err)
	}
	if im.requests.Load() == 0 {
		t.Fatal("impostor never contacted")
	}
	if b, _ := store.GetSystem(ctx, SysMKCheck); len(b) != 0 {
		t.Fatal("mk_check backfilled from an unverified MK")
	}
	ring := crypto.NewKeyring()
	m := newManager(keyd.NewClient(k.hs.URL, nil), store, ring)
	if err := m.TryKeyd(ctx); err != nil || m.Sealed() || ring.Sealed() {
		t.Fatalf("real keyd: %v", err)
	}
	nonEmptyCheck(t, store)
}

// A legacy vault with no secrets but a signed audit checkpoint: a wrong MK
// must be refused (checkpoint signature fails), the real MK backfills.
func TestLegacyBackfillCheckpointProofOnly(t *testing.T) {
	k := newKeyd(t)
	store, _ := checkpointVault(t, k)
	assertCheckpointProofGates(t, k, store)
}

// Envelopes present but none under the current KeyID: the envelope proof is
// unavailable, the checkpoint proof must still accept the real MK and refuse
// a wrong one.
func TestLegacyBackfillCheckpointProofWithForeignEnvelope(t *testing.T) {
	k := newKeyd(t)
	store, _ := checkpointVault(t, k)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0).UTC()
	env := contract.Envelope{KeyID: "other-key", Nonce: make([]byte, 24), Ciphertext: []byte("junk")}
	err := store.CreateSecret(ctx,
		contract.Secret{ID: "sec_1", Path: "a/b", Kind: contract.SecretKind("generic"), CurrentVersion: 1, CreatedAt: now},
		contract.SecretVersion{SecretID: "sec_1", Version: 1, Envelope: env, AADHash: []byte("h"), CreatedBy: "op", CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	assertCheckpointProofGates(t, k, store)
}
