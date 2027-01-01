// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package unseal

import (
	"context"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/keyd"
)

// A vault from before the key check whose every secret is in the trash: the
// trashed envelopes are the only data that can prove the key, so a wrong key
// is refused and the right one accepted. Without them the vault would look
// empty and take any key.
func TestLegacyBackfillProvesTheKeyAgainstTrashedSecrets(t *testing.T) {
	k := newKeyd(t)
	ctx := context.Background()
	store := fakes.NewStore()
	ring := crypto.NewKeyring()
	if _, err := newManager(keyd.NewClient(k.hs.URL, nil), store, ring).Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	sec := contract.Secret{ID: "sec_1", Path: "a/b", Kind: contract.SecretGeneric, CurrentVersion: 1, CreatedAt: now}
	sv := contract.SecretVersion{SecretID: sec.ID, Version: 1, AADHash: []byte("h"), CreatedBy: "op", CreatedAt: now}
	env, err := ring.Seal(contract.VersionAAD(sec, sv), []byte("example-value"))
	if err != nil {
		t.Fatal(err)
	}
	sv.Envelope = env
	if err := store.CreateSecret(ctx, sec, sv); err != nil {
		t.Fatal(err)
	}
	if err := store.TrashSecret(ctx, sec.ID, contract.TrashInfo{At: now}); err != nil {
		t.Fatal(err)
	}
	if live, _ := store.ListSecrets(ctx, ""); len(live) != 0 {
		t.Fatal("setup: the secret is still live")
	}
	if err := store.PutSystem(ctx, SysMKCheck, nil); err != nil { // look like a vault from before the key check
		t.Fatal(err)
	}

	im := newImpostor(t)
	ringBad := crypto.NewKeyring()
	mBad := newManager(keyd.NewClient(im.URL, nil), store, ringBad)
	if err := mBad.TryKeyd(ctx); err == nil || !mBad.Sealed() || !ringBad.Sealed() {
		t.Fatalf("a wrong key was accepted by a vault whose secrets are all in the trash: %v", err)
	}
	if b, _ := store.GetSystem(ctx, SysMKCheck); len(b) != 0 {
		t.Fatal("the key check was stored from an unverified key")
	}
	good := crypto.NewKeyring()
	if err := newManager(keyd.NewClient(k.hs.URL, nil), store, good).TryKeyd(ctx); err != nil || good.Sealed() {
		t.Fatalf("the right key was refused: %v", err)
	}
	nonEmptyCheck(t, store)
}
