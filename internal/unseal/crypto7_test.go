// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package unseal

import (
	"bytes"
	"context"
	"testing"

	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/keyd"
)

// CRYPTO-7: MemoryLocked() is exposed as memory_locked in the status.
func TestStatusExposesMemoryLocked(t *testing.T) {
	k := newKeyd(t)
	store, _ := bootedVault(t, k)
	ring := crypto.NewKeyring()
	m := newManager(keyd.NewClient(k.hs.URL, nil), store, ring)
	if m.Status().MemoryLocked {
		t.Fatal("sealed vault reports memory_locked")
	}
	if err := m.TryKeyd(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, want := m.Status().MemoryLocked, ring.MemoryLocked(); got != want {
		t.Fatalf("status memory_locked=%v, keyring says %v", got, want)
	}
	ring.Lock()
	m.Seal()
	if m.Status().MemoryLocked {
		t.Fatal("sealed again but memory_locked is still true")
	}
}

// legacyKeyd wraps with a fake and marks one blob prefix as legacy (v1).
type legacyKeyd struct {
	*fakes.KeyService
	wraps int
}

func (l *legacyKeyd) IsLegacyWrap(b []byte) bool { return bytes.HasPrefix(b, []byte("LEGACY")) }

func (l *legacyKeyd) Unwrap(ctx context.Context, b []byte) ([]byte, error) {
	return l.KeyService.Unwrap(ctx, bytes.TrimPrefix(b, []byte("LEGACY")))
}

func (l *legacyKeyd) Wrap(ctx context.Context, pt []byte) ([]byte, error) {
	l.wraps++
	return l.KeyService.Wrap(ctx, pt)
}

// CRYPTO-6 migration: a v1 keyd blob is re-wrapped (v2) after unseal.
func TestUnsealUpgradesLegacyKeydWrap(t *testing.T) {
	ks := &legacyKeyd{KeyService: fakes.NewKeyService()}
	store := fakes.NewStore()
	m := newManager(ks, store, crypto.NewKeyring())
	if _, err := m.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	cur, _ := store.GetSystem(context.Background(), SysMKWrappedKeyd)
	if err := store.PutSystem(context.Background(), SysMKWrappedKeyd, append([]byte("LEGACY"), cur...)); err != nil {
		t.Fatal(err)
	}
	ks.wraps = 0
	m2 := newManager(ks, store, crypto.NewKeyring())
	if err := m2.TryKeyd(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, _ := store.GetSystem(context.Background(), SysMKWrappedKeyd)
	if ks.wraps != 1 || ks.IsLegacyWrap(got) {
		t.Fatalf("wraps=%d legacy=%v", ks.wraps, ks.IsLegacyWrap(got))
	}
	// Second unseal: nothing legacy left, no further wrap.
	m3 := newManager(ks, store, crypto.NewKeyring())
	if err := m3.TryKeyd(context.Background()); err != nil || ks.wraps != 1 {
		t.Fatalf("err=%v wraps=%d", err, ks.wraps)
	}
}
