// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package unseal

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/keyd"
)

// impostor is an httptest "keyd" that answers /v1/unwrap with a random MK and
// records how many requests (and body bytes) it received.
type impostor struct {
	*httptest.Server
	requests  atomic.Int64
	bodyBytes atomic.Int64
}

func newImpostor(t *testing.T) *impostor {
	t.Helper()
	im := &impostor{}
	im.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		im.requests.Add(1)
		n, _ := io.Copy(io.Discard, r.Body)
		im.bodyBytes.Add(n)
		mk := make([]byte, crypto.KeySize)
		rand.Read(mk)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string][]byte{"data": mk})
	}))
	t.Cleanup(im.Close)
	return im
}

func nonEmptyCheck(t *testing.T, st SystemStore) []byte {
	t.Helper()
	b, err := st.GetSystem(context.Background(), SysMKCheck)
	if err != nil || len(b) == 0 {
		t.Fatalf("mk_check missing: %v", err)
	}
	return b
}

// (a) a real keyd.Client against an impostor returning a random MK leaves the
// vault sealed (the consolidation probe).
func TestImpostorKeydLeavesVaultSealed(t *testing.T) {
	k := newKeyd(t)
	store, _ := bootedVault(t, k)
	im := newImpostor(t)

	ring := crypto.NewKeyring()
	m := newManager(keyd.NewClient(im.URL, nil), store, ring)
	err := m.TryKeyd(context.Background())
	if err == nil || contract.CodeOf(err) != contract.CodeSealed {
		t.Fatalf("TryKeyd err = %v, want sealed problem", err)
	}
	if !m.Sealed() || !ring.Sealed() {
		t.Fatal("vault unsealed with an impostor's key")
	}
	if got := m.Status().SealReason; got != ReasonKeyMismatch {
		t.Fatalf("seal reason = %q, want %q", got, ReasonKeyMismatch)
	}
	if im.requests.Load() == 0 {
		t.Fatal("impostor was never contacted; test proves nothing")
	}
	// The real keyd still unseals afterwards.
	if err := newManager(keyd.NewClient(k.hs.URL, nil), store, ring).TryKeyd(context.Background()); err != nil || ring.Sealed() {
		t.Fatalf("real keyd failed to unseal: %v", err)
	}
}

// (b) a WhoIs answer without tag:tailvault-keyd stops TryKeyd before any
// request body is sent.
func TestKeydPeerWithoutTagIsRefusedBeforeAnyRequest(t *testing.T) {
	k := newKeyd(t)
	store, _ := bootedVault(t, k)
	im := newImpostor(t)

	who := fakes.NewIdentityResolver()
	who.Set(netip.MustParseAddr("127.0.0.1"), contract.Caller{Kind: contract.CallerAnonymous, NodeID: "x", Tags: []string{"tag:agent-x"}})
	c, err := keyd.NewAuthenticatedClient(keyd.ClientConfig{URL: im.URL, Resolver: who})
	if err != nil {
		t.Fatal(err)
	}
	ring := crypto.NewKeyring()
	m := newManager(c, store, ring)
	if err := m.TryKeyd(context.Background()); err == nil {
		t.Fatal("TryKeyd succeeded against an untagged peer")
	}
	if !m.Sealed() || !ring.Sealed() {
		t.Fatal("must stay sealed")
	}
	if im.requests.Load() != 0 || im.bodyBytes.Load() != 0 {
		t.Fatalf("impostor received %d request(s) / %d body bytes; nothing may be sent before the peer is verified",
			im.requests.Load(), im.bodyBytes.Load())
	}

	// Control: the same flow with the right tag reaches the server.
	who.Set(netip.MustParseAddr("127.0.0.1"), contract.Caller{Kind: contract.CallerAnonymous, NodeID: "k", Tags: []string{contract.TagKeyd}})
	_ = m.TryKeyd(context.Background())
	if im.requests.Load() == 0 {
		t.Fatal("tagged peer was never contacted")
	}
}

func TestNewAuthenticatedClientRefusesWithoutAuthentication(t *testing.T) {
	if _, err := keyd.NewAuthenticatedClient(keyd.ClientConfig{URL: "http://100.64.0.1:8443"}); err == nil {
		t.Fatal("must refuse with neither WhoIs nor pin")
	}
	if _, err := keyd.NewAuthenticatedClient(keyd.ClientConfig{URL: "http://100.64.0.1:8443", Insecure: true}); err != nil {
		t.Fatalf("--insecure-keyd: %v", err)
	}
	if _, err := keyd.NewAuthenticatedClient(keyd.ClientConfig{URL: "http://100.64.0.1:8443", PinSPKI: "00"}); err == nil {
		t.Fatal("pin on http URL must be refused")
	}
}

// legacyVault boots a vault, seals one properly-AAD'd secret, then deletes
// mk_check to look like a vault created before CRYPTO-1.
func legacyVault(t *testing.T, k *keydRig, withSecret bool) *fakes.Store {
	t.Helper()
	ctx := context.Background()
	store := fakes.NewStore()
	ring := crypto.NewKeyring()
	m := newManager(keyd.NewClient(k.hs.URL, nil), store, ring)
	if _, err := m.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	if withSecret {
		now := time.Unix(1_700_000_000, 0).UTC()
		aad := contract.SecretAAD("sec_1", 1, contract.SecretKind("generic"), now)
		env, err := ring.Seal(aad, []byte("legacy secret"))
		if err != nil {
			t.Fatal(err)
		}
		err = store.CreateSecret(ctx,
			contract.Secret{ID: "sec_1", Path: "a/b", Kind: contract.SecretKind("generic"), CurrentVersion: 1, CreatedAt: now},
			contract.SecretVersion{SecretID: "sec_1", Version: 1, Envelope: env, AADHash: []byte("h"), CreatedBy: "op", CreatedAt: now})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := store.PutSystem(ctx, SysMKCheck, nil); err != nil {
		t.Fatal(err)
	}
	return store
}

// (c) an existing vault without mk_check backfills from the real keyd, then
// refuses a wrong MK.
func TestLegacyVaultBackfillsFromRealKeydAndRefusesWrongMK(t *testing.T) {
	k := newKeyd(t)
	store := legacyVault(t, k, true)
	ctx := context.Background()

	// A wrong MK must not be accepted nor backfilled.
	im := newImpostor(t)
	ringBad := crypto.NewKeyring()
	mBad := newManager(keyd.NewClient(im.URL, nil), store, ringBad)
	if err := mBad.TryKeyd(ctx); err == nil || !ringBad.Sealed() {
		t.Fatalf("wrong MK accepted on a vault without mk_check: %v", err)
	}
	if b, _ := store.GetSystem(ctx, SysMKCheck); len(b) != 0 {
		t.Fatal("mk_check backfilled from a candidate that failed verification")
	}

	// The real keyd unseals and backfills.
	ring := crypto.NewKeyring()
	m := newManager(keyd.NewClient(k.hs.URL, nil), store, ring)
	if err := m.TryKeyd(ctx); err != nil || m.Sealed() {
		t.Fatalf("real keyd: %v sealed=%v", err, m.Sealed())
	}
	nonEmptyCheck(t, store)

	// Now that mk_check exists, a wrong MK is refused by Check.
	ring2 := crypto.NewKeyring()
	m2 := newManager(keyd.NewClient(im.URL, nil), store, ring2)
	if err := m2.TryKeyd(ctx); err == nil || !ring2.Sealed() {
		t.Fatalf("wrong MK accepted after backfill: %v", err)
	}
	if m2.Status().SealReason != ReasonKeyMismatch {
		t.Fatalf("reason = %q", m2.Status().SealReason)
	}
	// Break-glass path with the wrong kit never reaches Unlock either.
	if err := m2.UnsealWithRecovery(ctx, "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"); err == nil || !ring2.Sealed() {
		t.Fatalf("break-glass with a bogus kit: %v", err)
	}
}

// (d) a vault with no envelopes and no checkpoints backfills on first unseal.
func TestEmptyLegacyVaultBackfillsOnFirstUnseal(t *testing.T) {
	k := newKeyd(t)
	store := legacyVault(t, k, false)
	ring := crypto.NewKeyring()
	m := newManager(keyd.NewClient(k.hs.URL, nil), store, ring)
	if err := m.TryKeyd(context.Background()); err != nil || m.Sealed() {
		t.Fatalf("unseal: %v", err)
	}
	nonEmptyCheck(t, store)
	// The stored value must now gate: the impostor is refused, real keyd accepted.
	im := newImpostor(t)
	r2 := crypto.NewKeyring()
	if err := newManager(keyd.NewClient(im.URL, nil), store, r2).TryKeyd(context.Background()); err == nil || !r2.Sealed() {
		t.Fatalf("impostor accepted after backfill: %v", err)
	}
	r3 := crypto.NewKeyring()
	if err := newManager(keyd.NewClient(k.hs.URL, nil), store, r3).TryKeyd(context.Background()); err != nil || r3.Sealed() {
		t.Fatalf("real keyd rejected after backfill: %v", err)
	}
}

// Break-glass also backfills (and verifies) legacy vaults.
func TestLegacyVaultBackfillsViaRecoveryKit(t *testing.T) {
	k := newKeyd(t)
	store := fakes.NewStore()
	m0 := newManager(keyd.NewClient(k.hs.URL, nil), store, crypto.NewKeyring())
	kit, err := m0.Initialize(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = store.PutSystem(context.Background(), SysMKCheck, nil)
	ring := crypto.NewKeyring()
	m := newManager(keyd.NewClient("http://127.0.0.1:1", nil), store, ring)
	if err := m.UnsealWithRecovery(context.Background(), kit.Identity); err != nil || m.Sealed() {
		t.Fatalf("break-glass: %v", err)
	}
	nonEmptyCheck(t, store)
}
