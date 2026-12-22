// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package unseal

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/keyd"
)

// healthCounter wraps a real keyd client and counts Health calls.
type healthCounter struct {
	contract.KeyService
	calls     atomic.Int32
	healthErr error
}

func (h *healthCounter) Health(ctx context.Context) error {
	h.calls.Add(1)
	return h.healthErr
}

// The runbook promises the keyd version-skew check runs once per successful
// unseal (Client.Health is what logs the warning). Removing the Health call
// from TryKeyd must fail this test.
func TestTryKeydChecksKeydHealthOncePerUnseal(t *testing.T) {
	k := newKeyd(t)
	store, _ := bootedVault(t, k)

	hc := &healthCounter{KeyService: keyd.NewClient(k.hs.URL, nil)}
	m := newManager(hc, store, crypto.NewKeyring())
	if err := m.TryKeyd(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m.Sealed() {
		t.Fatal("still sealed")
	}
	if n := hc.calls.Load(); n != 1 {
		t.Fatalf("Health calls after unseal = %d, want 1", n)
	}
	// Already unsealed: no further attempt, no further Health call.
	if err := m.TryKeyd(context.Background()); err != nil || hc.calls.Load() != 1 {
		t.Fatalf("second TryKeyd: err=%v calls=%d", err, hc.calls.Load())
	}
}

// A failing Health is best effort: the unseal must still succeed.
func TestTryKeydUnsealsWhenHealthFails(t *testing.T) {
	k := newKeyd(t)
	store, _ := bootedVault(t, k)

	hc := &healthCounter{KeyService: keyd.NewClient(k.hs.URL, nil), healthErr: errors.New("health down")}
	ring := crypto.NewKeyring()
	m := newManager(hc, store, ring)
	if err := m.TryKeyd(context.Background()); err != nil {
		t.Fatalf("unseal failed because Health failed: %v", err)
	}
	if m.Sealed() || ring.Sealed() {
		t.Fatal("must be unsealed")
	}
	if hc.calls.Load() != 1 {
		t.Fatalf("Health calls = %d, want 1", hc.calls.Load())
	}
}
