// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// CRYPTO-1 regression tests (docs/security/findings-crypto-storage.md), fixed by
// SEC-1. Each asserts the secure behaviour. Run with
//
//	go test -run CRYPTO1 ./internal/unseal/
package unseal

import (
	"context"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
)

// rogueKeyd answers every unwrap with a key the attacker chose. It stands for
// a compromised keyd host, or any node that answers at TAILVAULT_KEYD_URL
// (the vault never checks who it is talking to).
type rogueKeyd struct{ mk []byte }

func (r rogueKeyd) Wrap(context.Context, []byte) ([]byte, error) { return []byte("x"), nil }
func (r rogueKeyd) Unwrap(context.Context, []byte) ([]byte, error) {
	return append([]byte(nil), r.mk...), nil
}
func (r rogueKeyd) Checkpoint(context.Context, contract.Checkpoint) error { return nil }
func (r rogueKeyd) Health(context.Context) error                          { return nil }
func (r rogueKeyd) LatestCheckpoint(context.Context) (contract.Checkpoint, error) {
	return contract.Checkpoint{}, contract.ErrNotFound
}
func (r rogueKeyd) RegisterAuditKey(context.Context, []byte) error { return nil }
func (r rogueKeyd) RotateAuditKey(context.Context, contract.AuditKeyTransition) error {
	return nil
}
func (r rogueKeyd) RebaseCheckpoint(context.Context, contract.RebaseRecord) error {
	return nil
}

// CRYPTO-1: the vault unseals with whatever 32 bytes keyd returns. Nothing
// ties the unwrapped MK to the MK that sealed the existing data, so a rogue
// keyd makes the vault seal every NEW secret under a key the attacker knows.
func TestSecurityAudit_CRYPTO1_UnsealAcceptsAttackerChosenMK(t *testing.T) {
	k := newKeyd(t)
	store, _ := bootedVault(t, k) // real init: MK wrapped by the real keyd

	attackerMK, _ := crypto.GenerateMK()
	ring := crypto.NewKeyring()
	m := newManager(rogueKeyd{mk: attackerMK}, store, ring)

	err := m.TryKeyd(context.Background())
	if err == nil && !m.Sealed() {
		// Demonstrate the impact: a secret written now is readable by the attacker.
		env, serr := ring.Seal([]byte("aad"), []byte("new-db-password"))
		if serr != nil {
			t.Fatal(serr)
		}
		atk := crypto.NewKeyring()
		_ = atk.Unlock(attackerMK)
		pt, oerr := atk.Open([]byte("aad"), env)
		t.Fatalf("CRYPTO-1: vault unsealed with an attacker-chosen MK (no key-check value); "+
			"attacker decrypts newly written secret: %q (open err=%v)", pt, oerr)
	}
}
