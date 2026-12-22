// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// CRYPTO-1 regression tests (docs/security/findings-crypto-storage.md), fixed by
// SEC-1. Each asserts the secure behaviour. Run with
//
//	go test -run CRYPTO1 ./internal/backup/
package backup_test

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/ffl-labs/tailvault/internal/backup"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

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

// CRYPTO-1 (recovery path) / acceptance (e): RegenerateKit must refuse an MK
// that is not this vault's key instead of replacing the only working recovery
// copy.
func TestSecurityAudit_CRYPTO1_RegenerateKitWrapsWrongMK(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	wrong, _ := crypto.GenerateMK()
	before, err := v.st.GetSystem(ctx, backup.SysMKWrappedRecovery)
	if err != nil {
		t.Fatal(err)
	}
	nk, err := backup.RegenerateKit(ctx, v.st, rogueKeyd{mk: wrong}, "")
	if err == nil {
		t.Fatalf("CRYPTO-1: RegenerateKit accepted an unverified MK from keyd (kit issued: %v)", nk != nil)
	}
	after, _ := v.st.GetSystem(ctx, backup.SysMKWrappedRecovery)
	if !bytes.Equal(before, after) {
		t.Fatal("mk_wrapped_recovery changed although RegenerateKit refused")
	}
	if err := backup.VerifyKit(ctx, v.st, v.kit.Identity); err != nil {
		t.Fatalf("original kit no longer verifies: %v", err)
	}
}

// A keyd that answers with the wrong key never becomes the master key. With
// --keyd given, a keyd that cannot wrap a new MK makes the regeneration FAIL
// (typed, non-retryable, nothing changed): a silent same-MK re-wrap would
// leave a leaked kit working. The kit-only path (no keyd) still works and
// reports mk_rotated=false.
func TestRegenerateKitWithBadKeydFailsClosed(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	wrong, _ := crypto.GenerateMK()
	before, _ := v.st.GetSystem(ctx, backup.SysMKWrappedRecovery)
	nk, rotated, err := backup.Regenerate(ctx, v.st, rogueKeyd{mk: wrong}, v.kit.Identity)
	if err == nil || nk != nil || rotated {
		t.Fatalf("regenerate with an untrustworthy keyd must fail: kit=%v rotated=%v err=%v", nk != nil, rotated, err)
	}
	var p *contract.Problem
	if !errors.As(err, &p) || p.Retryable {
		t.Fatalf("want a non-retryable typed problem, got %#v", err)
	}
	after, _ := v.st.GetSystem(ctx, backup.SysMKWrappedRecovery)
	if !bytes.Equal(before, after) {
		t.Fatal("mk_wrapped_recovery changed although regeneration failed")
	}
	if err := backup.VerifyKit(ctx, v.st, v.kit.Identity); err != nil {
		t.Fatalf("original kit must still verify: %v", err)
	}
	// Kit-only path: same MK, new kit, explicitly reported as not rotated.
	nk, rotated, err = backup.Regenerate(ctx, v.st, nil, v.kit.Identity)
	if err != nil || rotated {
		t.Fatalf("kit-only regenerate: rotated=%v err=%v", rotated, err)
	}
	w, _ := v.st.GetSystem(ctx, backup.SysMKWrappedRecovery)
	mk, err := crypto.UnwrapRecovery(w, nk.Identity)
	if err != nil {
		t.Fatal(err)
	}
	chk, _ := v.st.GetSystem(ctx, unseal.SysMKCheck)
	if err := v.ring.Check(mk, chk); err != nil {
		t.Fatalf("regenerated kit wraps the wrong MK: %v", err)
	}
}

// CRYPTO-1 (backup path): backup unseals through unseal.TryKeyd; with a wrong
// MK it must stay sealed so no unrestorable snapshot is ever produced.
func TestSecurityAudit_CRYPTO1_BackupUnderWrongMKIsUnrestorable(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	wrong, _ := crypto.GenerateMK()
	ring := crypto.NewKeyring()
	m := unseal.New(unseal.Config{KeyService: rogueKeyd{mk: wrong}, Store: v.st, Keyring: ring, Log: nolog})
	if err := m.TryKeyd(ctx); err == nil {
		tg := backup.DirTarget{Dir: t.TempDir()}
		b, berr := backup.New(backup.Config{Store: v.st, Deriver: ring, Target: tg, Clock: v.clk, TempDir: t.TempDir(), Log: nolog})
		if berr != nil {
			t.Fatal(berr)
		}
		obj, serr := b.Snapshot(ctx)
		if serr != nil {
			t.Fatalf("snapshot: %v", serr)
		}
		_, rerr := backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, obj.Name), DBPath: filepath.Join(t.TempDir(), "r.db"), Kit: v.kit.Identity})
		t.Fatalf("CRYPTO-1: backup unsealed with an unverified MK and wrote %s; restore with real kit: %v", obj.Name, rerr)
	}
	if !ring.Sealed() || !m.Sealed() {
		t.Fatal("keyring must stay sealed after a rejected MK")
	}
	if got := m.Status().SealReason; got != unseal.ReasonKeyMismatch {
		t.Fatalf("seal reason = %q", got)
	}
}
