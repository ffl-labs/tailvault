// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup

import (
	"context"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/rotate"
)

// SystemStore is the slice of contract.Store the kit flow needs.
type SystemStore interface {
	GetSystem(ctx context.Context, key string) ([]byte, error)
	PutSystem(ctx context.Context, key string, value []byte) error
}

// VerifyKit proves that kit can recover MK from the database's stored
// recovery copy, without unsealing anything. Run it after storing a kit
// (and in the quarterly drill) so a mistyped or wrong kit is found while
// keyd still exists.
func VerifyKit(ctx context.Context, sys SystemStore, kit string) error {
	w, err := sys.GetSystem(ctx, SysMKWrappedRecovery)
	if err != nil || len(w) == 0 {
		return contract.NewProblem(contract.CodeInvalidRequest, "no recovery copy stored (vault not initialized)")
	}
	mk, err := crypto.UnwrapRecovery(w, kit)
	if err != nil {
		return contract.NewProblem(contract.CodeInvalidRequest, "recovery kit rejected")
	}
	crypto.Zero(mk)
	return nil
}

// RegenerateKit issues a fresh recovery kit. It ALWAYS rotates the master key
// (CRYPTO-5): a kit that is merely re-wrapped over the same MK does not
// revoke a leaked one, because every older snapshot header still carries an MK
// copy the old kit opens, and that MK decrypts the live data. The rotation
// re-seals every envelope under a new MK (package rotate), so the old kit
// stops working for the live database and for every snapshot taken afterwards.
// Snapshots taken before the rotation still open with the old kit until
// retention removes them; only deleting them (and the old kit) crypto-shreds
// them.
//
// Stop the server first. With keyd given, sys must be a full contract.Store
// and the rotation either happens or the call FAILS (typed error, nothing
// changed): it never falls back silently to a same-MK re-wrap, which would
// leave a leaked kit working. Only a call WITHOUT keyd (the kit-only
// disaster path: nothing to wrap a new MK) re-wraps the SAME MK to a new kit;
// use Regenerate to learn which happened. The returned kit is shown to the
// operator once and never stored.
func RegenerateKit(ctx context.Context, sys SystemStore, keyd contract.KeyService, currentKit string) (*crypto.RecoveryKit, error) {
	kit, _, err := Regenerate(ctx, sys, keyd, currentKit)
	return kit, err
}

// Regenerate is RegenerateKit that also reports whether the MK was rotated.
func Regenerate(ctx context.Context, sys SystemStore, keyd contract.KeyService, currentKit string) (kit *crypto.RecoveryKit, rotated bool, err error) {
	if keyd != nil {
		full, ok := sys.(contract.Store)
		if !ok {
			return nil, false, contract.NewProblem(contract.CodeInvalidRequest, "recovery regenerate with keyd needs the full vault store")
		}
		res, err := rotate.RotateMK(ctx, rotate.Options{Store: full, Keyd: keyd, Kit: currentKit, Reason: "recovery regenerate"})
		if err != nil {
			return nil, false, err
		}
		return res.Kit, true, nil
	}
	kit, err = rewrapSameMK(ctx, sys, nil, currentKit)
	return kit, false, err
}

// rewrapSameMK is the kit-only fallback: it wraps the unchanged MK to a new
// age identity and replaces mk_wrapped_recovery.
func rewrapSameMK(ctx context.Context, sys SystemStore, keyd contract.KeyService, currentKit string) (*crypto.RecoveryKit, error) {
	mk, err := rotate.RecoverMK(ctx, sys, keyd, currentKit)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(mk)
	kit, err := crypto.GenerateRecoveryKit()
	if err != nil {
		return nil, err
	}
	w, err := crypto.WrapRecovery(mk, kit.Recipient)
	if err != nil {
		return nil, err
	}
	if err := sys.PutSystem(ctx, SysMKWrappedRecovery, w); err != nil {
		return nil, err
	}
	return kit, nil
}
