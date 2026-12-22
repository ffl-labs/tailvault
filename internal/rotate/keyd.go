// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package rotate

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

// ActionKEKRewrap is the audit action recorded when the MK is re-wrapped
// under a new keyd KEK.
const ActionKEKRewrap = "system.kek_rewrap"

// RewrapKeyd is the vault-side half of `tailvault keyd rotate`: it recovers
// the MK (keyd unwraps blobs of the current and the retired KEK; the kit is
// the fallback), wraps it again under keyd's CURRENT KEK and replaces
// mk_wrapped_keyd. The MK itself does not change. One DB write, so a crash
// leaves either the old blob (still unwrappable via the retired KEK) or the
// new one.
func RewrapKeyd(ctx context.Context, st contract.Store, keyd contract.KeyService, kit string, clk contract.Clock) error {
	if st == nil || keyd == nil {
		return contract.NewProblem(contract.CodeInvalidRequest, "keyd rotate --rewrap needs the database and a reachable keyd")
	}
	if clk == nil {
		clk = contract.SystemClock{}
	}
	old, _ := st.GetSystem(ctx, unseal.SysMKWrappedKeyd)
	mk, err := RecoverMK(ctx, st, keyd, kit)
	if err != nil {
		return err
	}
	defer crypto.Zero(mk)
	wrapped, err := keyd.Wrap(ctx, mk)
	if err != nil {
		return keydErr(err.Error())
	}
	if back, err := keyd.Unwrap(ctx, wrapped); err != nil || !bytes.Equal(back, mk) {
		crypto.Zero(back)
		return keydErr("keyd did not round-trip the master key")
	} else {
		crypto.Zero(back)
	}
	return st.Tx(ctx, func(tx contract.Store) error {
		cur, _ := tx.GetSystem(ctx, unseal.SysMKWrappedKeyd)
		if !bytes.Equal(cur, old) {
			return contract.NewProblem(contract.CodeConflict, "mk_wrapped_keyd changed during the re-wrap; nothing was changed")
		}
		if err := tx.PutSystem(ctx, unseal.SysMKWrappedKeyd, wrapped); err != nil {
			return err
		}
		prev, err := tx.LastAuditEvent(ctx)
		switch {
		case errors.Is(err, contract.ErrNotFound):
			prev = contract.Event{}
		case err != nil:
			return err
		}
		e := contract.Event{TS: time.Unix(0, clk.Now().UnixNano()).UTC(), ActorType: contract.ActorOperator, ActorID: "operator",
			Action: ActionKEKRewrap, Target: "master-key", Decision: "allow", Seq: prev.Seq + 1, PrevHash: prev.Hash}
		if e.Hash, err = audit.HashEvent(e.PrevHash, e); err != nil {
			return err
		}
		return tx.AppendAuditEvent(ctx, e)
	})
}
