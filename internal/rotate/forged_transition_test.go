// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package rotate_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/rotate"
)

// forgeTransition appends a system.mk_rotate event as a database writer
// (without the MK) would. pin and sig control whether the attacker also
// supplies a pin checkpoint under newPub and a signature by oldPub.
func forgeTransition(t *testing.T, v *vault, oldPub, newPub ed25519.PublicKey, oldPriv, newPriv ed25519.PrivateKey, pin, sig bool) int64 {
	t.Helper()
	ctx := context.Background()
	prev, err := v.st.LastAuditEvent(ctx)
	if err != nil {
		t.Fatal(err)
	}
	meta := map[string]any{
		audit.MetaAuditPubOld: hex.EncodeToString(oldPub),
		audit.MetaAuditPubNew: hex.EncodeToString(newPub),
	}
	if sig {
		meta[audit.MetaTransitionSig] = hex.EncodeToString(ed25519.Sign(oldPriv, audit.TransitionMessage(prev.Seq+1, prev.Hash, oldPub, newPub)))
	}
	now := time.Unix(0, v.clk.Now().UnixNano()).UTC()
	e := contract.Event{TS: now, ActorType: contract.ActorOperator, ActorID: "attacker", Action: audit.ActionMKRotate,
		Target: "master-key", Decision: "allow", Meta: meta, Seq: prev.Seq + 1, PrevHash: prev.Hash}
	if e.Hash, err = audit.HashEvent(e.PrevHash, e); err != nil {
		t.Fatal(err)
	}
	if err := v.st.AppendAuditEvent(ctx, e); err != nil {
		t.Fatal(err)
	}
	// The attacker also re-signs every earlier checkpoint under oldPub.
	raw, err := sql.Open("sqlite", v.path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	cps, err := v.st.ListCheckpoints(ctx, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, cp := range cps {
		sg := ed25519.Sign(oldPriv, audit.CheckpointMessage(cp.Seq, cp.RootHash, cp.CreatedAt))
		if _, err := raw.Exec(`UPDATE audit_checkpoints SET signature = ? WHERE seq = ?`, sg, cp.Seq); err != nil {
			t.Fatal(err)
		}
	}
	if pin {
		cp := contract.Checkpoint{Seq: e.Seq, RootHash: e.Hash, CreatedAt: now}
		cp.Signature = ed25519.Sign(newPriv, audit.CheckpointMessage(cp.Seq, cp.RootHash, cp.CreatedAt))
		if err := v.st.InsertCheckpoint(ctx, cp); err != nil {
			t.Fatal(err)
		}
	}
	return e.Seq
}

// A forged transition must not verify, whatever the forger supplies: an
// unauthenticated event, one with only a pin, one with pin and a signature by
// a key of its own choosing (it still does not lead to the real audit key).
func TestForgedMKRotateEventIsRejected(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		pin, sig bool
	}{{"bare", false, false}, {"pin-only", true, false}, {"sig-only", false, true}, {"pin-and-sig", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			v := newVault(t)
			aPub, aPriv, _ := ed25519.GenerateKey(rand.Reader)
			bPub, bPriv, _ := ed25519.GenerateKey(rand.Reader)
			if err := audit.New(v.st, v.ring, nil, v.clk).Verify(ctx, 0, 0); err != nil {
				t.Fatalf("control: %v", err)
			}
			seq := forgeTransition(t, v, aPub, bPub, aPriv, bPriv, tc.pin, tc.sig)
			var ce *contract.ChainError
			err := audit.New(v.st, v.ring, nil, v.clk).Verify(ctx, 0, 0)
			if !errors.As(err, &ce) || ce.Seq != seq {
				t.Fatalf("forged transition accepted or wrong seq: %v", err)
			}
		})
	}
}

// The pin checkpoint is what stops a forged transition whose new key is the
// REAL current audit key (public once any rotation happened): the forger can
// sign the transition with its own old key and re-sign all history, but
// cannot produce a checkpoint under the current key.
func TestForgedTransitionToRealCurrentKeyNeedsPin(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	aPub, aPriv, _ := ed25519.GenerateKey(rand.Reader)
	cur, err := audit.New(v.st, v.ring, nil, v.clk).PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	seq := forgeTransition(t, v, aPub, cur, aPriv, nil, false, true)
	var ce *contract.ChainError
	err = audit.New(v.st, v.ring, nil, v.clk).Verify(ctx, 0, 0)
	if !errors.As(err, &ce) || ce.Seq != seq {
		t.Fatalf("forged transition to the current key without a pin accepted: %v", err)
	}
}

// A forged second transition after a genuine rotation does not chain from
// the real key and is rejected as well.
func TestForgedTransitionAfterRealRotationIsRejected(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	if _, err := rotate.RotateMK(ctx, rotate.Options{Store: v.st, Keyd: v.keyd, Clock: v.clk}); err != nil {
		t.Fatal(err)
	}
	ring, st, err := unsealVia(t, v.path, v.keyd, "")
	if err != nil {
		t.Fatal(err)
	}
	v.st = st
	aPub, aPriv, _ := ed25519.GenerateKey(rand.Reader)
	bPub, bPriv, _ := ed25519.GenerateKey(rand.Reader)
	forgeTransition(t, v, aPub, bPub, aPriv, bPriv, true, true)
	var ce *contract.ChainError
	if err := audit.New(st, ring, nil, v.clk).Verify(ctx, 0, 0); !errors.As(err, &ce) {
		t.Fatalf("forged chained transition accepted: %v", err)
	}
}
