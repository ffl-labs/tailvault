// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package rotate_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/rotate"
)

// keyd pins the vault's audit public key (SEC-8). A rotation changes that key,
// so without an authenticated re-pin keyd would refuse every later checkpoint
// and the witness would wedge. These tests run the REAL keyd server.

// pushAndRead appends an event, checkpoints and returns keyd's witnessed head.
func pushAndRead(t *testing.T, v *vault, al *audit.Log) contract.Checkpoint {
	t.Helper()
	ctx := context.Background()
	v.clk.Advance(time.Second)
	if _, err := al.Append(ctx, contract.Event{ActorType: contract.ActorAgent, ActorID: "a1", Action: "broker.request"}); err != nil {
		t.Fatal(err)
	}
	if err := al.Checkpoint(ctx); err != nil {
		t.Fatalf("checkpoint after rotation refused: %v", err)
	}
	head, err := v.st.LastAuditEvent(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := v.keyd.LatestCheckpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cp.Seq != head.Seq || !bytes.Equal(cp.RootHash, head.Hash) {
		t.Fatalf("keyd witnessed head %d, local head %d: the witness is wedged", cp.Seq, head.Seq)
	}
	return cp
}

func TestRotateMKRepinsKeydAndWitnessKeepsWorking(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	oldPub, err := audit.New(v.st, v.ring, nil, v.clk).PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	res, err := rotate.RotateMK(ctx, rotate.Options{Store: v.st, Keyd: v.keyd, Clock: v.clk})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Witnessed {
		t.Fatal("keyd refused the transition checkpoint: the audit key pin was not moved")
	}
	// The retired key is no longer accepted (a pre-rotation snapshot restored
	// after the rotation fails closed until the operator re-pins keyd).
	if err := v.keyd.RegisterAuditKey(ctx, oldPub); err == nil {
		t.Fatal("keyd still accepts the retired audit key")
	}
	ring, st, err := unsealVia(t, v.path, v.keyd, "")
	if err != nil {
		t.Fatal(err)
	}
	al := audit.New(st, ring, v.keyd, v.clk)
	pushAndRead(t, v, al)
	if err := al.Verify(ctx, 0, 0); err != nil {
		t.Fatalf("verify with the keyd witness after rotation: %v", err)
	}

	// A second rotation moves the pin again.
	if _, err := rotate.RotateMK(ctx, rotate.Options{Store: st, Keyd: v.keyd, Clock: v.clk}); err != nil {
		t.Fatal(err)
	}
	ring2, st2, err := unsealVia(t, v.path, v.keyd, "")
	if err != nil {
		t.Fatal(err)
	}
	al2 := audit.New(st2, ring2, v.keyd, v.clk)
	pushAndRead(t, v, al2)
	if err := al2.Verify(ctx, 0, 0); err != nil {
		t.Fatalf("verify after second rotation: %v", err)
	}
}

// The rotation committed but keyd was unreachable (or the process died before
// the re-pin). The vault replays the signed transitions from its own chain the
// next time it talks to keyd, so the witness recovers without operator action.
func TestRepinIsReplayedFromChainAfterCrashBeforeWitness(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	boom := errors.New("killed after commit, before the keyd re-pin")
	_, err := rotate.RotateMK(ctx, rotate.Options{Store: v.st, Keyd: v.keyd, Clock: v.clk,
		Hooks: rotate.Hooks{AfterStep: func(s string) error {
			if s == rotate.StepCommitted {
				return boom
			}
			return nil
		}}})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	// keyd still pins the OLD key, so a bare checkpoint of the new key is refused.
	ring, st, err := unsealVia(t, v.path, v.keyd, "")
	if err != nil {
		t.Fatal(err)
	}
	al := audit.New(st, ring, v.keyd, v.clk)
	pushAndRead(t, v, al) // registerKey replays the transition, then the pending checkpoints flow
	if err := al.Verify(ctx, 0, 0); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

// Anything but a transition signed by the pinned key is refused, and the pin
// does not move.
func TestForgedKeydRepinIsRefused(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)

	// The pinned (current) audit key, read from the unsealed vault.
	curPub, err := v.keyd.LatestCheckpoint(ctx)
	if err != nil || curPub.Seq == 0 {
		t.Fatalf("setup: %v", err)
	}
	pinned, err := audit.New(v.st, v.ring, nil, v.clk).PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	attackerPub, attackerPriv, _ := ed25519.GenerateKey(rand.Reader)
	prev := bytes.Repeat([]byte{7}, 32)
	sign := func(priv ed25519.PrivateKey, old, nw ed25519.PublicKey) contract.AuditKeyTransition {
		return contract.AuditKeyTransition{Seq: 99, PrevHash: prev, OldPub: old, NewPub: nw,
			Signature: ed25519.Sign(priv, contract.TransitionMessage(99, prev, old, nw))}
	}
	cases := map[string]contract.AuditKeyTransition{
		// the attacker signs with its own key but names the pinned key as "old"
		"signed by attacker, old = pinned": sign(attackerPriv, pinned, attackerPub),
		// a consistent transition that starts at the attacker's key, not the pinned one
		"attacker to attacker": sign(attackerPriv, attackerPub, attackerPub),
		"junk signature": {Seq: 99, PrevHash: prev, OldPub: pinned, NewPub: attackerPub,
			Signature: bytes.Repeat([]byte{1}, ed25519.SignatureSize)},
		"short key": {Seq: 1, OldPub: []byte("x"), NewPub: []byte("y"), Signature: []byte("z")},
	}
	for name, rec := range cases {
		if err := v.keyd.RotateAuditKey(ctx, rec); err == nil {
			t.Fatalf("%s: keyd accepted the forged re-pin", name)
		}
	}
	// The pin did not move: the attacker key can neither register nor sign a checkpoint.
	if err := v.keyd.RegisterAuditKey(ctx, attackerPub); err == nil {
		t.Fatal("attacker key registered after forged re-pin attempts")
	}
	forged := contract.Checkpoint{Seq: curPub.Seq + 50, RootHash: bytes.Repeat([]byte{9}, 32), CreatedAt: time.Unix(1700000000, 0).UTC()}
	forged.Signature = ed25519.Sign(attackerPriv, audit.CheckpointMessage(forged.Seq, forged.RootHash, forged.CreatedAt))
	if err := v.keyd.Checkpoint(ctx, forged); err == nil {
		t.Fatal("keyd witnessed a checkpoint signed by the attacker key")
	}
	// The genuine vault is unaffected: a real rotation still works.
	res, err := rotate.RotateMK(ctx, rotate.Options{Store: v.st, Keyd: v.keyd, Clock: v.clk})
	if err != nil || !res.Witnessed {
		t.Fatalf("genuine rotation after forged attempts: %v witnessed=%v", err, res != nil && res.Witnessed)
	}
}
