// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// CRYPTO-4: /v1/checkpoint needs only tag:tailvault + any keyd grant (no
// unwrap), never verifies the Ed25519 signature and accepts any forward seq
// jump. One poisoned checkpoint at a huge seq makes every real checkpoint
// "regress", so the witness stops recording the real vault for good.
func TestSecurityAudit_CRYPTO4_CheckpointWitnessPoisonedByWrapOnlyNode(t *testing.T) {
	wrapOnly := caller([]string{contract.TagServer}, grant(false))
	wrapOnly.NodeID, wrapOnly.NodeName = "nodeid-backup", "backup"
	r := newRig(t, &wrapOnly)

	junk := contract.Checkpoint{Seq: 1 << 62, RootHash: bytes.Repeat([]byte{0xAA}, 32),
		Signature: bytes.Repeat([]byte{0xBB}, 64), CreatedAt: time.Unix(0, 0).UTC()}
	resp, body := post(t, r.hs.URL+"/v1/checkpoint", junk)
	poisoned := resp.StatusCode == http.StatusNoContent

	vault := caller([]string{contract.TagServer}, grant(true))
	r.id.Set(loopback, vault)
	real := contract.Checkpoint{Seq: 1000, RootHash: bytes.Repeat([]byte{1}, 32),
		Signature: bytes.Repeat([]byte{2}, 64), CreatedAt: time.Now().UTC()}
	err := r.cl.Checkpoint(context.Background(), real)
	if poisoned || err != nil {
		t.Fatalf("CRYPTO-4: unsigned checkpoint seq=2^62 from a wrap-only node accepted=%v (%d %s); "+
			"the vault's real checkpoint seq=1000 is now refused: %v", poisoned, resp.StatusCode, body, err)
	}
}

func signedCP(priv ed25519.PrivateKey, seq int64, root byte) contract.Checkpoint {
	cp := contract.Checkpoint{Seq: seq, RootHash: bytes.Repeat([]byte{root}, 32), CreatedAt: time.Unix(1700000000, 0).UTC()}
	cp.Signature = ed25519.Sign(priv, audit.CheckpointMessage(cp.Seq, cp.RootHash, cp.CreatedAt))
	return cp
}

// CRYPTO-4: once the vault pinned its audit key, only checkpoints signed by
// it are accepted; forged ones cannot wedge the witness with a seq jump.
func TestCheckpointSignedByPinnedAuditKey(t *testing.T) {
	vault := caller([]string{contract.TagServer}, grant(true))
	r := newRig(t, &vault)
	pub, priv, _ := ed25519.GenerateKey(nil)
	ctx := context.Background()
	if err := r.cl.RegisterAuditKey(ctx, pub); err != nil {
		t.Fatal(err)
	}
	if err := r.cl.Checkpoint(ctx, signedCP(priv, 10, 1)); err != nil {
		t.Fatal(err)
	}
	_, rogue, _ := ed25519.GenerateKey(nil)
	if err := r.cl.Checkpoint(ctx, signedCP(rogue, 1<<62, 9)); err == nil {
		t.Fatal("checkpoint signed by another key accepted")
	}
	junk := contract.Checkpoint{Seq: 1 << 61, RootHash: bytes.Repeat([]byte{7}, 32), Signature: bytes.Repeat([]byte{8}, 64), CreatedAt: time.Unix(0, 0).UTC()}
	if err := r.cl.Checkpoint(ctx, junk); err == nil {
		t.Fatal("unsigned checkpoint accepted after the key was pinned")
	}
	// The witness is not wedged: the next real checkpoint still lands.
	if err := r.cl.Checkpoint(ctx, signedCP(priv, 20, 2)); err != nil {
		t.Fatalf("real checkpoint refused after forged attempts: %v", err)
	}
	head, err := r.cl.LatestCheckpoint(ctx)
	if err != nil || head.Seq != 20 {
		t.Fatalf("head = %d, %v", head.Seq, err)
	}
	// Regression and same-seq fork are refused.
	if err := r.cl.Checkpoint(ctx, signedCP(priv, 15, 3)); err == nil {
		t.Fatal("seq regression accepted")
	}
	if err := r.cl.Checkpoint(ctx, signedCP(priv, 20, 4)); err == nil {
		t.Fatal("same-seq fork accepted")
	}
	if err := r.cl.Checkpoint(ctx, signedCP(priv, 20, 2)); err != nil {
		t.Fatalf("idempotent resend refused: %v", err)
	}
}

func TestAuditKeyPinnedOnFirstRegistration(t *testing.T) {
	vault := caller([]string{contract.TagServer}, grant(true))
	r := newRig(t, &vault)
	ctx := context.Background()
	pub, _, _ := ed25519.GenerateKey(nil)
	other, _, _ := ed25519.GenerateKey(nil)
	if err := r.cl.RegisterAuditKey(ctx, pub); err != nil {
		t.Fatal(err)
	}
	if err := r.cl.RegisterAuditKey(ctx, pub); err != nil {
		t.Fatalf("idempotent registration: %v", err)
	}
	if err := r.cl.RegisterAuditKey(ctx, other); err == nil {
		t.Fatal("second, different audit key accepted")
	}
	if err := r.cl.RegisterAuditKey(ctx, []byte("short")); err == nil {
		t.Fatal("malformed key accepted")
	}
}

// Only the node that first fed the witness (the wrapping vault node) may
// continue to; a wrap-only node can neither register keys, post checkpoints
// nor take over the pin.
func TestWitnessPinnedToWrappingNode(t *testing.T) {
	vault := caller([]string{contract.TagServer}, grant(true))
	r := newRig(t, &vault)
	ctx := context.Background()
	pub, priv, _ := ed25519.GenerateKey(nil)
	if err := r.cl.RegisterAuditKey(ctx, pub); err != nil {
		t.Fatal(err)
	}
	wrapOnly := caller([]string{contract.TagServer}, grant(false))
	wrapOnly.NodeID, wrapOnly.NodeName = "nodeid-backup", "backup"
	other := caller([]string{contract.TagServer}, grant(true))
	other.NodeID, other.NodeName = "nodeid-second-vault", "second"
	for name, c := range map[string]contract.Caller{"wrap-only": wrapOnly, "other-unwrap-node": other} {
		r.id.Set(loopback, c)
		if err := r.cl.Checkpoint(ctx, signedCP(priv, 5, 1)); err == nil {
			t.Fatalf("%s: checkpoint accepted", name)
		}
		if err := r.cl.RegisterAuditKey(ctx, pub); err == nil {
			t.Fatalf("%s: key registration accepted", name)
		}
	}
	// A wrap-only node may still read the witnessed head.
	r.id.Set(loopback, vault)
	if err := r.cl.Checkpoint(ctx, signedCP(priv, 5, 1)); err != nil {
		t.Fatal(err)
	}
	r.id.Set(loopback, wrapOnly)
	if head, err := r.cl.LatestCheckpoint(ctx); err != nil || head.Seq != 5 {
		t.Fatalf("read-back: %v %d", err, head.Seq)
	}
}

func TestLatestCheckpointNotFoundWhenEmpty(t *testing.T) {
	vault := caller([]string{contract.TagServer}, grant(false))
	r := newRig(t, &vault)
	if _, err := r.cl.LatestCheckpoint(context.Background()); err == nil || err.Error() != contract.ErrNotFound.Error() {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

// The pin survives a keyd restart.
func TestWitnessPinPersists(t *testing.T) {
	vault := caller([]string{contract.TagServer}, grant(true))
	r := newRig(t, &vault)
	pub, _, _ := ed25519.GenerateKey(nil)
	if err := r.cl.RegisterAuditKey(context.Background(), pub); err != nil {
		t.Fatal(err)
	}
	pin, err := openPinStore(r.srv.pin.path)
	if err != nil {
		t.Fatal(err)
	}
	if !pin.set || !bytes.Equal(pin.pin.PublicKey, pub) || pin.pin.NodeID != vault.NodeID {
		t.Fatalf("pin not persisted: %+v", pin.pin)
	}
}

func signedRebase(priv ed25519.PrivateKey, prev contract.Checkpoint, seq int64, root byte) contract.RebaseRecord {
	rec := contract.RebaseRecord{PrevSeq: prev.Seq, PrevRoot: prev.RootHash, Seq: seq, RootHash: bytes.Repeat([]byte{root}, 32), CreatedAt: time.Unix(1700000100, 0).UTC()}
	rec.Signature = ed25519.Sign(priv, audit.RebaseMessage(rec.PrevSeq, rec.PrevRoot, rec.Seq, rec.RootHash, rec.CreatedAt))
	return rec
}

// STORE-5: an operator-accepted rollback moves the head only on a record that
// is signed by the pinned audit key, comes from the pinned node and names the
// current head; afterwards keyd accepts checkpoints above the new head and
// still refuses regressions below it.
func TestRebaseMovesWitnessedHead(t *testing.T) {
	vault := caller([]string{contract.TagServer}, grant(true))
	r := newRig(t, &vault)
	ctx := context.Background()
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, rogue, _ := ed25519.GenerateKey(nil)
	if err := r.cl.RegisterAuditKey(ctx, pub); err != nil {
		t.Fatal(err)
	}
	if err := r.cl.Checkpoint(ctx, signedCP(priv, 30, 3)); err != nil {
		t.Fatal(err)
	}
	head, _ := r.cl.LatestCheckpoint(ctx)

	if err := r.cl.RebaseCheckpoint(ctx, signedRebase(rogue, head, 20, 2)); err == nil {
		t.Fatal("rebase signed by another key accepted")
	}
	stale := signedRebase(priv, contract.Checkpoint{Seq: 29, RootHash: head.RootHash}, 20, 2)
	if err := r.cl.RebaseCheckpoint(ctx, stale); err == nil {
		t.Fatal("rebase naming a head that is not the witnessed head accepted")
	}
	wrapOnly := caller([]string{contract.TagServer}, grant(false))
	wrapOnly.NodeID = "nodeid-backup"
	r.id.Set(loopback, wrapOnly)
	if err := r.cl.RebaseCheckpoint(ctx, signedRebase(priv, head, 20, 2)); err == nil {
		t.Fatal("rebase from a wrap-only node accepted")
	}
	r.id.Set(loopback, vault)
	if h, _ := r.cl.LatestCheckpoint(ctx); h.Seq != 30 {
		t.Fatalf("head moved to %d by refused rebases", h.Seq)
	}

	rb := signedRebase(priv, head, 20, 2)
	if err := r.cl.RebaseCheckpoint(ctx, rb); err != nil {
		t.Fatal(err)
	}
	if err := r.cl.RebaseCheckpoint(ctx, rb); err != nil {
		t.Fatalf("idempotent resend refused: %v", err)
	}
	if h, _ := r.cl.LatestCheckpoint(ctx); h.Seq != 20 {
		t.Fatalf("head = %d, want 20", h.Seq)
	}
	// The old epoch's seqs are not a fork of the new one; below the new head
	// is still a regression.
	if err := r.cl.Checkpoint(ctx, signedCP(priv, 15, 9)); err == nil {
		t.Fatal("regression below the rebased head accepted")
	}
	if err := r.cl.Checkpoint(ctx, signedCP(priv, 21, 5)); err != nil {
		t.Fatalf("checkpoint above the rebased head refused: %v", err)
	}
	// A replay of the same rebase cannot move the head back.
	if err := r.cl.RebaseCheckpoint(ctx, rb); err == nil {
		t.Fatal("replayed rebase accepted after the head advanced")
	}
}

func TestRebaseNeedsRegisteredKeyAndSurvivesRestart(t *testing.T) {
	vault := caller([]string{contract.TagServer}, grant(true))
	r := newRig(t, &vault)
	ctx := context.Background()
	if err := r.cl.Checkpoint(ctx, contract.Checkpoint{Seq: 5, RootHash: bytes.Repeat([]byte{1}, 32), Signature: []byte{1}, CreatedAt: time.Unix(1, 0).UTC()}); err != nil {
		t.Fatal(err)
	}
	head, _ := r.cl.LatestCheckpoint(ctx)
	_, priv, _ := ed25519.GenerateKey(nil)
	if err := r.cl.RebaseCheckpoint(ctx, signedRebase(priv, head, 3, 2)); err == nil {
		t.Fatal("rebase accepted with no audit key pinned")
	}

	// Persistence: rebase entries reload as the head and keep the new epoch.
	path := filepath.Join(t.TempDir(), "cp.jsonl")
	l, err := openCheckpointLog(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	a := signedCP(priv, 30, 3)
	if err := l.add(a); err != nil {
		t.Fatal(err)
	}
	rec := signedRebase(priv, a, 20, 2)
	if err := l.rebase(rec); err != nil {
		t.Fatal(err)
	}
	l2, err := openCheckpointLog(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	if got := l2.snapshot(); got[len(got)-1].Seq != 20 {
		t.Fatalf("reloaded head = %d", got[len(got)-1].Seq)
	}
	if err := l2.add(signedCP(priv, 25, 6)); err != nil {
		t.Fatalf("checkpoint above rebased head after restart: %v", err)
	}
	if err := l2.add(signedCP(priv, 22, 7)); err == nil {
		t.Fatal("regression accepted after restart")
	}
}
