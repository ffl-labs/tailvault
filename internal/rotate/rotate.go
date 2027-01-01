// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package rotate implements master-key rotation (CRYPTO-5): a new MK, every
// stored envelope re-sealed under it, fresh keyd and recovery-kit copies, a
// new mk_check, re-derived audit/fingerprint/backup subkeys and an audit
// event recording the transition.
//
// Crash safety. Everything that touches the database happens in ONE SQLite
// transaction (re-sealed envelopes, system keys, audit event, checkpoint).
// The only external step, wrapping the new MK at keyd, runs before that
// transaction and is harmless on its own: the blob is useless until the
// database commits. A crash (or error) at any point therefore leaves either
// the complete old state (old MK, old kit, old keyd blob unseal the vault) or
// the complete new state. Run it with the server stopped: a server holding
// the old MK in memory would keep writing envelopes under it.
package rotate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

// ErrKeyd marks a rotation refused because keyd could not wrap the new MK
// (down, or answering with something that does not round-trip). The database
// was not touched.
var ErrKeyd = errors.New("rotate: keyd cannot wrap the new master key")

// keydErr is ErrKeyd as a typed, non-retryable conflict Problem (an agent
// must not retry a wrap that does not round-trip). errors.Is(err, ErrKeyd)
// and errors.As(err, **contract.Problem) both match.
func keydErr(detail string) error {
	return fmt.Errorf("%w: %w", contract.NewProblem(contract.CodeConflict, "keyd cannot wrap the master key: "+detail), ErrKeyd)
}

// Step names passed to Hooks.AfterStep, in order.
const (
	StepRecovered = "recovered" // old MK recovered and verified
	StepWrapped   = "wrapped"   // new MK wrapped for keyd and the new kit; DB untouched
	StepResealed  = "resealed"  // inside the tx: all envelopes re-sealed
	StepSystem    = "system"    // inside the tx: mk_check and both wrapped copies written
	StepAudit     = "audit"     // inside the tx: transition event and checkpoint written
	StepCommitted = "committed" // tx committed; keyd checkpoint witness not yet pushed
)

// Hooks lets tests inject a crash: a non-nil error from AfterStep aborts the
// rotation at that point exactly as a killed process would (inside the
// transaction the tx rolls back, which is what SQLite does after a kill).
type Hooks struct {
	AfterStep func(step string) error
}

func (h Hooks) at(step string) error {
	if h.AfterStep == nil {
		return nil
	}
	return h.AfterStep(step)
}

// Options configures RotateMK.
type Options struct {
	Store contract.Store
	// Keyd recovers the current MK and wraps the new one. Required.
	Keyd contract.KeyService
	// Kit is the current recovery kit, used when keyd cannot recover the MK.
	Kit   string
	Clock contract.Clock
	// Actor is recorded in the audit event (default "operator").
	Actor string
	// Reason is recorded in the audit event.
	Reason string
	Hooks  Hooks
}

// Result describes a completed rotation.
type Result struct {
	Kit      *crypto.RecoveryKit // new kit, shown once, never stored
	Versions int                 // envelopes re-sealed
	OldKeyID string
	NewKeyID string
	// AuditSeq is the seq of the system.mk_rotate event.
	AuditSeq int64
	// Witnessed reports whether keyd accepted the transition checkpoint. A
	// false value is not fatal: the audit loop re-pushes on the next run.
	Witnessed bool

	transition contract.AuditKeyTransition
}

// RecoverMK recovers the current MK through keyd, falling back to kit. Every
// candidate must pass the key check (CRYPTO-1). When both sources are given
// they must agree. The caller zeroes the result.
func RecoverMK(ctx context.Context, st unseal.SystemStore, keyd contract.KeyService, kit string) ([]byte, error) {
	wk, _ := st.GetSystem(ctx, unseal.SysMKWrappedKeyd)
	wr, _ := st.GetSystem(ctx, unseal.SysMKWrappedRecovery)
	var mk []byte
	if keyd != nil && len(wk) > 0 {
		if cand, _ := keyd.Unwrap(ctx, wk); cand != nil {
			if unseal.VerifyMK(ctx, st, cand, nil) == nil {
				mk = cand
			} else {
				crypto.Zero(cand)
			}
		}
	}
	if mk == nil && kit != "" && len(wr) > 0 {
		if cand, _ := crypto.UnwrapRecovery(wr, kit); cand != nil {
			if unseal.VerifyMK(ctx, st, cand, nil) == nil {
				mk = cand
			} else {
				crypto.Zero(cand)
			}
		}
	}
	if mk == nil {
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "recovery: cannot recover the master key (need reachable keyd or the current kit, and the key must match this vault: "+unseal.ReasonKeyMismatch+")")
	}
	if keyd != nil && len(wr) > 0 && kit != "" {
		if other, err := crypto.UnwrapRecovery(wr, kit); err == nil {
			same := bytes.Equal(other, mk)
			crypto.Zero(other)
			if !same {
				crypto.Zero(mk)
				return nil, contract.NewProblem(contract.CodeConflict, "recovery: keyd and recovery-kit copies disagree on the master key; refusing to replace")
			}
		}
	}
	return mk, nil
}

// RotateMK rotates the master key. See the package comment for the crash
// model. On success the old MK, the old kit and the old keyd blob no longer
// open this database; older backups still open with them.
func RotateMK(ctx context.Context, o Options) (*Result, error) {
	if o.Store == nil || o.Keyd == nil {
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "rotate mk needs the database and a reachable keyd (to wrap the new master key)")
	}
	clk := o.Clock
	if clk == nil {
		clk = contract.SystemClock{}
	}
	actor := o.Actor
	if actor == "" {
		actor = "operator"
	}
	st := o.Store

	oldMK, err := RecoverMK(ctx, st, o.Keyd, o.Kit)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(oldMK)
	oldCheck, err := crypto.MKCheckValue(oldMK)
	if err != nil {
		return nil, err
	}
	oldRing := crypto.NewKeyring()
	if err := oldRing.Unlock(oldMK); err != nil {
		return nil, err
	}
	defer oldRing.Lock()
	if err := o.Hooks.at(StepRecovered); err != nil {
		return nil, err
	}

	newMK, err := crypto.GenerateMK()
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(newMK)
	newRing := crypto.NewKeyring()
	if err := newRing.Unlock(newMK); err != nil {
		return nil, err
	}
	defer newRing.Lock()
	kit, err := crypto.GenerateRecoveryKit()
	if err != nil {
		return nil, err
	}
	wrappedRec, err := crypto.WrapRecovery(newMK, kit.Recipient)
	if err != nil {
		return nil, err
	}
	newCheck, err := crypto.MKCheckValue(newMK)
	if err != nil {
		return nil, err
	}
	wrappedKeyd, err := o.Keyd.Wrap(ctx, newMK)
	if err != nil {
		return nil, keydErr("wrap of the new master key failed (nothing changed): " + err.Error())
	}
	// A keyd that wraps garbage would brick the next unseal: prove the round trip.
	if back, err := o.Keyd.Unwrap(ctx, wrappedKeyd); err != nil || !bytes.Equal(back, newMK) {
		crypto.Zero(back)
		return nil, keydErr("keyd did not round-trip the new master key (nothing changed)")
	} else {
		crypto.Zero(back)
	}
	if err := o.Hooks.at(StepWrapped); err != nil {
		return nil, err
	}

	res := &Result{Kit: kit, OldKeyID: oldRing.KeyID(), NewKeyID: newRing.KeyID()}
	var cp contract.Checkpoint
	err = st.Tx(ctx, func(tx contract.Store) error {
		// Compare-and-swap: another rotation (or a restore) since we recovered
		// the old MK means our view of "old" is stale.
		cur, err := tx.GetSystem(ctx, unseal.SysMKCheck)
		if err != nil || !bytes.Equal(cur, oldCheck) {
			return contract.NewProblem(contract.CodeConflict, "mk_check changed during rotation; nothing was changed")
		}
		n, err := resealAll(ctx, tx, oldRing, newRing)
		if err != nil {
			return err
		}
		res.Versions = n
		if err := o.Hooks.at(StepResealed); err != nil {
			return err
		}
		if err := tx.PutSystem(ctx, unseal.SysMKWrappedRecovery, wrappedRec); err != nil {
			return err
		}
		if err := tx.PutSystem(ctx, unseal.SysMKWrappedKeyd, wrappedKeyd); err != nil {
			return err
		}
		if err := tx.PutSystem(ctx, unseal.SysMKCheck, newCheck); err != nil {
			return err
		}
		if err := o.Hooks.at(StepSystem); err != nil {
			return err
		}
		if cp, err = recordTransition(ctx, tx, oldRing, newRing, clk, actor, o.Reason, res); err != nil {
			return err
		}
		return o.Hooks.at(StepAudit)
	})
	if err != nil {
		return nil, err
	}
	// Committed: keyrings of THIS process that held the old MK follow the
	// database (other processes must be restarted).
	crypto.RekeyAll(res.OldKeyID, newMK)
	if err := o.Hooks.at(StepCommitted); err != nil {
		return res, err
	}
	// Best effort: the checkpoint is already stored. keyd pins the audit key
	// trust-on-first-use, so first move the pin along the signed transition
	// (the retired key authorises the new one), then witness the checkpoint.
	// If either step fails (keyd down), the vault repeats the re-pin from the
	// audit chain the next time it talks to keyd (audit.Log.registerKey).
	if err := o.Keyd.RotateAuditKey(ctx, res.transition); err == nil {
		if err := o.Keyd.Checkpoint(ctx, cp); err == nil {
			res.Witnessed = true
		}
	}
	return res, nil
}

// resealAll opens every secret version under oldRing and seals it under
// newRing with a fresh DEK, recomputing the keyed fingerprint where one is
// stored. Any unreadable version aborts the whole rotation.
//
// SEC-10 (AAD v2): each version is opened and re-sealed under its own AAD
// version via contract.VersionAAD; never downgrade or upgrade in place.
func resealAll(ctx context.Context, tx contract.Store, oldRing, newRing *crypto.Keyring) (int, error) {
	secrets, err := tx.ListSecrets(ctx, "")
	if err != nil {
		return 0, err
	}
	n := 0
	for _, s := range secrets {
		vs, err := tx.ListSecretVersions(ctx, s.ID)
		if err != nil {
			return 0, err
		}
		k, err := resealVersions(ctx, tx, oldRing, newRing, s, vs, tx.ReplaceSecretEnvelope)
		if err != nil {
			return 0, err
		}
		n += k
	}
	// Trashed secrets are re-sealed too: a restore after the rotation must
	// open them, and the old key must no longer open anything the vault keeps.
	trashed, err := tx.ListTrashedSecrets(ctx)
	if err != nil {
		return 0, err
	}
	for _, t := range trashed {
		vs, err := tx.ListTrashedSecretVersions(ctx, t.ID)
		if err != nil {
			return 0, err
		}
		k, err := resealVersions(ctx, tx, oldRing, newRing, t.Secret, vs, tx.ReplaceTrashedEnvelope)
		if err != nil {
			return 0, err
		}
		n += k
	}
	if err := resealJoinCredential(ctx, tx, oldRing, newRing); err != nil {
		return 0, err
	}
	return n, nil
}

// resealVersions re-seals the versions vs of secret s and stores each with replace.
func resealVersions(ctx context.Context, tx contract.Store, oldRing, newRing *crypto.Keyring, s contract.Secret, vs []contract.SecretVersion,
	replace func(ctx context.Context, secretID string, version int, env contract.Envelope, fingerprint string) error) (int, error) {
	n := 0
	for _, v := range vs {
		// Each version keeps its own AAD version (v1 or v2); the row's
		// AADVersion and WriterProfile are untouched by the re-seal.
		aad := contract.VersionAAD(s, v)
		pt, err := oldRing.Open(aad, v.Envelope)
		if err != nil {
			return 0, contract.Problemf(contract.CodeConflict, "rotate: secret %s version %d does not open under the current master key; nothing was changed", s.ID, v.Version)
		}
		fp := v.Fingerprint
		if fp != "" {
			if fp, err = rekeyFingerprint(oldRing, newRing, s.ID, v, pt); err != nil {
				crypto.Zero(pt)
				return 0, err
			}
		}
		env, err := newRing.Seal(aad, pt)
		crypto.Zero(pt)
		if err != nil {
			return 0, err
		}
		if err := replace(ctx, s.ID, v.Version, env, fp); err != nil {
			return 0, err
		}
		if v.ApprovalID != "" && fp != v.Fingerprint {
			if err := refreshApprovalFingerprint(ctx, tx, v, fp); err != nil {
				return 0, err
			}
		}
		n++
	}
	return n, nil
}

// resealJoinCredential re-seals the path-B join credential (a system row sealed under the master
// key, AAD contract.JoinCredentialRecord) in the rotation transaction. Left alone, the row would no
// longer open after the rotation: every join claim would fail while Status still said configured.
// No row means nothing to do; a row that does not open aborts the rotation like an unreadable secret.
func resealJoinCredential(ctx context.Context, tx contract.Store, oldRing, newRing *crypto.Keyring) error {
	raw, err := tx.GetSystem(ctx, contract.JoinCredentialRecord)
	if errors.Is(err, contract.ErrNotFound) || (err == nil && len(raw) == 0) {
		return nil
	}
	if err != nil {
		return err
	}
	var env contract.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return contract.Problemf(contract.CodeConflict, "rotate: the join credential is unreadable; remove it (Settings → Agent enrollment) and rotate again; nothing was changed")
	}
	pt, err := oldRing.Open([]byte(contract.JoinCredentialRecord), env)
	if err != nil {
		return contract.Problemf(contract.CodeConflict, "rotate: the join credential does not open under the current master key; remove it (Settings → Agent enrollment) and rotate again; nothing was changed")
	}
	defer crypto.Zero(pt)
	sealed, err := newRing.Seal([]byte(contract.JoinCredentialRecord), pt)
	if err != nil {
		return err
	}
	out, err := json.Marshal(sealed)
	if err != nil {
		return err
	}
	return tx.PutSystem(ctx, contract.JoinCredentialRecord, out)
}

// rekeyFingerprint recomputes a stored fingerprint under newRing in the form it
// was created with: versioned (STORE-1, version mixed into the HMAC) or the
// legacy unversioned form. The form is found by recomputing under oldRing and
// comparing with the stored value; if neither matches (a hand-edited row), v2
// rows fall back to versioned and legacy rows to unversioned.
func rekeyFingerprint(oldRing, newRing *crypto.Keyring, secretID string, v contract.SecretVersion, pt []byte) (string, error) {
	form := 0
	if got, err := secretwrite.FingerprintWith(oldRing, secretID, v.Version, pt); err == nil && got == v.Fingerprint {
		form = v.Version
	} else if got, err := secretwrite.FingerprintWith(oldRing, secretID, 0, pt); err == nil && got == v.Fingerprint {
		form = 0
	} else if v.AADVersion >= contract.SecretAADVersion2 {
		form = v.Version
	}
	return secretwrite.FingerprintWith(newRing, secretID, form, pt)
}

// refreshApprovalFingerprint moves the activation approval of a re-sealed
// version to the new keyed fingerprint. secretwrite.settle activates a pending
// version only when the approval's recorded fingerprint equals the version's,
// so an approval left on the old fingerprint would never settle: the operator
// would see "approved" while the agent's write stays pending forever. The
// card's masked preview embeds the fingerprint and is rewritten too.
func refreshApprovalFingerprint(ctx context.Context, tx contract.Store, v contract.SecretVersion, fp string) error {
	ap, err := tx.GetApproval(ctx, v.ApprovalID)
	if errors.Is(err, contract.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if ap.Action.Kind != contract.ActionSecret || ap.Action.Fingerprint != v.Fingerprint {
		return nil
	}
	ap.Action.Fingerprint = fp
	ap.Action.BodyPreview = strings.ReplaceAll(ap.Action.BodyPreview, v.Fingerprint, fp)
	return tx.UpdateApproval(ctx, ap)
}

// recordTransition appends the system.mk_rotate event (carrying both audit
// public keys) and a checkpoint at its seq signed by the NEW audit key.
func recordTransition(ctx context.Context, tx contract.Store, oldRing, newRing *crypto.Keyring, clk contract.Clock, actor, reason string, res *Result) (contract.Checkpoint, error) {
	oldPub, err := auditPub(oldRing)
	if err != nil {
		return contract.Checkpoint{}, err
	}
	newSeed, err := newRing.Derive(contract.AuditKeyLabel, ed25519.SeedSize)
	if err != nil {
		return contract.Checkpoint{}, err
	}
	defer crypto.Zero(newSeed)
	newPriv := ed25519.NewKeyFromSeed(newSeed)
	newPub := newPriv.Public().(ed25519.PublicKey)

	prev, err := tx.LastAuditEvent(ctx)
	switch {
	case errors.Is(err, contract.ErrNotFound):
		prev = contract.Event{}
	case err != nil:
		return contract.Checkpoint{}, err
	}
	oldSeed, err := oldRing.Derive(contract.AuditKeyLabel, ed25519.SeedSize)
	if err != nil {
		return contract.Checkpoint{}, err
	}
	defer crypto.Zero(oldSeed)
	tsig := ed25519.Sign(ed25519.NewKeyFromSeed(oldSeed), audit.TransitionMessage(prev.Seq+1, prev.Hash, oldPub, newPub))
	meta := map[string]any{
		audit.MetaTransitionSig: hex.EncodeToString(tsig),
		audit.MetaAuditPubOld:   hex.EncodeToString(oldPub),
		audit.MetaAuditPubNew:   hex.EncodeToString(newPub),
		audit.MetaKeyIDOld:      res.OldKeyID,
		audit.MetaKeyIDNew:      res.NewKeyID,
		"versions_resealed":     res.Versions,
	}
	if reason != "" {
		meta["reason"] = reason
	}
	now := time.Unix(0, clk.Now().UnixNano()).UTC()
	e := contract.Event{TS: now, ActorType: contract.ActorOperator, ActorID: actor, Action: audit.ActionMKRotate,
		Target: "master-key", Decision: "allow", Meta: roundTrip(meta), Seq: prev.Seq + 1, PrevHash: prev.Hash}
	if e.Hash, err = audit.HashEvent(e.PrevHash, e); err != nil {
		return contract.Checkpoint{}, err
	}
	if err := tx.AppendAuditEvent(ctx, e); err != nil {
		return contract.Checkpoint{}, err
	}
	cp := contract.Checkpoint{Seq: e.Seq, RootHash: bytes.Clone(e.Hash), CreatedAt: now}
	cp.Signature = ed25519.Sign(newPriv, audit.CheckpointMessage(cp.Seq, cp.RootHash, cp.CreatedAt))
	if err := tx.InsertCheckpoint(ctx, cp); err != nil {
		return contract.Checkpoint{}, err
	}
	res.AuditSeq = e.Seq
	res.transition = contract.AuditKeyTransition{Seq: e.Seq, PrevHash: bytes.Clone(prev.Hash), OldPub: bytes.Clone(oldPub), NewPub: bytes.Clone(newPub), Signature: tsig}
	return cp, nil
}

func auditPub(r *crypto.Keyring) (ed25519.PublicKey, error) {
	seed, err := r.Derive(contract.AuditKeyLabel, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(seed)
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), nil
}

// roundTrip normalises meta the way audit.Log.Append does (JSON numbers come
// back as float64) so the stored form hashes identically to the in-memory one.
func roundTrip(m map[string]any) map[string]any {
	n := map[string]any{}
	for k, v := range m {
		if i, ok := v.(int); ok {
			n[k] = float64(i)
			continue
		}
		n[k] = v
	}
	return n
}
