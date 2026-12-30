// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// ErrWitnessUnavailable means keyd could not be asked for its witnessed
// head. It is not evidence of tampering, but audit verification and restore
// must not report success without the comparison.
var ErrWitnessUnavailable = errors.New("audit: keyd witness unavailable")

// witnessError is ErrWitnessUnavailable that also unwraps to a typed
// *contract.Problem, so API edges render a retryable upstream error naming
// keyd instead of an opaque internal error.
type witnessError struct{ cause error }

func (e *witnessError) Error() string {
	return fmt.Sprintf("%v: %v", ErrWitnessUnavailable, contract.CodeOf(e.cause))
}

func (e *witnessError) Unwrap() []error {
	return []error{ErrWitnessUnavailable, contract.NewProblem(contract.CodeUpstreamError, "keyd witness unavailable: audit verification needs keyd's witnessed checkpoint head")}
}

const rebaseDomain = "tailvault/audit/rebase/v1"

// RebaseMessage is the byte string signed for a rebase record:
// domain ‖ be64(prev_seq) ‖ prev_root ‖ be64(seq) ‖ root ‖ be64(created_at ns).
// The roots are fixed-length hashes, so the encoding is unambiguous.
func RebaseMessage(prevSeq int64, prevRoot []byte, seq int64, root []byte, createdAt time.Time) []byte {
	m := append([]byte(rebaseDomain), 0)
	m = binary.BigEndian.AppendUint64(m, uint64(prevSeq))
	m = append(m, prevRoot...)
	m = binary.BigEndian.AppendUint64(m, uint64(seq))
	m = append(m, root...)
	return binary.BigEndian.AppendUint64(m, uint64(createdAt.UnixNano()))
}

// VerifyRebaseSignature checks rec's signature under pub.
func VerifyRebaseSignature(pub ed25519.PublicKey, rec contract.RebaseRecord) bool {
	return len(pub) == ed25519.PublicKeySize &&
		ed25519.Verify(pub, RebaseMessage(rec.PrevSeq, rec.PrevRoot, rec.Seq, rec.RootHash, rec.CreatedAt), rec.Signature)
}

// BuildRebase signs the move of keyd's witnessed head to this log's current
// head, after registering the audit key so keyd can verify it. It is used
// only by an accepted restore rollback. (nil, nil) means keyd has witnessed
// nothing, so there is nothing to rebase.
func (l *Log) BuildRebase(ctx context.Context) (*contract.RebaseRecord, error) {
	if l.keyd == nil {
		return nil, nil
	}
	prev, err := l.keyd.LatestCheckpoint(ctx)
	switch {
	case errors.Is(err, contract.ErrNotFound):
		return nil, nil
	case err != nil:
		return nil, &witnessError{cause: err}
	}
	head, err := l.store.LastAuditEvent(ctx)
	if err != nil {
		return nil, err
	}
	priv, err := l.signer()
	if err != nil {
		return nil, err
	}
	if err := l.keyd.RegisterAuditKey(ctx, l.pub); err != nil {
		return nil, fmt.Errorf("audit: register audit key before rebase: %w", err)
	}
	rec := contract.RebaseRecord{PrevSeq: prev.Seq, PrevRoot: bytes.Clone(prev.RootHash), Seq: head.Seq,
		RootHash: bytes.Clone(head.Hash), CreatedAt: time.Unix(0, l.clock.Now().UnixNano()).UTC()}
	rec.Signature = ed25519.Sign(priv, RebaseMessage(rec.PrevSeq, rec.PrevRoot, rec.Seq, rec.RootHash, rec.CreatedAt))
	return &rec, nil
}

// Witness is the result of comparing the local chain with keyd's witnessed
// checkpoint head.
type Witness struct {
	// Consulted is false when no keyd is configured.
	Consulted bool
	// Head is the witnessed checkpoint; zero when keyd has witnessed none.
	Head contract.Checkpoint
	// LocalHeadSeq is the local chain head the witness was compared with.
	LocalHeadSeq int64
	// Behind: the local chain is shorter than the witnessed head.
	Behind bool
	// Diverged: the local chain is long enough but its hash at the witnessed
	// seq differs (or the event is missing).
	Diverged bool
}

// OK reports that nothing contradicts the witness.
func (w Witness) OK() bool { return !w.Behind && !w.Diverged }

// CheckWitness fetches keyd's witnessed checkpoint head and compares it with
// the local chain. It does not recompute the chain: callers that need
// integrity (Verify, restore) do that separately, so a matching hash at the
// witnessed seq then proves the local prefix is the witnessed one.
func (l *Log) CheckWitness(ctx context.Context) (Witness, error) {
	if l.keyd == nil {
		return Witness{}, nil
	}
	w := Witness{Consulted: true}
	cp, err := l.keyd.LatestCheckpoint(ctx)
	switch {
	case errors.Is(err, contract.ErrNotFound):
		return w, nil
	case err != nil:
		return w, &witnessError{cause: err}
	}
	w.Head = cp
	head, err := l.store.LastAuditEvent(ctx)
	switch {
	case err == nil:
		w.LocalHeadSeq = head.Seq
	case errors.Is(err, contract.ErrNotFound):
	default:
		return w, err
	}
	if w.LocalHeadSeq < cp.Seq {
		w.Behind = true
		return w, nil
	}
	evs, err := l.store.ListAuditEvents(ctx, contract.AuditFilter{FromSeq: cp.Seq, ToSeq: cp.Seq, Limit: 1})
	if err != nil {
		return w, err
	}
	if len(evs) != 1 || evs[0].Seq != cp.Seq || !bytes.Equal(evs[0].Hash, cp.RootHash) {
		w.Diverged = true
	}
	return w, nil
}

// registerKey pins the audit public key in keyd once per process (keyd keeps
// the first key it sees). Failure is reported and retried; it never blocks
// checkpoint pushes, so an older keyd without the endpoint keeps working.
func (l *Log) registerKey(ctx context.Context) {
	if l.keyRegistered {
		return
	}
	pub, err := l.PublicKey()
	if err != nil {
		return // sealed: nothing to register yet
	}
	if err := l.keyd.RegisterAuditKey(ctx, pub); err != nil {
		// keyd may still pin the key from before an MK rotation (the rotation
		// could not reach keyd). Replay the signed transitions recorded in the
		// chain: keyd moves its pin only along a signature by the key it has
		// pinned, so this cannot be abused to swap the key.
		if l.replayTransitions(ctx) {
			err = l.keyd.RegisterAuditKey(ctx, pub)
		}
		if err != nil {
			l.witness(WitnessRegister, fmt.Errorf("audit: register audit key with keyd: %w", err))
			return
		}
	}
	l.keyRegistered = true
	l.witness(WitnessRegister, nil)
}

// replayTransitions pushes every recorded system.mk_rotate transition to keyd
// in order and reports whether at least one was accepted. Refusals (a
// transition that does not start at keyd's pinned key) are expected for the
// ones keyd already applied or never saw, and are ignored.
func (l *Log) replayTransitions(ctx context.Context) bool {
	rot, err := loadRotations(ctx, l.store)
	if err != nil {
		return false
	}
	ok := false
	for _, t := range rot {
		if err := l.keyd.RotateAuditKey(ctx, contract.AuditKeyTransition{Seq: t.seq, PrevHash: t.prevHash, OldPub: t.oldPub, NewPub: t.newPub, Signature: t.sig}); err == nil {
			ok = true
		}
	}
	return ok
}

// CheckRollback runs CheckWitness once after an unseal and records the result
// for WitnessStatus: a local chain that is shorter than keyd's witnessed head,
// or that has a different event at the witnessed seq, means the database is
// older than (or not the one behind) the witness. It does not block serving
// (callers run it in a goroutine), never changes the vault, and retries a few
// times while keyd cannot be asked. Only seq numbers are reported.
func (l *Log) CheckRollback(ctx context.Context) {
	if l.keyd == nil {
		return
	}
	retry := l.RollbackRetry
	if retry <= 0 {
		retry = 15 * time.Second
	}
	var last error
	for attempt := 0; attempt < 6; attempt++ {
		if attempt > 0 {
			t := time.NewTimer(retry)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		w, err := l.CheckWitness(cctx)
		cancel()
		if err != nil {
			last = err
			continue
		}
		msg := ""
		switch {
		case w.Behind:
			msg = fmt.Sprintf("the audit log ends at event %d but keyd has witnessed checkpoint %d: this database is older than keyd's record (rolled back or restored from an older copy). Revoked agents and decided approvals may have reverted. Restore the current database, or accept the rollback with 'tailvault restore --accept-rollback'", w.LocalHeadSeq, w.Head.Seq)
		case w.Diverged:
			msg = fmt.Sprintf("the audit log has a different event %d than the checkpoint keyd witnessed: this is not the database keyd has been recording (replaced or tampered). Restore the original database, or accept the rollback with 'tailvault restore --accept-rollback'", w.Head.Seq)
		}
		l.rbMu.Lock()
		l.rollback = msg
		l.rbMu.Unlock()
		if msg != "" {
			l.report(errors.New("audit: " + msg))
		}
		return
	}
	l.report(fmt.Errorf("audit: could not check the database against keyd's witnessed head after unseal: %w", last))
}
