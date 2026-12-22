// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package audit_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

// The honest vault must never launder a truncation into the witness: after
// tail deletion, ordinary traffic auto-checkpoints a forked chain at a higher
// seq, and keyd (which only orders by seq) would accept it, erasing the
// evidence. The push guard refuses to witness a chain that does not contain
// keyd's head.
func TestTruncationNotLaunderedByLaterCheckpoint(t *testing.T) {
	e := setup(t, true)
	e.log.Every = 10
	var mu sync.Mutex
	var reports []error
	e.log.OnError = func(err error) { mu.Lock(); reports = append(reports, err); mu.Unlock() }
	e.fill(t, 25) // witnessed: 10, 20
	ctx := context.Background()
	if _, err := e.db.Exec(`DELETE FROM audit_events WHERE seq >= 15`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Exec(`DELETE FROM audit_checkpoints WHERE seq >= 15`); err != nil {
		t.Fatal(err)
	}
	witnessed := len(e.keyd.Checkpoints)
	headBefore := e.keyd.Checkpoints[witnessed-1]
	if err := e.log.Verify(ctx, 0, 0); err == nil {
		t.Fatal("truncation not detected")
	}
	// Ordinary traffic on the forked chain crosses the checkpoint interval.
	e.fill(t, 16)
	if err := e.log.Verify(ctx, 0, 0); err == nil {
		t.Fatal("a later checkpoint on the forked chain laundered the truncation: Verify passes")
	}
	if got := len(e.keyd.Checkpoints); got != witnessed {
		t.Fatalf("keyd witnessed %d checkpoints, want %d: the forked chain was pushed", got, witnessed)
	}
	if h := e.keyd.Checkpoints[witnessed-1]; h.Seq != headBefore.Seq {
		t.Fatalf("keyd head moved to seq %d", h.Seq)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reports) == 0 {
		t.Fatal("the refused push was not reported")
	}
}

// refuseKeyd answers invalid_request (a permanent refusal) for one seq.
type refuseKeyd struct {
	*fakes.KeyService
	seq int64
}

func (r *refuseKeyd) Checkpoint(ctx context.Context, cp contract.Checkpoint) error {
	if cp.Seq == r.seq {
		return contract.NewProblem(contract.CodeInvalidRequest, "checkpoint seq regresses or conflicts with witnessed history")
	}
	return r.KeyService.Checkpoint(ctx, cp)
}

// A checkpoint keyd permanently refuses must not block every later one.
func TestRefusedCheckpointDoesNotWedgePushQueue(t *testing.T) {
	e := setup(t, true)
	rk := &refuseKeyd{KeyService: e.keyd, seq: 20}
	e.log = audit.New(e.st, e.kr, rk, e.clk)
	e.log.Every = 10
	var errs int
	e.log.OnError = func(error) { errs++ }
	e.fill(t, 35) // checkpoints at 10, 20 (refused), 30
	var seqs []int64
	for _, c := range e.keyd.Checkpoints {
		seqs = append(seqs, c.Seq)
	}
	if len(seqs) != 2 || seqs[0] != 10 || seqs[1] != 30 {
		t.Fatalf("witnessed seqs = %v, want [10 30]", seqs)
	}
	if errs != 1 {
		t.Fatalf("refusal reported %d times, want once (no retry storm)", errs)
	}
	if err := e.log.Verify(context.Background(), 0, 0); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

// An unreachable keyd surfaces as a typed, retryable problem that names keyd,
// still matching ErrWitnessUnavailable.
func TestVerifyWitnessUnavailableIsTypedProblem(t *testing.T) {
	e := setup(t, true)
	e.fill(t, 3)
	e.keyd.Down = true
	err := e.log.Verify(context.Background(), 0, 0)
	if !errors.Is(err, audit.ErrWitnessUnavailable) {
		t.Fatalf("err = %v", err)
	}
	var p *contract.Problem
	if !errors.As(err, &p) || p.Code != contract.CodeUpstreamError || p.Detail == "" {
		t.Fatalf("want upstream_error problem with detail, got %#v", p)
	}
}
