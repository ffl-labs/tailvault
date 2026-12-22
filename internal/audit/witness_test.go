// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Regression tests for CRYPTO-3 (docs/security/findings-crypto-storage.md): the
// keyd checkpoint witness must be consulted by Verify.
package audit_test

import (
	"context"
	"testing"

	"github.com/ffl-labs/tailvault/internal/audit"
)

// CRYPTO-3: Verify only consults the checkpoints stored in the same SQLite
// file it is verifying. keyd's witnessed copy is never read, so an attacker
// who can write vault.db truncates the tail AND the matching checkpoint rows,
// and Verify reports a clean chain. The keyd witness holds the evidence.
func TestSecurityAudit_CRYPTO3_TruncationHiddenByDeletingLocalCheckpoints(t *testing.T) {
	e := setup(t, true)
	e.log.Every = 10
	e.fill(t, 25) // checkpoints at seq 10 and 20, both pushed to keyd
	ctx := context.Background()
	if err := e.log.Verify(ctx, 0, 0); err != nil {
		t.Fatal(err)
	}
	if len(e.keyd.Checkpoints) < 2 {
		t.Fatalf("setup: keyd witnessed %d checkpoints", len(e.keyd.Checkpoints))
	}
	// Hide events 15..25 (e.g. the attacker's own secret.reveal / broker calls).
	if _, err := e.db.Exec(`DELETE FROM audit_events WHERE seq >= 15`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Exec(`DELETE FROM audit_checkpoints WHERE seq >= 15`); err != nil {
		t.Fatal(err)
	}
	if err := e.log.Verify(ctx, 0, 0); err == nil {
		t.Fatalf("CRYPTO-3: tail truncated to seq 14 and local checkpoint 20 removed; Verify passes although keyd witnessed seq %d",
			e.keyd.Checkpoints[len(e.keyd.Checkpoints)-1].Seq)
	}
}

// CRYPTO-3: the chain hash is unkeyed SHA-256, so once local checkpoints are
// gone the whole history can be rewritten with recomputed hashes.
func TestSecurityAudit_CRYPTO3_FullRewriteAfterDroppingCheckpoints(t *testing.T) {
	e := setup(t, true)
	e.log.Every = 10
	e.fill(t, 12)
	ctx := context.Background()
	if _, err := e.db.Exec(`DELETE FROM audit_checkpoints WHERE seq > 0`); err != nil {
		t.Fatal(err)
	}
	evs, _ := e.log.Read(ctx, 1, 0)
	var prev []byte
	for _, ev := range evs {
		if ev.Seq == 3 {
			ev.Target = "forged"
		}
		ev.PrevHash = prev
		h, _ := audit.HashEvent(prev, ev)
		prev = h
		if _, err := e.db.Exec(`UPDATE audit_events SET target=?, prev_hash=?, hash=? WHERE seq=?`, ev.Target, ev.PrevHash, h, ev.Seq); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.log.Verify(ctx, 0, 0); err == nil {
		t.Fatal("CRYPTO-3: history rewritten (seq 3 target=forged) with checkpoints dropped; Verify passes")
	}
}
