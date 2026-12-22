// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package rotate_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/rotate"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

type noPolicy struct{ contract.SecretPolicy }

// An agent secret write waits for an operator approval that is bound to the
// version's keyed fingerprint. rotate mk re-keys the fingerprint, so the
// approval must follow it: otherwise approving after the rotation leaves the
// version pending forever while the console says "approved".
func TestRotateMKKeepsPendingSecretApprovalsSettleable(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)

	now := v.clk.Now()
	const val = "agent-written-value"
	aad := contract.SecretAAD("sec_a", 2, contract.SecretGeneric, now)
	env, err := v.ring.Seal(aad, []byte(val))
	if err != nil {
		t.Fatal(err)
	}
	oldFP, err := secretwrite.FingerprintWith(v.ring, "sec_a", 0, []byte(val))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.st.AddPendingSecretVersion(ctx, contract.SecretVersion{SecretID: "sec_a", Version: 2, Envelope: env, AADHash: []byte("h"),
		CreatedBy: "agt_1", CreatedAt: now, Fingerprint: oldFP, ApprovalID: "apr_1"}); err != nil {
		t.Fatal(err)
	}
	apr := contract.Approval{ID: "apr_1", AgentID: "agt_1", Kind: contract.ApprovalSecret, Status: contract.ApprovalPending,
		Action: contract.Action{Kind: contract.ActionSecret, SecretOp: string(contract.SecretOpRotate), SecretPath: "apps/a", SecretVersion: 2,
			Fingerprint: oldFP, BodyPreview: "value masked · fingerprint " + oldFP},
		CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}
	if err := v.st.CreateApproval(ctx, apr); err != nil {
		t.Fatal(err)
	}

	if _, err := rotate.RotateMK(ctx, rotate.Options{Store: v.st, Keyd: v.keyd, Clock: v.clk}); err != nil {
		t.Fatal(err)
	}

	ver, err := v.st.GetSecretVersion(ctx, "sec_a", 2)
	if err != nil {
		t.Fatal(err)
	}
	if ver.Fingerprint == oldFP {
		t.Fatal("fingerprint was not re-keyed")
	}
	got, err := v.st.GetApproval(ctx, "apr_1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Action.Fingerprint != ver.Fingerprint {
		t.Fatalf("approval fingerprint %q does not follow the version's %q", got.Action.Fingerprint, ver.Fingerprint)
	}
	if strings.Contains(got.Action.BodyPreview, oldFP) || !strings.Contains(got.Action.BodyPreview, ver.Fingerprint) {
		t.Fatalf("approval card still shows the old fingerprint: %q", got.Action.BodyPreview)
	}

	// The operator approves AFTER the rotation: the write must activate.
	svc, err := secretwrite.New(secretwrite.Config{Store: v.st, Keyring: v.ring, Deriver: v.ring, Policy: noPolicy{},
		Approvals: &fakes.Approvals{}, Audit: &fakes.AuditLog{}, Clock: v.clk})
	if err != nil {
		t.Fatal(err)
	}
	got.Status = contract.ApprovalApproved
	got.DecidedBy = "op_1"
	changed, err := svc.Finalize(ctx, got)
	if err != nil || !changed {
		t.Fatalf("Finalize after rotation: changed=%v err=%v (the approved write stays pending)", changed, err)
	}
	sec, err := v.st.GetSecret(ctx, "sec_a")
	if err != nil || sec.CurrentVersion != 2 {
		t.Fatalf("current version = %d (%v), want 2", sec.CurrentVersion, err)
	}
}
