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

// SEC-10 interplay: a vault with legacy v1 rows (legacy fingerprint form) and
// v2 rows (agent-written, with writer_profile, versioned fingerprints, and a
// pending version waiting for an approval) must rotate. Every row keeps its
// own AAD version, opens under the new MK, and carries the fingerprint form it
// was created with; the pending approval still settles afterwards.
func TestRotateMKMixedV1V2Vault(t *testing.T) {
	ctx := context.Background()
	v := newVault(t) // sec_a v1, sec_b v1+v2: legacy AAD, legacy fingerprints
	now := v.clk.Now()

	// Agent-written secret, v2 AAD, versioned fingerprint, active v1.
	agSec := contract.Secret{ID: "sec_ag", Path: "apps/ag", Kind: contract.SecretGeneric, Origin: contract.OriginAgent, CreatedAt: now}
	agV1 := contract.SecretVersion{SecretID: "sec_ag", Version: 1, CreatedBy: "agt_1", CreatedAt: now, Status: contract.VersionActive,
		AADVersion: contract.SecretAADVersion2, WriterProfile: "prof-1", AADHash: []byte("h")}
	sealV2 := func(sec contract.Secret, sv contract.SecretVersion, val string) contract.SecretVersion {
		t.Helper()
		env, err := v.ring.Seal(contract.NewVersionAAD(sec, sv), []byte(val))
		if err != nil {
			t.Fatal(err)
		}
		fp, err := secretwrite.FingerprintWith(v.ring, sec.ID, sv.Version, []byte(val))
		if err != nil {
			t.Fatal(err)
		}
		sv.Envelope, sv.Fingerprint = env, fp
		return sv
	}
	agV1 = sealV2(agSec, agV1, "agent-v1-value")
	if err := v.st.CreateSecret(ctx, agSec, agV1); err != nil {
		t.Fatal(err)
	}

	// Pending v2 version of sec_a (a legacy secret), written by an agent.
	secA, err := v.st.GetSecret(ctx, "sec_a")
	if err != nil {
		t.Fatal(err)
	}
	pend := contract.SecretVersion{SecretID: "sec_a", Version: 2, CreatedBy: "agt_1", CreatedAt: now, Status: contract.VersionPending,
		ApprovalID: "apr_1", AADVersion: contract.SecretAADVersion2, WriterProfile: "prof-1", AADHash: []byte("h")}
	pend = sealV2(secA, pend, "pending-agent-value")
	if err := v.st.AddPendingSecretVersion(ctx, pend); err != nil {
		t.Fatal(err)
	}
	apr := contract.Approval{ID: "apr_1", AgentID: "agt_1", Kind: contract.ApprovalSecret, Status: contract.ApprovalPending,
		Action: contract.Action{Kind: contract.ActionSecret, SecretOp: string(contract.SecretOpRotate), SecretPath: "apps/a", SecretVersion: 2,
			Fingerprint: pend.Fingerprint, BodyPreview: "value masked · fingerprint " + pend.Fingerprint},
		CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}
	if err := v.st.CreateApproval(ctx, apr); err != nil {
		t.Fatal(err)
	}

	before := map[string]contract.SecretVersion{}
	for _, id := range []string{"sec_a", "sec_b", "sec_ag"} {
		vs, err := v.st.ListSecretVersions(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		for _, sv := range vs {
			before[id+"/"+itoa(sv.Version)] = sv
		}
	}

	if _, err := rotate.RotateMK(ctx, rotate.Options{Store: v.st, Keyd: v.keyd, Clock: v.clk}); err != nil {
		t.Fatalf("rotate mk on a mixed v1/v2 vault: %v", err)
	}

	svc, err := secretwrite.New(secretwrite.Config{Store: v.st, Keyring: v.ring, Deriver: v.ring, Policy: noPolicy{},
		Approvals: &fakes.Approvals{}, Audit: &fakes.AuditLog{}, Clock: v.clk})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, id := range []string{"sec_a", "sec_b", "sec_ag"} {
		sec, err := v.st.GetSecret(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		vs, err := v.st.ListSecretVersions(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		for _, sv := range vs {
			key := id + "/" + itoa(sv.Version)
			old := before[key]
			if sv.AADVersion != old.AADVersion || sv.WriterProfile != old.WriterProfile {
				t.Fatalf("%s: aad_version/writer_profile changed (%d,%q) -> (%d,%q)", key, old.AADVersion, old.WriterProfile, sv.AADVersion, sv.WriterProfile)
			}
			pt, err := v.ring.Open(contract.VersionAAD(sec, sv), sv.Envelope)
			if err != nil {
				t.Fatalf("%s does not open under the new MK with its own AAD: %v", key, err)
			}
			if sv.Fingerprint == old.Fingerprint {
				t.Fatalf("%s: fingerprint not re-keyed", key)
			}
			var want string
			if sv.AADVersion >= contract.SecretAADVersion2 {
				want, err = svc.FingerprintFor(id, sv.Version, pt)
			} else {
				want, err = svc.Fingerprint(id, pt)
			}
			if err != nil {
				t.Fatal(err)
			}
			if sv.Fingerprint != want {
				t.Fatalf("%s: fingerprint %q, want %q (same form as created)", key, sv.Fingerprint, want)
			}
			n++
		}
	}
	if n != 5 {
		t.Fatalf("checked %d versions, want 5", n)
	}

	got, err := v.st.GetApproval(ctx, "apr_1")
	if err != nil {
		t.Fatal(err)
	}
	pv, _ := v.st.GetSecretVersion(ctx, "sec_a", 2)
	if got.Action.Fingerprint != pv.Fingerprint || strings.Contains(got.Action.BodyPreview, pend.Fingerprint) {
		t.Fatalf("approval did not follow the re-keyed fingerprint: %+v", got.Action)
	}
	got.Status = contract.ApprovalApproved
	got.DecidedBy = "op_1"
	changed, err := svc.Finalize(ctx, got)
	if err != nil || !changed {
		t.Fatalf("Finalize after rotation: changed=%v err=%v", changed, err)
	}
	if sec, err := v.st.GetSecret(ctx, "sec_a"); err != nil || sec.CurrentVersion != 2 {
		t.Fatalf("current version = %d (%v), want 2", sec.CurrentVersion, err)
	}
}
