// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Security-audit regression tests (docs/security/findings-crypto-storage.md,
// STORE-1 and STORE-4): they now guard the fix, run by default.
package secretwrite_test

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// rotateOnly lets the agent rotate (auto activation) under ops/*; nothing else.
type rotateOnly struct{}

func (rotateOnly) DecideSecret(_ contract.Caller, a contract.SecretAction) contract.SecretDecision {
	if a.Op == contract.SecretOpRotate {
		return contract.SecretDecision{Effect: contract.EffectAllow, RuleID: "p/secrets/rotate", Activate: contract.ActivateAuto}
	}
	return contract.SecretDecision{Effect: contract.EffectDeny, Code: contract.CodeNotGranted}
}

// useMine lets the agent `use` agents/me/* only.
type useMine struct{}

func (useMine) DecideSecret(_ contract.Caller, a contract.SecretAction) contract.SecretDecision {
	if a.Op == contract.SecretOpUse && len(a.Path) > 10 && a.Path[:10] == "agents/me/" {
		return contract.SecretDecision{Effect: contract.EffectAllow, RuleID: "p/secrets/use"}
	}
	return contract.SecretDecision{Effect: contract.EffectDeny, Code: contract.CodeNotGranted}
}

// STORE-4: the envelope AAD binds secret_id, version, kind and created_at,
// but not path, origin or the version author, which are exactly the columns
// /v1/agent/secret-env uses for its "agent-written only" decision. Anyone who
// can write vault.db (no MK needed) relabels an operator secret as an
// agent-written secret under an agent's `use` path, and the vault itself
// decrypts it for that agent.
func TestSecurityAudit_STORE4_RelabelledOperatorSecretReleasedBySecretEnv(t *testing.T) {
	ctx := context.Background()
	ring := crypto.NewKeyring()
	mk, _ := crypto.GenerateMK()
	_ = ring.Unlock(mk)
	now := fakes.FixedEpoch.Add(-time.Hour)

	// Operator secret as the API writes it.
	aad := contract.SecretAAD("sec_op", 1, contract.SecretAPIKey, now)
	env, _ := ring.Seal(aad, []byte("ghp_operatorOnlyToken"))
	sum := sha256.Sum256(aad)

	// DB tamper: same id/version/kind/created_at/envelope; new path, origin, author.
	st := fakes.NewStore()
	if err := st.CreateSecret(ctx, contract.Secret{ID: "sec_op", Path: "agents/me/stolen", Kind: contract.SecretAPIKey, CurrentVersion: 1,
		CreatedAt: now, Origin: contract.OriginAgent, CreatedBy: "agt_1"},
		contract.SecretVersion{SecretID: "sec_op", Version: 1, Envelope: env, AADHash: sum[:], CreatedBy: "agt_1", CreatedAt: now,
			Status: contract.VersionActive}); err != nil {
		t.Fatal(err)
	}
	svc, err := secretwrite.New(secretwrite.Config{Store: st, Keyring: ring, Deriver: ring, Policy: useMine{},
		Approvals: &fakes.Approvals{}, Audit: &fakes.AuditLog{}, Clock: fakes.NewClock(fakes.FixedEpoch)})
	if err != nil {
		t.Fatal(err)
	}
	agent := contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_1", Profile: "p", NodeID: "n1"}
	m, err := svc.Env(ctx, agent, contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "agents/me/stolen", Env: "TOKEN"}}})
	if err == nil && m.Env["TOKEN"] != "" {
		t.Fatalf("STORE-4: operator secret relabelled in the DB (path/origin/created_by not in AAD) was decrypted for the agent: %q", m.Env["TOKEN"])
	}
}

// STORE-1: GET /v1/agent/secrets shows the keyed fingerprint of the CURRENT
// version even when an operator wrote it, and every agent rotate returns the
// fingerprint of the agent's own value under the same secret id. Comparing
// the two is an online equality oracle for the operator-set value, the same
// oracle POST /v1/imports/check deliberately puts behind operator step-up.
func TestSecurityAudit_STORE1_FingerprintOracleOnOperatorValue(t *testing.T) {
	ctx := context.Background()
	st := fakes.NewStore()
	ring := crypto.NewKeyring()
	mk, _ := crypto.GenerateMK()
	_ = ring.Unlock(mk)
	svc, err := secretwrite.New(secretwrite.Config{Store: st, Keyring: ring, Deriver: ring, Policy: rotateOnly{},
		Approvals: &fakes.Approvals{}, Audit: &fakes.AuditLog{}, Clock: fakes.NewClock(fakes.FixedEpoch)})
	if err != nil {
		t.Fatal(err)
	}

	// Operator stores a low-entropy password (what api.createSecret does).
	const operatorValue = "Summer2026!"
	now := fakes.FixedEpoch.Add(-time.Hour)
	aad := contract.SecretAAD("sec_op", 1, contract.SecretPassword, now)
	env, _ := ring.Seal(aad, []byte(operatorValue))
	fp, _ := svc.Fingerprint("sec_op", []byte(operatorValue))
	sum := sha256.Sum256(aad)
	if err := st.CreateSecret(ctx, contract.Secret{ID: "sec_op", Path: "ops/db-password", Kind: contract.SecretPassword, CurrentVersion: 1,
		CreatedAt: now, Origin: contract.OriginOperator, CreatedBy: "opr_1"},
		contract.SecretVersion{SecretID: "sec_op", Version: 1, Envelope: env, AADHash: sum[:], CreatedBy: "opr_1", CreatedAt: now,
			Status: contract.VersionActive, Fingerprint: fp}); err != nil {
		t.Fatal(err)
	}

	agent := contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_1", Profile: "p", NodeID: "n1"}
	rows, err := svc.List(ctx, agent)
	if err != nil || len(rows) != 1 {
		t.Fatalf("list: %v %v", rows, err)
	}
	target := rows[0].Fingerprint
	if target == "" {
		return // fixed: operator-written fingerprints are not shown to agents
	}
	for _, guess := range []string{"password", "Winter2025!", "Summer2026!"} {
		resp, err := svc.Rotate(ctx, agent, "ops/db-password", contract.SecretWriteRequest{Value: guess, Reason: "rotate"})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Fingerprint == target {
			t.Fatalf("STORE-1: agent with only secrets.rotate confirmed the operator-written value %q via fingerprint equality (%s)", guess, target)
		}
	}
}
