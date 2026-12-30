// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package secretwrite_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// createApprove lets agents create under any path (new versions wait for approval) and use them.
type createApprove struct{}

func (createApprove) DecideSecret(_ contract.Caller, a contract.SecretAction) contract.SecretDecision {
	switch a.Op {
	case contract.SecretOpCreate:
		return contract.SecretDecision{Effect: contract.EffectAllow, RuleID: "p/secrets/create", Activate: contract.ActivateApprove}
	case contract.SecretOpUse:
		return contract.SecretDecision{Effect: contract.EffectAllow, RuleID: "p/secrets/use"}
	}
	return contract.SecretDecision{Effect: contract.EffectDeny, Code: contract.CodeNotGranted}
}

// Using a secret you created that is still pending approval says so; nobody else learns anything.
func TestEnvPendingOwnSecretIsExplainedToItsCreatorOnly(t *testing.T) {
	ctx := context.Background()
	ring := unlockedRing(t)
	svc, err := secretwrite.New(secretwrite.Config{Store: fakes.NewStore(), Keyring: ring, Deriver: ring, Policy: createApprove{},
		Approvals: &fakes.Approvals{}, Audit: &fakes.AuditLog{}, Clock: fakes.NewClock(fakes.FixedEpoch)})
	if err != nil {
		t.Fatal(err)
	}
	owner := contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_1", Profile: "p", NodeID: "n1"}
	other := contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_2", Profile: "p", NodeID: "n2"}
	if _, err := svc.Create(ctx, owner, contract.SecretWriteRequest{Path: "agents/me/example-secret", Kind: contract.SecretGeneric,
		Value: "example-value-not-real", Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	use := func(c contract.Caller, path string) *contract.Problem {
		t.Helper()
		m, err := svc.Env(ctx, c, contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: path, Env: "T"}}})
		if err == nil || m.Env["T"] != "" {
			t.Fatalf("pending secret released or no error: %v", err)
		}
		return contract.AsProblem(err)
	}
	mine := use(owner, "agents/me/example-secret")
	if mine.Code != contract.CodeNotFound || !strings.Contains(mine.Detail, "waiting for operator approval") {
		t.Errorf("owner: %+v", mine)
	}
	// Another agent with the same use rule, and a path that does not exist, get the same generic answer
	// (modulo the path they typed): the pending secret's existence is not revealed.
	theirs := use(other, "agents/me/example-secret")
	missing := use(owner, "agents/me/no-such-secret")
	for name, p := range map[string]*contract.Problem{"other agent": theirs, "missing path": missing} {
		if p.Code != contract.CodeNotFound || strings.Contains(p.Detail, "approval") || !strings.Contains(p.Detail, "no usable secret at") {
			t.Errorf("%s: %+v", name, p)
		}
	}
}
