// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy_test

import (
	"context"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// Via must be filled when the caller holds an *Engine (the C2 handlers do).
func TestReachViaOnEngine(t *testing.T) {
	e := policy.NewEngine()
	doc := `version: 1
profiles:
  hermes:
    tailnet:
      tags: ["tag:agent-b"]
    enrollment: approve
    secrets:
      use:
        operator_paths: ["shared/prod/dns/*"]
        approve_operator_paths: ["shared/prod/cf/TOKEN"]
`
	if _, err := e.Load(context.Background(), []byte(doc)); err != nil {
		t.Fatal(err)
	}
	got := policy.Reach(e, hermes, []secretwrite.SecretMeta{opMeta("shared/prod/dns/A"), opMeta("shared/prod/cf/TOKEN")})
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	for _, r := range got {
		want := map[string]string{"shared/prod/dns/A": "shared/prod/dns/*", "shared/prod/cf/TOKEN": "shared/prod/cf/TOKEN"}[r.Path]
		if r.Via != want {
			t.Errorf("Via(%s) = %q, want %q", r.Path, r.Via, want)
		}
	}
}

// ResolveUse refuses callers Env refuses: non-agents and agents without an id.
func TestResolveUseRefusesNonAgentCallers(t *testing.T) {
	comp := compileUse(t, contract.SecretUse{OperatorPaths: []string{"shared/prod/dns/*"}})
	for name, c := range map[string]contract.Caller{
		"operator":      {Kind: contract.CallerOperator, Profile: "hermes", Tags: []string{"tag:agent-b"}},
		"empty agentid": {Kind: contract.CallerAgent, Profile: "hermes", Tags: []string{"tag:agent-b"}},
	} {
		if rel := secretwrite.ResolveUse(comp, c, opMeta("shared/prod/dns/A")); rel.Usable() {
			t.Errorf("%s: released %+v", name, rel)
		}
		if got := policy.Reach(comp, c, metasOf("shared/prod/dns/A")); len(got) != 0 {
			t.Errorf("%s: Reach %+v", name, got)
		}
	}
}

// §7.1: a raw apply that moves a T0 path from approve_operator_paths to
// operator_paths must raise protected_immediate, whichever policy is "after".
func TestProtectedImmediateOnApproveToImmediateMove(t *testing.T) {
	const path = "shared/prod/cf/TOKEN"
	before := contract.Policy{Version: 1, Profiles: map[string]contract.ProfileSpec{"hermes": {Name: "hermes",
		Tailnet: contract.TailnetMatch{Tags: []string{"tag:agent-b"}},
		Secrets: contract.SecretRules{Use: contract.SecretUse{ApproveOperatorPaths: []string{path}}}}}}
	after := contract.Policy{Version: 1, Profiles: map[string]contract.ProfileSpec{"hermes": {Name: "hermes",
		Tailnet: contract.TailnetMatch{Tags: []string{"tag:agent-b"}},
		Secrets: contract.SecretRules{Use: contract.SecretUse{OperatorPaths: []string{path}}}}}}
	cb, errs := policy.Compile(before)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	ca, errs := policy.Compile(after)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	d := policy.ReachDiff(cb, ca, hermes, metasOf(path))
	if len(d.TierChanged) != 1 || !d.TierChanged[0].Widened() {
		t.Fatalf("expected ask->immediate, got %+v", d)
	}
	a := policy.Assess(d, policy.NewProtected(before, after, nil))
	if !a.Has(policy.FlagProtectedImmediate) || !a.ConfirmRequired {
		t.Fatalf("protected_immediate lost: %+v", a)
	}
	// Argument order must not matter.
	if a := policy.Assess(d, policy.NewProtected(after, before, nil)); !a.Has(policy.FlagProtectedImmediate) {
		t.Fatalf("order-dependent: %+v", a)
	}
}
