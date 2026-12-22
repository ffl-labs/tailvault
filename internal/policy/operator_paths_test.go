// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

const opDoc = `
version: 1
profiles:
  hermes:
    tailnet: { tags: [tag:agent-b] }
    enrollment: approve
    secrets:
      use:
        operator_paths: [%s]
`

var hermesCaller = contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_1", Profile: "hermes", Tags: []string{"tag:agent-b"}}

func TestOperatorPathsAreExplicit(t *testing.T) {
	for _, bad := range []string{`"shared/**"`, `"**"`, `"shared/prod/**/x"`, `"/shared/prod/x/*"`, `"shared/prod/x y/*"`,
		`"*/*/*"`, `"*/*/*/*"`, `"*/*/*/*/*"`, `"*"`, `"shared/*"`, `"shared"`, `"*/prod/dns/*"`, `"shared/*/dns/*"`, `"shared/prod/ab*"`,
		`"shared/prod/*/x"`, `"shared/prod/dns/**"`, `"shared//dns/*"`, `"shared/prod/*x"`, `"shared/prod/dns/*/"`} {
		if _, errs := policy.CompileDoc([]byte(strings.Replace(opDoc, "%s", bad, 1))); len(errs) == 0 {
			t.Errorf("operator_paths %s accepted", bad)
		}
	}
	c, errs := policy.CompileDoc([]byte(strings.Replace(opDoc, "%s", `"shared/prod/dns/*", "hermes/prod/*"`, 1)))
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	decide := func(op contract.SecretOp, p string) contract.Effect {
		return c.DecideSecret(hermesCaller, contract.SecretAction{Op: op, Path: p}).Effect
	}
	for p, want := range map[string]contract.Effect{
		"shared/prod/dns/A": contract.EffectAllow, "hermes/prod/B": contract.EffectAllow,
		"shared/prod/dns/sub/A": contract.EffectDeny, "shared/prod/nas/A": contract.EffectDeny, "restricted/prod/x": contract.EffectDeny,
	} {
		if got := decide(contract.SecretOpUseOperator, p); got != want {
			t.Errorf("use_operator %s = %v, want %v", p, got, want)
		}
		// operator_paths grants nothing for agent-written use, create or rotate.
		for _, op := range []contract.SecretOp{contract.SecretOpUse, contract.SecretOpCreate, contract.SecretOpRotate} {
			if decide(op, p) == contract.EffectAllow {
				t.Errorf("operator_paths leaked into %s for %s", op, p)
			}
		}
	}
	other := hermesCaller
	other.Tags = []string{"tag:agent-other"}
	if c.DecideSecret(other, contract.SecretAction{Op: contract.SecretOpUseOperator, Path: "hermes/prod/B"}).Effect == contract.EffectAllow {
		t.Error("a node without the profile's tag may use operator_paths")
	}
}

func TestOperatorPathsDiffIsWidening(t *testing.T) {
	a := []byte(strings.Replace(opDoc, "%s", `"hermes/prod/*"`, 1))
	b := []byte(strings.Replace(opDoc, "%s", `"hermes/prod/*", "shared/prod/dns/*"`, 1))
	ch, errs := policy.DiffDocs(a, b)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	found := false
	for _, c := range ch {
		if c.Kind == "secret_use_operator_added" && c.Direction == policy.Widened {
			found = true
		}
	}
	if !found {
		t.Fatalf("adding an operator path is not reported as widening: %+v", ch)
	}
}

// MIG-4: approve_operator_paths has the same explicit-folder rules and turns a
// match into needs_approval; it wins over operator_paths for the same path.
func TestApproveOperatorPaths(t *testing.T) {
	const doc = `
version: 1
profiles:
  hermes:
    tailnet: { tags: [tag:agent-b] }
    enrollment: approve
    secrets:
      use:
        operator_paths: [%s]
        approve_operator_paths: [%s]
`
	mk := func(op, ap string) (*policy.Compiled, []contract.ValidationError) {
		return policy.CompileDoc([]byte(fmtDoc(doc, op, ap)))
	}
	for _, bad := range []string{`"shared/**"`, `"**"`, `"shared/*"`, `"shared"`, `"shared/prod/ab*"`, `"/shared/prod/x/*"`} {
		if _, errs := mk(`"shared/prod/dns/*"`, bad); len(errs) == 0 {
			t.Errorf("approve_operator_paths %s accepted", bad)
		}
	}
	c, errs := mk(`"shared/prod/dns/*", "shared/prod/both/*"`, `"shared/prod/proxmox/*", "shared/prod/both/*"`)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	for p, want := range map[string]contract.Effect{
		"shared/prod/dns/A": contract.EffectAllow, "shared/prod/proxmox/ROOT": contract.EffectNeedsApproval,
		"shared/prod/both/X": contract.EffectNeedsApproval, "shared/prod/nas/A": contract.EffectDeny, "shared/prod/proxmox/a/b": contract.EffectDeny,
	} {
		if got := c.DecideSecret(hermesCaller, contract.SecretAction{Op: contract.SecretOpUseOperator, Path: p}).Effect; got != want {
			t.Errorf("use_operator %s = %v, want %v", p, got, want)
		}
		// approve_operator_paths grants nothing for create, rotate or agent-written use.
		for _, op := range []contract.SecretOp{contract.SecretOpUse, contract.SecretOpCreate, contract.SecretOpRotate} {
			if e := c.DecideSecret(hermesCaller, contract.SecretAction{Op: op, Path: p}).Effect; e != contract.EffectDeny {
				t.Errorf("approve_operator_paths leaked into %s for %s", op, p)
			}
		}
	}
	// Approve-only profile (no operator_paths): the unlisted path is denied, the listed one needs approval.
	c2, errs := mk(``, `"shared/prod/proxmox/*"`)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	if d := c2.DecideSecret(hermesCaller, contract.SecretAction{Op: contract.SecretOpUseOperator, Path: "shared/prod/dns/A"}); d.Effect != contract.EffectDeny {
		t.Errorf("unlisted path: %v", d.Effect)
	}
	if d := c2.DecideSecret(hermesCaller, contract.SecretAction{Op: contract.SecretOpUseOperator, Path: "shared/prod/proxmox/A"}); d.Effect != contract.EffectNeedsApproval || d.RuleID != "hermes/secrets/use_operator_approve" {
		t.Errorf("listed path: %v %q", d.Effect, d.RuleID)
	}
}

func fmtDoc(doc, a, b string) string {
	return strings.Replace(strings.Replace(doc, "%s", a, 1), "%s", b, 1)
}

// Removing an approve_operator_paths entry that operator_paths still covers
// releases the secret with no approval: that is a widening, and the diff (CLI
// policy diff, the console's save summary, the audit "widened" count) must say
// so. Adding approval to an already-released path is a narrowing.
func TestApproveOperatorPathsDiffDirection(t *testing.T) {
	const doc = `
version: 1
profiles:
  hermes:
    tailnet: { tags: [tag:agent-b] }
    enrollment: approve
    secrets:
      use:
        operator_paths: ["shared/prod/cf/*"]
        approve_operator_paths: [%s]
`
	diff := func(a, b string) map[string]policy.Direction {
		ch, errs := policy.DiffDocs([]byte(strings.Replace(doc, "%s", a, 1)), []byte(strings.Replace(doc, "%s", b, 1)))
		if len(errs) != 0 {
			t.Fatal(errs)
		}
		out := map[string]policy.Direction{}
		for _, c := range ch {
			out[c.Kind] = c.Direction
		}
		return out
	}
	both := `"shared/prod/cf/global-key", "shared/t0/root/*"`
	// lift approval from a covered path (widened) and from an uncovered one (narrowed: no access at all now)
	got := diff(both, ``)
	if got["secret_use_approve_lifted"] != policy.Widened || got["secret_use_approve_removed"] != policy.Narrowed {
		t.Fatalf("removing approval: %v", got)
	}
	// the reverse: gating a covered path is narrowed, a new uncovered approve path is widened
	got = diff(``, both)
	if got["secret_use_approve_required"] != policy.Narrowed || got["secret_use_approve_added"] != policy.Widened {
		t.Fatalf("adding approval: %v", got)
	}
	// a glob entry covered by the same operator glob counts as covered
	if got = diff(`"shared/prod/cf/*"`, ``); got["secret_use_approve_lifted"] != policy.Widened {
		t.Fatalf("glob entry: %v", got)
	}
}

// Nothing under restricted/ may be named by operator_paths or
// approve_operator_paths (SPEC-addendum-on-demand-use, operator guide).
func TestOperatorPathsRejectRestricted(t *testing.T) {
	approveDoc := strings.Replace(opDoc, "operator_paths: [%s]", "approve_operator_paths: [%s]", 1)
	const base = "/profiles/hermes/secrets/use/"
	for _, tc := range []struct{ doc, entry, ptr string }{
		{opDoc, `"restricted/prod/*"`, base + "operator_paths/0"},
		{opDoc, `"restricted/x"`, base + "operator_paths/0"},
		{opDoc, `"shared/prod/a", "restricted/prod/dns/*"`, base + "operator_paths/1"},
		{approveDoc, `"restricted/prod/K"`, base + "approve_operator_paths/0"},
		{approveDoc, `"restricted/prod/*"`, base + "approve_operator_paths/0"},
	} {
		_, errs := policy.CompileDoc([]byte(strings.Replace(tc.doc, "%s", tc.entry, 1)))
		found := false
		for _, e := range errs {
			if e.Path == tc.ptr && strings.Contains(e.Message, "restricted/") {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: want a restricted/ error at %s, got %v", tc.entry, tc.ptr, errs)
		}
	}
	// Look-alike names are fine.
	for _, ok := range []string{`"restrictedx/prod/a"`, `"shared/restricted/a"`} {
		if _, errs := policy.CompileDoc([]byte(strings.Replace(opDoc, "%s", ok, 1))); len(errs) != 0 {
			t.Errorf("%s rejected: %v", ok, errs)
		}
	}
}

// A stored policy that names restricted/ no longer compiles, so boot runs
// deny-all (docs/upgrading.md 2.1 tells operators to check before upgrading).
func TestStoredPolicyWithRestrictedOperatorPathFailsToLoad(t *testing.T) {
	doc := strings.Replace(opDoc, "%s", `"restricted/prod/*"`, 1)
	if _, _, err := policy.NewEngine().LoadStored(context.Background(), []byte(doc)); err == nil {
		t.Fatal("LoadStored accepted a restricted/ operator path")
	}
}
