// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy_test

import (
	"context"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

// INPUT-1: "approve rules win over allow rules ... so a broad allow can never
// silently bypass a narrower approval requirement" (engine.go). Matching is
// byte-exact and case-sensitive, but GitHub (the flagship preset) resolves
// owner/repo case-insensitively, and servlet/Spring upstreams strip ";params"
// from segments. A path the upstream treats as /repos/acme/prod therefore
// misses the approve rule and lands on the broad allow rule.
func TestAuditApproveRuleNotBypassedByPathVariants(t *testing.T) {
	const doc = `
version: 1
profiles:
  ops:
    tailnet: { tags: [tag:agent-ops] }
    services:
      github:
        allow:
          - { methods: [GET, DELETE], paths: ["/repos/**"] }
        approve:
          - { methods: [DELETE], paths: ["/repos/acme/prod", "/repos/acme/prod/**"] }
services:
  github:
    upstream: https://api.github.com
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: github/pat
`
	e := policy.NewEngine()
	if _, err := e.Load(context.Background(), []byte(doc)); err != nil {
		t.Fatal(err)
	}
	c := contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_x", Profile: "ops", Tags: []string{"tag:agent-ops"}}
	decide := func(p string) contract.Effect {
		return e.Decide(context.Background(), c, contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "DELETE", Path: p}).Effect
	}
	if got := decide("/repos/acme/prod"); got != contract.EffectNeedsApproval {
		t.Fatalf("baseline: got %s", got)
	}
	for _, p := range []string{
		"/repos/ACME/prod",     // GitHub: same repository
		"/repos/acme/Prod",     // GitHub: same repository
		"/repos/acme/prod;x=1", // servlet/Spring: same path
		"/repos/acme;/prod",    // servlet/Spring: same path
		"/repos/%41cme/prod",   // %41 = 'A': CanonicalPath decodes it, to upper case
	} {
		if got := decide(p); got == contract.EffectAllow {
			t.Errorf("DELETE %s is allowed without approval; the upstream resolves it to the approval-gated /repos/acme/prod", p)
		}
	}
}

// LoosePath must over-approximate: allow stays strict, approve is loose.
func TestLoosePath(t *testing.T) {
	for in, want := range map[string]string{
		"/repos/ACME/Prod":      "/repos/acme/prod",
		"/repos/acme;/prod;x=1": "/repos/acme/prod",
		"/repos/%41cme/prod":    "/repos/acme/prod",
		"/repos/%2541cme/prod":  "/repos/acme/prod",
		"/repos//acme/prod/":    "/repos//acme/prod/", // ambiguous: stays unmatchable
		`/repos\acme/prod`:      "/repos/acme/prod",
		"/":                     "/",
	} {
		if got := policy.LoosePath(in); got != want {
			t.Errorf("LoosePath(%q) = %q, want %q", in, got, want)
		}
	}
}
