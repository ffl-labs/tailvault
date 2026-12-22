// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy_test

import (
	"os"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

func rec(profile, service, method, path string, prev *contract.Decision) policy.Recorded {
	return policy.Recorded{
		Caller:   callerFor(profile),
		Action:   contract.Action{Kind: contract.ActionHTTP, Service: service, Method: method, Path: path},
		Previous: prev,
	}
}

func decided(e contract.Effect, code contract.ErrorCode) *contract.Decision {
	return &contract.Decision{Effect: e, Code: code}
}

func TestDryRunAgainstRecordedActions(t *testing.T) {
	base := baseDoc(t)
	// Candidate: DELETE on github becomes forbidden for cb (approve rule removed), reader may now POST.
	cand := edit(t, base,
		"        approve: [{ methods: [DELETE], paths: [\"/**\"] }]\n", "",
		"allow: [{ methods: [GET, HEAD], paths: [\"/**\"] }]", "allow: [{ methods: [GET, HEAD, POST], paths: [\"/**\"] }]",
	)
	recs := []policy.Recorded{
		rec("cb", "github", "GET", "/user", decided(contract.EffectAllow, "")),                               // unchanged
		rec("cb", "github", "DELETE", "/repos/acme/x", decided(contract.EffectNeedsApproval, "")),            // tightened
		rec("rd", "github", "POST", "/x", decided(contract.EffectDeny, contract.CodeMethodNotAllowed)),       // loosened
		rec("rd", "github", "GET", "/x", nil),                                                                // no previous
		rec("ci", "github", "GET", "/repos/acme/x/actions/secrets/A", decided(contract.EffectAllow, "")),     // tightened (approve wins)
		rec("cb", "github", "GET", "/etc/passwd", decided(contract.EffectDeny, contract.CodePathNotAllowed)), // unchanged
		rec("cb", "github", "PUT", "/x", decided(contract.EffectDeny, contract.CodePathNotAllowed)),          // code changed only
	}
	rep, errs := policy.DryRunDoc([]byte(cand), recs)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if len(rep.Results) != 7 || rep.Changed != 4 || rep.Loosened != 1 || rep.Tightened != 2 {
		t.Fatalf("changed=%d loosened=%d tightened=%d\n%s", rep.Changed, rep.Loosened, rep.Tightened, rep.Summary())
	}
	wantTr := []string{"", "needs_approval→deny(method_not_allowed)", "deny(method_not_allowed)→allow", "", "allow→needs_approval", "", "deny(path_not_allowed)→deny(method_not_allowed)"}
	for i, w := range wantTr {
		if rep.Results[i].Transition != w {
			t.Errorf("result %d transition = %q, want %q", i, rep.Results[i].Transition, w)
		}
	}
	if rep.Results[4].Decision.RuleID != "ci-bot/github/approve/1" {
		t.Errorf("rule id %q", rep.Results[4].Decision.RuleID)
	}
	if rep.Counts[contract.EffectAllow] != 3 || rep.Counts[contract.EffectNeedsApproval] != 1 || rep.Counts[contract.EffectDeny] != 3 {
		t.Errorf("counts %v", rep.Counts)
	}
	s := rep.Summary()
	if !strings.Contains(s, "7 replayed") || !strings.Contains(s, "#1 claude-code-builder DELETE /repos/acme/x: needs_approval→deny(method_not_allowed)") {
		t.Errorf("summary:\n%s", s)
	}
}

// Dry-run is pure: it must not consume rate-limit tokens of a live engine.
func TestDryRunHasNoSideEffects(t *testing.T) {
	e := loadEngine(t)
	c := e.Compiled()
	recs := make([]policy.Recorded, 50)
	for i := range recs {
		recs[i] = rec("rd", "github", "GET", "/x", nil) // reader is 2/s
	}
	rep := c.DryRun(recs)
	if rep.Counts[contract.EffectAllow] != 50 {
		t.Fatalf("dry run applied rate limits: %v", rep.Counts)
	}
	for i := range 2 {
		if d := e.Decide(t.Context(), callerFor("rd"), recs[0].Action); !d.IsAllow() {
			t.Fatalf("live decision %d affected by dry run: %+v", i, d)
		}
	}
}

func TestDryRunInvalidDoc(t *testing.T) {
	if _, errs := policy.DryRunDoc([]byte("version: 1\nzzz: 1\n"), nil); len(errs) == 0 {
		t.Fatal("expected errors")
	}
}

func TestDryRunEmptyAndRoundTrip(t *testing.T) {
	doc, _ := os.ReadFile("testdata/policy.yaml")
	rep, errs := policy.DryRunDoc(doc, nil)
	if errs != nil || len(rep.Results) != 0 || rep.Changed != 0 {
		t.Fatalf("%+v %v", rep, errs)
	}
	// Replaying a decision against the same policy never reports a change.
	e := loadEngine(t)
	a := contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "DELETE", Path: "/x"}
	prev := e.Compiled().Decide(callerFor("cb"), a)
	rep = e.Compiled().DryRun([]policy.Recorded{{Caller: callerFor("cb"), Action: a, Previous: &prev}})
	if rep.Changed != 0 {
		t.Fatalf("%+v", rep)
	}
}
