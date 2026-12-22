// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package enrollment_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/enrollment"
)

// B4: every audit record that precedes the write fails closed, for every kind of plan. A template
// plan appends two records (enrollment.approve, then policy.apply); an attach plan only the first,
// so failing each action on its own pins each guard (the template case alone cannot tell them apart).
func TestApprovalAuditFirstPerPlanKindAndRecord(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		acc  contract.EnrollmentAccess
		fail string
	}{
		{"attach profile / enrollment.approve", profileAcc("hermes"), "enrollment.approve"},
		{"attach same_as / enrollment.approve", sameAs("hermes"), "enrollment.approve"},
		{"template / enrollment.approve", tmpl("builder-namespace-only", nil), "enrollment.approve"},
		{"template / policy.apply", tmpl("builder-namespace-only", nil), "policy.apply"},
		{"copy / policy.apply", sameAs("hermes"), "policy.apply"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			_, e := f.file("nA", "claude-devbox", tc.acc)
			var p contract.EnrollmentPlan
			if strings.HasPrefix(tc.name, "copy") {
				pl, err := f.svc.Preview(ctx, f.op(), e.ID, contract.EnrollmentPreviewOptions{Mode: contract.ModeCopy})
				if err != nil {
					t.Fatal(err)
				}
				p = pl
			} else {
				p = f.plan(e.ID)
			}
			f.audit.failAction = tc.fail
			_, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p))
			wantCode(t, err, contract.CodeInternal)
			f.audit.failAction = ""
			rec, _ := f.store.GetEnrollment(ctx, e.ID)
			if rec.Status != contract.EnrollPending || len(f.agents()) != 0 || f.policyVersion() != 1 || f.host.loads != 0 {
				t.Fatalf("no log, no change: %s agents=%d policy v%d loads=%d", rec.Status, len(f.agents()), f.policyVersion(), f.host.loads)
			}
		})
	}
}

// ADR §3.1: a path-B request without a join.recipient cannot be completed (the key is returned
// sealed to it), so it is refused at create instead of failing at claim, after approval.
func TestPathBRequiresJoinRecipientAtCreate(t *testing.T) {
	ctx := context.Background()
	j := &fakeJoin{avail: true}
	f := newFixture(t, func(c *enrollment.Config) { c.Join = j })
	for name, join := range map[string]*contract.EnrollJoin{"no join block": nil, "empty recipient": {Recipient: ""}} {
		t.Run(name, func(t *testing.T) {
			k := newKey()
			r := f.request(k, "claude-owner-host", sameAs("hermes"))
			r.Join = join
			r.Signature = signRequest(k, r)
			_, _, err := f.svc.Create(ctx, f.operatorDevice("nL"), authority, r)
			p := wantCode(t, err, contract.CodeInvalidRequest)
			if !strings.Contains(p.Detail, "join.recipient") {
				t.Fatalf("detail: %q", p.Detail)
			}
		})
	}
	// A tagged node (path A) needs no recipient.
	k := newKey()
	r := f.request(k, "claude-devbox", sameAs("hermes"))
	r.Join = nil
	r.Signature = signRequest(k, r)
	if _, created, err := f.svc.Create(ctx, taggedNode("nA"), authority, r); err != nil || !created {
		t.Fatalf("path A without a recipient: created=%v err=%v", created, err)
	}
}

// ADR §4.2: the ci template's 24 h bound lands on agents.expires_at (approval + 24 h), is shown in
// the plan summary and is part of the digest; templates without a bound leave expires_at unset.
func TestCITemplateBoundsTheAgentLifetime(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	_, e := f.file("nA", "ci-bot", tmpl("ci", &contract.EnrollmentParams{Services: []string{"github"}}))
	p := f.plan(e.ID)
	if !strings.Contains(strings.Join(p.Summary, "\n"), "Agent access expires 24h after approval") {
		t.Fatalf("summary does not show the bound: %v", p.Summary)
	}
	f.clock.Advance(7 * time.Minute)
	approvedAt := f.clock.Now()
	if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(f.plan(e.ID))); err != nil {
		t.Fatal(err)
	}
	ags := f.agents()
	if len(ags) != 1 || ags[0].ExpiresAt == nil || !ags[0].ExpiresAt.Equal(approvedAt.Add(24*time.Hour)) {
		t.Fatalf("agent expiry: %+v", ags)
	}

	// A template with no bound: nothing on the row, nothing in the summary.
	_, e2 := f.file("nB", "plain", tmpl("builder-namespace-only", nil))
	p2 := f.plan(e2.ID)
	if strings.Contains(strings.Join(p2.Summary, "\n"), "expires") {
		t.Fatalf("unbounded template shows a bound: %v", p2.Summary)
	}
	if _, err := f.svc.Approve(ctx, f.op(), e2.ID, approvalFor(p2)); err != nil {
		t.Fatal(err)
	}
	for _, a := range f.agents() {
		if a.Name == "plain" && a.ExpiresAt != nil {
			t.Fatalf("unbounded template set expires_at: %v", a.ExpiresAt)
		}
	}
}

func TestSummarizeAgentShowsTheBound(t *testing.T) {
	spec := contract.ProfileSpec{}
	if got := enrollment.SummarizeAgent(spec, 0); len(got) != len(enrollment.Summarize(spec)) {
		t.Fatalf("no bound, no line: %v", got)
	}
	if got := enrollment.SummarizeAgent(spec, 24*time.Hour); got[len(got)-1] != "Agent access expires 24h after approval" {
		t.Fatalf("%v", got)
	}
	if got := enrollment.SummarizeAgent(spec, 90*time.Minute); got[len(got)-1] != "Agent access expires 1h30m0s after approval" {
		t.Fatalf("%v", got)
	}
}

// AUTH-6 (from main): use.from_profiles releases other profiles' agent-written secrets, so an
// approval screen must say so and flag it, each on its own.
func TestFromProfilesIsSummarizedAndFlagged(t *testing.T) {
	spec := contract.ProfileSpec{Secrets: contract.SecretRules{Use: contract.SecretUse{FromProfiles: []string{"hermes"}}}}
	if got := strings.Join(enrollment.Summarize(spec), "\n"); !strings.Contains(got, "written by other profiles (hermes)") {
		t.Fatalf("summary: %q", got)
	}
	if got := enrollment.Widens(spec); len(got) != 1 || got[0] != enrollment.FlagSecretWrite {
		t.Fatalf("flags: %v", got)
	}
}
