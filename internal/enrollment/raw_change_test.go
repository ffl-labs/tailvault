// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package enrollment_test

import (
	"context"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// The console's "show raw policy diff" (ADR §4.3) renders plan.ProfileYAML, so it
// must be exactly what approval stores, and absent when approval writes no policy.
func TestPlanRawChange(t *testing.T) {
	ctx := context.Background()
	t.Run("create plan carries the YAML approval stores, byte for byte", func(t *testing.T) {
		f := newFixture(t)
		_, e := f.file("nA", "claude-devbox", tmpl("hermes-like", &contract.EnrollmentParams{Services: []string{"github"}}))
		p := f.plan(e.ID)
		if p.Action != contract.ActionCreateProfile || p.ProfileYAML == "" {
			t.Fatalf("create plan without a raw change: action=%s yaml=%q", p.Action, p.ProfileYAML)
		}
		// The list view's plan is the same plan.
		views, err := f.svc.List(ctx, f.op(), contract.EnrollPending)
		if err != nil || len(views) != 1 || views[0].Plan == nil || views[0].Plan.ProfileYAML != p.ProfileYAML {
			t.Fatalf("list view plan differs: %v %+v", err, views)
		}
		if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p)); err != nil {
			t.Fatal(err)
		}
		spec, ok := f.storedProfile(p.Profile)
		if !ok {
			t.Fatal("profile not stored")
		}
		got, err := f.host.Marshal(contract.Policy{Version: 1, Profiles: map[string]contract.ProfileSpec{p.Profile: spec}, Services: map[string]contract.ServiceSpec{}})
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != p.ProfileYAML {
			t.Fatalf("stored profile differs from the raw change shown:\nstored:\n%s\nshown:\n%s", got, p.ProfileYAML)
		}
	})
	t.Run("attach plan has no raw change", func(t *testing.T) {
		f := newFixture(t)
		_, e := f.file("nA", "claude-devbox", profileAcc("hermes"))
		p := f.plan(e.ID)
		if p.Action != contract.ActionAttachProfile || p.ProfileYAML != "" {
			t.Fatalf("attach plan: action=%s yaml=%q", p.Action, p.ProfileYAML)
		}
	})
}
