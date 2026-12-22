// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package enrollment_test

import (
	"context"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/enrollment"
)

// ClaimJoin mints a tagged node, so it must refuse unless the request's agent can still bind:
// active, unbound and inside bind_until (ADR §3.6). Each refusal mints nothing.
func TestClaimJoinRefusesAgentThatCannotBind(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		mutate func(f *fixture, ag contract.Agent)
		want   contract.ErrorCode
	}{
		{"revoked agent", func(f *fixture, ag contract.Agent) {
			if err := f.store.UpdateAgentStatus(ctx, ag.ID, contract.AgentRevoked, "op_1"); err != nil {
				t.Fatal(err)
			}
		}, contract.CodeNotEnrolled},
		{"pending agent", func(f *fixture, ag contract.Agent) {
			if err := f.store.UpdateAgentStatus(ctx, ag.ID, contract.AgentPending, "op_1"); err != nil {
				t.Fatal(err)
			}
		}, contract.CodeNotEnrolled},
		{"agent already bound", func(f *fixture, ag contract.Agent) {
			if err := f.store.BindAgentNode(ctx, ag.ID, "nBound", "bound-node"); err != nil {
				t.Fatal(err)
			}
		}, contract.CodeConflict},
		{"after bind_until", func(f *fixture, ag contract.Agent) {
			f.clock.Advance(contract.EnrollBindWindow + time.Second)
		}, contract.CodeNotEnrolled},
		{"exactly at bind_until", func(f *fixture, ag contract.Agent) {
			f.clock.Advance(contract.EnrollBindWindow)
		}, contract.CodeNotEnrolled},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			j := &fakeJoin{avail: true}
			f := newFixture(t, func(c *enrollment.Config) { c.Join = j })
			k := newKey()
			dev := f.operatorDevice("nL")
			e, _, err := f.svc.Create(ctx, dev, authority, f.request(k, "claude-devbox", tmpl("builder-namespace-only", nil)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(f.plan(e.ID))); err != nil {
				t.Fatal(err)
			}
			ags := f.agents()
			if len(ags) != 1 || ags[0].NodeID != "" || ags[0].BindUntil == nil {
				t.Fatalf("path B approval should leave one unbound agent with a window: %+v", ags)
			}
			tc.mutate(f, ags[0])
			path := "/v1/enrollments/" + e.ID + "/join"
			_, err = f.svc.ClaimJoin(ctx, dev, authority, e.ID, "POST", path, proof(k, e.ID, "POST", path, f.clock.Now().Unix()))
			wantCode(t, err, tc.want)
			if j.calls != 0 {
				t.Fatalf("a join key was minted for an agent that cannot bind (%d calls)", j.calls)
			}
		})
	}
}
