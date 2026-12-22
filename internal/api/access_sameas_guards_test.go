// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// Review round 1 of policy UX card C8: no_access_change must not be claimed on a
// widening plan, and three guards need a test that fails without them.

// sameAsEnvWith applies sameAsPolicy plus extra top-level YAML (more profiles, secret sets).
func sameAsEnvWith(t *testing.T, extra string) *accessEnv {
	t.Helper()
	e := newAccessEnv(t)
	if rec := e.putPolicy(strings.NewReader(sameAsPolicy + extra)); rec.Code != 200 {
		t.Fatalf("apply policy: %d %s", rec.Code, rec.Body)
	}
	return e
}

// TestSameAsNoAccessChangeNeverOnWidening: "No agent's access changes" is only for
// plans whose whole diff is empty. A lease, a write rule or an entry that matches no
// secret yet widens access without making any existing secret newly usable.
func TestSameAsNoAccessChangeNeverOnWidening(t *testing.T) {
	// a lease issues a credential
	e := newSameAsEnv(t)
	applyOK(t, e, copyIntent(e.r.id, "builder"))
	plan := e.plan(copyIntent(e.r.id, "builder", "leases"))
	if plan.NoAccessChange || plan.Reach.TotalNewlyUsable != 0 || !strings.Contains(plan.DiffText, "lease pg") {
		t.Fatalf("lease copy: no_access_change=%v newly=%d diff=%q", plan.NoAccessChange, plan.Reach.TotalNewlyUsable, plan.DiffText)
	}
	// write rules
	e = newSameAsEnv(t)
	applyOK(t, e, copyIntent(e.r.id, "twin"))
	plan = e.plan(copyIntent(e.r.id, "twin", "writes"))
	if plan.NoAccessChange || !strings.Contains(plan.DiffText, "agents/t/**") {
		t.Fatalf("writes copy: no_access_change=%v diff=%q", plan.NoAccessChange, plan.DiffText)
	}
	// an entry that matches no secret yet (copy and share)
	e = sameAsEnvWith(t, `
  ghost:
    tailnet: { tags: [tag:ghost] }
    enrollment: approve
    services: {}
    secrets:
      use: { operator_paths: ["nothing/yet/*"] }
`)
	for _, in := range []api.AccessIntent{copyIntent(e.r.id, "ghost"), shareIntent(e.r.id, "ghost")} {
		plan = e.plan(in)
		if plan.NoAccessChange || !strings.Contains(plan.DiffText, "nothing/yet/*") {
			t.Fatalf("%s ghost: no_access_change=%v diff=%q", in.Mode, plan.NoAccessChange, plan.DiffText)
		}
	}
}

// TestDedupeNameTakenWithEntriesInCommon: the set name is taken while the profiles
// still share entries, so only the name guard (not "nothing in common") can refuse.
func TestDedupeNameTakenWithEntriesInCommon(t *testing.T) {
	e := sameAsEnvWith(t, `
secret_sets:
  taken:
    operator_paths: ["unrelated/thing/*"]
`)
	before := e.state()
	p := wantCode(t, e.previewRec(dedupeIntent("taken", "builder", "twin")), contract.CodeInvalidRequest)
	if _, ok := p.Fields["set_name"]; !ok || !strings.Contains(p.Detail, "already exists") {
		t.Fatalf("fields %v detail %q", p.Fields, p.Detail)
	}
	e.mustNotChange(before, "a dedupe into a taken name")
	if rec := e.previewRec(dedupeIntent("fresh", "builder", "twin")); rec.Code != 200 {
		t.Fatalf("the same profiles with a free name must preview: %d %s", rec.Code, rec.Body)
	}
}

// TestSameAsCopyWritesFolderTakenByAnotherProfile: the agent is named t, and another
// profile already holds agents/t/**; a copy with writes must not hand it that folder.
func TestSameAsCopyWritesFolderTakenByAnotherProfile(t *testing.T) {
	e := sameAsEnvWith(t, `
  squat:
    tailnet: { tags: [tag:squat] }
    enrollment: approve
    services: {}
    secrets:
      use: { paths: ["agents/t/**"] }
`)
	before := e.state()
	p := wantCode(t, e.previewRec(copyIntent(e.r.id, "twin", "writes")), contract.CodeInvalidRequest)
	if _, ok := p.Fields["agent_id"]; !ok || !strings.Contains(p.Detail, "squat") || !strings.Contains(p.Detail, "agents/t/") {
		t.Fatalf("fields %v detail %q", p.Fields, p.Detail)
	}
	e.mustNotChange(before, "a refused copy with writes")
	if rec := e.previewRec(copyIntent(e.r.id, "twin")); rec.Code != 200 {
		t.Fatalf("without writes the copy must preview: %d %s", rec.Code, rec.Body)
	}
}

// TestSameAsRevokedAgentRefused: a revoked agent gets no profile change.
func TestSameAsRevokedAgentRefused(t *testing.T) {
	e := newSameAsEnv(t)
	if rec := e.do("POST", "/v1/agents/"+e.r.id+"/revoke", nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	for _, in := range []api.AccessIntent{copyIntent(e.r.id, "twin"), shareIntent(e.r.id, "twin")} {
		p := wantCode(t, e.previewRec(in), contract.CodeInvalidRequest)
		if _, ok := p.Fields["agent_id"]; !ok || !strings.Contains(p.Detail, "revoked") {
			t.Fatalf("%s: fields %v detail %q", in.Mode, p.Fields, p.Detail)
		}
	}
}
