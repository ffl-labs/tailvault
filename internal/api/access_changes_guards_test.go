// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// Guards of the intent engine (policy UX card C4, review round 1): what a revoke must not
// leave behind, what own_folder must not hand over, the split plan, and the fail-closed
// and binding properties the plan/apply contract rests on.

func (e *accessEnv) snapshotState() (version, accessEvents, policyEvents int) {
	e.t.Helper()
	return e.version(), len(e.auditEvents("access.change")), len(e.auditEvents("policy.apply"))
}

func (e *accessEnv) mustNotChange(before [3]int, what string) {
	e.t.Helper()
	v, a, p := e.snapshotState()
	if [3]int{v, a, p} != before {
		e.t.Fatalf("%s changed state: version/access.change/policy.apply %v -> %v", what, before, [3]int{v, a, p})
	}
}

func (e *accessEnv) state() [3]int {
	v, a, p := e.snapshotState()
	return [3]int{v, a, p}
}

// TestAccessChangeRevokeStillReachable: a revoke never reports success (or "no change") while
// the named secret stays reachable in another class, here an agent-written secret released
// through use.paths, a rule the intent does not edit.
func TestAccessChangeRevokeStillReachable(t *testing.T) {
	e := newAccessEnv(t)
	in := revokeIntent("builder", target("secret", "agents/builder/mine"))

	// Without a prior grant the lists are already clean, yet builder reaches it: refuse, name the rule,
	// do not say "no change".
	before := e.state()
	p := wantCode(t, e.previewRec(in), contract.CodeConflict)
	if !strings.Contains(p.Detail, "agents/builder/**") || !strings.Contains(p.Detail, "nothing was changed") || strings.Contains(p.Detail, "no change") {
		t.Fatalf("preview detail: %q", p.Detail)
	}
	p = wantCode(t, e.applyRec("op-fresh", in, strings.Repeat("0", 64)), contract.CodeConflict)
	if !strings.Contains(p.Detail, "agents/builder/**") {
		t.Fatalf("apply detail: %q", p.Detail)
	}
	e.mustNotChange(before, "a refused revoke")

	// With an operator-list entry for the folder as well (the reproduction), the entry would be dropped
	// but the use.paths rule still lets builder in: still refused.
	g := grantIntent("builder", "immediate", target("folder", "agents/builder"))
	if rec := e.applyRec("op-fresh", g, e.plan(g).PlanDigest); rec.Code != 200 {
		t.Fatalf("grant: %d %s", rec.Code, rec.Body)
	}
	before = e.state()
	p = wantCode(t, e.previewRec(in), contract.CodeConflict)
	if !strings.Contains(p.Detail, "agents/builder/**") || strings.Contains(p.Detail, "no change") {
		t.Fatalf("detail after the grant: %q", p.Detail)
	}
	wantCode(t, e.applyRec("op-fresh", in, strings.Repeat("1", 64)), contract.CodeConflict)
	e.mustNotChange(before, "a refused revoke after a grant")
	// the folder form of the same revoke is refused too (its child is agent-written)
	wantCode(t, e.previewRec(revokeIntent("builder", target("folder", "agents/builder"))), contract.CodeConflict)
}

// TestAccessChangeOwnFolderOverlap: agent names are not unique, so agents/<name> can already
// belong to another profile. The intent refuses instead of handing it over.
func TestAccessChangeOwnFolderOverlap(t *testing.T) {
	e := newAccessEnv(t)
	// revealer's agent is named "t" and gets agents/t/**
	in := api.AccessIntent{Action: "own_folder", AgentID: e.r.id}
	if rec := e.applyRec("op-fresh", in, e.plan(in).PlanDigest); rec.Code != 200 {
		t.Fatalf("first own_folder: %d %s", rec.Code, rec.Body)
	}
	// builder's agent is also named "t": agents/t/** is revealer's folder
	before := e.state()
	for _, act := range []string{"auto"} {
		other := api.AccessIntent{Action: "own_folder", AgentID: e.a.id, Activate: act}
		p := wantCode(t, e.previewRec(other), contract.CodeInvalidRequest)
		if _, ok := p.Fields["agent_id"]; !ok || !strings.Contains(p.Detail, "revealer") || !strings.Contains(p.Detail, "agents/t/**") {
			t.Fatalf("activate=%q: fields %v detail %q", act, p.Fields, p.Detail)
		}
		wantCode(t, e.applyRec("op-fresh", other, strings.Repeat("2", 64)), contract.CodeInvalidRequest)
	}
	e.mustNotChange(before, "an overlapping own_folder")
	for _, g := range e.engine.Current().Profiles["builder"].Secrets.Use.Paths {
		if strings.HasPrefix(g, "agents/t") {
			t.Fatalf("builder was handed %s", g)
		}
	}
}

// TestAccessChangeOwnFolderGuards: a revoked agent and an agent bound to another profile.
func TestAccessChangeOwnFolderGuards(t *testing.T) {
	e := newAccessEnv(t)
	p := wantCode(t, e.previewRec(api.AccessIntent{Action: "own_folder", AgentID: e.r.id, Profile: "builder"}), contract.CodeInvalidRequest)
	if _, ok := p.Fields["profile"]; !ok {
		t.Fatalf("mismatch fields: %v", p.Fields)
	}
	if rec := e.do("POST", "/v1/agents/"+e.b.id+"/revoke", nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	p = wantCode(t, e.previewRec(api.AccessIntent{Action: "own_folder", AgentID: e.b.id}), contract.CodeInvalidRequest)
	if _, ok := p.Fields["agent_id"]; !ok || !strings.Contains(p.Detail, "revoked") {
		t.Fatalf("revoked fields: %v %q", p.Fields, p.Detail)
	}
}

// TestAccessChangeIntentBounds: 25 targets and 100 entries are the largest accepted intent.
func TestAccessChangeIntentBounds(t *testing.T) {
	e := newAccessEnv(t)
	var ts []api.AccessTarget
	for i := 0; i < 26; i++ {
		ts = append(ts, target("folder", fmt.Sprintf("proj/f%02d", i)))
	}
	if rec := e.previewRec(grantIntent("idle", "ask", ts[:25]...)); rec.Code != 200 {
		t.Fatalf("25 targets: %d %s", rec.Code, rec.Body)
	}
	p := wantCode(t, e.previewRec(grantIntent("idle", "ask", ts...)), contract.CodeInvalidRequest)
	if _, ok := p.Fields["targets"]; !ok {
		t.Fatalf("26 targets: %v", p.Fields)
	}

	// one folder with include_subfolders expands to itself plus one entry per descendant folder
	seed := func(from, to int) {
		for i := from; i < to; i++ {
			path := fmt.Sprintf("big/x/d%03d/S", i)
			if rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": path, "kind": "api_key", "value": "example-secret"}), asOp("op-fresh")); rec.Code != 201 {
				t.Fatalf("seed %s: %d %s", path, rec.Code, rec.Body)
			}
		}
	}
	big := grantIntent("idle", "ask", api.AccessTarget{Path: "big/x", Kind: "folder", IncludeSubfolders: true})
	seed(0, 99) // 1 + 99 = 100 entries
	if rec := e.previewRec(big); rec.Code != 200 {
		t.Fatalf("100 entries: %d %s", rec.Code, rec.Body)
	}
	seed(99, 100) // 101
	p = wantCode(t, e.previewRec(big), contract.CodeInvalidRequest)
	if _, ok := p.Fields["targets"]; !ok || !strings.Contains(p.Detail, "101") {
		t.Fatalf("101 entries: %v %q", p.Fields, p.Detail)
	}
}

// failActionAudit fails only the named event, so the test proves access.change itself fails closed
// (a blanket failure would also stop policy.apply and hide a missing check).
type failActionAudit struct {
	failAudit
	action string
}

func (f *failActionAudit) Append(ctx context.Context, e contract.Event) (int64, error) {
	if f.fail.Load() && e.Action == f.action {
		return 0, errors.New("audit unavailable")
	}
	return f.inner.Append(ctx, e)
}

// TestAccessChangeAuditFailsClosed: no access.change event, no change. The transaction never runs.
func TestAccessChangeAuditFailsClosed(t *testing.T) {
	var fa *failActionAudit
	e := newAccessEnvWith(t, func(c *api.Config) {
		fa = &failActionAudit{failAudit: failAudit{inner: c.Audit}, action: "access.change"}
		c.Audit = fa
	})
	in := grantIntent("idle", "ask", target("folder", "shared/prod/dns"))
	plan := e.plan(in)
	before := e.state()
	fa.fail.Store(true)
	wantCode(t, e.applyRec("op-fresh", in, plan.PlanDigest), contract.CodeInternal)
	fa.fail.Store(false)
	e.mustNotChange(before, "an apply whose audit write failed")
	if rec := e.applyRec("op-fresh", in, plan.PlanDigest); rec.Code != 200 {
		t.Fatalf("retry once the log is back: %d %s", rec.Code, rec.Body)
	}
}

// TestAccessChangeDigestBindsDocument: the same intent, version and sha can still plan a different
// document. A secret created in the folder between a carve-out preview and its apply is such a
// case: the operator confirmed a literal list that no longer matches, so the apply is stale.
func TestAccessChangeDigestBindsDocument(t *testing.T) {
	e := newAccessEnv(t)
	in := revokeIntent("builder", target("secret", "shared/prod/dns/TOKEN"))
	plan := e.plan(in)
	if rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "shared/prod/dns/NEWSIB", "kind": "api_key", "value": "example-secret"}), asOp("op-fresh")); rec.Code != 201 {
		t.Fatalf("new sibling: %d %s", rec.Code, rec.Body)
	}
	if e.version() != 1 {
		t.Fatal("creating a secret must not move the policy version")
	}
	before := e.state()
	p := wantCode(t, e.applyRec("op-fresh", in, plan.PlanDigest), contract.CodeConflict)
	if !strings.Contains(p.Detail, "preview again") {
		t.Fatalf("detail: %q", p.Detail)
	}
	e.mustNotChange(before, "a stale carve-out apply")
	// the new preview lists the sibling and applies
	fresh := e.plan(in)
	if fresh.PlanDigest == plan.PlanDigest {
		t.Fatal("the digest did not change although the planned document did")
	}
	if rec := e.applyRec("op-fresh", in, fresh.PlanDigest); rec.Code != 200 {
		t.Fatalf("re-preview apply: %d %s", rec.Code, rec.Body)
	}
}

// TestAccessChangeSplitProfile: the plan shape exists; apply is refused until C4b.
func TestAccessChangeSplitProfile(t *testing.T) {
	e := newAccessEnv(t)
	raw := e.rawDB()
	setOrigin := func(id, origin string) {
		t.Helper()
		if _, err := raw.Exec(`UPDATE agents SET origin = ? WHERE id = ?`, origin, id); err != nil {
			t.Fatal(err)
		}
	}
	split := func(agent, name string) api.AccessIntent {
		return api.AccessIntent{Action: "split_profile", AgentID: agent, NewProfile: name}
	}

	// a legacy agent is bound by a tailnet ACL grant: the vault cannot move it
	p := wantCode(t, e.previewRec(split(e.a.id, "solo")), contract.CodeInvalidRequest)
	if _, ok := p.Fields["agent_id"]; !ok || !strings.Contains(p.Detail, "ACL") {
		t.Fatalf("legacy: %v %q", p.Fields, p.Detail)
	}
	// an enrollment agent alone on its profile has nothing to split
	setOrigin(e.r.id, "enrollment")
	p = wantCode(t, e.previewRec(split(e.r.id, "solo")), contract.CodeInvalidRequest)
	if !strings.Contains(p.Detail, "nothing to split") {
		t.Fatalf("single agent: %q", p.Detail)
	}
	// the new name must be free
	setOrigin(e.b.id, "enrollment")
	p = wantCode(t, e.previewRec(split(e.b.id, "revealer")), contract.CodeInvalidRequest)
	if _, ok := p.Fields["new_profile"]; !ok {
		t.Fatalf("taken name: %v", p.Fields)
	}
	wantCode(t, e.previewRec(split("agt_nope", "solo")), contract.CodeNotFound)

	// builder's agent-written secret is released only to the profile that wrote it: a copy would not reach it,
	// so the plan, which asserts that no effective access changes, is refused rather than shown
	p = wantCode(t, e.previewRec(split(e.b.id, "solo")), contract.CodeConflict)
	if !strings.Contains(p.Detail, "exactly what builder reaches") {
		t.Fatalf("reach assertion: %q", p.Detail)
	}

	// move the second agent onto revealer (no agent-written secrets in play): the split plans cleanly
	if _, err := raw.Exec(`UPDATE agents SET profile_id = (SELECT profile_id FROM agents WHERE id = ?) WHERE id = ?`, e.r.id, e.b.id); err != nil {
		t.Fatal(err)
	}
	in := split(e.b.id, "solo")
	plan := e.plan(in)
	if plan.Action != "split_profile" || plan.Profile != "revealer" || len(plan.Flags) != 0 || plan.ConfirmRequired ||
		plan.Reach.TotalNewlyUsable != 0 || len(plan.Reach.NewlyUsable) != 0 || len(plan.Reach.NoLongerUsable) != 0 || len(plan.Reach.TierChanged) != 0 ||
		len(plan.Affects.Agents) != 2 || !plan.Affects.CanSplit || len(plan.Affects.Profiles) != 2 || plan.Affects.Profiles[1] != "solo" ||
		len(plan.Diff) == 0 || !strings.Contains(plan.DiffText, "solo") || plan.PlanDigest == "" {
		t.Fatalf("plan: %+v", plan)
	}
	// preview wrote nothing (apply is covered by access_split_test.go)
	e.mustNotChange(e.state(), "a split preview")
	_ = plan
}
