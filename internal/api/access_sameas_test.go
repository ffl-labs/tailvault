// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// "Same access as…" and dedupe (policy UX card C8). The fixture is the access
// environment plus: twin (builder's two lists plus cf/KEY and its own folder),
// strict (an ask-first dns/* entry) and wide (a services/leases/writes source).

const sameAsPolicy = `
version: 1
profiles:
  builder:
    tailnet: { tags: [tag:agent-test] }
    enrollment: approve
    services: {}
    leases:
      pg: { mode: dynamic, secret: db/admin, role: readonly, ttl: 10m }
    secrets:
      create: { paths: ["agents/builder/**"], activate: auto }
      use:
        paths: ["agents/builder/**"]
        operator_paths: ["shared/prod/dns/*"]
        approve_operator_paths: ["shared/prod/dns/TOKEN"]
  twin:
    tailnet: { tags: [tag:twin] }
    enrollment: approve
    services: {}
    secrets:
      create: { paths: ["agents/twin/**"], activate: approve }
      use:
        paths: ["agents/twin/**"]
        operator_paths: ["shared/prod/dns/*", "shared/prod/cf/KEY"]
        approve_operator_paths: ["shared/prod/dns/TOKEN"]
  strict:
    tailnet: { tags: [tag:strict] }
    enrollment: approve
    services: {}
    secrets:
      use:
        approve_operator_paths: ["shared/prod/dns/*"]
  revealer:
    tailnet: { tags: [tag:agent-reveal] }
    enrollment: approve
    services: {}
    secrets:
      use: { operator_paths: ["shared/prod/cf/KEY", "db/admin"] }
  idle:
    tailnet: { tags: [tag:idle] }
    enrollment: approve
    services: {}
`

func newSameAsEnv(t *testing.T) *accessEnv {
	t.Helper()
	e := newAccessEnv(t)
	if rec := e.putPolicy(strings.NewReader(sameAsPolicy)); rec.Code != 200 {
		t.Fatalf("apply policy: %d %s", rec.Code, rec.Body)
	}
	return e
}

func (e *accessEnv) src(profile string) contract.ProfileSpec {
	e.t.Helper()
	return e.engine.Source().Profiles[profile]
}

func (e *accessEnv) moveAgent(id, profile string) {
	e.t.Helper()
	if _, err := e.rawDB().Exec(`UPDATE agents SET profile_id = (SELECT id FROM profiles WHERE name = ?) WHERE id = ?`, profile, id); err != nil {
		e.t.Fatal(err)
	}
}

func shareIntent(agent, from string) api.AccessIntent {
	return api.AccessIntent{Action: "same_as", AgentID: agent, SourceProfile: from, Mode: "share"}
}

func copyIntent(agent, from string, include ...string) api.AccessIntent {
	return api.AccessIntent{Action: "same_as", AgentID: agent, SourceProfile: from, Mode: "copy", Include: include}
}

func dedupeIntent(set string, profiles ...string) api.AccessIntent {
	return api.AccessIntent{Action: "dedupe", SetName: set, Profiles: profiles}
}

func applyOK(t *testing.T, e *accessEnv, in api.AccessIntent) api.AccessChangePlan {
	t.Helper()
	plan := e.plan(in)
	// the guardrails of any grant apply: tick what the plan raises, type the count it asks for
	for _, f := range plan.Flags {
		if f == "protected_immediate" || f == "wide_reach" {
			in.Acknowledge = append(in.Acknowledge, f)
		}
	}
	if slices.Contains(plan.Flags, "wide_reach") {
		n := plan.Reach.TotalNewlyUsable
		in.ConfirmCount = &n
	}
	if rec := e.applyRec("op-fresh", in, plan.PlanDigest); rec.Code != 200 {
		t.Fatalf("apply %s: %d %s", in.Action, rec.Code, rec.Body)
	}
	return plan
}

// reachOf answers path -> tier for one profile, from the policy the engine runs.
func (e *accessEnv) reachOf(profile string) map[string]string {
	e.t.Helper()
	snap, err := e.engine.Compiled(), error(nil)
	if err != nil || snap == nil {
		e.t.Fatal("no compiled policy")
	}
	var metas []secretwrite.SecretMeta
	for _, p := range []string{"shared/prod/dns/TOKEN", "shared/prod/dns/OTHER", "shared/prod/cf/KEY"} {
		metas = append(metas, secretwrite.SecretMeta{Path: p, Kind: contract.SecretAPIKey, Origin: contract.OriginOperator, Usable: true})
	}
	out := map[string]string{}
	for _, r := range policy.Reach(snap, contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_view", Profile: profile, EnrollmentOrigin: true}, metas) {
		out[r.Path] = string(r.Tier)
	}
	return out
}

// TestDedupeNoAccessChange: the live-target shape. Two profiles carry near-identical
// lists; the dedupe preview says no agent's access changes, and applying it leaves
// every profile's reach exactly as it was while both now point at one named set.
func TestDedupeNoAccessChange(t *testing.T) {
	e := newSameAsEnv(t)
	beforeB, beforeT := e.reachOf("builder"), e.reachOf("twin")
	if len(beforeB) != 2 || len(beforeT) != 3 {
		t.Fatalf("the reach fixture is empty, so equality proves nothing: %v %v", beforeB, beforeT)
	}
	in := dedupeIntent("dns-common", "builder", "twin")
	plan := e.plan(in)
	if !plan.NoAccessChange || plan.Reach.TotalNewlyUsable != 0 || len(plan.Reach.NewlyUsable) != 0 || len(plan.Reach.NoLongerUsable) != 0 || len(plan.Reach.TierChanged) != 0 {
		t.Fatalf("reach: %+v", plan)
	}
	if len(plan.Flags) != 0 || plan.ConfirmRequired || !slices.Equal(plan.Affects.Profiles, []string{"builder", "twin"}) {
		t.Fatalf("flags/affects: %+v", plan)
	}
	if !strings.Contains(strings.Join(plan.Notes, " "), "dns-common") {
		t.Fatalf("notes should name the set: %v", plan.Notes)
	}
	applyOK(t, e, in)
	set := e.engine.Source().SecretSets["dns-common"]
	if !slices.Equal(set.OperatorPaths, []string{"shared/prod/dns/*"}) || !slices.Equal(set.ApproveOperatorPaths, []string{"shared/prod/dns/TOKEN"}) {
		t.Fatalf("set: %+v", set)
	}
	b, tw := e.src("builder").Secrets.Use, e.src("twin").Secrets.Use
	if len(b.OperatorPaths)+len(b.ApproveOperatorPaths) != 0 || !slices.Equal(b.Sets, []string{"dns-common"}) {
		t.Fatalf("builder use: %+v", b)
	}
	// twin keeps only what builder does not have, and points at the set
	if !slices.Equal(tw.OperatorPaths, []string{"shared/prod/cf/KEY"}) || len(tw.ApproveOperatorPaths) != 0 || !slices.Equal(tw.Sets, []string{"dns-common"}) {
		t.Fatalf("twin use: %+v", tw)
	}
	if got := e.reachOf("builder"); !mapEq(got, beforeB) {
		t.Fatalf("builder reach changed: %v -> %v", beforeB, got)
	}
	if got := e.reachOf("twin"); !mapEq(got, beforeT) {
		t.Fatalf("twin reach changed: %v -> %v", beforeT, got)
	}
	ev := e.auditEvents("access.change")
	if len(ev) != 1 || ev[0].Meta["action"] != "dedupe" || ev[0].Meta["set_name"] != "dns-common" {
		t.Fatalf("audit: %+v", ev)
	}
	// a second dedupe has nothing left in common
	wantCode(t, e.previewRec(dedupeIntent("again", "builder", "twin")), contract.CodeInvalidRequest)
}

func mapEq(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// TestDedupeReachDiffAssertion: the ReachDiff == ∅ assertion refuses a plan whose
// diff is not empty, on preview and on apply, and writes and audits nothing. The
// mutation forces a one-secret difference for a profile the plan touches.
func TestDedupeReachDiffAssertion(t *testing.T) {
	e := newSameAsEnv(t)
	in := dedupeIntent("dns-common", "builder", "twin")
	plan := e.plan(in)
	before := e.state()

	for name, force := range map[string]func() policy.ReachDelta{
		"newly usable":     func() policy.ReachDelta { return policy.ReachDelta{NewlyUsable: []policy.Reachable{{Path: "x/y"}}} },
		"no longer usable": func() policy.ReachDelta { return policy.ReachDelta{NoLongerUsable: []policy.Reachable{{Path: "x/y"}}} },
		"tier changed": func() policy.ReachDelta {
			return policy.ReachDelta{TierChanged: []policy.TierChange{{Path: "x/y", From: secretwrite.TierAsk, To: secretwrite.TierImmediate}}}
		},
	} {
		restore := api.SetReachDiffForTest(func(_, _ contract.SecretPolicy, c contract.Caller, _ []secretwrite.SecretMeta) policy.ReachDelta {
			if c.Profile == "twin" {
				return force()
			}
			return policy.ReachDelta{}
		})
		p := wantCode(t, e.applyRec("op-fresh", in, plan.PlanDigest), contract.CodeConflict)
		if !strings.Contains(p.Detail, "alter what profile twin can obtain") || !strings.Contains(p.Detail, "nothing was changed") {
			t.Fatalf("%s: detail %q", name, p.Detail)
		}
		wantCode(t, e.previewRec(in), contract.CodeConflict)
		restore()
		e.mustNotChange(before, "a dedupe refused by the ReachDiff assertion ("+name+")")
		if _, ok := e.engine.Source().SecretSets["dns-common"]; ok {
			t.Fatalf("%s: the set was written", name)
		}
	}
	// the real ReachDiff is empty, so the same intent applies once the mutation is gone
	if rec := e.applyRec("op-fresh", in, plan.PlanDigest); rec.Code != 200 {
		t.Fatalf("apply without mutation: %d %s", rec.Code, rec.Body)
	}
}

// TestDedupeGuards: shape and policy refusals, none of which write anything.
func TestDedupeGuards(t *testing.T) {
	e := newSameAsEnv(t)
	before := e.state()
	for name, tc := range map[string]struct {
		in   api.AccessIntent
		code contract.ErrorCode
	}{
		"one profile":       {dedupeIntent("s", "builder"), contract.CodeInvalidRequest},
		"duplicate":         {dedupeIntent("s", "builder", "builder"), contract.CodeInvalidRequest},
		"no name":           {dedupeIntent("", "builder", "twin"), contract.CodeInvalidRequest},
		"bad name":          {dedupeIntent("Bad Name", "builder", "twin"), contract.CodeInvalidRequest},
		"unknown profile":   {dedupeIntent("s", "builder", "nope"), contract.CodeInvalidRequest},
		"nothing in common": {dedupeIntent("s", "builder", "revealer"), contract.CodeInvalidRequest},
		"extra fields":      {api.AccessIntent{Action: "dedupe", SetName: "s", Profiles: []string{"builder", "twin"}, Tier: "ask"}, contract.CodeInvalidRequest},
		"grant with set":    {api.AccessIntent{Action: "grant", Profile: "idle", Tier: "ask", SetName: "s", Targets: []api.AccessTarget{target("folder", "shared/prod/dns")}}, contract.CodeInvalidRequest},
	} {
		if rec := e.previewRec(tc.in); rec.Code == 200 {
			t.Fatalf("%s: preview accepted", name)
		} else {
			wantCode(t, rec, tc.code)
		}
	}
	applyOK(t, e, dedupeIntent("dns-common", "builder", "twin"))
	// the name is taken now
	wantCode(t, e.previewRec(dedupeIntent("dns-common", "builder", "twin")), contract.CodeInvalidRequest)
	if before == e.state() {
		t.Fatal("the good dedupe did not apply")
	}
	in := dedupeIntent("other", "builder", "strict")
	wantCode(t, e.previewRec(in), contract.CodeInvalidRequest) // builder no longer lists the dns entries literally
}

// TestSameAsShareExtractsSet: share extracts Z's literal lists into a set Z then
// uses (Z's reach asserted unchanged) and adds the set to X.
func TestSameAsShareExtractsSet(t *testing.T) {
	e := newSameAsEnv(t)
	beforeB := e.reachOf("builder")
	in := shareIntent(e.r.id, "builder") // the revealer's agent follows builder
	plan := e.plan(in)
	if plan.Profile != "revealer" || !slices.Equal(plan.Affects.Profiles, []string{"revealer", "builder"}) || plan.NoAccessChange {
		t.Fatalf("plan: %+v", plan)
	}
	// revealer gains dns/TOKEN (ask) and dns/OTHER (immediately); builder gains and loses nothing
	if plan.Reach.TotalNewlyUsable != 2 {
		t.Fatalf("reach: %+v", plan.Reach)
	}
	if !strings.Contains(strings.Join(plan.Notes, " "), "builder-secrets") {
		t.Fatalf("notes: %v", plan.Notes)
	}
	applyOK(t, e, in)
	set, ok := e.engine.Source().SecretSets["builder-secrets"]
	if !ok || !slices.Equal(set.OperatorPaths, []string{"shared/prod/dns/*"}) || !slices.Equal(set.ApproveOperatorPaths, []string{"shared/prod/dns/TOKEN"}) {
		t.Fatalf("set: %+v %v", set, ok)
	}
	if u := e.src("builder").Secrets.Use; len(u.OperatorPaths)+len(u.ApproveOperatorPaths) != 0 || !slices.Equal(u.Sets, []string{"builder-secrets"}) {
		t.Fatalf("builder: %+v", u)
	}
	if u := e.src("revealer").Secrets.Use; !slices.Equal(u.Sets, []string{"builder-secrets"}) || !slices.Equal(u.OperatorPaths, []string{"shared/prod/cf/KEY", "db/admin"}) {
		t.Fatalf("revealer: %+v", u)
	}
	if got := e.reachOf("builder"); !mapEq(got, beforeB) {
		t.Fatalf("builder reach changed: %v -> %v", beforeB, got)
	}
	if got := e.reachOf("revealer"); got["shared/prod/dns/TOKEN"] != "ask" || got["shared/prod/dns/OTHER"] != "immediate" {
		t.Fatalf("revealer reach: %v", got)
	}
	// following the same list again is a no-op
	wantCode(t, e.previewRec(in), contract.CodeConflict)
}

// TestSameAsShareUsesExistingSet: when Z already follows a set, X just joins it.
func TestSameAsShareUsesExistingSet(t *testing.T) {
	e := newSameAsEnv(t)
	applyOK(t, e, dedupeIntent("dns-common", "builder", "twin"))
	in := shareIntent(e.r.id, "twin")
	plan := e.plan(in)
	// twin still owns cf/KEY literally, so it is extracted too: both of its lists, a set per source
	if !strings.Contains(strings.Join(plan.Notes, " "), "twin-secrets") {
		t.Fatalf("notes: %v", plan.Notes)
	}
	in = shareIntent(e.r.id, "builder") // builder holds only the set
	plan = e.plan(in)
	if slices.Equal(plan.Affects.Profiles, []string{"revealer", "builder"}) || !slices.Equal(plan.Affects.Profiles, []string{"revealer"}) {
		t.Fatalf("builder holds only a set, nothing is extracted: %+v", plan.Affects)
	}
	applyOK(t, e, in)
	if u := e.src("revealer").Secrets.Use; !slices.Equal(u.Sets, []string{"dns-common"}) {
		t.Fatalf("revealer: %+v", u)
	}
	if _, ok := e.engine.Source().SecretSets["builder-secrets"]; ok {
		t.Fatal("a second set was made")
	}
}

// TestSameAsShareSetNameTaken: an extraction never overwrites a set.
func TestSameAsShareSetNameTaken(t *testing.T) {
	e := newSameAsEnv(t)
	applyOK(t, e, dedupeIntent("builder-secrets", "builder", "twin"))
	in := shareIntent(e.r.id, "twin")
	in.SetName = "builder-secrets"
	p := wantCode(t, e.previewRec(in), contract.CodeInvalidRequest)
	if _, ok := p.Fields["set_name"]; !ok {
		t.Fatalf("fields %v", p.Fields)
	}
}

// TestSameAsCopyNarrowing: where both profiles list a path, the narrower tier wins,
// in both directions, and the diff says so.
func TestSameAsCopyNarrowing(t *testing.T) {
	e := newSameAsEnv(t)
	// 1. X lists dns/* immediately, Z asks first for it: X ends up asking
	e.moveAgent(e.b.id, "builder")
	in := copyIntent(e.b.id, "strict")
	plan := e.plan(in)
	if !strings.Contains(strings.Join(plan.Notes, "\n"), "shared/prod/dns/*: both profiles list it; the narrower tier (ask first) wins") {
		t.Fatalf("notes: %v", plan.Notes)
	}
	applyOK(t, e, in)
	u := e.src("builder").Secrets.Use
	if slices.Contains(u.OperatorPaths, "shared/prod/dns/*") || !slices.Contains(u.ApproveOperatorPaths, "shared/prod/dns/*") || !slices.Contains(u.ApproveOperatorPaths, "shared/prod/dns/TOKEN") {
		t.Fatalf("builder after copy: %+v", u)
	}
	if got := e.reachOf("builder"); got["shared/prod/dns/OTHER"] != "ask" || got["shared/prod/dns/TOKEN"] != "ask" {
		t.Fatalf("reach: %v", got)
	}
	if len(u.Sets) != 0 {
		t.Fatalf("a copy never follows: %+v", u)
	}
	if u := e.src("strict").Secrets.Use; !slices.Equal(u.ApproveOperatorPaths, []string{"shared/prod/dns/*"}) {
		t.Fatalf("the source changed: %+v", u)
	}

	// 2. X asks first, Z lists it immediately: X keeps asking, and nothing widens
	e2 := newSameAsEnv(t)
	e2.moveAgent(e2.b.id, "strict")
	in = copyIntent(e2.b.id, "builder")
	plan = e2.plan(in)
	if !strings.Contains(strings.Join(plan.Notes, "\n"), "the narrower tier (ask first) wins") {
		t.Fatalf("notes: %v", plan.Notes)
	}
	applyOK(t, e2, in)
	if got := e2.reachOf("strict"); got["shared/prod/dns/OTHER"] != "ask" || got["shared/prod/dns/TOKEN"] != "ask" {
		t.Fatalf("strict kept asking: %v", got)
	}
	if u := e2.src("strict").Secrets.Use; len(u.OperatorPaths) != 0 {
		t.Fatalf("an immediate entry was added over an ask entry: %+v", u)
	}
}

// TestSameAsCopyWidens: a copy that gives the agent more reach says so and carries the guardrails.
func TestSameAsCopyWidens(t *testing.T) {
	e := newSameAsEnv(t)
	in := copyIntent(e.r.id, "builder") // the revealer's agent copies builder
	plan := e.plan(in)
	if plan.NoAccessChange || plan.Reach.TotalNewlyUsable != 2 || plan.Profile != "revealer" {
		t.Fatalf("plan: %+v", plan)
	}
	applyOK(t, e, in)
	u := e.src("revealer").Secrets.Use
	if !slices.Equal(u.OperatorPaths, []string{"db/admin", "shared/prod/cf/KEY", "shared/prod/dns/*"}) || !slices.Equal(u.ApproveOperatorPaths, []string{"shared/prod/dns/TOKEN"}) {
		t.Fatalf("revealer: %+v", u)
	}
	if e.src("revealer").Secrets.Create.Paths != nil {
		t.Fatal("write rules are not copied unless asked")
	}
	// builder is untouched
	if u := e.src("builder").Secrets.Use; !slices.Equal(u.OperatorPaths, []string{"shared/prod/dns/*"}) {
		t.Fatalf("builder: %+v", u)
	}
	wantCode(t, e.previewRec(in), contract.CodeConflict) // a second copy is "no change"
}

// TestSameAsCopyNamespaceRederived: write rules are re-derived for the agent
// (agents/<agent>/**), never copied from the source's folder.
func TestSameAsCopyNamespaceRederived(t *testing.T) {
	e := newSameAsEnv(t)
	in := copyIntent(e.r.id, "twin", "writes")
	plan := e.plan(in)
	if !strings.Contains(strings.Join(plan.Notes, " "), "agents/t/**") {
		t.Fatalf("notes: %v", plan.Notes)
	}
	applyOK(t, e, in)
	sec := e.src("revealer").Secrets
	want := []string{"agents/t/**"}
	if !slices.Equal(sec.Create.Paths, want) || !slices.Equal(sec.Rotate.Paths, want) || !slices.Contains(sec.Use.Paths, "agents/t/**") {
		t.Fatalf("namespace: %+v", sec)
	}
	for _, p := range slices.Concat(sec.Create.Paths, sec.Rotate.Paths, sec.Use.Paths) {
		if strings.Contains(p, "twin") {
			t.Fatalf("the source's folder leaked into the copy: %q", p)
		}
	}
	if sec.Create.Activate != "approve" {
		t.Fatalf("activate %q", sec.Create.Activate)
	}
	// the source is untouched
	if tw := e.src("twin").Secrets; !slices.Equal(tw.Create.Paths, []string{"agents/twin/**"}) {
		t.Fatalf("twin: %+v", tw)
	}
	// with activate=auto at the source (builder), the copy carries the flag
	e2 := newSameAsEnv(t)
	in = copyIntent(e2.r.id, "builder", "writes")
	if p := e2.plan(in); !slices.Contains(p.Flags, "auto_activate") {
		t.Fatalf("flags: %v", p.Flags)
	}
	// a source with no write rules cannot be asked for them
	wantCode(t, e2.previewRec(copyIntent(e2.r.id, "strict", "writes")), contract.CodeInvalidRequest)
}

// TestSameAsCopyExcludesExtras: services, leases and writes are separate, off by default.
func TestSameAsCopyExcludesExtras(t *testing.T) {
	e := newSameAsEnv(t)
	plan := e.plan(copyIntent(e.r.id, "builder"))
	joined := strings.Join(plan.Notes, " ")
	if !strings.Contains(joined, "1 lease(s)") || !strings.Contains(joined, "write rules") {
		t.Fatalf("the plan must say what it left out: %v", plan.Notes)
	}
	in := copyIntent(e.r.id, "builder", "leases")
	applyOK(t, e, in)
	if _, ok := e.src("revealer").Leases["pg"]; !ok {
		t.Fatal("lease not copied when asked")
	}
}

// TestSameAsGuards: shape, ownership and sharing refusals.
func TestSameAsGuards(t *testing.T) {
	e := newSameAsEnv(t)
	before := e.state()
	for name, tc := range map[string]struct {
		in   api.AccessIntent
		code contract.ErrorCode
	}{
		"no agent":         {api.AccessIntent{Action: "same_as", SourceProfile: "twin", Mode: "copy"}, contract.CodeInvalidRequest},
		"no source":        {api.AccessIntent{Action: "same_as", AgentID: e.r.id, Mode: "copy"}, contract.CodeInvalidRequest},
		"no mode":          {api.AccessIntent{Action: "same_as", AgentID: e.r.id, SourceProfile: "twin"}, contract.CodeInvalidRequest},
		"bad mode":         {api.AccessIntent{Action: "same_as", AgentID: e.r.id, SourceProfile: "twin", Mode: "mirror"}, contract.CodeInvalidRequest},
		"include on share": {api.AccessIntent{Action: "same_as", AgentID: e.r.id, SourceProfile: "twin", Mode: "share", Include: []string{"writes"}}, contract.CodeInvalidRequest},
		"bad include":      {copyIntent(e.r.id, "twin", "everything"), contract.CodeInvalidRequest},
		"set on copy":      {api.AccessIntent{Action: "same_as", AgentID: e.r.id, SourceProfile: "twin", Mode: "copy", SetName: "s"}, contract.CodeInvalidRequest},
		"profile given":    {api.AccessIntent{Action: "same_as", AgentID: e.r.id, SourceProfile: "twin", Mode: "copy", Profile: "revealer"}, contract.CodeInvalidRequest},
		"unknown agent":    {copyIntent("agt_nope", "twin"), contract.CodeNotFound},
		"unknown source":   {copyIntent(e.r.id, "nope"), contract.CodeInvalidRequest},
		"own profile":      {copyIntent(e.a.id, "builder"), contract.CodeInvalidRequest},
		"empty source":     {shareIntent(e.r.id, "idle"), contract.CodeInvalidRequest},
	} {
		rec := e.previewRec(tc.in)
		if rec.Code == 200 {
			t.Fatalf("%s: preview accepted", name)
		}
		wantCode(t, rec, tc.code)
	}
	// every apply needs a fresh passkey assertion
	in := copyIntent(e.r.id, "builder")
	plan := e.plan(in)
	wantCode(t, e.applyRec("op-stale", in, plan.PlanDigest), contract.CodeStepUpRequired)
	e.mustNotChange(before, "refused same_as intents")
	// a stale digest is a 409, never a different apply
	plan.PlanDigest = strings.Repeat("0", 64)
	wantCode(t, e.applyRec("op-fresh", in, plan.PlanDigest), contract.CodeConflict)
	e.mustNotChange(before, "a stale same_as apply")
}

// TestSameAsSharedProfileFlag: the profile has two agents, so the plan says it affects both.
func TestSameAsSharedProfileFlag(t *testing.T) {
	e := newSameAsEnv(t)
	e.moveAgent(e.b.id, "revealer")
	plan := e.plan(copyIntent(e.r.id, "builder"))
	if !slices.Contains(plan.Flags, "shared_profile") || len(plan.Affects.Agents) != 2 {
		t.Fatalf("plan: %+v", plan)
	}
}

// TestSetIntentsCanary: nothing a plan or the audit trail carries holds a secret value.
func TestSetIntentsCanary(t *testing.T) {
	e := newSameAsEnv(t)
	var bodies []string
	for _, in := range []api.AccessIntent{dedupeIntent("dns-common", "builder", "twin"), copyIntent(e.r.id, "twin", "writes")} {
		rec := e.previewRec(in)
		bodies = append(bodies, rec.Body.String())
		applyOK(t, e, in)
	}
	for _, ev := range e.auditEvents("access.change") {
		b, _ := json.Marshal(ev)
		bodies = append(bodies, string(b))
	}
	for _, b := range bodies {
		for _, c := range []string{canaryDNS, canaryCF, canaryDB, canaryDeep, canaryAgent} {
			if strings.Contains(b, c) {
				t.Fatalf("a secret value appears in %q", b)
			}
		}
	}
}

// TestSameAsCopyFromSetsOnlyProfile: a source whose secrets come only from a set is
// copied by its effective entries (the set's), not as an empty profile; and a
// dedupe on top of an existing set moves only the profiles' own literals.
func TestSameAsCopyFromSetsOnlyProfile(t *testing.T) {
	e := newSameAsEnv(t)
	applyOK(t, e, dedupeIntent("dns-common", "builder", "twin"))
	if u := e.src("builder").Secrets.Use; len(u.OperatorPaths) != 0 || len(u.Sets) != 1 {
		t.Fatalf("builder should hold only the set: %+v", u)
	}
	in := copyIntent(e.r.id, "builder")
	plan := e.plan(in)
	if plan.Reach.TotalNewlyUsable != 2 {
		t.Fatalf("reach: %+v", plan.Reach)
	}
	applyOK(t, e, in)
	u := e.src("revealer").Secrets.Use
	if !slices.Contains(u.OperatorPaths, "shared/prod/dns/*") || !slices.Contains(u.ApproveOperatorPaths, "shared/prod/dns/TOKEN") || len(u.Sets) != 0 {
		t.Fatalf("revealer: %+v", u)
	}
	// revealer and twin now both list cf/KEY literally: they dedupe it into a second set
	in2 := dedupeIntent("cf-common", "revealer", "twin")
	plan2 := e.plan(in2)
	if !plan2.NoAccessChange {
		t.Fatalf("plan: %+v", plan2)
	}
	before := e.reachOf("twin")
	applyOK(t, e, in2)
	if !mapEq(e.reachOf("twin"), before) {
		t.Fatal("twin's reach changed")
	}
	if tw := e.src("twin").Secrets.Use; !slices.Equal(tw.Sets, []string{"dns-common", "cf-common"}) {
		t.Fatalf("twin sets: %+v", tw)
	}
}

// TestDedupeNearIdenticalLongLists is the shape of the live target: two profiles with
// long, near-identical lists (the second has one extra entry and its own write folder).
// The dedupe preview must say no agent's access changes, and applying it must not move
// either profile's reach.
func TestDedupeNearIdenticalLongLists(t *testing.T) {
	e := newAccessEnv(t)
	var imm, ask strings.Builder
	for i := 0; i < 40; i++ {
		imm.WriteString(fmt.Sprintf("          - shared/prod/svc%02d/*\n", i))
		imm.WriteString(fmt.Sprintf("          - tooling/prod/tool%02d/KEY\n", i))
		if i < 8 {
			ask.WriteString(fmt.Sprintf("          - shared/prod/svc%02d/ADMIN\n", i))
		}
	}
	profile := func(name, tag, extra, writes string) string {
		return "  " + name + ":\n    tailnet: { tags: [" + tag + "] }\n    enrollment: approve\n    services: {}\n    secrets:\n" + writes +
			"      use:\n        operator_paths:\n" + imm.String() + extra + "        approve_operator_paths:\n" + ask.String()
	}
	doc := "version: 1\nprofiles:\n" +
		profile("alpha", "tag:agent-test", "", "      create: { paths: [\"agents/alpha/**\"], activate: approve }\n") +
		profile("beta", "tag:agent-beta", "          - shared/prod/only-beta/KEY\n", "      create: { paths: [\"agents/beta/**\"], activate: approve }\n")
	if rec := e.putPolicy(strings.NewReader(doc)); rec.Code != 200 {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	in := dedupeIntent("shared-secrets", "alpha", "beta")
	plan := e.plan(in)
	if !plan.NoAccessChange || plan.Reach.TotalNewlyUsable != 0 || plan.Reach.Warn || len(plan.Flags) != 0 || plan.ConfirmRequired {
		t.Fatalf("plan must show that no agent's access changes: %+v", plan.Reach)
	}
	if !strings.Contains(strings.Join(plan.Notes, " "), "88 entries move") {
		t.Fatalf("notes: %v", plan.Notes)
	}
	applyOK(t, e, in)
	if u := e.src("alpha").Secrets.Use; len(u.OperatorPaths) != 0 || len(u.ApproveOperatorPaths) != 0 {
		t.Fatalf("alpha: %+v", u)
	}
	if u := e.src("beta").Secrets.Use; !slices.Equal(u.OperatorPaths, []string{"shared/prod/only-beta/KEY"}) || len(u.ApproveOperatorPaths) != 0 {
		t.Fatalf("beta keeps only its extra entry: %+v", u)
	}
}
