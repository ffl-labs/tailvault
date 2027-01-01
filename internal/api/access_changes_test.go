// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// Intent engine and plan/apply API (policy UX card C4). The fixture is the C2
// access environment: profile builder (dns/* immediately, dns/TOKEN ask), revealer
// (cf/KEY), idle (nothing); two agents share builder.

func target(kind, p string) api.AccessTarget { return api.AccessTarget{Path: p, Kind: kind} }

func grantIntent(profile, tier string, ts ...api.AccessTarget) api.AccessIntent {
	return api.AccessIntent{Action: "grant", Profile: profile, Tier: tier, Targets: ts}
}

func revokeIntent(profile string, ts ...api.AccessTarget) api.AccessIntent {
	return api.AccessIntent{Action: "revoke", Profile: profile, Targets: ts}
}

func (e *env) previewRec(in api.AccessIntent) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do("POST", "/v1/access/changes/preview", jsonBody(in), asOp("op-stale")) // preview needs no step-up
}

func (e *env) plan(in api.AccessIntent) api.AccessChangePlan {
	e.t.Helper()
	rec := e.previewRec(in)
	if rec.Code != 200 {
		e.t.Fatalf("preview %+v: %d %s", in, rec.Code, rec.Body)
	}
	return decode[api.AccessChangePlan](e.t, rec)
}

func (e *env) applyRec(who string, in api.AccessIntent, digest string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do("POST", "/v1/access/changes/apply", jsonBody(api.AccessChangeApplyRequest{Intent: in, PlanDigest: digest}), asOp(who))
}

func (e *env) version() int {
	e.t.Helper()
	rec := e.do("GET", "/v1/policy", nil, asOp("op-stale"))
	v, err := strconv.Atoi(rec.Header().Get("X-Tailvault-Policy-Version"))
	if err != nil {
		e.t.Fatalf("policy version header: %d %q", rec.Code, rec.Header().Get("X-Tailvault-Policy-Version"))
	}
	return v
}

func (e *env) auditEvents(action string) []contract.Event {
	e.t.Helper()
	rec := e.do("GET", "/v1/audit?limit=1000", nil, asOp("op-stale"))
	var out []contract.Event
	for _, ev := range decode[[]contract.Event](e.t, rec) {
		if ev.Action == action {
			out = append(out, ev)
		}
	}
	return out
}

// reach answers what a profile can obtain at a path, from the read API.
func (e *env) reachTier(profile, p, scope string) (string, bool) {
	e.t.Helper()
	rec := e.opGet("/v1/access/secret?path=" + p + "&scope=" + scope)
	v := decode[api.AccessSecretView](e.t, rec)
	pr, ok := profileReach(v, profile)
	if !ok || len(pr.Rows) == 0 {
		return "", false
	}
	return pr.Rows[0].Tier, true
}

func (e *env) seedSecrets(prefix string, n int) {
	e.t.Helper()
	for i := 0; i < n; i++ {
		p := fmt.Sprintf("%s/S%03d", prefix, i)
		if rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": p, "kind": "api_key", "value": fmt.Sprintf("bulk-CANARY-%d", i)}), asOp("op-fresh")); rec.Code != 201 {
			e.t.Fatalf("seed %s: %d %s", p, rec.Code, rec.Body)
		}
	}
}

func TestAccessChangeGrantFolder(t *testing.T) {
	e := newAccessEnv(t)
	in := grantIntent("idle", "ask", target("folder", "shared/prod/dns"))
	plan := e.plan(in)
	if plan.Action != "grant" || plan.Profile != "idle" || plan.PolicyVersion != 1 || plan.PolicySHA256 == "" || len(plan.PlanDigest) != 64 {
		t.Fatalf("plan header: %+v", plan)
	}
	if plan.Reach.TotalNewlyUsable != 2 || len(plan.Reach.NewlyUsable) != 2 || plan.Reach.NewlyUsable[0].Tier != "ask" {
		t.Fatalf("reach: %+v", plan.Reach)
	}
	if !strings.Contains(plan.DiffText, "shared/prod/dns/*") || len(plan.Diff) == 0 || plan.ConfirmRequired || plan.Reach.Warn {
		t.Fatalf("diff/confirm: %q %+v", plan.DiffText, plan)
	}
	if !slices.Equal(plan.Affects.Profiles, []string{"idle"}) || len(plan.Affects.Agents) != 0 {
		t.Fatalf("affects: %+v", plan.Affects)
	}
	// preview stores and audits nothing
	if e.version() != 1 || len(e.auditEvents("access.change")) != 0 {
		t.Fatal("preview changed state")
	}
	rec := e.applyRec("op-fresh", in, plan.PlanDigest)
	if rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	got := decode[api.AccessChangeApplied](t, rec)
	if got.PolicyVersion != 2 || got.PlanDigest != plan.PlanDigest || rec.Header().Get("ETag") == "" || e.version() != 2 {
		t.Fatalf("applied: %+v v=%d", got, e.version())
	}
	if tier, ok := e.reachTier("idle", "shared/prod/dns/TOKEN", "secret"); !ok || tier != "ask" {
		t.Fatalf("idle after grant: %q %v", tier, ok)
	}
	// audit: access.change then policy.apply, no values
	evs := e.auditEvents("access.change")
	if len(evs) != 1 || evs[0].Decision != "allow" || evs[0].Target != "profile idle" || evs[0].ActorType != contract.ActorOperator {
		t.Fatalf("access.change events: %+v", evs)
	}
	m := evs[0].Meta
	if m["action"] != "grant" || m["tier"] != "ask" || m["plan_digest"] != plan.PlanDigest[:16] || m["newly_usable"] != float64(2) {
		t.Fatalf("access.change meta: %+v", m)
	}
	if pa := e.auditEvents("policy.apply"); len(pa) < 2 {
		t.Fatalf("policy.apply not written: %d", len(pa))
	}
	// the same change again is a no-op: conflict, not a second version
	wantCode(t, e.previewRec(in), contract.CodeConflict)
	wantCode(t, e.applyRec("op-fresh", in, plan.PlanDigest), contract.CodeConflict)
	if e.version() != 2 {
		t.Fatal("no-op moved the version")
	}
}

func TestAccessChangeTierRules(t *testing.T) {
	e := newAccessEnv(t)
	// immediate on a secret that is currently ask: the ask entry goes and the folder entry covers it.
	// TOKEN is protected (it is in an approve list), so the server demands the acknowledgement.
	in := grantIntent("builder", "immediate", target("secret", "shared/prod/dns/TOKEN"))
	plan := e.plan(in)
	if len(plan.Reach.TierChanged) != 1 || plan.Reach.TierChanged[0].From != "ask" || plan.Reach.TierChanged[0].To != "immediate" {
		t.Fatalf("tier change: %+v", plan.Reach)
	}
	if !slices.Contains(plan.Flags, "shared_profile") || !slices.Contains(plan.Flags, "protected_immediate") || len(plan.Affects.Agents) != 2 {
		t.Fatalf("builder is shared by two agents: %+v", plan)
	}
	wantCode(t, e.applyRec("op-fresh", in, plan.PlanDigest), contract.CodeInvalidRequest)
	in.Acknowledge = []string{"protected_immediate"}
	if rec := e.applyRec("op-fresh", in, plan.PlanDigest); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	if tier, _ := e.reachTier("builder", "shared/prod/dns/TOKEN", "secret"); tier != "immediate" {
		t.Fatalf("tier now %q", tier)
	}
	// ask on a secret an immediate folder entry covers is an extra ask entry: approval wins
	in = grantIntent("builder", "ask", target("secret", "shared/prod/dns/OTHER"))
	plan = e.plan(in)
	if rec := e.applyRec("op-fresh", in, plan.PlanDigest); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	if tier, _ := e.reachTier("builder", "shared/prod/dns/OTHER", "secret"); tier != "ask" {
		t.Fatalf("OTHER tier %q", tier)
	}
	// immediate on that same secret needs the ask entry removed (exact literal), and does; the entry
	// it leaves made it protected, so moving it back to immediate needs the acknowledgement again
	in = grantIntent("builder", "immediate", target("secret", "shared/prod/dns/OTHER"))
	plan = e.plan(in)
	if !slices.Contains(plan.Flags, "protected_immediate") {
		t.Fatalf("flags %v", plan.Flags)
	}
	in.Acknowledge = []string{"protected_immediate"}
	if rec := e.applyRec("op-fresh", in, plan.PlanDigest); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	if tier, _ := e.reachTier("builder", "shared/prod/dns/OTHER", "secret"); tier != "immediate" {
		t.Fatalf("OTHER tier %q", tier)
	}
}

func TestAccessChangeInvalidIntents(t *testing.T) {
	e := newAccessEnv(t)
	for name, c := range map[string]struct {
		in    api.AccessIntent
		field string
	}{
		"no tier is preselected":       {api.AccessIntent{Action: "grant", Profile: "idle", Targets: []api.AccessTarget{target("folder", "shared/prod/dns")}}, "tier"},
		"unknown tier":                 {grantIntent("idle", "always", target("folder", "shared/prod/dns")), "tier"},
		"restricted":                   {grantIntent("idle", "ask", target("secret", "restricted/prod/KEY")), "targets[0].path"},
		"whole project":                {grantIntent("idle", "ask", target("folder", "shared")), "targets[0].path"},
		"glob":                         {grantIntent("idle", "ask", target("folder", "shared/prod/*")), "targets[0].path"},
		"dotdot":                       {grantIntent("idle", "ask", target("secret", "shared/../x/y")), "targets[0].path"},
		"db_admin never released":      {grantIntent("idle", "ask", target("secret", "db/admin")), "targets[0].path"},
		"no targets":                   {grantIntent("idle", "ask"), "targets"},
		"duplicate":                    {grantIntent("idle", "ask", target("folder", "shared/prod/dns"), target("folder", "shared/prod/dns")), "targets[1].path"},
		"subfolders on a secret":       {grantIntent("idle", "ask", api.AccessTarget{Path: "shared/prod/dns/TOKEN", Kind: "secret", IncludeSubfolders: true}), "targets[0].include_subfolders"},
		"revoke with a tier":           {api.AccessIntent{Action: "revoke", Profile: "builder", Tier: "ask", Targets: []api.AccessTarget{target("secret", "shared/prod/dns/TOKEN")}}, "tier"},
		"unknown action":               {api.AccessIntent{Action: "sudo", Profile: "idle"}, "action"},
		"split_profile needs an agent": {api.AccessIntent{Action: "split_profile", Profile: "builder"}, "agent_id"},
		"split_profile bad name":       {api.AccessIntent{Action: "split_profile", AgentID: e.r.id, NewProfile: "Bad Name"}, "new_profile"},
		"split_profile with a tier":    {api.AccessIntent{Action: "split_profile", AgentID: e.r.id, NewProfile: "solo", Tier: "ask"}, "targets"},
		"new_profile on a grant":       {api.AccessIntent{Action: "grant", Profile: "idle", Tier: "ask", NewProfile: "x", Targets: []api.AccessTarget{target("folder", "shared/prod/dns")}}, "new_profile"},
		"own_folder no agent":          {api.AccessIntent{Action: "own_folder"}, "agent_id"},
		"own_folder bad activate":      {api.AccessIntent{Action: "own_folder", AgentID: e.r.id, Activate: "maybe"}, "activate"},
	} {
		rec := e.previewRec(c.in)
		p := wantCode(t, rec, contract.CodeInvalidRequest)
		if _, ok := p.Fields[c.field]; !ok {
			t.Errorf("%s: fields %v, want %q", name, p.Fields, c.field)
		}
		// apply refuses the same shape before it looks at anything else
		wantCode(t, e.applyRec("op-fresh", c.in, strings.Repeat("0", 64)), contract.CodeInvalidRequest)
	}
	wantCode(t, e.previewRec(grantIntent("nope", "ask", target("folder", "shared/prod/dns"))), contract.CodeNotFound)
	// unknown JSON fields and trailing data are refused like everywhere else
	wantCode(t, e.do("POST", "/v1/access/changes/preview", strings.NewReader(`{"action":"grant","yaml":"x"}`), asOp("op-stale")), contract.CodeInvalidRequest)
	if e.version() != 1 {
		t.Fatal("an invalid intent changed the policy")
	}
}

// TestAccessChangeStepUp: every apply needs a fresh passkey assertion, narrowing included.
func TestAccessChangeStepUp(t *testing.T) {
	e := newAccessEnv(t)
	for name, in := range map[string]api.AccessIntent{
		"widening":  grantIntent("idle", "ask", target("folder", "shared/prod/dns")),
		"narrowing": revokeIntent("builder", target("secret", "shared/prod/dns/TOKEN")),
		"own":       {Action: "own_folder", AgentID: e.r.id},
	} {
		plan := e.plan(in)
		before, audits := e.version(), len(e.auditEvents("access.change"))
		wantCode(t, e.applyRec("op-stale", in, plan.PlanDigest), contract.CodeStepUpRequired)
		if e.version() != before || len(e.auditEvents("access.change")) != audits {
			t.Fatalf("%s: a refused apply changed state", name)
		}
		// an agent credential, an anonymous peer and a missing session never reach the handler's work
		rec := e.do("POST", "/v1/access/changes/apply", jsonBody(api.AccessChangeApplyRequest{Intent: in, PlanDigest: plan.PlanDigest}), e.a.sign("POST", "/v1/access/changes/apply", nil)...)
		wantCode(t, rec, contract.CodeNotGranted)
		wantCode(t, e.do("POST", "/v1/access/changes/apply", jsonBody(api.AccessChangeApplyRequest{Intent: in, PlanDigest: plan.PlanDigest}), from(nodeStranger)), contract.CodeSessionExpired)
		// the same plan with a fresh assertion applies
		if rec := e.applyRec("op-fresh", in, plan.PlanDigest); rec.Code != 200 {
			t.Fatalf("%s: fresh apply: %d %s", name, rec.Code, rec.Body)
		}
	}
	// preview is operator-only too
	wantCode(t, e.do("POST", "/v1/access/changes/preview", jsonBody(grantIntent("idle", "ask", target("folder", "shared/prod/dns"))), e.a.sign("POST", "/v1/access/changes/preview", nil)...), contract.CodeNotGranted)
	wantCode(t, e.do("POST", "/v1/access/changes/preview", jsonBody(grantIntent("idle", "ask", target("folder", "shared/prod/dns"))), from(nodeStranger)), contract.CodeSessionExpired)
}

func TestAccessChangeStaleDigest(t *testing.T) {
	e := newAccessEnv(t)
	in := grantIntent("idle", "ask", target("folder", "shared/prod/dns"))
	plan := e.plan(in)

	// a tampered or truncated digest
	bad := []byte(plan.PlanDigest)
	bad[0] ^= 1
	wantCode(t, e.applyRec("op-fresh", in, string(bad)), contract.CodeConflict)
	wantCode(t, e.applyRec("op-fresh", in, plan.PlanDigest[:10]), contract.CodeInvalidRequest)
	wantCode(t, e.applyRec("op-fresh", in, ""), contract.CodeInvalidRequest)

	// the operator saw "ask"; the request now says "immediate": a different plan, so a different digest
	swapped := in
	swapped.Tier = "immediate"
	wantCode(t, e.applyRec("op-fresh", swapped, plan.PlanDigest), contract.CodeConflict)
	// another target under the same digest
	other := grantIntent("idle", "ask", target("folder", "shared/prod/cf"))
	wantCode(t, e.applyRec("op-fresh", other, plan.PlanDigest), contract.CodeConflict)
	if e.version() != 1 {
		t.Fatal("a refused apply changed the policy")
	}

	// the policy moves between preview and apply (an unrelated edit): stale
	if rec := e.putPolicy(strings.NewReader(accessPolicy + "\n# edited\n")); rec.Code != 200 {
		t.Fatalf("put: %d %s", rec.Code, rec.Body)
	}
	v := e.version()
	p := wantCode(t, e.applyRec("op-fresh", in, plan.PlanDigest), contract.CodeConflict)
	if !strings.Contains(p.Detail, "preview again") || e.version() != v {
		t.Fatalf("stale apply: %q v=%d", p.Detail, e.version())
	}
	// a fresh preview applies
	if rec := e.applyRec("op-fresh", in, e.plan(in).PlanDigest); rec.Code != 200 {
		t.Fatalf("re-preview apply: %d %s", rec.Code, rec.Body)
	}
}

// TestAccessChangeRace: concurrent applies of one plan commit exactly one; the rest are 409 and
// nothing is half-applied. A concurrent whole-document write is likewise a 409 or a clean win.
func TestAccessChangeRace(t *testing.T) {
	e := newAccessEnv(t)
	in := grantIntent("idle", "ask", target("folder", "shared/prod/dns"))
	plan := e.plan(in)
	const n = 8
	codes := make([]int, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			codes[i] = e.applyRec("op-fresh", in, plan.PlanDigest).Code
		}()
	}
	close(start)
	wg.Wait()
	ok, conflict := 0, 0
	for _, c := range codes {
		switch c {
		case 200:
			ok++
		case 409:
			conflict++
		default:
			t.Fatalf("codes: %v", codes)
		}
	}
	if ok != 1 || conflict != n-1 {
		t.Fatalf("want 1 winner and %d conflicts: %v", n-1, codes)
	}
	if e.version() != 2 || len(e.auditEvents("access.change")) != 1 {
		t.Fatalf("version %d, access.change events %d", e.version(), len(e.auditEvents("access.change")))
	}

	// two different plans from the same base: whichever lands second is stale
	a := revokeIntent("builder", target("secret", "shared/prod/dns/TOKEN"))
	b := grantIntent("revealer", "ask", target("secret", "shared/prod/dns/OTHER"))
	pa, pb := e.plan(a), e.plan(b)
	ra := e.applyRec("op-fresh", a, pa.PlanDigest)
	rb := e.applyRec("op-fresh", b, pb.PlanDigest)
	if ra.Code != 200 {
		t.Fatalf("first: %d %s", ra.Code, ra.Body)
	}
	wantCode(t, rb, contract.CodeConflict)
}

// TestAccessChangeAcknowledge: the server, not the console, enforces the guardrails.
func TestAccessChangeAcknowledge(t *testing.T) {
	e := newAccessEnv(t)
	if err := saveProtected(e.env, "shared/prod/cf/*"); err != nil {
		t.Fatal(err)
	}
	in := grantIntent("idle", "immediate", target("folder", "shared/prod/cf"))
	plan := e.plan(in)
	if !slices.Contains(plan.Flags, "protected_immediate") || !plan.ConfirmRequired || slices.Contains(plan.Flags, "wide_reach") {
		t.Fatalf("flags: %v confirm=%v", plan.Flags, plan.ConfirmRequired)
	}
	apply := func(ack []string, count *int) *httptest.ResponseRecorder {
		x := in
		x.Acknowledge, x.ConfirmCount = ack, count
		return e.applyRec("op-fresh", x, plan.PlanDigest) // acknowledgements are not part of the digest
	}
	for name, ack := range map[string][]string{
		"none":                          nil,
		"empty":                         {},
		"a flag the plan did not raise": {"wide_reach"},
		"an unknown flag":               {"protected_immediate", "everything_is_fine"},
		"the wrong flag":                {"shared_profile"},
		"a not-raised flag next to the required one":       {"protected_immediate", "wide_reach"},
		"another not-raised flag next to the required one": {"shared_profile", "protected_immediate"},
	} {
		p := wantCode(t, apply(ack, nil), contract.CodeInvalidRequest)
		if _, ok := p.Fields["acknowledge"]; !ok {
			t.Errorf("%s: fields %v", name, p.Fields)
		}
	}
	if e.version() != 1 || len(e.auditEvents("access.change")) != 0 {
		t.Fatal("a forged acknowledge changed state")
	}
	// ask (the preselected tier for a protected path) needs no acknowledgement
	askIn := grantIntent("idle", "ask", target("folder", "shared/prod/cf"))
	if p := e.plan(askIn); p.ConfirmRequired || len(p.Flags) != 0 {
		t.Fatalf("ask on a protected path: %v", p.Flags)
	}
	// the genuine acknowledgement applies and is audited
	if rec := apply([]string{"protected_immediate"}, nil); rec.Code != 200 {
		t.Fatalf("acknowledged apply: %d %s", rec.Code, rec.Body)
	}
	evs := e.auditEvents("access.change")
	if len(evs) != 1 || fmt.Sprint(evs[0].Meta["acknowledged"]) != "[protected_immediate]" || fmt.Sprint(evs[0].Meta["flags"]) != "[protected_immediate]" {
		t.Fatalf("audit: %+v", evs)
	}
}

func TestAccessChangeWideReach(t *testing.T) {
	e := newAccessEnv(t)
	e.seedSecrets("warnf/dir", policy.ReachWarnThreshold+2)
	e.seedSecrets("bulk/many", policy.ReachConfirmThreshold)

	// 12 secrets: a warning, no acknowledgement
	warnIn := grantIntent("idle", "ask", target("folder", "warnf/dir"))
	wp := e.plan(warnIn)
	if !wp.Reach.Warn || wp.ConfirmRequired || len(wp.Flags) != 0 || wp.Reach.TotalNewlyUsable != policy.ReachWarnThreshold+2 {
		t.Fatalf("warn plan: %+v", wp)
	}
	if rec := e.applyRec("op-fresh", warnIn, wp.PlanDigest); rec.Code != 200 {
		t.Fatalf("warn apply: %d %s", rec.Code, rec.Body)
	}

	// 50 secrets: wide_reach, the typed count and the acknowledgement
	in := grantIntent("idle", "ask", target("folder", "bulk/many"))
	plan := e.plan(in)
	if plan.Reach.TotalNewlyUsable != 50 || !slices.Contains(plan.Flags, "wide_reach") || !plan.ConfirmRequired || !plan.Reach.Warn {
		t.Fatalf("wide plan: %+v", plan.Reach)
	}
	apply := func(ack []string, count *int) *httptest.ResponseRecorder {
		x := in
		x.Acknowledge, x.ConfirmCount = ack, count
		return e.applyRec("op-fresh", x, plan.PlanDigest)
	}
	n := func(v int) *int { return &v }
	v := e.version()
	wantCode(t, apply(nil, nil), contract.CodeInvalidRequest)
	wantCode(t, apply(nil, n(50)), contract.CodeInvalidRequest) // the number alone is not an acknowledgement
	for _, c := range []*int{nil, n(0), n(49), n(51)} {
		p := wantCode(t, apply([]string{"wide_reach"}, c), contract.CodeInvalidRequest)
		if _, ok := p.Fields["confirm_count"]; !ok {
			t.Errorf("count %v: fields %v", c, p.Fields)
		}
	}
	if e.version() != v {
		t.Fatal("a refused apply changed the policy")
	}
	if rec := apply([]string{"wide_reach"}, n(50)); rec.Code != 200 {
		t.Fatalf("confirmed apply: %d %s", rec.Code, rec.Body)
	}
}

func TestAccessChangeRevokeCarveOut(t *testing.T) {
	e := newAccessEnv(t)
	// builder: dns/* immediately + dns/TOKEN ask. Revoke TOKEN: drop the ask entry, and since dns/* still
	// covers it, replace dns/* with the other direct child as a literal.
	in := revokeIntent("builder", target("secret", "shared/prod/dns/TOKEN"))
	plan := e.plan(in)
	if len(plan.Reach.NoLongerUsable) != 1 || plan.Reach.NoLongerUsable[0].Path != "shared/prod/dns/TOKEN" || plan.Reach.TotalNewlyUsable != 0 {
		t.Fatalf("reach: %+v", plan.Reach)
	}
	if len(plan.Notes) != 1 || !strings.Contains(plan.Notes[0], "will not be covered") || plan.ConfirmRequired {
		t.Fatalf("notes: %v", plan.Notes)
	}
	if rec := e.applyRec("op-fresh", in, plan.PlanDigest); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	if _, ok := e.reachTier("builder", "shared/prod/dns/TOKEN", "secret"); ok {
		t.Fatal("TOKEN is still reachable after revoke")
	}
	if tier, ok := e.reachTier("builder", "shared/prod/dns/OTHER", "secret"); !ok || tier != "immediate" {
		t.Fatalf("OTHER must stay immediate: %q %v", tier, ok)
	}
	pol := e.engine.Current().Profiles["builder"].Secrets.Use
	if slices.Contains(pol.OperatorPaths, "shared/prod/dns/*") || !slices.Contains(pol.OperatorPaths, "shared/prod/dns/OTHER") || len(pol.ApproveOperatorPaths) != 0 {
		t.Fatalf("lists after carve-out: %+v", pol)
	}
	// already revoked: nothing to do
	wantCode(t, e.previewRec(in), contract.CodeConflict)
	// "none" through grant is the same operation, including the assertion
	wantCode(t, e.previewRec(grantIntent("revealer", "none", target("secret", "shared/prod/dns/OTHER"))), contract.CodeConflict)

	// remove the whole folder: the folder entry and the literal children go
	in = revokeIntent("builder", target("folder", "shared/prod/dns"))
	plan = e.plan(in)
	if rec := e.applyRec("op-fresh", in, plan.PlanDigest); rec.Code != 200 {
		t.Fatalf("folder revoke: %d %s", rec.Code, rec.Body)
	}
	if _, ok := e.reachTier("builder", "shared/prod/dns/OTHER", "secret"); ok {
		t.Fatal("OTHER reachable after the folder revoke")
	}
	// narrowing is audited like widening
	if evs := e.auditEvents("access.change"); len(evs) != 2 || evs[1].Meta["action"] != "revoke" || evs[1].Meta["tier"] != "none" {
		t.Fatalf("audit: %+v", evs)
	}
}

func TestAccessChangeCarveOutCap(t *testing.T) {
	e := newAccessEnv(t)
	e.seedSecrets("cap/ok", 26)   // remove one: 25 literals, at the cap
	e.seedSecrets("cap/over", 27) // remove one: 26 literals, over it
	for _, f := range []string{"cap/ok", "cap/over"} {
		in := grantIntent("idle", "immediate", target("folder", f))
		if rec := e.applyRec("op-fresh", in, e.plan(in).PlanDigest); rec.Code != 200 {
			// 26 and 27 are wide enough to need no acknowledgement (below 50)
			t.Fatalf("setup %s: %d %s", f, rec.Code, rec.Body)
		}
	}
	ok := revokeIntent("idle", target("secret", "cap/ok/S000"))
	plan := e.plan(ok)
	if rec := e.applyRec("op-fresh", ok, plan.PlanDigest); rec.Code != 200 {
		t.Fatalf("at the cap: %d %s", rec.Code, rec.Body)
	}
	if n := len(e.engine.Current().Profiles["idle"].Secrets.Use.OperatorPaths); n != 25+1 {
		t.Fatalf("idle has %d operator entries, want 25 literals + cap/over/*", n)
	}
	over := revokeIntent("idle", target("secret", "cap/over/S000"))
	before := e.version()
	p := wantCode(t, e.previewRec(over), contract.CodeInvalidRequest)
	if !strings.Contains(p.Fields["targets"], "26 literal entries") || !strings.Contains(p.Fields["targets"], "by hand") {
		t.Fatalf("cap message: %v", p.Fields)
	}
	wantCode(t, e.applyRec("op-fresh", over, strings.Repeat("a", 64)), contract.CodeInvalidRequest)
	if e.version() != before {
		t.Fatal("a refused carve-out changed the policy")
	}
	// the folder as a whole can still be removed
	whole := revokeIntent("idle", target("folder", "cap/over"))
	if rec := e.applyRec("op-fresh", whole, e.plan(whole).PlanDigest); rec.Code != 200 {
		t.Fatalf("remove folder: %d %s", rec.Code, rec.Body)
	}
}

// TestAccessChangeRevokeAssertion: the Reach assertion on the planned document runs inside the
// policy lock and BEFORE the audit write and the transaction. With a Reach that still finds the
// secret reachable, the apply is a 409 and nothing is committed or audited.
func TestAccessChangeRevokeAssertion(t *testing.T) {
	e := newAccessEnv(t)
	in := revokeIntent("builder", target("secret", "shared/prod/dns/TOKEN"))
	plan := e.plan(in)
	restore := api.SetReachAfterForTest(func(_ contract.SecretPolicy, _ contract.Caller, metas []secretwrite.SecretMeta) []policy.Reachable {
		var out []policy.Reachable
		for _, m := range metas {
			out = append(out, policy.Reachable{Path: m.Path, Class: secretwrite.ClassOperator, Tier: secretwrite.TierAsk})
		}
		return out
	})
	defer restore()
	v, accessAudits, policyAudits := e.version(), len(e.auditEvents("access.change")), len(e.auditEvents("policy.apply"))
	p := wantCode(t, e.applyRec("op-fresh", in, plan.PlanDigest), contract.CodeConflict)
	if !strings.Contains(p.Detail, "nothing was changed") {
		t.Fatalf("detail: %q", p.Detail)
	}
	if e.version() != v || len(e.auditEvents("access.change")) != accessAudits || len(e.auditEvents("policy.apply")) != policyAudits {
		t.Fatal("the assertion failed after the audit write or the transaction")
	}
	wantCode(t, e.previewRec(in), contract.CodeConflict) // the preview reports it too
	// a grant does not run it
	g := grantIntent("idle", "ask", target("folder", "shared/prod/dns"))
	if rec := e.applyRec("op-fresh", g, e.plan(g).PlanDigest); rec.Code != 200 {
		t.Fatalf("grant under the lying Reach: %d %s", rec.Code, rec.Body)
	}
}

func TestAccessChangeOwnFolder(t *testing.T) {
	e := newAccessEnv(t)
	in := api.AccessIntent{Action: "own_folder", AgentID: e.r.id}
	plan := e.plan(in)
	if plan.Profile != "revealer" || plan.Action != "own_folder" || len(plan.Notes) != 1 || !strings.Contains(plan.Notes[0], "agents/t/") {
		t.Fatalf("plan: %+v", plan)
	}
	if slices.Contains(plan.Flags, "auto_activate") {
		t.Fatalf("approve is the default: %v", plan.Flags)
	}
	if rec := e.applyRec("op-fresh", in, plan.PlanDigest); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	sec := e.engine.Current().Profiles["revealer"].Secrets
	g := []string{"agents/t/**"}
	if !slices.Equal(sec.Create.Paths, g) || !slices.Equal(sec.Rotate.Paths, g) || !slices.Equal(sec.Use.Paths, g) ||
		sec.Create.Activate != "approve" || sec.Rotate.Activate != "approve" || !sec.Rate.IsZero() || sec.MaxSecrets != 0 || len(sec.Kinds) != 0 {
		t.Fatalf("rules (kinds, rate and cap stay unset: they equal the defaults): %+v", sec)
	}
	// the consent text shows the three real rows and no widening that is not one
	var kinds []string
	for _, c := range plan.Diff {
		kinds = append(kinds, c.Kind)
	}
	if strings.Contains(plan.DiffText, "api_key") || strings.Contains(plan.DiffText, "password") || strings.Contains(plan.DiffText, "generic") ||
		strings.Contains(strings.ToLower(plan.DiffText), "kinds") || len(plan.Diff) != 3 {
		t.Fatalf("own_folder diff must be create, rotate and use only: %v\n%s", kinds, plan.DiffText)
	}
	// the existing operator list is left alone
	if !slices.Equal(sec.Use.OperatorPaths, []string{"db/admin", "shared/prod/cf/KEY"}) {
		t.Fatalf("operator_paths touched: %v", sec.Use.OperatorPaths)
	}
	wantCode(t, e.previewRec(in), contract.CodeConflict)

	// automatic activation is a widening and carries its flag
	auto := api.AccessIntent{Action: "own_folder", AgentID: e.r.id, Activate: "auto"}
	ap := e.plan(auto)
	if !slices.Equal(ap.Flags, []string{"auto_activate"}) {
		t.Fatalf("flags: %v", ap.Flags)
	}
	if rec := e.applyRec("op-fresh", auto, ap.PlanDigest); rec.Code != 200 {
		t.Fatalf("auto apply: %d %s", rec.Code, rec.Body)
	}
	if got := e.engine.Current().Profiles["revealer"].Secrets.Create.Activate; got != "auto" {
		t.Fatalf("activate %q", got)
	}
	// builder already writes agents/builder/** automatically: asking for approve would silently
	// change that rule, so it is refused instead
	p := wantCode(t, e.previewRec(api.AccessIntent{Action: "own_folder", AgentID: e.a.id}), contract.CodeInvalidRequest)
	if _, ok := p.Fields["activate"]; !ok {
		t.Fatalf("fields %v", p.Fields)
	}
	wantCode(t, e.previewRec(api.AccessIntent{Action: "own_folder", AgentID: "agt_nope"}), contract.CodeNotFound)
}

func TestAccessChangeSubfolders(t *testing.T) {
	e := newAccessEnv(t)
	in := grantIntent("idle", "ask", api.AccessTarget{Path: "shared/prod/dns", Kind: "folder", IncludeSubfolders: true})
	plan := e.plan(in)
	if plan.Reach.TotalNewlyUsable != 3 {
		t.Fatalf("dns, dns/sub: %+v", plan.Reach)
	}
	if rec := e.applyRec("op-fresh", in, plan.PlanDigest); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	if got := e.engine.Current().Profiles["idle"].Secrets.Use.ApproveOperatorPaths; !slices.Equal(got, []string{"shared/prod/dns/*", "shared/prod/dns/sub/*"}) {
		t.Fatalf("entries: %v", got)
	}
	// without the checkbox the subfolder is not covered
	e2 := newAccessEnv(t)
	if p := e2.plan(grantIntent("idle", "ask", target("folder", "shared/prod/dns"))); p.Reach.TotalNewlyUsable != 2 {
		t.Fatalf("direct children only: %+v", p.Reach)
	}
}

func TestAccessChangeMissingPathFlag(t *testing.T) {
	e := newAccessEnv(t)
	p := e.plan(grantIntent("idle", "ask", target("secret", "shared/prod/later/NOT_YET")))
	if !slices.Contains(p.Flags, "grants_missing_path") || p.Reach.TotalNewlyUsable != 0 {
		t.Fatalf("flags %v reach %+v", p.Flags, p.Reach)
	}
}

// TestAccessChangeCanary: no secret value appears in any new response (success or error), nor in the
// audit log the changes produced.
func TestAccessChangeCanary(t *testing.T) {
	e := newAccessEnv(t)
	e.seedSecrets("bulk/many", policy.ReachConfirmThreshold)
	canaries := []string{canaryDNS, canaryDeep, canaryCF, canaryDB, canaryAgent, "CANARY"}
	var bodies []string
	note := func(rec *httptest.ResponseRecorder) *httptest.ResponseRecorder {
		bodies = append(bodies, rec.Body.String())
		return rec
	}
	n50 := policy.ReachConfirmThreshold
	flows := []api.AccessIntent{
		grantIntent("idle", "ask", target("folder", "shared/prod/dns")),
		grantIntent("idle", "immediate", target("secret", "shared/prod/cf/KEY")),
		revokeIntent("builder", target("secret", "shared/prod/dns/TOKEN")),
		{Action: "own_folder", AgentID: e.r.id, Activate: "auto"},
		{Action: "grant", Profile: "idle", Tier: "ask", Targets: []api.AccessTarget{target("folder", "bulk/many")}, Acknowledge: []string{"wide_reach"}, ConfirmCount: &n50},
		grantIntent("idle", "ask", target("secret", "db/admin")),       // refused
		grantIntent("idle", "ask", target("secret", "restricted/x/y")), // refused
	}
	for _, in := range flows {
		pr := note(e.previewRec(in))
		digest := strings.Repeat("0", 64)
		if pr.Code == 200 {
			digest = decode[api.AccessChangePlan](t, pr).PlanDigest
			var generic any
			_ = json.Unmarshal(pr.Body.Bytes(), &generic)
			walkKeys(generic, func(k string) {
				if slices.Contains([]string{"value", "values", "secret_value", "envelope", "ciphertext", "nonce", "token", "password", "reveal"}, k) {
					t.Errorf("plan has key %q", k)
				}
			})
		}
		note(e.applyRec("op-fresh", in, digest))
		note(e.applyRec("op-stale", in, digest))
		note(e.applyRec("op-fresh", in, strings.Repeat("0", 64)))
	}
	for _, b := range bodies {
		for _, c := range canaries {
			if strings.Contains(b, c) {
				t.Fatalf("response contains canary %q: %s", c, b)
			}
		}
	}
	if len(e.auditEvents("access.change")) == 0 {
		t.Fatal("no access.change was written, so the audit assertion below proves nothing")
	}
	rec := e.do("GET", "/v1/audit?limit=1000", nil, asOp("op-stale"))
	for _, c := range canaries {
		if strings.Contains(rec.Body.String(), c) {
			t.Fatalf("audit log contains canary %q", c)
		}
	}
}

// accessChangeScenarios are the contract scenarios (responses validated against the OpenAPI schemas).
func accessChangeScenarios() map[string]scenario {
	mk := func(t *testing.T) *env { return newAccessEnv(t).env }
	return map[string]scenario{
		"previewAccessChange": {env: mk, negative: "malformed", calls: func(*testing.T, *env, *agent) []call {
			in := grantIntent("idle", "ask", target("folder", "shared/prod/dns"))
			return []call{
				jsonCall("POST", "/v1/access/changes/preview", "opstale", 200, in),
				jsonCall("POST", "/v1/access/changes/preview", "opstale", 400, grantIntent("idle", "", target("folder", "shared/prod/dns"))),
				jsonCall("POST", "/v1/access/changes/preview", "opstale", 404, grantIntent("nope", "ask", target("folder", "shared/prod/dns"))),
				jsonCall("POST", "/v1/access/changes/preview", "opstale", 409, revokeIntent("idle", target("folder", "shared/prod/dns"))),
				jsonCall("POST", "/v1/access/changes/preview", "agent", 403, in),
				jsonCall("POST", "/v1/access/changes/preview", "anon", 401, in),
			}
		}},
		"applyAccessChange": {env: mk, calls: func(t *testing.T, e *env, _ *agent) []call {
			in := grantIntent("idle", "ask", target("folder", "shared/prod/dns"))
			plan := e.plan(in)
			body := api.AccessChangeApplyRequest{Intent: in, PlanDigest: plan.PlanDigest}
			return []call{
				jsonCall("POST", "/v1/access/changes/apply", "opstale", 401, body),
				jsonCall("POST", "/v1/access/changes/apply", "agent", 403, body),
				jsonCall("POST", "/v1/access/changes/apply", "anon", 401, body),
				jsonCall("POST", "/v1/access/changes/apply", "op", 400, api.AccessChangeApplyRequest{Intent: in, PlanDigest: "short"}),
				jsonCall("POST", "/v1/access/changes/apply", "op", 200, body),
				jsonCall("POST", "/v1/access/changes/apply", "op", 409, body),
			}
		}},
	}
}
