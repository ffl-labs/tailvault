// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

// Named secret sets (policy UX card C7) through the API. accessPolicy (the C2
// fixture) written with the same entries moved into sets: everything an
// operator or an agent can observe must be unchanged.
const setsAccessPolicy = `
version: 1
secret_sets:
  dns-ops:
    operator_paths: ["shared/prod/dns/*"]
    approve_operator_paths: ["shared/prod/dns/TOKEN"]
  misc:
    operator_paths: ["shared/prod/cf/KEY", "db/admin"]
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
        sets: [dns-ops]
  revealer:
    tailnet: { tags: [tag:agent-reveal] }
    enrollment: approve
    services: {}
    secrets:
      use: { sets: [misc] }
  idle:
    tailnet: { tags: [tag:idle] }
    enrollment: approve
    services: {}
`

// stripVolatile removes what legitimately differs between the two documents.
func stripVolatile(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k := range x {
			switch k {
			case "policy_version", "policy_sha256", "plan_digest", "via_set":
				delete(x, k)
			default:
				x[k] = stripVolatile(x[k])
			}
		}
	case []any:
		for i := range x {
			x[i] = stripVolatile(x[i])
		}
	}
	return v
}

func getJSON(t *testing.T, e *env, target string) any {
	t.Helper()
	rec := e.opGet(target)
	if rec.Code != 200 {
		t.Fatalf("GET %s: %d %s", target, rec.Code, rec.Body)
	}
	var v any
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return stripVolatile(v)
}

// Every reader that answers "what can this agent reach": Reach through the
// access views, the protected list, whoami, the agent's own secret list, and
// the release itself.
func TestAccessViewsSeeSets(t *testing.T) {
	e := newAccessEnv(t)
	views := []string{"/v1/access/agent/" + e.a.id, "/v1/access/agent/" + e.b.id, "/v1/access/agent/" + e.r.id,
		"/v1/access/secret?path=shared/prod/dns/TOKEN", "/v1/access/secret?path=shared/prod/dns/OTHER", "/v1/access/secret?path=shared/prod/dns&scope=folder",
		"/v1/access/secret?path=shared/prod/cf/KEY", "/v1/access/secret?path=db/admin", "/v1/access/protected"}
	inline := map[string]any{}
	for _, v := range views {
		inline[v] = getJSON(t, e.env, v)
	}
	whoInline := e.a.do("GET", "/v1/whoami", nil).Body.String()
	listInline := e.a.do("GET", "/v1/agent/secrets", nil).Body.String()

	if rec := e.putPolicy(strings.NewReader(setsAccessPolicy)); rec.Code != 200 {
		t.Fatalf("apply sets policy: %d %s", rec.Code, rec.Body)
	}
	for _, v := range views {
		if got := getJSON(t, e.env, v); !reflect.DeepEqual(got, inline[v]) {
			gb, _ := json.Marshal(got)
			ib, _ := json.Marshal(inline[v])
			t.Errorf("%s differs between the sets form and the inline form:\n sets   %s\n inline %s", v, gb, ib)
		}
	}
	// The agent view is the one with rows: make sure the test is not comparing two empty answers.
	av := decode[api.AccessAgentView](t, e.opGet("/v1/access/agent/"+e.a.id))
	if len(av.Tiers.Ask) != 1 || av.Tiers.Ask[0].Path != "shared/prod/dns/TOKEN" || len(av.Tiers.Immediate) != 1 || av.Tiers.Immediate[0].Path != "shared/prod/dns/OTHER" {
		t.Fatalf("builder rows under sets: ask %+v immediate %+v", av.Tiers.Ask, av.Tiers.Immediate)
	}
	if whoSets := e.a.do("GET", "/v1/whoami", nil).Body.String(); whoSets != whoInline {
		t.Errorf("whoami differs:\n sets   %s\n inline %s", whoSets, whoInline)
	}
	if !strings.Contains(e.a.do("GET", "/v1/whoami", nil).Body.String(), "shared/prod/dns/*") {
		t.Error("whoami does not list the set's operator path")
	}
	if listSets := e.a.do("GET", "/v1/agent/secrets", nil).Body.String(); listSets != listInline {
		t.Errorf("agent secret list differs:\n sets   %s\n inline %s", listSets, listInline)
	}
	// And the release: the immediate entry from the set is released, the ask entry waits.
	rel := func(path string) int {
		return e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: path, Env: "DNS"}}, Reason: "test"}).Code
	}
	if c := rel("shared/prod/dns/OTHER"); c != 200 {
		t.Errorf("immediate set entry: %d", c)
	}
	if c := rel("shared/prod/dns/TOKEN"); c != 202 {
		t.Errorf("ask set entry: %d, want 202 pending_approval", c)
	}
	if c := rel("shared/prod/dns/sub/DEEP"); c < 400 {
		t.Errorf("a set entry reached below its folder: %d", c)
	}
	if c := rel("shared/prod/cf/KEY"); c < 400 {
		t.Errorf("builder reached revealer's set: %d", c)
	}
}

func TestStructuredGetExpand(t *testing.T) {
	e := newAccessEnv(t)
	if rec := e.putPolicy(strings.NewReader(setsAccessPolicy)); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	op := asOp("op-fresh")

	// As written: the references, and the sets (read-only) beside the profiles.
	pl := decode[api.ProfileList](t, e.do("GET", "/v1/policy/profiles", nil, op))
	if pl.Expanded || len(pl.SecretSets) != 2 {
		t.Fatalf("list as written: expanded=%v sets=%v", pl.Expanded, pl.SecretSets)
	}
	var builder api.ProfileResource
	for _, p := range pl.Profiles {
		if p.Name == "builder" {
			builder = p
		}
	}
	if u := builder.Secrets.Use; !slices.Equal(u.Sets, []string{"dns-ops"}) || len(u.OperatorPaths) != 0 || len(u.ApproveOperatorPaths) != 0 || builder.Expanded {
		t.Fatalf("builder as written: %+v", builder)
	}

	// ?expand=1: the entries inline, no references, flagged.
	ex := decode[api.ProfileList](t, e.do("GET", "/v1/policy/profiles?expand=1", nil, op))
	if !ex.Expanded || len(ex.SecretSets) != 0 {
		t.Fatalf("expanded list: expanded=%v sets=%v", ex.Expanded, ex.SecretSets)
	}
	for _, p := range ex.Profiles {
		if len(p.Secrets.Use.Sets) != 0 || !p.Expanded {
			t.Errorf("%s still references sets in the expanded view: %+v", p.Name, p.Secrets.Use)
		}
		if p.Name == "builder" && (!slices.Equal(p.Secrets.Use.OperatorPaths, []string{"shared/prod/dns/*"}) || !slices.Equal(p.Secrets.Use.ApproveOperatorPaths, []string{"shared/prod/dns/TOKEN"})) {
			t.Errorf("builder expanded: %+v", p.Secrets.Use)
		}
		if p.Name == "revealer" && !slices.Equal(p.Secrets.Use.OperatorPaths, []string{"shared/prod/cf/KEY", "db/admin"}) {
			t.Errorf("revealer expanded: %+v", p.Secrets.Use)
		}
	}
	one := decode[api.ProfileResource](t, e.do("GET", "/v1/policy/profiles/builder?expand=true", nil, op))
	if !one.Expanded || !slices.Equal(one.Secrets.Use.OperatorPaths, []string{"shared/prod/dns/*"}) || len(one.Secrets.Use.Sets) != 0 {
		t.Errorf("single expanded: %+v", one)
	}
	if got := decode[api.ProfileResource](t, e.do("GET", "/v1/policy/profiles/builder", nil, op)); got.Expanded || !slices.Equal(got.Secrets.Use.Sets, []string{"dns-ops"}) {
		t.Errorf("single as written: %+v", got)
	}
	wantCode(t, e.do("GET", "/v1/policy/profiles?expand=maybe", nil, op), contract.CodeInvalidRequest)
	wantCode(t, e.do("GET", "/v1/policy?expand=2", nil, op), contract.CodeInvalidRequest)

	// GET /v1/policy: as stored, or expanded and valid for a build without sets.
	stored := e.do("GET", "/v1/policy", nil, op)
	exp := e.do("GET", "/v1/policy?expand=1", nil, op)
	if exp.Code != 200 || exp.Header().Get("X-Tailvault-Policy-Expanded") != "1" || stored.Header().Get("X-Tailvault-Policy-Expanded") != "" {
		t.Fatalf("headers: %d %v", exp.Code, exp.Header())
	}
	if exp.Header().Get("ETag") != stored.Header().Get("ETag") {
		t.Error("the expanded export names a different revision than the stored document")
	}
	for _, banned := range []string{"secret_sets", "sets:"} {
		if strings.Contains(exp.Body.String(), banned) {
			t.Errorf("expanded export contains %q:\n%s", banned, exp.Body)
		}
		if !strings.Contains(stored.Body.String(), banned) {
			t.Errorf("stored document lost %q", banned)
		}
	}
	cs, errs := policy.CompileDoc(stored.Body.Bytes())
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	ce, errs := policy.CompileDoc(exp.Body.Bytes())
	if len(errs) > 0 {
		t.Fatalf("expanded export does not compile: %v\n%s", errs, exp.Body)
	}
	pa, pb := cs.Policy(), ce.Policy()
	pa.SHA256, pb.SHA256 = "", ""
	if !reflect.DeepEqual(pa, pb) {
		t.Errorf("the expanded export means something different from the stored document:\n%+v\n%+v", pa.Profiles, pb.Profiles)
	}
	if ch := policy.Diff(cs.Source(), ce.Source()); len(ch) != 0 {
		t.Errorf("expanding changed effective access: %+v", ch)
	}
	// A document with no sets is exported byte for byte, expanded or not.
	if rec := e.putPolicy(strings.NewReader(accessPolicy)); rec.Code != 200 {
		t.Fatalf("apply plain: %d %s", rec.Code, rec.Body)
	}
	plain := e.do("GET", "/v1/policy", nil, op)
	if pe := e.do("GET", "/v1/policy?expand=1", nil, op); pe.Body.String() != plain.Body.String() || plain.Body.String() != accessPolicy {
		t.Errorf("a document without sets changed under ?expand=1:\n%s", pe.Body)
	}
}

// A structured write of a profile never loses its set references, and sets
// survive every structured write untouched.
func TestStructuredWritesKeepSets(t *testing.T) {
	e := newAccessEnv(t)
	if rec := e.putPolicy(strings.NewReader(setsAccessPolicy)); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	op := asOp("op-fresh")
	pl := decode[api.ProfileList](t, e.do("GET", "/v1/policy/profiles", nil, op))
	for _, p := range pl.Profiles {
		if rec := e.do("PUT", "/v1/policy/profiles/"+p.Name, strings.NewReader(encode(p)), op, e.cond()); rec.Code != 200 {
			t.Fatalf("round-trip %s: %d %s", p.Name, rec.Code, rec.Body)
		}
	}
	after := e.do("GET", "/v1/policy", nil, op).Body.String()
	c, errs := policy.CompileDoc([]byte(after))
	if len(errs) > 0 {
		t.Fatalf("%v\n%s", errs, after)
	}
	before, _ := policy.CompileDoc([]byte(setsAccessPolicy))
	if ch := policy.Diff(before.Source(), c.Source()); len(ch) != 0 {
		t.Errorf("a structured round trip changed access: %+v", ch)
	}
	src := c.Source()
	if len(src.SecretSets) != 2 || !slices.Equal(src.Profiles["builder"].Secrets.Use.Sets, []string{"dns-ops"}) {
		t.Errorf("the round trip dropped sets: %s", after)
	}
	// A new profile may name a set; an undefined one is a field error, nothing stored.
	body := map[string]any{"name": "newcomer", "tailnet": map[string]any{"tags": []string{"tag:new"}}, "secrets": map[string]any{"use": map[string]any{"sets": []string{"dns-ops"}}}}
	if rec := e.do("POST", "/v1/policy/profiles", strings.NewReader(encode(body)), op, e.cond()); rec.Code != 200 {
		t.Fatalf("create with set: %d %s", rec.Code, rec.Body)
	}
	body["name"] = "ghostly"
	body["secrets"] = map[string]any{"use": map[string]any{"sets": []string{"nope"}}}
	rec := e.do("POST", "/v1/policy/profiles", strings.NewReader(encode(body)), op, e.cond())
	wantCode(t, rec, contract.CodeInvalidRequest)
	if !strings.Contains(rec.Body.String(), "nope") {
		t.Errorf("undefined set not named: %s", rec.Body)
	}
}

// Editing a set shows up as one row per affected profile, each naming the set,
// in the dry run and the diff, and the audit event counts it as a widening.
func TestSetEditDiffNamesTheSet(t *testing.T) {
	e := newAccessEnv(t)
	if rec := e.putPolicy(strings.NewReader(setsAccessPolicy)); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	for _, want := range []string{"shared/prod/nas/*"} {
		edited := strings.Replace(setsAccessPolicy, `operator_paths: ["shared/prod/dns/*"]`, `operator_paths: ["shared/prod/dns/*", "`+want+`"]`, 1)
		dry := e.do("PUT", "/v1/policy?dry_run=true", strings.NewReader(edited), asOp("op-fresh"), e.cond())
		if dry.Code != 200 {
			t.Fatalf("dry run: %d %s", dry.Code, dry.Body)
		}
		res := decode[api.PolicyApplyResult](t, dry)
		if len(res.Changes) != 1 || res.Changes[0].Profile != "builder" || res.Changes[0].Via != "set:dns-ops" || res.Changes[0].Direction != policy.Widened {
			t.Fatalf("changes: %+v", res.Changes)
		}
		// POST /v1/policy/diff says the same.
		d := e.do("POST", "/v1/policy/diff", strings.NewReader(edited), asOp("op-stale"), withHeader("Content-Type", "application/yaml"))
		if dr := decode[api.PolicyApplyResult](t, d); len(dr.Changes) != 1 || dr.Changes[0].Via != "set:dns-ops" {
			t.Fatalf("diff: %+v", dr.Changes)
		}
		// Applied: the audit event records the change (counts only, as for any apply).
		if rec := e.putPolicy(strings.NewReader(edited)); rec.Code != 200 {
			t.Fatalf("apply edit: %d %s", rec.Code, rec.Body)
		}
		evs := e.auditEvents("policy.apply")
		if len(evs) == 0 {
			t.Fatal("no policy.apply event")
		}
		if last := evs[len(evs)-1]; last.Meta["changes"] != float64(1) || last.Meta["widened"] != float64(1) {
			t.Errorf("audit event: %+v", last.Meta)
		}
	}
	// A set no profile uses is a warning, not an error.
	unused := setsAccessPolicy + "\n"
	unused = strings.Replace(unused, "profiles:\n", "  spare: { operator_paths: [\"shared/prod/spare/*\"] }\nprofiles:\n", 1)
	res := decode[api.PolicyApplyResult](t, e.do("PUT", "/v1/policy?dry_run=true", strings.NewReader(unused), asOp("op-fresh"), e.cond()))
	var found bool
	for _, w := range res.Warnings {
		found = found || (w.Kind == policy.WarnSetUnused && w.Set == "spare")
	}
	if !found {
		t.Errorf("no set_unused warning: %+v", res.Warnings)
	}
}

// A revoke aimed at the profile's own lists cannot remove what a set grants; the
// pre-commit assertion refuses it instead of reporting success.
func TestRevokeCannotRemoveSetEntries(t *testing.T) {
	e := newAccessEnv(t)
	if rec := e.putPolicy(strings.NewReader(setsAccessPolicy)); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	in := revokeIntent("builder", target("secret", "shared/prod/dns/OTHER"))
	rec := e.previewRec(in)
	p := wantCode(t, rec, contract.CodeConflict)
	if !strings.Contains(p.Detail, "still let builder obtain") || !strings.Contains(p.Detail, "shared/prod/dns/*") {
		t.Errorf("detail: %q", p.Detail)
	}
	// A grant of something the set already releases adds an own entry and widens nothing.
	g := grantIntent("builder", "immediate", target("secret", "shared/prod/dns/OTHER"))
	if rec := e.previewRec(g); rec.Code != 200 && rec.Code != 409 {
		t.Errorf("grant over a set entry: %d %s", rec.Code, rec.Body)
	}
}

// Canary: a secret value reachable through a set never appears in any operator
// or audit output the feature adds or changes.
func TestSetsCanary(t *testing.T) {
	e := newAccessEnv(t)
	if rec := e.putPolicy(strings.NewReader(setsAccessPolicy)); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	canaries := []string{canaryDNS, canaryDeep, canaryCF, canaryDB, canaryAgent, "CANARY"}
	edited := strings.Replace(setsAccessPolicy, `operator_paths: ["shared/prod/dns/*"]`, `operator_paths: ["shared/prod/dns/*", "shared/prod/nas/*"]`, 1)
	var bodies []*httptest.ResponseRecorder
	op := asOp("op-fresh")
	for _, t2 := range []string{"/v1/policy", "/v1/policy?expand=1", "/v1/policy/profiles", "/v1/policy/profiles?expand=1", "/v1/policy/profiles/builder?expand=1",
		"/v1/access/agent/" + e.a.id, "/v1/access/secret?path=shared/prod/dns/TOKEN", "/v1/access/protected"} {
		bodies = append(bodies, e.do("GET", t2, nil, op))
	}
	bodies = append(bodies,
		e.do("PUT", "/v1/policy?dry_run=true", strings.NewReader(edited), op, e.cond()),
		e.do("POST", "/v1/policy/diff", strings.NewReader(edited), asOp("op-stale"), withHeader("Content-Type", "application/yaml")),
		e.previewRec(revokeIntent("builder", target("secret", "shared/prod/dns/OTHER"))),
		e.a.do("GET", "/v1/whoami", nil),
		// the ask entry answers 202 with no value; the refused ones answer errors
		e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "shared/prod/dns/TOKEN", Env: "T"}}, Reason: "x"}),
		e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "shared/prod/cf/KEY", Env: "T"}}, Reason: "x"}),
	)
	for i, rec := range bodies {
		for _, c := range canaries {
			if strings.Contains(rec.Body.String(), c) {
				t.Fatalf("response %d contains canary %q: %s", i, c, rec.Body)
			}
		}
	}
	// One immediate release is the only place a value legitimately leaves: to the agent that asked.
	rel := e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "shared/prod/dns/OTHER", Env: "T"}}, Reason: "x"})
	if rel.Code != 200 || !strings.Contains(rel.Body.String(), canaryDNS+"-2") {
		t.Fatalf("release: %d %s", rel.Code, rel.Body)
	}
	rec := e.do("GET", "/v1/audit?limit=1000", nil, asOp("op-stale"))
	for _, c := range canaries {
		if strings.Contains(rec.Body.String(), c) {
			t.Fatalf("audit log contains canary %q", c)
		}
	}
}

// A split plans the new profile as a copy: it carries the expanded entries and no
// set reference (a copy is never a share), so its diff rows name no set.
func TestSplitPlanInlinesSets(t *testing.T) {
	e := newAccessEnv(t)
	if rec := e.putPolicy(strings.NewReader(setsAccessPolicy)); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	raw := e.rawDB()
	for _, id := range []string{e.r.id, e.b.id} {
		if _, err := raw.Exec(`UPDATE agents SET origin = ? WHERE id = ?`, string(contract.AgentOriginEnrollment), id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := raw.Exec(`UPDATE agents SET profile_id = (SELECT profile_id FROM agents WHERE id = ?) WHERE id = ?`, e.r.id, e.b.id); err != nil {
		t.Fatal(err)
	}
	plan := e.plan(api.AccessIntent{Action: "split_profile", AgentID: e.b.id, NewProfile: "solo"})
	if !strings.Contains(plan.DiffText, "shared/prod/cf/KEY") {
		t.Fatalf("the copy's diff does not show the inlined set entries: %q", plan.DiffText)
	}
	for _, c := range plan.Diff {
		if c.Via != "" {
			t.Errorf("a copy is not a share, but a row names a set: %+v", c)
		}
	}
}
