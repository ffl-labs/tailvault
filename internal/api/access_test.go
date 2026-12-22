// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

// Read-only access APIs (policy UX card C2).

const (
	canaryDNS   = "dns-CANARY-token-value-9d41"
	canaryDeep  = "dns-CANARY-deep-value-77aa"
	canaryCF    = "cf-CANARY-key-value-31bc"
	canaryDB    = "postgres://admin:CANARY-db-pass@db.example/analytics"
	canaryAgent = "agent-CANARY-generated"
)

const accessPolicy = `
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

type accessEnv struct {
	*env
	a, b, r *agent // two agents sharing profile builder, one of revealer
}

func newAccessEnv(t *testing.T) *accessEnv { return newAccessEnvWith(t) }

func newAccessEnvWith(t *testing.T, opts ...func(*api.Config)) *accessEnv {
	t.Helper()
	e := newEnv(t, opts...)
	for _, s := range []struct{ path, kind, value string }{
		{"shared/prod/dns/TOKEN", "api_key", canaryDNS},
		{"shared/prod/dns/OTHER", "api_key", canaryDNS + "-2"},
		{"shared/prod/dns/sub/DEEP", "api_key", canaryDeep},
		{"shared/prod/cf/KEY", "api_key", canaryCF},
		{"db/admin", "db_admin", canaryDB},
	} {
		if rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": s.path, "kind": s.kind, "value": s.value}), asOp("op-fresh")); rec.Code != 201 {
			t.Fatalf("seed %s: %d %s", s.path, rec.Code, rec.Body)
		}
	}
	if rec := e.putPolicy(strings.NewReader(accessPolicy)); rec.Code != 200 {
		t.Fatalf("apply policy: %d %s", rec.Code, rec.Body)
	}
	ae := &accessEnv{env: e}
	ae.a = e.bootstrap(nodeBuilder, "builder")
	ae.b = e.bootstrap(nodeOther, "builder")
	ae.r = e.bootstrap(nodeReveal, "revealer")
	// an agent-written secret the builder profile may use
	if rec := ae.a.do("POST", "/v1/agent/secrets", map[string]any{"path": "agents/builder/mine", "kind": "api_key", "value": canaryAgent, "reason": "test"}); rec.Code != 201 {
		t.Fatalf("agent create: %d %s", rec.Code, rec.Body)
	}
	return ae
}

func (e *env) opGet(target string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do("GET", target, nil, asOp("op-stale")) // reads need no step-up
}

func rowFor(rows []api.AccessRow, path string) (api.AccessRow, bool) {
	for _, r := range rows {
		if r.Path == path {
			return r, true
		}
	}
	return api.AccessRow{}, false
}

func profileReach(v api.AccessSecretView, name string) (api.AccessProfileReach, bool) {
	for _, p := range v.Profiles {
		if p.Profile == name {
			return p, true
		}
	}
	return api.AccessProfileReach{}, false
}

func TestAccessSecretView(t *testing.T) {
	e := newAccessEnv(t)
	if err := saveProtected(e.env, "shared/prod/cf/*"); err != nil {
		t.Fatal(err)
	}

	// approval wins: TOKEN is covered by an immediate folder entry and an ask entry
	rec := e.opGet("/v1/access/secret?path=shared/prod/dns/TOKEN")
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	v := decode[api.AccessSecretView](t, rec)
	b, ok := profileReach(v, "builder")
	if !ok || len(b.Rows) != 1 || b.Rows[0].Tier != "ask" || b.Rows[0].Via != "shared/prod/dns/TOKEN" || b.Rows[0].Class != "operator" || !b.Rows[0].Protected {
		t.Fatalf("builder row: %+v", b)
	}
	if b.Counts != (api.AccessCounts{Ask: 1, Of: 1}) {
		t.Fatalf("counts: %+v", b.Counts)
	}
	if _, ok := profileReach(v, "revealer"); ok {
		t.Fatal("revealer must not reach dns/TOKEN")
	}
	if !slices.Equal(v.NoAccess, []string{"idle", "revealer"}) {
		t.Fatalf("no_access: %v", v.NoAccess)
	}
	if v.PolicyVersion != 1 || v.PolicySHA256 == "" || !v.Protected || v.Scope != "secret" {
		t.Fatalf("header: %+v", v)
	}

	// shared profile: both builder agents are listed, with their binding origin
	if len(b.Agents) != 2 || b.Agents[0].Origin != "legacy" {
		t.Fatalf("agents: %+v", b.Agents)
	}

	// the immediate entry decides OTHER
	v = decode[api.AccessSecretView](t, e.opGet("/v1/access/secret?path=shared/prod/dns/OTHER"))
	if b, _ = profileReach(v, "builder"); len(b.Rows) != 1 || b.Rows[0].Tier != "immediate" || b.Rows[0].Via != "shared/prod/dns/*" || v.Protected {
		t.Fatalf("OTHER: %+v", v)
	}

	// protected via the stored list
	v = decode[api.AccessSecretView](t, e.opGet("/v1/access/secret?path=shared/prod/cf/KEY"))
	if r, ok := profileReach(v, "revealer"); !ok || r.Rows[0].Tier != "immediate" || !v.Protected || !r.Rows[0].Protected {
		t.Fatalf("cf/KEY: %+v", v)
	}

	// ssh_ca/db_admin: never released, so no profile reaches it even when named
	v = decode[api.AccessSecretView](t, e.opGet("/v1/access/secret?path=db/admin"))
	if len(v.Profiles) != 0 || len(v.Secrets) != 1 || !v.Secrets[0].NeverReleased || v.Secrets[0].Kind != "db_admin" {
		t.Fatalf("db/admin: %+v", v)
	}

	// agent-written secret: class agent_written, via use.paths
	v = decode[api.AccessSecretView](t, e.opGet("/v1/access/secret?path=agents/builder/mine"))
	if b, _ = profileReach(v, "builder"); len(b.Rows) != 1 || b.Rows[0].Class != "agent_written" || b.Rows[0].Tier != "" || b.Rows[0].Via != "agents/builder/**" || b.Rows[0].Origin != "agent" {
		t.Fatalf("agent-written: %+v", v)
	}

	// folder: direct children only, subfolders listed, counts over the children
	v = decode[api.AccessSecretView](t, e.opGet("/v1/access/secret?path=shared/prod/dns&scope=folder"))
	if b, _ = profileReach(v, "builder"); v.Scope != "folder" || len(v.Secrets) != 2 || b.Counts != (api.AccessCounts{Immediate: 1, Ask: 1, Of: 2}) ||
		!slices.Equal(v.Subfolders, []string{"shared/prod/dns/sub"}) {
		t.Fatalf("folder: %+v", v)
	}
	if _, ok := rowFor(b.Rows, "shared/prod/dns/sub/DEEP"); ok {
		t.Fatal("a folder/* entry must not cover a subfolder")
	}

	// errors
	for target, code := range map[string]contract.ErrorCode{
		"/v1/access/secret":                                   contract.CodeInvalidRequest,
		"/v1/access/secret?path=":                             contract.CodeInvalidRequest,
		"/v1/access/secret?path=shared/prod/dns/*":            contract.CodeInvalidRequest,
		"/v1/access/secret?path=a/../b":                       contract.CodeInvalidRequest,
		"/v1/access/secret?path=/shared/prod":                 contract.CodeInvalidRequest,
		"/v1/access/secret?path=shared/prod&scope=everything": contract.CodeInvalidRequest,
		"/v1/access/secret?path=shared/prod/dns/NOPE":         contract.CodeNotFound,
		"/v1/access/secret?path=nope/nothing&scope=folder":    contract.CodeNotFound,
	} {
		wantCode(t, e.opGet(target), code)
	}
}

func TestAccessAgentView(t *testing.T) {
	e := newAccessEnv(t)
	rec := e.opGet("/v1/access/agent/" + e.a.id)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	v := decode[api.AccessAgentView](t, rec)
	if v.Agent.ID != e.a.id || v.Binding.Origin != "legacy" || !v.Binding.ViaACL || v.Binding.CanChangeProfile || v.Binding.Profile != "builder" || !v.ProfileInPolicy {
		t.Fatalf("agent/binding: %+v", v)
	}
	if len(v.SharedWith) != 1 || v.SharedWith[0].ID != e.b.id {
		t.Fatalf("shared_with: %+v", v.SharedWith)
	}
	if len(v.Tiers.Ask) != 1 || v.Tiers.Ask[0].Path != "shared/prod/dns/TOKEN" || v.Tiers.Ask[0].Via != "shared/prod/dns/TOKEN" {
		t.Fatalf("ask: %+v", v.Tiers.Ask)
	}
	if len(v.Tiers.Immediate) != 1 || v.Tiers.Immediate[0].Path != "shared/prod/dns/OTHER" || v.Tiers.Immediate[0].Via != "shared/prod/dns/*" {
		t.Fatalf("immediate: %+v", v.Tiers.Immediate)
	}
	if len(v.Tiers.AgentWritten) != 1 || v.Tiers.AgentWritten[0].Path != "agents/builder/mine" {
		t.Fatalf("agent_written: %+v", v.Tiers.AgentWritten)
	}
	if v.Counts.Ask != 1 || v.Counts.Immediate != 1 || v.Counts.AgentWritten != 1 || v.Counts.Of != 6 {
		t.Fatalf("counts: %+v", v.Counts)
	}
	if !slices.Equal(v.Write.CreatePaths, []string{"agents/builder/**"}) || v.Write.CreateActivate != "auto" || v.Leases != 1 || v.Services != 0 {
		t.Fatalf("write/leases: %+v", v)
	}

	// a different profile: db_admin is never released even when granted
	rv := decode[api.AccessAgentView](t, e.opGet("/v1/access/agent/"+e.r.id))
	if len(rv.Tiers.Immediate) != 1 || rv.Tiers.Immediate[0].Path != "shared/prod/cf/KEY" || len(rv.SharedWith) != 0 {
		t.Fatalf("revealer: %+v", rv)
	}

	// a revoked agent reaches nothing; its profile-mates no longer list it
	if rec := e.do("POST", "/v1/agents/"+e.b.id+"/revoke", nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	bv := decode[api.AccessAgentView](t, e.opGet("/v1/access/agent/"+e.b.id))
	if bv.Counts.Ask+bv.Counts.Immediate+bv.Counts.AgentWritten != 0 || len(bv.Tiers.Ask) != 0 || bv.Agent.Status != "revoked" {
		t.Fatalf("revoked: %+v", bv)
	}
	if av := decode[api.AccessAgentView](t, e.opGet("/v1/access/agent/"+e.a.id)); len(av.SharedWith) != 0 {
		t.Fatalf("revoked agent still shared: %+v", av.SharedWith)
	}

	wantCode(t, e.opGet("/v1/access/agent/agt_nope"), contract.CodeNotFound)
}

func TestAccessAgentViewEnrollmentOrigin(t *testing.T) {
	e := newAccessEnv(t)
	ctx := context.Background()
	ag, err := e.st.GetAgent(ctx, e.r.id)
	if err != nil {
		t.Fatal(err)
	}
	// the binding data follows the row's origin; flip it in the store to prove it is read from there
	raw := e.rawDB()
	if _, err := raw.Exec(`UPDATE agents SET origin = ? WHERE id = ?`, string(contract.AgentOriginEnrollment), ag.ID); err != nil {
		t.Skipf("agents.origin column not writable here: %v", err)
	}
	v := decode[api.AccessAgentView](t, e.opGet("/v1/access/agent/"+e.r.id))
	if v.Binding.Origin != "enrollment" || v.Binding.ViaACL || !v.Binding.CanChangeProfile || v.Agent.Origin != "enrollment" {
		t.Fatalf("binding: %+v", v.Binding)
	}
}

func TestAccessProtectedList(t *testing.T) {
	e := newAccessEnv(t)
	v := decode[api.AccessProtected](t, e.opGet("/v1/access/protected"))
	if len(v.Entries) != 0 || len(v.Inferred) != 1 || v.Inferred[0].Entry != "shared/prod/dns/TOKEN" || !slices.Equal(v.Inferred[0].Profiles, []string{"builder"}) || v.PolicyVersion != 1 {
		t.Fatalf("before: %+v", v)
	}
	if err := saveProtected(e.env, "shared/prod/cf/*", "db/admin"); err != nil {
		t.Fatal(err)
	}
	v = decode[api.AccessProtected](t, e.opGet("/v1/access/protected"))
	if !slices.Equal(v.Entries, []string{"db/admin", "shared/prod/cf/*"}) {
		t.Fatalf("after: %+v", v)
	}
	// a corrupt stored list fails closed rather than shrinking the protected set
	if err := e.st.PutSystem(context.Background(), policy.ProtectedPathsKey, []byte(`{"not":"a list"}`)); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/v1/access/protected", "/v1/access/secret?path=shared/prod/dns/TOKEN", "/v1/access/agent/" + e.a.id} {
		wantCode(t, e.opGet(target), contract.CodeInternal)
	}
}

func saveProtected(e *env, entries ...string) error {
	_, err := policy.SaveProtectedPaths(context.Background(), e.st, entries)
	return err
}

func (e *accessEnv) routes() []string {
	return []string{
		"/v1/access/secret?path=shared/prod/dns/TOKEN",
		"/v1/access/secret?path=shared/prod/dns&scope=folder",
		"/v1/access/agent/" + e.a.id,
		"/v1/access/protected",
	}
}

// TestAccessAuthzMatrix: every new route is operator-session only. An agent
// credential, an anonymous tailnet peer and a request with no session are all
// refused, and nothing the routes do changes state.
func TestAccessAuthzMatrix(t *testing.T) {
	e := newAccessEnv(t)
	sp := loadSpec(t)
	// the matrix covers every access route the spec declares, not a hand-kept list
	declared := 0
	for _, op := range allOps(sp) {
		if strings.HasPrefix(op.path, "/v1/access/") && !strings.HasPrefix(op.path, "/v1/access/changes/") && !strings.HasPrefix(op.path, "/v1/access/requests") { // changes: access_changes_test.go; requests: access_requests_test.go
			declared++
		}
	}
	if declared != 3 {
		t.Fatalf("spec declares %d /v1/access operations, matrix covers 3: extend routes()", declared)
	}
	auditBefore := e.auditCount()
	verBefore := e.engine.Current().Version

	for _, target := range e.routes() {
		for _, c := range []struct {
			who  string
			opts []reqOpt
			want int
			code contract.ErrorCode
		}{
			{"agent token", e.a.sign("GET", target, nil), 403, contract.CodeNotGranted},
			{"agent of another profile", e.r.sign("GET", target, nil), 403, contract.CodeNotGranted},
			{"no session", []reqOpt{from(nodeStranger)}, 401, contract.CodeSessionExpired},
			{"unknown session", []reqOpt{withHeader("Cookie", contract.OperatorCookie+"=nope")}, 401, contract.CodeSessionExpired},
			{"operator", []reqOpt{asOp("op-stale")}, 200, ""},
			{"operator, fresh", []reqOpt{asOp("op-fresh")}, 200, ""},
		} {
			rec := e.do("GET", target, nil, c.opts...)
			if rec.Code != c.want {
				t.Fatalf("%s as %s: %d, want %d: %s", target, c.who, rec.Code, c.want, rec.Body)
			}
			if c.code != "" {
				wantCode(t, rec, c.code)
			}
		}
		// an agent token alongside an operator cookie is still an agent credential on an operator route
		rec := e.do("GET", target, nil, append(e.a.sign("GET", target, nil), asOp("nope"))...)
		if rec.Code == 200 {
			t.Fatalf("%s: agent credential plus a bogus cookie got 200", target)
		}
		// writes are not routed at all
		for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
			rec := e.do(m, strings.SplitN(target, "?", 2)[0], strings.NewReader("{}"), asOp("op-fresh"), withHeader("Content-Type", "application/json"))
			if rec.Code != 404 && rec.Code != 405 {
				t.Fatalf("%s %s: %d, want 404/405", m, target, rec.Code)
			}
		}
	}
	if got := e.auditCount(); got != auditBefore {
		t.Fatalf("read-only routes wrote %d audit events", got-auditBefore)
	}
	if v := e.engine.Current().Version; v != verBefore {
		t.Fatalf("policy version moved %d -> %d", verBefore, v)
	}
}

func (e *env) auditCount() int {
	e.t.Helper()
	rec := e.do("GET", "/v1/audit?limit=1000", nil, asOp("op-stale"))
	if rec.Code != 200 {
		e.t.Fatalf("audit: %d %s", rec.Code, rec.Body)
	}
	var evs []json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &evs); err != nil {
		e.t.Fatal(err)
	}
	return len(evs)
}

// TestAccessCanary: seeded secret values are absent from every new response
// (success and error) and from every audit event; no response has a key that
// could carry a value.
func TestAccessCanary(t *testing.T) {
	e := newAccessEnv(t)
	canaries := []string{canaryDNS, canaryDeep, canaryCF, canaryDB, canaryAgent, "CANARY"}
	targets := append(e.routes(),
		"/v1/access/secret?path=db/admin", "/v1/access/secret?path=agents/builder/mine", "/v1/access/secret?path=shared/prod/dns/NOPE",
		"/v1/access/secret?path=shared/prod", "/v1/access/secret?path=shared/prod&scope=folder", "/v1/access/agent/"+e.r.id, "/v1/access/agent/"+e.b.id)
	if err := saveProtected(e.env, "shared/prod/cf/*"); err != nil {
		t.Fatal(err)
	}
	forbiddenKeys := []string{"value", "values", "secret_value", "envelope", "ciphertext", "nonce", "fingerprint", "token", "password", "reveal"}
	for _, target := range targets {
		for _, opts := range [][]reqOpt{{asOp("op-stale")}, e.a.sign("GET", target, nil), {from(nodeStranger)}} {
			rec := e.do("GET", target, nil, opts...)
			body := rec.Body.String()
			for _, c := range canaries {
				if strings.Contains(body, c) {
					t.Fatalf("%s: response contains canary %q: %s", target, c, body)
				}
			}
			if rec.Code == 200 {
				var any any
				if err := json.Unmarshal(rec.Body.Bytes(), &any); err != nil {
					t.Fatal(err)
				}
				walkKeys(any, func(k string) {
					if slices.Contains(forbiddenKeys, k) {
						t.Errorf("%s: response has key %q", target, k)
					}
				})
			}
		}
	}
	// every audit event, from the seeding and the refused agent calls above
	rec := e.do("GET", "/v1/audit?limit=1000", nil, asOp("op-stale"))
	for _, c := range canaries[:5] {
		if strings.Contains(rec.Body.String(), c) {
			t.Fatalf("audit log contains canary %q", c)
		}
	}
}

func walkKeys(v any, f func(string)) {
	switch x := v.(type) {
	case map[string]any:
		for k, c := range x {
			f(k)
			walkKeys(c, f)
		}
	case []any:
		for _, c := range x {
			walkKeys(c, f)
		}
	}
}

// ---- drift ----

// jsonFieldNames returns the JSON property names of a Go type, recursing into
// struct, slice and pointer fields, as dotted paths.
func jsonFields(t reflect.Type, prefix string, out map[string]bool) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return
	}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		out[prefix+name] = true
		jsonFields(f.Type, prefix+name+".", out)
	}
}

func schemaFields(sp *spec, s map[string]any, prefix string, out map[string]bool) {
	s = sp.resolveSchema(s)
	if items, ok := s["items"].(map[string]any); ok {
		schemaFields(sp, items, prefix, out)
		return
	}
	props, _ := s["properties"].(map[string]any)
	for name, p := range props {
		out[prefix+name] = true
		if pm, ok := p.(map[string]any); ok {
			schemaFields(sp, pm, prefix+name+".", out)
		}
	}
}

// TestAccessTypesMatchOpenAPI: the Go response types and the OpenAPI schemas
// name exactly the same fields, so neither can drift silently; and no new
// schema has a property that could carry a secret value.
func TestAccessTypesMatchOpenAPI(t *testing.T) {
	sp := loadSpec(t)
	for schema, typ := range map[string]reflect.Type{
		"AccessSecretView":         reflect.TypeOf(api.AccessSecretView{}),
		"AccessAgentView":          reflect.TypeOf(api.AccessAgentView{}),
		"AccessProtected":          reflect.TypeOf(api.AccessProtected{}),
		"AccessIntent":             reflect.TypeOf(api.AccessIntent{}),
		"AccessChangePlan":         reflect.TypeOf(api.AccessChangePlan{}),
		"AccessChangeApplied":      reflect.TypeOf(api.AccessChangeApplied{}),
		"AccessChangeApplyRequest": reflect.TypeOf(api.AccessChangeApplyRequest{}),
		"AccessRequestPlan":        reflect.TypeOf(api.AccessRequestPlan{}),
		"AccessRequestAdminView":   reflect.TypeOf(api.AccessRequestAdminView{}),
		"AccessRequestApproval":    reflect.TypeOf(api.AccessRequestApproval{}),
		"AccessRequest":            reflect.TypeOf(contract.AccessRequest{}),
		"AccessRequestCreate":      reflect.TypeOf(contract.AccessRequestCreate{}),
	} {
		want, got := map[string]bool{}, map[string]bool{}
		jsonFields(typ, "", got)
		root, _ := sp.at("components", "schemas", schema).(map[string]any)
		if root == nil {
			t.Fatalf("schema %s missing", schema)
		}
		schemaFields(sp, root, "", want)
		for k := range want {
			if !got[k] {
				t.Errorf("%s: OpenAPI has %q, the Go type does not", schema, k)
			}
		}
		for k := range got {
			if !want[k] {
				t.Errorf("%s: the Go type has %q, OpenAPI does not", schema, k)
			}
		}
		for k := range want {
			last := k[strings.LastIndex(k, ".")+1:]
			if last == "value" || strings.Contains(last, "secret_value") || last == "envelope" {
				t.Errorf("%s: property %q could carry a secret value", schema, k)
			}
		}
	}
	// every route is registered as an operator route in the spec
	for _, op := range allOps(sp) {
		if !strings.HasPrefix(op.path, "/v1/access/") {
			continue
		}
		decision := strings.HasPrefix(op.path, "/v1/access/requests/") && (strings.HasSuffix(op.path, "/approve") || strings.HasSuffix(op.path, "/reject")) // C10 operator decisions
		if !slices.Contains(op.tags, "admin") || (op.method != strings.ToLower(http.MethodGet) && !strings.HasPrefix(op.path, "/v1/access/changes/") && !decision) {
			t.Errorf("%s %s: want a GET tagged admin (or a changes POST, or a request decision)", op.method, op.path)
		}
		sec, _ := sp.at("paths", op.path, op.method, "security").([]any)
		if len(sec) != 1 || !reflect.DeepEqual(sec[0], map[string]any{"operatorSession": []any{}}) {
			t.Errorf("%s %s: security must be operatorSession only: %v", op.method, op.path, sec)
		}
	}
}

// accessScenarios are the contract scenarios (responses validated against the
// OpenAPI schemas) for the access operations.
func accessScenarios() map[string]scenario {
	mk := func(t *testing.T) *env { return newAccessEnv(t).env }
	return map[string]scenario{
		"getAccessSecret": {env: mk, calls: func(*testing.T, *env, *agent) []call {
			return []call{
				{method: "GET", target: "/v1/access/secret?path=shared/prod/dns/TOKEN", who: "opstale", expect: 200},
				{method: "GET", target: "/v1/access/secret?path=shared/prod/dns&scope=folder", who: "opstale", expect: 200},
				{method: "GET", target: "/v1/access/secret?path=db/admin", who: "op", expect: 200},
				{method: "GET", target: "/v1/access/secret?path=nope/nope", who: "opstale", expect: 404},
				{method: "GET", target: "/v1/access/secret?path=a/*", who: "opstale", expect: 400},
				{method: "GET", target: "/v1/access/secret?path=shared/prod/dns/TOKEN", who: "agent", expect: 403},
				{method: "GET", target: "/v1/access/secret?path=shared/prod/dns/TOKEN", who: "anon", expect: 401},
			}
		}},
		"getAccessAgent": {env: mk, calls: func(_ *testing.T, _ *env, a *agent) []call {
			return []call{
				{method: "GET", target: "/v1/access/agent/" + a.id, who: "opstale", expect: 200},
				{method: "GET", target: "/v1/access/agent/agt_nope", who: "opstale", expect: 404},
				{method: "GET", target: "/v1/access/agent/" + a.id, who: "agent", expect: 403},
				{method: "GET", target: "/v1/access/agent/" + a.id, who: "anon", expect: 401},
			}
		}},
		"getAccessProtected": {env: mk, calls: func(*testing.T, *env, *agent) []call {
			return []call{
				{method: "GET", target: "/v1/access/protected", who: "opstale", expect: 200},
				{method: "GET", target: "/v1/access/protected", who: "agent", expect: 403},
				{method: "GET", target: "/v1/access/protected", who: "anon", expect: 401},
			}
		}},
	}
}
