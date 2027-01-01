// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// A write folder gives one agent's profile create, rotate and use on a chosen folder,
// in one reviewed change. Fixture: profile revealer has no write rules; profile builder
// writes agents/builder/** with automatic activation and is shared by two agents.

func (e *env) mkOperatorSecret(path string) *struct{ code int } {
	e.t.Helper()
	rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": path, "kind": "api_key", "value": "folder-CANARY-" + path}), asOp("op-fresh"))
	return &struct{ code int }{rec.Code}
}

func TestWriteFolderSetsAllThreeLists(t *testing.T) {
	e := newAccessEnv(t)
	in := api.AccessIntent{Action: "write_folder", AgentID: e.r.id, Folder: "team/builds"}
	plan := e.plan(in)
	if plan.Profile != "revealer" || plan.Action != "write_folder" || len(plan.Notes) != 1 || !strings.Contains(plan.Notes[0], "team/builds/") {
		t.Fatalf("plan: %+v", plan)
	}
	if plan.Reach.TotalNewlyUsable != 0 {
		t.Fatalf("a write folder of an empty folder makes nothing usable now: %+v", plan.Reach)
	}
	if slices.Contains(plan.Flags, "auto_activate") {
		t.Fatalf("approve is the default: %v", plan.Flags)
	}
	wantCode(t, e.applyRec("op-stale", in, plan.PlanDigest), contract.CodeStepUpRequired) // a passkey for every change
	if rec := e.applyRec("op-fresh", in, plan.PlanDigest); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	sec := e.engine.Current().Profiles["revealer"].Secrets
	g := []string{"team/builds/**"}
	if !slices.Equal(sec.Create.Paths, g) || !slices.Equal(sec.Rotate.Paths, g) || !slices.Equal(sec.Use.Paths, g) ||
		sec.Create.Activate != "approve" || sec.Rotate.Activate != "approve" {
		t.Fatalf("rules: %+v", sec)
	}
	if !slices.Equal(sec.Use.OperatorPaths, []string{"db/admin", "shared/prod/cf/KEY"}) {
		t.Fatalf("operator_paths touched: %v", sec.Use.OperatorPaths)
	}
	evs := e.auditEvents("access.change")
	last := evs[len(evs)-1]
	if last.Meta["action"] != "write_folder" || last.Meta["folder"] != "team/builds" || last.Meta["agent_id"] != e.r.id {
		t.Fatalf("audit: %+v", last.Meta)
	}
	wantCode(t, e.previewRec(in), contract.CodeConflict) // already in force
}

func TestWriteFolderNamesEveryAgentOfTheProfile(t *testing.T) {
	e := newAccessEnv(t)
	// builder is shared by two agents; its create rule is automatic, so the same activation is asked for.
	plan := e.plan(api.AccessIntent{Action: "write_folder", AgentID: e.a.id, Folder: "team/builds", Activate: "auto"})
	if plan.Profile != "builder" || len(plan.Affects.Agents) != 2 || !slices.Contains(plan.Flags, "shared_profile") || !slices.Contains(plan.Flags, "auto_activate") {
		t.Fatalf("plan: %+v", plan)
	}
	if n := plan.Notes[0]; !strings.Contains(n, "every agent of profile builder (t, t)") {
		t.Fatalf("the preview must name every agent that shares the profile: %q", n)
	}
}

func TestWriteFolderRefusals(t *testing.T) {
	e := newAccessEnv(t)
	cases := []struct {
		name, field string
		in          api.AccessIntent
	}{
		{"restricted", "folder", api.AccessIntent{Action: "write_folder", AgentID: e.r.id, Folder: "restricted/ops"}},
		{"under restricted", "folder", api.AccessIntent{Action: "write_folder", AgentID: e.r.id, Folder: "restricted/ops/deep"}},
		{"wildcard", "folder", api.AccessIntent{Action: "write_folder", AgentID: e.r.id, Folder: "team/*"}},
		{"double star", "folder", api.AccessIntent{Action: "write_folder", AgentID: e.r.id, Folder: "team/**"}},
		{"whole project", "folder", api.AccessIntent{Action: "write_folder", AgentID: e.r.id, Folder: "team"}},
		{"trailing slash", "folder", api.AccessIntent{Action: "write_folder", AgentID: e.r.id, Folder: "team/builds/"}},
		{"no folder", "folder", api.AccessIntent{Action: "write_folder", AgentID: e.r.id}},
		{"no agent", "agent_id", api.AccessIntent{Action: "write_folder", Folder: "team/builds"}},
		{"a tier", "tier", api.AccessIntent{Action: "write_folder", AgentID: e.r.id, Folder: "team/builds", Tier: "immediate"}},
		{"targets", "targets", api.AccessIntent{Action: "write_folder", AgentID: e.r.id, Folder: "team/builds", Targets: []api.AccessTarget{target("folder", "team/builds")}}},
		{"bad activate", "activate", api.AccessIntent{Action: "write_folder", AgentID: e.r.id, Folder: "team/builds", Activate: "maybe"}},
		{"folder on another action", "folder", api.AccessIntent{Action: "own_folder", AgentID: e.r.id, Folder: "team/builds"}},
		// builder writes with activate=auto: asking for approve would change that rule silently.
		{"second activation", "activate", api.AccessIntent{Action: "write_folder", AgentID: e.a.id, Folder: "team/builds"}},
		// another profile's create rule covers agents/builder/**
		{"overlaps another profile", "folder", api.AccessIntent{Action: "write_folder", AgentID: e.r.id, Folder: "agents/builder/shared"}},
	}
	for _, tc := range cases {
		p := wantCode(t, e.previewRec(tc.in), contract.CodeInvalidRequest)
		if _, ok := p.Fields[tc.field]; !ok {
			t.Errorf("%s: fields %v, want %q", tc.name, p.Fields, tc.field)
		}
	}
	// the activation refusal says what to do
	p := wantCode(t, e.previewRec(api.AccessIntent{Action: "write_folder", AgentID: e.a.id, Folder: "team/builds"}), contract.CodeInvalidRequest)
	if !strings.Contains(p.Fields["activate"], "activate=auto") || !strings.Contains(p.Fields["activate"], "policy editor") {
		t.Errorf("activation message: %q", p.Fields["activate"])
	}
	wantCode(t, e.previewRec(api.AccessIntent{Action: "write_folder", AgentID: "agt_nope", Folder: "team/builds"}), contract.CodeNotFound)
	if e.version() != 1 {
		t.Fatal("a refusal changed the policy")
	}
}

func TestWriteFolderRefusesOperatorSecretsAndNamesTheCount(t *testing.T) {
	e := newAccessEnv(t)
	for _, p := range []string{"team/builds/ONE", "team/builds/sub/TWO"} {
		if c := e.mkOperatorSecret(p); c.code != 201 {
			t.Fatalf("seed %s: %d", p, c.code)
		}
	}
	p := wantCode(t, e.previewRec(api.AccessIntent{Action: "write_folder", AgentID: e.r.id, Folder: "team/builds"}), contract.CodeInvalidRequest)
	if m := p.Fields["folder"]; !strings.Contains(m, "2 secret(s)") || strings.Contains(m, "CANARY") {
		t.Fatalf("message %q", m)
	}
	// a sibling folder is not affected by a name prefix
	if rec := e.previewRec(api.AccessIntent{Action: "write_folder", AgentID: e.r.id, Folder: "team/build"}); rec.Code != 200 {
		t.Fatalf("a folder whose name is a prefix of another: %d %s", rec.Code, rec.Body)
	}
	// an agent-written secret does not block
	rec := e.a.do("POST", "/v1/agent/secrets", map[string]any{"path": "agents/builder/notes", "kind": "api_key", "value": "x-CANARY", "reason": "test"})
	if rec.Code != 201 {
		t.Fatalf("agent create: %d %s", rec.Code, rec.Body)
	}
	if rec := e.previewRec(api.AccessIntent{Action: "write_folder", AgentID: e.a.id, Folder: "agents/builder/notes-area", Activate: "auto"}); rec.Code != 200 {
		t.Fatalf("agent-written secrets must not block: %d %s", rec.Code, rec.Body)
	}
}

func TestWriteFolderProtectedSecretsBlockToo(t *testing.T) {
	e := newAccessEnv(t)
	// a protected path keeps an agent-written secret out of an agent's rotate rule as well
	if rec := e.a.do("POST", "/v1/agent/secrets", map[string]any{"path": "agents/builder/prot/ONE", "kind": "api_key", "value": "p-CANARY", "reason": "test"}); rec.Code != 201 {
		t.Fatalf("agent create: %d %s", rec.Code, rec.Body)
	}
	if err := saveProtected(e.env, "agents/builder/prot/*"); err != nil {
		t.Fatal(err)
	}
	p := wantCode(t, e.previewRec(api.AccessIntent{Action: "write_folder", AgentID: e.a.id, Folder: "agents/builder/prot", Activate: "auto"}), contract.CodeInvalidRequest)
	if !strings.Contains(p.Fields["folder"], "1 secret(s)") {
		t.Fatalf("message %q", p.Fields["folder"])
	}
}

// Secrets that arrive in the folder later are warned about, not silently rotatable.
func TestOperatorSecretsArrivingInAWriteFolderAreWarnedAbout(t *testing.T) {
	e := newAccessEnv(t)
	in := api.AccessIntent{Action: "write_folder", AgentID: e.r.id, Folder: "team/builds"}
	if rec := e.applyRec("op-fresh", in, e.plan(in).PlanDigest); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	// create
	rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "team/builds/LATE", "kind": "api_key", "value": "late-CANARY"}), asOp("op-fresh"))
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var created struct {
		Path     string   `json:"path"`
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.Path != "team/builds/LATE" {
		t.Fatalf("created: %v %s", err, rec.Body)
	}
	if len(created.Warnings) != 1 || !strings.Contains(created.Warnings[0], "revealer") || strings.Contains(rec.Body.String(), "late-CANARY") {
		t.Fatalf("warnings: %v", created.Warnings)
	}
	// a path nobody can write to carries none
	rec = e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "team/other/QUIET", "kind": "api_key", "value": "q-CANARY"}), asOp("op-fresh"))
	if rec.Code != 201 || strings.Contains(rec.Body.String(), "warnings") {
		t.Fatalf("quiet create: %d %s", rec.Code, rec.Body)
	}
	// and the folder now refuses a second grant to another agent because it holds an operator secret
	p := wantCode(t, e.previewRec(api.AccessIntent{Action: "write_folder", AgentID: e.a.id, Folder: "team/builds", Activate: "auto"}), contract.CodeInvalidRequest)
	if _, ok := p.Fields["folder"]; !ok {
		t.Fatalf("fields %v", p.Fields)
	}
}

// ---- access requests ----

func (a *agent) fileWrite(folder string, paths ...string) *struct {
	code int
	id   string
	body string
} {
	a.e.t.Helper()
	b := fileBody(paths...)
	b.WriteFolder = folder
	rec := a.do("POST", "/v1/agent/access-requests", b)
	out := &struct {
		code int
		id   string
		body string
	}{code: rec.Code, body: rec.Body.String()}
	if rec.Code == http.StatusAccepted {
		out.id = decode[contract.AccessRequest](a.e.t, rec).ID
	}
	return out
}

func TestAccessRequestWriteFolderApprovesInOneVersion(t *testing.T) {
	e := newAccessEnv(t)
	r := e.r.fileWrite("team/builds", "shared/prod/dns/TOKEN")
	if r.code != 202 {
		t.Fatalf("file: %d %s", r.code, r.body)
	}
	pl := e.reqPlan(r.id, "ask")
	wf := pl.WriteFolder
	if wf == nil || wf.Folder != "team/builds" || len(wf.Flags) != 0 || wf.Activate != "approve" || len(wf.Agents) != 1 {
		t.Fatalf("write block: %+v", wf)
	}
	if !pl.Approvable || !slices.Equal(pl.GrantPaths, []string{"shared/prod/dns/TOKEN"}) {
		t.Fatalf("plan: %+v", pl)
	}
	before := e.version()
	rec := e.approveReq("op-fresh", r.id, pl)
	if rec.Code != 200 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	v := decode[api.AccessRequestAdminView](t, rec)
	if v.Status != "approved" || !v.WriteGranted || v.WriteFolder != "team/builds" || v.AppliedVersion != before+1 || e.version() != before+1 {
		t.Fatalf("view: %+v (version %d -> %d)", v, before, e.version())
	}
	sec := e.engine.Current().Profiles["revealer"].Secrets
	g := []string{"team/builds/**"}
	if !slices.Equal(sec.Create.Paths, g) || !slices.Equal(sec.Rotate.Paths, g) || !slices.Contains(sec.Use.Paths, "team/builds/**") ||
		!slices.Contains(sec.Use.ApproveOperatorPaths, "shared/prod/dns/TOKEN") || sec.Create.Activate != "approve" {
		t.Fatalf("rules: %+v", sec)
	}
	if n := len(e.auditEvents("access.request.approve")); n != 1 {
		t.Fatalf("approve events: %d", n)
	}
	if ev := e.auditEvents("access.request.approve")[0]; ev.Meta["write_folder"] != "team/builds" {
		t.Fatalf("audit: %+v", ev.Meta)
	}
	// the write folder does not release operator secrets: only the named grant is newly usable
	if _, ok := e.reachTier("revealer", "shared/prod/dns/OTHER", "secret"); ok {
		t.Fatal("a write folder released an operator secret")
	}
}

func TestAccessRequestWriteFolderOnly(t *testing.T) {
	e := newAccessEnv(t)
	r := e.r.fileWrite("team/builds")
	if r.code != 202 {
		t.Fatalf("file: %d %s", r.code, r.body)
	}
	pl := e.reqPlan(r.id, "ask")
	if !pl.Approvable || len(pl.GrantPaths) != 0 || pl.Change == nil || pl.Change.Action != "write_folder" {
		t.Fatalf("plan: %+v", pl)
	}
	if rec := e.approveReq("op-stale", r.id, pl); rec.Code == 200 {
		t.Fatal("approved without a fresh passkey")
	}
	rec := e.approveReq("op-fresh", r.id, pl, func(b *api.AccessRequestApproval) { b.Activate = "" })
	if rec.Code != 200 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if got := e.engine.Current().Profiles["revealer"].Secrets.Rotate.Paths; !slices.Equal(got, []string{"team/builds/**"}) {
		t.Fatalf("rotate paths %v", got)
	}
}

func TestAccessRequestWriteFolderActivationIsTheOperators(t *testing.T) {
	e := newAccessEnv(t)
	r := e.r.fileWrite("team/builds")
	auto := e.opGet("/v1/access/requests/" + r.id + "/plan?tier=ask&activate=auto")
	pl := decode[api.AccessRequestPlan](t, auto)
	if pl.WriteFolder == nil || pl.WriteFolder.Activate != "auto" || !slices.Contains(pl.Change.Flags, "auto_activate") {
		t.Fatalf("plan: %+v", pl)
	}
	// the digest binds the activation: an approval with another one is stale
	wantCode(t, e.approveReq("op-fresh", r.id, pl, func(b *api.AccessRequestApproval) { b.Activate = "approve" }), contract.CodeConflict)
	wantCode(t, e.opGet("/v1/access/requests/"+r.id+"/plan?tier=ask&activate=maybe"), contract.CodeInvalidRequest)
	rec := e.approveReq("op-fresh", r.id, pl, func(b *api.AccessRequestApproval) {
		b.Activate = "auto"
		b.Acknowledge = []string{"auto_activate"}
	})
	if rec.Code != 200 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if got := e.engine.Current().Profiles["revealer"].Secrets.Create.Activate; got != "auto" {
		t.Fatalf("activate %q", got)
	}
}

func TestAccessRequestWriteFolderFlags(t *testing.T) {
	e := newAccessEnv(t)
	if c := e.mkOperatorSecret("team/builds/OPS"); c.code != 201 {
		t.Fatalf("seed: %d", c.code)
	}
	for folder, flag := range map[string]string{
		"team/builds":         "operator_secrets",
		"restricted/ops":      "restricted",
		"agents/builder/area": "overlaps_profile",
	} {
		r := e.r.fileWrite(folder)
		if r.code != 202 {
			t.Fatalf("file %s: %d %s", folder, r.code, r.body)
		}
		pl := e.reqPlan(r.id, "ask")
		if pl.WriteFolder == nil || !slices.Equal(pl.WriteFolder.Flags, []string{flag}) {
			t.Errorf("%s: write block %+v, want flag %s", folder, pl.WriteFolder, flag)
		}
		if pl.Approvable || pl.Blocked == "" {
			t.Errorf("%s: a flagged write-only request must not be approvable: %+v", folder, pl)
		}
		wantCode(t, e.approveReq("op-fresh", r.id, pl), contract.CodeConflict)
		if rec := e.rejectReq("op-fresh", r.id); rec.Code != 200 {
			t.Fatalf("reject: %d %s", rec.Code, rec.Body)
		}
	}
	// activation conflict: builder already writes with activate=auto
	r := e.a.fileWrite("team/area")
	pl := e.reqPlan(r.id, "ask")
	if pl.WriteFolder == nil || !slices.Equal(pl.WriteFolder.Flags, []string{"activation_conflict"}) || !strings.Contains(pl.WriteFolder.Detail, "activate=auto") || len(pl.WriteFolder.Agents) != 2 {
		t.Fatalf("activation conflict: %+v", pl.WriteFolder)
	}
	// the operator can pick the matching activation instead
	ok := decode[api.AccessRequestPlan](t, e.opGet("/v1/access/requests/"+r.id+"/plan?tier=ask&activate=auto"))
	if ok.WriteFolder == nil || len(ok.WriteFolder.Flags) != 0 || !ok.Approvable {
		t.Fatalf("auto plan: %+v", ok.WriteFolder)
	}
}

func TestAccessRequestFlaggedFolderDoesNotBlockTheGrants(t *testing.T) {
	e := newAccessEnv(t)
	if c := e.mkOperatorSecret("team/builds/OPS"); c.code != 201 {
		t.Fatalf("seed: %d", c.code)
	}
	r := e.r.fileWrite("team/builds", "shared/prod/dns/TOKEN")
	pl := e.reqPlan(r.id, "ask")
	if !pl.Approvable || pl.WriteFolder == nil || len(pl.WriteFolder.Flags) == 0 || pl.WriteFolder.OperatorSecrets != 1 {
		t.Fatalf("plan: %+v / %+v", pl, pl.WriteFolder)
	}
	rec := e.approveReq("op-fresh", r.id, pl)
	if rec.Code != 200 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if v := decode[api.AccessRequestAdminView](t, rec); v.WriteGranted {
		t.Fatal("a flagged folder was marked granted")
	}
	if got := e.engine.Current().Profiles["revealer"].Secrets.Rotate.Paths; len(got) != 0 {
		t.Fatalf("rotate paths %v", got)
	}
}

func TestAccessRequestWriteFolderFilingIsLexicalAndUniform(t *testing.T) {
	e, rs := newRequestEnv(t)
	if c := e.mkOperatorSecret("team/builds/OPS"); c.code != 201 {
		t.Fatalf("seed: %d", c.code)
	}
	var want shape
	var wantCalls []string
	for i, folder := range []string{"team/builds", "team/nowhere", "restricted/ops", "agents/builder/area", "team/new"} {
		rs.reset()
		r := e.r.fileWrite(folder)
		calls := rs.reset()
		if r.code != 202 {
			t.Fatalf("%s: %d %s", folder, r.code, r.body)
		}
		rec := e.r.do("GET", "/v1/agent/access-requests/"+r.id, nil)
		got := shapeOf(t, rec)
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		if len(m) != 4 { // id, status, poll_after_s, expires_at
			t.Errorf("%s: poll leaks fields: %v", folder, m)
		}
		if i == 0 {
			want, wantCalls = got, calls
		} else if got.status != want.status || !slices.Equal(got.headers, want.headers) {
			t.Errorf("%s: response differs: %+v vs %+v", folder, got, want)
		}
		if !slices.Equal(calls, wantCalls) {
			t.Errorf("%s: store calls %v differ from %v", folder, calls, wantCalls)
		}
		for _, c := range calls {
			if strings.Contains(c, "Secret") || c == "LatestPolicyDoc" || c == "GetSystem" {
				t.Errorf("%s: the filing endpoint read the vault: %v", folder, calls)
			}
		}
		if rec := e.rejectReq("op-stale", r.id); rec.Code != 200 {
			t.Fatalf("reject: %d", rec.Code)
		}
	}
}

func TestAccessRequestWriteFolderDecoding(t *testing.T) {
	e := newAccessEnv(t)
	for name, body := range map[string]any{
		"glob":                 contract.AccessRequestCreate{Reason: reqReason, WriteFolder: "team/*"},
		"double star":          contract.AccessRequestCreate{Reason: reqReason, WriteFolder: "team/**"},
		"one segment":          contract.AccessRequestCreate{Reason: reqReason, WriteFolder: "team"},
		"trailing slash":       contract.AccessRequestCreate{Reason: reqReason, WriteFolder: "team/builds/"},
		"leading slash":        contract.AccessRequestCreate{Reason: reqReason, WriteFolder: "/team/builds"},
		"dotdot":               contract.AccessRequestCreate{Reason: reqReason, WriteFolder: "team/../x"},
		"tier in the body":     `{"write_folder":"team/builds","reason":"` + reqReason + `","tier":"immediate"}`,
		"activate in the body": `{"write_folder":"team/builds","reason":"` + reqReason + `","activate":"auto"}`,
		"write_folders":        `{"write_folders":["team/builds"],"reason":"` + reqReason + `"}`,
		"an array":             `{"write_folder":["team/builds"],"reason":"` + reqReason + `"}`,
	} {
		wantCode(t, e.r.do("POST", "/v1/agent/access-requests", body), contract.CodeInvalidRequest)
		_ = name
	}
	// the cap of ten entries counts the folder
	ten := contract.AccessRequestCreate{Reason: reqReason, WriteFolder: "team/builds"}
	for i := 0; i < 10; i++ {
		ten.Paths = append(ten.Paths, contract.AccessRequestPath{Path: "shared/prod/p/S" + string(rune('a'+i))})
	}
	wantCode(t, e.r.do("POST", "/v1/agent/access-requests", ten), contract.CodeInvalidRequest)
	ten.Paths = ten.Paths[:9]
	if rec := e.r.do("POST", "/v1/agent/access-requests", ten); rec.Code != 202 {
		t.Fatalf("nine paths and a folder: %d %s", rec.Code, rec.Body)
	}
	// the same request again is the pending one; a different folder is a different request
	first := decode[contract.AccessRequest](t, e.r.do("POST", "/v1/agent/access-requests", ten))
	ten.WriteFolder = "team/other"
	second := decode[contract.AccessRequest](t, e.r.do("POST", "/v1/agent/access-requests", ten))
	if first.ID == second.ID {
		t.Fatal("a different write folder reused the pending request")
	}
}

func TestAccessRequestWriteFolderNeedsAFolderOrPaths(t *testing.T) {
	e := newAccessEnv(t)
	wantCode(t, e.r.do("POST", "/v1/agent/access-requests", contract.AccessRequestCreate{Reason: reqReason}), contract.CodeInvalidRequest)
}

// A service or lease may name a path under the chosen folder before any secret is there. An agent
// that writes the folder could then supply the value it sends, so the preview and the request
// plan name each one as a note (it does not block).

const folderUsersPolicyLease = "    services: {}\n    leases:\n      ws: { mode: dynamic, secret: team/builds/DBA, role: readonly, ttl: 10m }\n    secrets:\n      use: { operator_paths: [\"shared/prod/cf/KEY\", \"db/admin\"] }"

func (e *accessEnv) withFolderUsers(t *testing.T, policyService, lease bool) {
	t.Helper()
	doc := accessPolicy
	if lease {
		old := "    services: {}\n    secrets:\n      use: { operator_paths: [\"shared/prod/cf/KEY\", \"db/admin\"] }"
		if !strings.Contains(doc, old) {
			t.Fatal("fixture changed")
		}
		doc = strings.Replace(doc, old, folderUsersPolicyLease, 1)
	}
	if policyService {
		doc += "\nservices:\n  builds-api:\n    upstream: https://api.example.com\n    inject: { header: Authorization, format: \"Bearer {{secret}}\" }\n    secret: team/builds/SVC\n"
	}
	if rec := e.putPolicy(strings.NewReader(doc)); rec.Code != 200 {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
}

func (e *accessEnv) withStoredService(t *testing.T, secret string) {
	t.Helper()
	svc := map[string]any{"upstream": "https://api.example.com", "inject": map[string]any{"header": "Authorization", "format": "Bearer {{secret}}"}, "secret": secret}
	if rec := e.do("PUT", "/v1/services/stored-svc", jsonBody(svc), asOp("op-fresh")); rec.Code != 200 {
		t.Fatalf("stored service: %d %s", rec.Code, rec.Body)
	}
}

func TestWriteFolderNamesServicesAndLeasesThatSendASecretFromIt(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*testing.T, *accessEnv)
		want  string
	}{
		{"policy service", func(t *testing.T, e *accessEnv) { e.withFolderUsers(t, true, false) }, "policy service builds-api (team/builds/SVC)"},
		{"lease", func(t *testing.T, e *accessEnv) { e.withFolderUsers(t, false, true) }, "lease ws of profile revealer (team/builds/DBA)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newAccessEnv(t)
			c.setup(t, e)
			// preview: a note, and the change is still applicable
			in := api.AccessIntent{Action: "write_folder", AgentID: e.r.id, Folder: "team/builds"}
			plan := e.plan(in)
			if len(plan.Notes) != 2 || !strings.Contains(plan.Notes[1], c.want) || !strings.Contains(plan.Notes[1], "create or replace") {
				t.Fatalf("notes: %q", plan.Notes)
			}
			// a folder with none of them carries no such note
			if p := e.plan(api.AccessIntent{Action: "write_folder", AgentID: e.r.id, Folder: "team/other"}); len(p.Notes) != 1 {
				t.Fatalf("unrelated folder: %q", p.Notes)
			}
			// request plan: named in the write block, which still approves
			r := e.r.fileWrite("team/builds")
			if r.code != 202 {
				t.Fatalf("file: %d %s", r.code, r.body)
			}
			pl := e.reqPlan(r.id, "ask")
			wf := pl.WriteFolder
			if wf == nil || !slices.Equal(wf.SecretUsers, []string{c.want}) || len(wf.Flags) != 0 || !pl.Approvable {
				t.Fatalf("write block: %+v approvable=%v", wf, pl.Approvable)
			}
			if rec := e.approveReq("op-fresh", r.id, pl); rec.Code != 200 {
				t.Fatalf("approve: %d %s", rec.Code, rec.Body)
			}
		})
	}
}

// A stored service can only name a secret that exists, and an operator-written secret under the
// folder already refuses the grant; the request plan still names the service beside that flag.
func TestWriteFolderRequestNamesStoredServiceBesideTheOperatorSecretFlag(t *testing.T) {
	e := newAccessEnv(t)
	if c := e.mkOperatorSecret("team/builds/STORED"); c.code != 201 {
		t.Fatalf("seed: %d", c.code)
	}
	e.withStoredService(t, "team/builds/STORED")
	r := e.r.fileWrite("team/builds")
	if r.code != 202 {
		t.Fatalf("file: %d %s", r.code, r.body)
	}
	wf := e.reqPlan(r.id, "ask").WriteFolder
	if wf == nil || !slices.Equal(wf.SecretUsers, []string{"stored service stored-svc (team/builds/STORED)"}) || !slices.Equal(wf.Flags, []string{"operator_secrets"}) {
		t.Fatalf("write block: %+v", wf)
	}
}
