// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// Agent access requests (policy UX card C10, design §8). The fixture is the C2
// access environment: builder (two agents a and b; dns/* immediately, dns/TOKEN
// ask), revealer (agent r; cf/KEY, db/admin), idle (no agent).

const reqReason = "needed for the nightly deploy job"

func entry(p string) contract.AccessRequestPath {
	if f, ok := strings.CutPrefix(p, "folder:"); ok {
		return contract.AccessRequestPath{Folder: f}
	}
	return contract.AccessRequestPath{Path: p}
}

func fileBody(paths ...string) contract.AccessRequestCreate {
	b := contract.AccessRequestCreate{Reason: reqReason}
	for _, p := range paths {
		b.Paths = append(b.Paths, entry(p))
	}
	return b
}

func (a *agent) fileRequest(paths ...string) *httptest.ResponseRecorder {
	a.e.t.Helper()
	return a.do("POST", "/v1/agent/access-requests", fileBody(paths...))
}

func (a *agent) mustFile(paths ...string) contract.AccessRequest {
	a.e.t.Helper()
	rec := a.fileRequest(paths...)
	if rec.Code != http.StatusAccepted {
		a.e.t.Fatalf("file %v: %d %s", paths, rec.Code, rec.Body)
	}
	return decode[contract.AccessRequest](a.e.t, rec)
}

func (e *env) reqPlan(id, tier string) api.AccessRequestPlan {
	e.t.Helper()
	rec := e.opGet("/v1/access/requests/" + id + "/plan?tier=" + tier)
	if rec.Code != 200 {
		e.t.Fatalf("plan %s: %d %s", id, rec.Code, rec.Body)
	}
	return decode[api.AccessRequestPlan](e.t, rec)
}

func (e *env) approveReq(who, id string, pl api.AccessRequestPlan, mut ...func(*api.AccessRequestApproval)) *httptest.ResponseRecorder {
	e.t.Helper()
	b := api.AccessRequestApproval{Tier: pl.Tier, PlanDigest: pl.PlanDigest, PolicyVersion: pl.PolicyVersion, PolicySHA256: pl.PolicySHA256}
	for _, m := range mut {
		m(&b)
	}
	return e.do("POST", "/v1/access/requests/"+id+"/approve", jsonBody(b), asOp(who))
}

func (e *env) rejectReq(who, id string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do("POST", "/v1/access/requests/"+id+"/reject", jsonBody(map[string]string{"reason": "not for this job"}), asOp(who))
}

// recStore records the calls that would reveal what the vault holds.
type recStore struct {
	contract.Store
	mu    sync.Mutex
	calls []string
}

func (s *recStore) note(n string) { s.mu.Lock(); s.calls = append(s.calls, n); s.mu.Unlock() }
func (s *recStore) reset() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.calls
	s.calls = nil
	return out
}
func (s *recStore) GetSecret(ctx context.Context, id string) (contract.Secret, error) {
	s.note("GetSecret")
	return s.Store.GetSecret(ctx, id)
}
func (s *recStore) GetSecretByPath(ctx context.Context, p string) (contract.Secret, error) {
	s.note("GetSecretByPath")
	return s.Store.GetSecretByPath(ctx, p)
}
func (s *recStore) ListSecrets(ctx context.Context, prefix string) ([]contract.Secret, error) {
	s.note("ListSecrets")
	return s.Store.ListSecrets(ctx, prefix)
}
func (s *recStore) LatestPolicyDoc(ctx context.Context) (contract.PolicyDoc, error) {
	s.note("LatestPolicyDoc")
	return s.Store.LatestPolicyDoc(ctx)
}
func (s *recStore) GetSystem(ctx context.Context, k string) ([]byte, error) {
	s.note("GetSystem")
	return s.Store.GetSystem(ctx, k)
}
func (s *recStore) ListAccessRequests(ctx context.Context, f contract.AccessRequestFilter) ([]contract.AccessRequestRecord, error) {
	s.note("ListAccessRequests")
	return s.Store.ListAccessRequests(ctx, f)
}
func (s *recStore) CreateAccessRequest(ctx context.Context, r contract.AccessRequestRecord) error {
	s.note("CreateAccessRequest")
	return s.Store.CreateAccessRequest(ctx, r)
}

func newRequestEnv(t *testing.T) (*accessEnv, *recStore) {
	t.Helper()
	rs := &recStore{}
	e := newAccessEnvWith(t, func(c *api.Config) { rs.Store = c.Store; c.Store = rs })
	rs.reset()
	return e, rs
}

// ---- the oracle ----

type shape struct {
	status  int
	headers []string
	body    map[string]any
}

func shapeOf(t *testing.T, rec *httptest.ResponseRecorder) shape {
	t.Helper()
	s := shape{status: rec.Code}
	for k := range rec.Header() {
		if k != "Date" {
			s.headers = append(s.headers, k+"="+strings.Join(rec.Header()[k], ","))
		}
	}
	sort.Strings(s.headers)
	if err := json.Unmarshal(rec.Body.Bytes(), &s.body); err != nil {
		t.Fatalf("body %q: %v", rec.Body, err)
	}
	delete(s.body, "id")
	delete(s.body, "expires_at")
	return s
}

func TestAccessRequestNoExistenceOracle(t *testing.T) {
	e, rs := newRequestEnv(t)
	// An ssh_ca secret and a restricted/ secret that really exist, besides the db_admin one.
	for _, s := range []struct{ path, kind string }{{"infra/ca/ssh", "ssh_ca"}, {"restricted/ops/key", "api_key"}} {
		if rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": s.path, "kind": s.kind, "value": "oracle-CANARY-" + s.kind}), asOp("op-fresh")); rec.Code != 201 {
			t.Fatalf("seed %s: %d %s", s.path, rec.Code, rec.Body)
		}
	}
	cases := []struct{ name, path string }{
		{"existing, not granted", "shared/prod/cf/KEY"},
		{"absent", "shared/prod/nowhere/KEY"},
		{"absent, other project", "nothing/at/all"},
		{"restricted, existing", "restricted/ops/key"},
		{"restricted, absent", "restricted/absent/key"},
		{"ssh_ca", "infra/ca/ssh"},
		{"db_admin", "db/admin"},
		{"already granted, immediate", "shared/prod/dns/OTHER"},
		{"already granted, ask", "shared/prod/dns/TOKEN"},
		{"agent-written, own", "agents/builder/mine"},
		{"folder, existing", "folder:shared/prod/cf"},
		{"folder, absent", "folder:shared/prod/nowhere"},
		{"folder, restricted", "folder:restricted/ops"},
	}
	var want shape
	var wantCalls []string
	for i, tc := range cases {
		rs.reset()
		rec := e.a.fileRequest(tc.path)
		calls := rs.reset()
		if rec.Code != http.StatusAccepted {
			t.Fatalf("%s: %d %s", tc.name, rec.Code, rec.Body)
		}
		got := shapeOf(t, rec)
		if i == 0 {
			want, wantCalls = got, calls
		} else if got.status != want.status || !slices.Equal(got.headers, want.headers) || fmt.Sprint(got.body) != fmt.Sprint(want.body) {
			t.Errorf("%s: response differs from %q:\n got %+v\nwant %+v", tc.name, cases[0].name, got, want)
		}
		// Timing class: the same store work whatever the path, and none of it reads the vault.
		if !slices.Equal(calls, wantCalls) {
			t.Errorf("%s: store calls %v differ from %v", tc.name, calls, wantCalls)
		}
		for _, c := range calls {
			if strings.Contains(c, "Secret") || c == "LatestPolicyDoc" || c == "GetSystem" {
				t.Errorf("%s: the filing endpoint read the vault: %v", tc.name, calls)
			}
		}
		// The agent's poll reveals nothing either: id, status, poll_after_s, expires_at.
		id := decode[contract.AccessRequest](t, rec).ID
		poll := e.a.do("GET", "/v1/agent/access-requests/"+id, nil)
		var m map[string]any
		_ = json.Unmarshal(poll.Body.Bytes(), &m)
		if poll.Code != 200 || len(m) != 4 || m["status"] != "pending" {
			t.Errorf("%s: poll %d %v", tc.name, poll.Code, m)
		}
		if rec := e.rejectReq("op-stale", id); rec.Code != 200 { // free a pending slot
			t.Fatalf("reject: %d %s", rec.Code, rec.Body)
		}
	}
	// Positive control: the recording store does see the vault when the OPERATOR plans.
	id := e.a.mustFile("shared/prod/cf/KEY").ID
	rs.reset()
	e.reqPlan(id, "ask")
	if c := strings.Join(rs.reset(), ","); !strings.Contains(c, "ListSecrets") {
		t.Fatalf("recording store saw no secret read during planning: %s", c)
	}
}

func TestAccessRequestLexicalValidation(t *testing.T) {
	e := newAccessEnv(t)
	long := strings.Repeat("a", 201)
	many := contract.AccessRequestCreate{Reason: reqReason}
	for i := 0; i < 11; i++ {
		many.Paths = append(many.Paths, contract.AccessRequestPath{Path: fmt.Sprintf("shared/prod/p/S%d", i)})
	}
	cases := []struct {
		name string
		body any
	}{
		{"glob", fileBody("shared/prod/*")},
		{"double star", fileBody("shared/**")},
		{"folder glob", fileBody("folder:shared/prod/*")},
		{"one segment", fileBody("shared")},
		{"leading slash", fileBody("/shared/prod/x")},
		{"trailing slash", fileBody("shared/prod/")},
		{"dotdot", fileBody("shared/../x")},
		{"space", fileBody("shared/prod/a b")},
		{"too long", fileBody(long + "/x")},
		{"too many", many},
		{"none", contract.AccessRequestCreate{Reason: reqReason}},
		{"path and folder", contract.AccessRequestCreate{Reason: reqReason, Paths: []contract.AccessRequestPath{{Path: "a/b", Folder: "c/d"}}}},
		{"neither", contract.AccessRequestCreate{Reason: reqReason, Paths: []contract.AccessRequestPath{{}}}},
		{"no reason", contract.AccessRequestCreate{Paths: []contract.AccessRequestPath{{Path: "a/b"}}}},
		{"short reason", contract.AccessRequestCreate{Reason: "short", Paths: []contract.AccessRequestPath{{Path: "a/b"}}}},
		{"control char", contract.AccessRequestCreate{Reason: "bad\x00reason text", Paths: []contract.AccessRequestPath{{Path: "a/b"}}}},
		{"bidi override", contract.AccessRequestCreate{Reason: "deploy job needs it \u202Eevil\u202C ok", Paths: []contract.AccessRequestPath{{Path: "a/b"}}}},
		{"zero width", contract.AccessRequestCreate{Reason: "deploy job\u200B needs it today", Paths: []contract.AccessRequestPath{{Path: "a/b"}}}},
		{"bidi isolate", contract.AccessRequestCreate{Reason: "deploy job \u2066needs\u2069 it today", Paths: []contract.AccessRequestPath{{Path: "a/b"}}}},
		{"bom", contract.AccessRequestCreate{Reason: "\uFEFFdeploy job needs it today", Paths: []contract.AccessRequestPath{{Path: "a/b"}}}},
		{"tier from the agent", `{"paths":[{"path":"a/b"}],"reason":"` + reqReason + `","tier":"immediate"}`},
		{"policy text", `{"paths":[{"path":"a/b"}],"reason":"` + reqReason + `","policy":"profiles: {}"}`},
	}
	for _, tc := range cases {
		rec := e.a.do("POST", "/v1/agent/access-requests", tc.body)
		if p := wantCode(t, rec, contract.CodeInvalidRequest); strings.Contains(p.Detail, "exist") {
			t.Errorf("%s: detail hints at the vault: %q", tc.name, p.Detail)
		}
	}
	// A reason in the Reason header is accepted, the body one wins.
	rec := e.a.do("POST", "/v1/agent/access-requests", contract.AccessRequestCreate{Paths: []contract.AccessRequestPath{{Path: "shared/prod/cf/KEY"}}},
		withHeader(contract.HeaderReason, reqReason))
	if rec.Code != 202 {
		t.Fatalf("header reason: %d %s", rec.Code, rec.Body)
	}
	if n := len(e.auditEvents("access.request.create")); n != 1 {
		t.Fatalf("rejected requests must not be audited as created: %d events", n)
	}
}

// ---- limits ----

func TestAccessRequestFloodLimits(t *testing.T) {
	e := newAccessEnv(t)
	var ids []string
	for i := 0; i < contract.AccessRequestMaxPending; i++ {
		ids = append(ids, e.a.mustFile(fmt.Sprintf("shared/prod/flood/S%d", i)).ID)
	}
	// the 4th distinct request is refused, with a retry hint
	rec := e.a.fileRequest("shared/prod/flood/S9")
	p := wantCode(t, rec, contract.CodeRateLimited)
	if p.RetryAfterS < 1 || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("no retry hint: %+v %v", p, rec.Header())
	}
	// an identical re-request is the pending one, even at the cap
	if got := e.a.mustFile("shared/prod/flood/S1").ID; got != ids[1] {
		t.Fatalf("identical re-request got %s, want %s", got, ids[1])
	}
	// the cap is per agent
	if rec := e.b.fileRequest("shared/prod/flood/S9"); rec.Code != 202 {
		t.Fatalf("other agent: %d %s", rec.Code, rec.Body)
	}
	// a decision frees a slot
	if rec := e.rejectReq("op-stale", ids[0]); rec.Code != 200 {
		t.Fatalf("reject: %d %s", rec.Code, rec.Body)
	}
	if rec := e.a.fileRequest("shared/prod/flood/S9"); rec.Code != 202 {
		t.Fatalf("after a decision: %d %s", rec.Code, rec.Body)
	}
	// the refusals are audited, coalesced to one per minute
	for i := 0; i < 5; i++ {
		wantCode(t, e.a.fileRequest("shared/prod/flood/S8"), contract.CodeRateLimited)
	}
	if n := len(e.auditEvents("access.request.create")); n < 4 {
		t.Fatalf("audit: %d", n)
	}
	denied := 0
	for _, ev := range e.auditEvents("access.request.create") {
		if ev.Decision == "deny" {
			denied++
		}
	}
	if denied != 1 {
		t.Fatalf("denials audited: %d, want 1", denied)
	}
}

func TestAccessRequestHourlyLimit(t *testing.T) {
	e := newAccessEnv(t)
	for i := 0; i < contract.AccessRequestMaxPerHour; i++ {
		id := e.a.mustFile(fmt.Sprintf("shared/prod/hour/S%d", i)).ID
		if rec := e.rejectReq("op-stale", id); rec.Code != 200 { // never more than one pending: only the hourly cap bites
			t.Fatalf("reject: %d %s", rec.Code, rec.Body)
		}
	}
	rec := e.a.fileRequest("shared/prod/hour/S99")
	if p := wantCode(t, rec, contract.CodeRateLimited); p.RetryAfterS < 1 || p.RetryAfterS > 3600 {
		t.Fatalf("retry_after_s %d", p.RetryAfterS)
	}
	if rec := e.b.fileRequest("shared/prod/hour/S99"); rec.Code != 202 {
		t.Fatalf("other agent: %d %s", rec.Code, rec.Body)
	}
	e.clock.Advance(time.Hour + time.Minute)
	e.a.session() // the agent's session is shorter than that
	if rec := e.a.fileRequest("shared/prod/hour/S99"); rec.Code != 202 {
		t.Fatalf("after the hour: %d %s", rec.Code, rec.Body)
	}
}

// ---- who may call what ----

func TestAccessRequestRoutesAuth(t *testing.T) {
	e := newAccessEnv(t)
	id := e.a.mustFile("shared/prod/cf/KEY").ID
	pl := e.reqPlan(id, "ask")
	appr := api.AccessRequestApproval{Tier: "ask", PlanDigest: pl.PlanDigest, PolicyVersion: pl.PolicyVersion, PolicySHA256: pl.PolicySHA256}
	for _, r := range []struct{ method, target string }{
		{"GET", "/v1/access/requests"},
		{"GET", "/v1/access/requests/" + id},
		{"GET", "/v1/access/requests/" + id + "/plan"},
		{"POST", "/v1/access/requests/" + id + "/approve"},
		{"POST", "/v1/access/requests/" + id + "/reject"},
	} {
		// an agent credential (even the requester's own) is refused
		rec := e.a.do(r.method, r.target, appr)
		wantCode(t, rec, contract.CodeNotGranted)
		// no credential at all
		rec = e.do(r.method, r.target, jsonBody(appr), from(nodeStranger))
		if rec.Code != 401 && rec.Code != 403 {
			t.Errorf("%s %s anonymous: %d", r.method, r.target, rec.Code)
		}
	}
	// approving needs a FRESH passkey assertion
	wantCode(t, e.approveReq("op-stale", id, pl), contract.CodeStepUpRequired)
	// an operator cookie does not authenticate on the agent routes
	rec := e.do("POST", "/v1/agent/access-requests", jsonBody(fileBody("shared/prod/cf/KEY")), asOp("op-fresh"))
	if rec.Code == 202 {
		t.Fatal("operator session filed an agent request")
	}
	if rec := e.do("GET", "/v1/agent/access-requests/"+id, nil, asOp("op-fresh")); rec.Code == 200 {
		t.Fatal("operator session polled an agent request")
	}
	// nothing above changed anything
	if e.version() != 1 {
		t.Fatalf("policy version moved to %d", e.version())
	}
	var m api.AccessRequestAdminView
	_ = json.Unmarshal(e.opGet("/v1/access/requests/"+id).Body.Bytes(), &m)
	if m.Status != "pending" {
		t.Fatalf("status %s", m.Status)
	}
}

func TestAccessRequestPollIsolation(t *testing.T) {
	e := newAccessEnv(t)
	idA := e.a.mustFile("shared/prod/cf/KEY").ID
	idB := e.b.mustFile("shared/prod/cf/KEY").ID // same profile, same paths: still its own request
	if idA == idB {
		t.Fatal("agents share a request")
	}
	if rec := e.a.do("GET", "/v1/agent/access-requests/"+idA, nil); rec.Code != 200 {
		t.Fatalf("own poll: %d %s", rec.Code, rec.Body)
	}
	other := e.b.do("GET", "/v1/agent/access-requests/"+idA, nil)
	absent := e.b.do("GET", "/v1/agent/access-requests/acr_doesnotexist", nil)
	p1, p2 := wantCode(t, other, contract.CodeNotFound), wantCode(t, absent, contract.CodeNotFound)
	if p1.Detail != p2.Detail || p1.Title != p2.Title || other.Code != absent.Code {
		t.Fatalf("another agent's request is distinguishable from an absent one:\n%+v\n%+v", p1, p2)
	}
	// the revealer (another profile) neither
	wantCode(t, e.r.do("GET", "/v1/agent/access-requests/"+idB, nil), contract.CodeNotFound)
	// and the identical re-request of a path set is per agent, never someone else's request
	if got := e.b.mustFile("shared/prod/cf/KEY").ID; got != idB {
		t.Fatalf("b's identical re-request returned %s", got)
	}
}

// ---- approve ----

func TestAccessRequestApproveAndPoll(t *testing.T) {
	e := newAccessEnv(t)
	// a mixed request: grantable, un-grantable (kind), absent, restricted, already granted
	id := e.a.mustFile("shared/prod/cf/KEY", "db/admin", "shared/prod/nowhere/X", "restricted/x/y", "shared/prod/dns/TOKEN").ID
	pl := e.reqPlan(id, "ask")
	if !pl.Approvable || !slices.Equal(pl.GrantPaths, []string{"shared/prod/cf/KEY"}) || pl.Tier != "ask" || pl.Change == nil {
		t.Fatalf("plan: %+v", pl)
	}
	flags := map[string][]string{}
	for _, it := range pl.Items {
		for _, r := range it.Resolved {
			flags[r.Path] = r.Flags
		}
	}
	for p, want := range map[string]string{"shared/prod/cf/KEY": "", "db/admin": "ungrantable_kind", "shared/prod/nowhere/X": "missing_path",
		"restricted/x/y": "restricted", "shared/prod/dns/TOKEN": "already_granted"} {
		got := strings.Join(flags[p], ",")
		if got != want {
			t.Errorf("flags of %s = %q, want %q", p, got, want)
		}
	}
	if pl.Change.Profile != "builder" || len(pl.Change.Affects.Agents) != 2 || !slices.Contains(pl.Change.Flags, "shared_profile") {
		t.Fatalf("change plan: %+v", pl.Change)
	}
	// planning stores and audits nothing
	if e.version() != 1 || len(e.auditEvents("access.request.approve")) != 0 {
		t.Fatal("plan changed state")
	}
	// an immediate plan is a different plan
	if im := e.reqPlan(id, "immediate"); im.PlanDigest == pl.PlanDigest {
		t.Fatal("tier is not bound into the digest")
	}

	rec := e.approveReq("op-fresh", id, pl)
	if rec.Code != 200 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	v := decode[api.AccessRequestAdminView](t, rec)
	if v.Status != "approved" || v.Tier != "ask" || !slices.Equal(v.Granted, []string{"shared/prod/cf/KEY"}) || v.AppliedVersion != 2 || rec.Header().Get("X-Tailvault-Policy-Version") != "2" {
		t.Fatalf("approved view: %+v", v)
	}
	if tier, ok := e.reachTier("builder", "shared/prod/cf/KEY", "secret"); !ok || tier != "ask" {
		t.Fatalf("reach after approval: %q %v", tier, ok)
	}
	if tier, ok := e.reachTier("builder", "db/admin", "secret"); ok {
		t.Fatalf("db/admin became reachable (%s)", tier)
	}
	// the agent's poll: approved, and nothing else
	poll := e.a.do("GET", "/v1/agent/access-requests/"+id, nil)
	var m map[string]any
	_ = json.Unmarshal(poll.Body.Bytes(), &m)
	if poll.Code != 200 || m["status"] != "approved" || len(m) != 3 { // id, status, expires_at
		t.Fatalf("agent poll: %d %v", poll.Code, m)
	}
	// audit: access.request.create, access.request.approve (allow), policy.apply, in that order
	var seq []string
	for _, ev := range e.auditEventsAll() {
		if ev.Action == "access.request.create" || ev.Action == "access.request.approve" || ev.Action == "policy.apply" {
			seq = append(seq, ev.Action+":"+ev.Decision)
		}
	}
	if n := len(seq); n < 3 || seq[n-3] != "access.request.create:pending" || seq[n-2] != "access.request.approve:allow" || seq[n-1] != "policy.apply:allow" {
		t.Fatalf("audit sequence: %v", seq)
	}
	// decided: a second approval and a rejection are conflicts, and so is a plan
	wantCode(t, e.approveReq("op-fresh", id, pl), contract.CodeConflict)
	wantCode(t, e.rejectReq("op-fresh", id), contract.CodeConflict)
	wantCode(t, e.opGet("/v1/access/requests/"+id+"/plan"), contract.CodeConflict)
}

func (e *env) auditEventsAll() []contract.Event {
	e.t.Helper()
	return decode[[]contract.Event](e.t, e.do("GET", "/v1/audit?limit=1000", nil, asOp("op-stale")))
}

func TestAccessRequestFolderExpandsToLiteralChildren(t *testing.T) {
	e := newAccessEnv(t)
	id := e.r.mustFile("folder:shared/prod/dns").ID
	pl := e.reqPlan(id, "ask")
	want := []string{"shared/prod/dns/OTHER", "shared/prod/dns/TOKEN"} // direct children only; sub/DEEP is not one
	if !slices.Equal(pl.GrantPaths, want) {
		t.Fatalf("grant paths: %v", pl.GrantPaths)
	}
	if rec := e.approveReq("op-fresh", id, pl); rec.Code != 200 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	for _, p := range want {
		if tier, ok := e.reachTier("revealer", p, "secret"); !ok || tier != "ask" {
			t.Fatalf("%s: %q %v", p, tier, ok)
		}
	}
	if _, ok := e.reachTier("revealer", "shared/prod/dns/sub/DEEP", "secret"); ok {
		t.Fatal("a subfolder secret was granted")
	}
	// a secret created in the folder later is NOT covered: the entries are literal
	if rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "shared/prod/dns/NEWER", "kind": "api_key", "value": "later-CANARY"}), asOp("op-fresh")); rec.Code != 201 {
		t.Fatalf("seed: %d %s", rec.Code, rec.Body)
	}
	if _, ok := e.reachTier("revealer", "shared/prod/dns/NEWER", "secret"); ok {
		t.Fatal("approval covers secrets created later")
	}
}

func TestAccessRequestNothingGrantableCannotBeApproved(t *testing.T) {
	e := newAccessEnv(t)
	id := e.a.mustFile("db/admin", "restricted/a/b", "shared/prod/dns/OTHER").ID
	pl := e.reqPlan(id, "ask")
	if pl.Approvable || pl.Blocked == "" || pl.Change != nil || len(pl.GrantPaths) != 0 {
		t.Fatalf("plan: %+v", pl)
	}
	wantCode(t, e.approveReq("op-fresh", id, pl), contract.CodeConflict)
	if e.version() != 1 {
		t.Fatal("policy changed")
	}
	if rec := e.rejectReq("op-fresh", id); rec.Code != 200 {
		t.Fatalf("reject: %d %s", rec.Code, rec.Body)
	}
}

func TestAccessRequestStaleDigest(t *testing.T) {
	e := newAccessEnv(t)
	id := e.a.mustFile("shared/prod/cf/KEY").ID
	pl := e.reqPlan(id, "ask")

	// a tampered digest is a conflict and applies nothing
	bad := pl
	bad.PlanDigest = strings.Repeat("0", 64)
	wantCode(t, e.approveReq("op-fresh", id, bad), contract.CodeConflict)

	// the policy moves after the operator looked (another change lands)
	in := grantIntent("idle", "ask", target("folder", "shared/prod/dns"))
	if rec := e.applyRec("op-fresh", in, e.plan(in).PlanDigest); rec.Code != 200 {
		t.Fatalf("other change: %d %s", rec.Code, rec.Body)
	}
	before := e.version()
	rec := e.approveReq("op-fresh", id, pl)
	p := wantCode(t, rec, contract.CodeConflict)
	if !strings.Contains(p.Detail, "policy moved") || !strings.Contains(p.Detail, "nothing was applied") {
		t.Fatalf("message is not clear: %q", p.Detail)
	}
	if e.version() != before {
		t.Fatal("a stale approval changed the policy")
	}
	if _, ok := e.reachTier("builder", "shared/prod/cf/KEY", "secret"); ok {
		t.Fatal("a stale approval granted access")
	}
	// a refusal is audited as a deny, the request stays pending
	var denied bool
	for _, ev := range e.auditEvents("access.request.approve") {
		denied = denied || ev.Decision == "deny"
	}
	if !denied {
		t.Fatal("the refused approval is not in the audit log")
	}
	if v := decode[api.AccessRequestAdminView](t, e.opGet("/v1/access/requests/"+id)); v.Status != "pending" {
		t.Fatalf("status %s", v.Status)
	}
	// re-planned against the new policy, the same request approves
	pl2 := e.reqPlan(id, "ask")
	if pl2.PolicyVersion != before || pl2.PlanDigest == pl.PlanDigest {
		t.Fatalf("re-plan: %+v", pl2)
	}
	if rec := e.approveReq("op-fresh", id, pl2); rec.Code != 200 {
		t.Fatalf("approve after re-plan: %d %s", rec.Code, rec.Body)
	}
	if tier, ok := e.reachTier("builder", "shared/prod/cf/KEY", "secret"); !ok || tier != "ask" {
		t.Fatalf("reach: %q %v", tier, ok)
	}
}

func TestAccessRequestPolicyMovesTheRequestOutFromUnderIt(t *testing.T) {
	// Someone grants the path through another route before approval: the re-plan says already_granted
	// and nothing is left to approve, rather than a no-op approval.
	e := newAccessEnv(t)
	id := e.a.mustFile("shared/prod/cf/KEY").ID
	pl := e.reqPlan(id, "ask")
	in := grantIntent("builder", "ask", target("secret", "shared/prod/cf/KEY"))
	if rec := e.applyRec("op-fresh", in, e.plan(in).PlanDigest); rec.Code != 200 {
		t.Fatalf("other grant: %d %s", rec.Code, rec.Body)
	}
	wantCode(t, e.approveReq("op-fresh", id, pl), contract.CodeConflict)
	pl2 := e.reqPlan(id, "ask")
	if pl2.Approvable || len(pl2.Items) != 1 || !slices.Equal(pl2.Items[0].Resolved[0].Flags, []string{"already_granted"}) {
		t.Fatalf("re-plan: %+v", pl2)
	}
}

func TestAccessRequestProtectedImmediateNeedsAcknowledge(t *testing.T) {
	e := newAccessEnv(t)
	if err := saveProtected(e.env, "shared/prod/cf/*"); err != nil {
		t.Fatal(err)
	}
	id := e.a.mustFile("shared/prod/cf/KEY").ID
	pl := e.reqPlan(id, "immediate")
	if !slices.Contains(pl.Change.Flags, "protected_immediate") || !pl.Items[0].Resolved[0].Protected {
		t.Fatalf("plan: %+v", pl.Change)
	}
	wantCode(t, e.approveReq("op-fresh", id, pl), contract.CodeInvalidRequest) // not acknowledged
	forged := e.approveReq("op-fresh", id, pl, func(a *api.AccessRequestApproval) { a.Acknowledge = []string{"wide_reach"} })
	wantCode(t, forged, contract.CodeInvalidRequest) // a flag the plan did not raise
	if rec := e.approveReq("op-fresh", id, pl, func(a *api.AccessRequestApproval) { a.Acknowledge = []string{"protected_immediate", "shared_profile"} }); rec.Code != 200 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if tier, ok := e.reachTier("builder", "shared/prod/cf/KEY", "secret"); !ok || tier != "immediate" {
		t.Fatalf("reach: %q %v", tier, ok)
	}
	wantCode(t, e.approveReq("op-fresh", id, pl), contract.CodeConflict) // decided
}

func TestAccessRequestApproveBadTier(t *testing.T) {
	e := newAccessEnv(t)
	id := e.a.mustFile("shared/prod/cf/KEY").ID
	pl := e.reqPlan(id, "ask")
	for _, tier := range []string{"", "none", "yolo"} {
		wantCode(t, e.approveReq("op-fresh", id, pl, func(a *api.AccessRequestApproval) { a.Tier = tier }), contract.CodeInvalidRequest)
	}
	wantCode(t, e.do("GET", "/v1/access/requests/"+id+"/plan?tier=none", nil, asOp("op-stale")), contract.CodeInvalidRequest)
}

func TestAccessRequestRevokedAgentCannotBeApproved(t *testing.T) {
	e := newAccessEnv(t)
	id := e.a.mustFile("shared/prod/cf/KEY").ID
	pl := e.reqPlan(id, "ask")
	if rec := e.do("POST", "/v1/agents/"+e.a.id+"/revoke", nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	wantCode(t, e.approveReq("op-fresh", id, pl), contract.CodeConflict)
}

func TestAccessRequestAuditFirstFailsClosed(t *testing.T) {
	var fa *failAudit
	e := newAccessEnvWith(t, func(c *api.Config) { fa = &failAudit{inner: c.Audit}; c.Audit = fa })
	fa.fail.Store(true)
	wantCode(t, e.a.fileRequest("shared/prod/cf/KEY"), contract.CodeInternal) // no log, no request
	fa.fail.Store(false)
	id := e.a.mustFile("shared/prod/cf/KEY").ID
	pl := e.reqPlan(id, "ask")
	fa.fail.Store(true)
	wantCode(t, e.approveReq("op-fresh", id, pl), contract.CodeInternal) // no log, no policy change
	fa.fail.Store(false)
	if e.version() != 1 {
		t.Fatal("policy changed without an audit record")
	}
	if rec := e.approveReq("op-fresh", id, pl); rec.Code != 200 {
		t.Fatalf("approve after audit recovered: %d %s", rec.Code, rec.Body)
	}
}

// ---- reject and expiry ----

func TestAccessRequestReject(t *testing.T) {
	e := newAccessEnv(t)
	id := e.a.mustFile("shared/prod/cf/KEY").ID
	if rec := e.a.do("POST", "/v1/access/requests/"+id+"/reject", map[string]string{"reason": "x"}); rec.Code != 403 {
		t.Fatalf("agent reject: %d", rec.Code)
	}
	rec := e.do("POST", "/v1/access/requests/"+id+"/reject", nil, asOp("op-stale")) // no body, no step-up
	if rec.Code != 200 {
		t.Fatalf("reject: %d %s", rec.Code, rec.Body)
	}
	if v := decode[api.AccessRequestAdminView](t, rec); v.Status != "rejected" || v.DecidedBy != "op_1" {
		t.Fatalf("view: %+v", v)
	}
	poll := decode[contract.AccessRequest](t, e.a.do("GET", "/v1/agent/access-requests/"+id, nil))
	if poll.Status != "rejected" || poll.PollAfterS != 0 {
		t.Fatalf("poll: %+v", poll)
	}
	if e.version() != 1 {
		t.Fatal("a rejection changed the policy")
	}
	wantCode(t, e.rejectReq("op-fresh", id), contract.CodeConflict)
	if evs := e.auditEvents("access.request.reject"); len(evs) != 1 || evs[0].Target != id {
		t.Fatalf("audit: %+v", evs)
	}
	for _, bad := range []string{`\u202Eevil`, `a\u200Bb`, `\u2066x`} { // JSON escapes: bidi override, zero width, bidi isolate
		wantCode(t, e.do("POST", "/v1/access/requests/"+id+"/reject", strings.NewReader(`{"reason":"`+bad+`"}`), asOp("op-stale")), contract.CodeInvalidRequest)
	}
	wantCode(t, e.do("POST", "/v1/access/requests/"+id+"/reject", strings.NewReader(`{"reason":"`+strings.Repeat("x", 281)+`"}`), asOp("op-stale")), contract.CodeInvalidRequest)
	wantCode(t, e.do("POST", "/v1/access/requests/acr_nope/reject", nil, asOp("op-stale")), contract.CodeNotFound)
}

func TestAccessRequestExpiry(t *testing.T) {
	e := newAccessEnv(t)
	id := e.a.mustFile("shared/prod/cf/KEY").ID
	pl := e.reqPlan(id, "ask")
	if got := decode[contract.AccessRequest](t, e.a.do("GET", "/v1/agent/access-requests/"+id, nil)); got.PollAfterS != contract.AccessRequestPollAfter {
		t.Fatalf("pending poll: %+v", got)
	}
	e.clock.Advance(contract.AccessRequestTTL + time.Second)
	e.a.session() // the agent's session is shorter than that

	// derived on read, before any sweep has run
	if got := decode[contract.AccessRequest](t, e.a.do("GET", "/v1/agent/access-requests/"+id, nil)); got.Status != "expired" || got.PollAfterS != 0 {
		t.Fatalf("poll after ttl: %+v", got)
	}
	if v := decode[[]api.AccessRequestAdminView](t, e.opGet("/v1/access/requests?status=expired")); len(v) != 1 || v[0].ID != id || v[0].Plan != nil {
		t.Fatalf("inbox: %+v", v)
	}
	if v := decode[[]api.AccessRequestAdminView](t, e.opGet("/v1/access/requests?status=pending")); len(v) != 0 {
		t.Fatalf("expired request listed as pending: %+v", v)
	}
	// an expired request cannot be approved (or planned, or rejected), whether or not the sweep ran
	wantCode(t, e.approveReq("op-fresh", id, pl), contract.CodeConflict)
	wantCode(t, e.opGet("/v1/access/requests/"+id+"/plan"), contract.CodeConflict)
	if e.version() != 1 {
		t.Fatal("policy changed")
	}
	// it does not count against the pending cap
	for i := 0; i < contract.AccessRequestMaxPending; i++ {
		e.a.mustFile(fmt.Sprintf("shared/prod/exp/S%d", i))
	}

	// the sweep persists the expiry, audited once, and later deletes the row
	e.srv.SweepAccessRequests(context.Background())
	e.srv.SweepAccessRequests(context.Background())
	if evs := e.auditEvents("access.request.expire"); len(evs) != 1 || evs[0].Target != id || evs[0].ActorType != contract.ActorSystem {
		t.Fatalf("expire audit: %+v", evs)
	}
	rec, err := e.st.GetAccessRequest(context.Background(), id)
	if err != nil || rec.Status != contract.EnrollExpired {
		t.Fatalf("stored: %+v %v", rec, err)
	}
	e.clock.Advance(contract.AccessRequestRetention + time.Hour)
	e.srv.SweepAccessRequests(context.Background())
	if _, err := e.st.GetAccessRequest(context.Background(), id); err == nil {
		t.Fatal("old row not deleted")
	}
}

func TestAccessRequestApproveAfterTTLRacesTheSweep(t *testing.T) {
	// The request is past its TTL but still stored as pending: approval must refuse it.
	e := newAccessEnv(t)
	id := e.a.mustFile("shared/prod/cf/KEY").ID
	pl := e.reqPlan(id, "ask")
	e.clock.Advance(contract.AccessRequestTTL + time.Minute)
	rec := e.approveReq("op-fresh", id, pl)
	if p := wantCode(t, rec, contract.CodeConflict); !strings.Contains(p.Detail, "expired") {
		t.Fatalf("message: %q", p.Detail)
	}
}

// ---- no secret value anywhere ----

func TestAccessRequestCanary(t *testing.T) {
	e := newAccessEnv(t)
	canaries := []string{canaryDNS, canaryDeep, canaryCF, canaryDB, canaryAgent}
	var seen []string
	note := func(rec *httptest.ResponseRecorder) { seen = append(seen, rec.Body.String(), fmt.Sprint(rec.Header())) }

	id := e.r.mustFile("shared/prod/dns/TOKEN", "folder:shared/prod/dns", "db/admin", "restricted/x/y").ID
	note(e.r.do("GET", "/v1/agent/access-requests/"+id, nil))
	note(e.r.do("GET", "/v1/agent/access-requests/acr_nope", nil))
	note(e.r.fileRequest("shared/prod/dns/TOKEN", "folder:shared/prod/dns", "db/admin", "restricted/x/y"))
	note(e.r.fileRequest("shared/*"))
	note(e.opGet("/v1/access/requests"))
	note(e.opGet("/v1/access/requests/" + id))
	pl := e.reqPlan(id, "immediate")
	b, _ := json.Marshal(pl)
	seen = append(seen, string(b))
	pl = e.reqPlan(id, "ask")
	rec := e.approveReq("op-fresh", id, pl)
	if rec.Code != 200 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	note(rec)
	note(e.rejectReq("op-fresh", id)) // conflict: already decided
	note(e.opGet("/v1/audit?limit=1000"))
	note(e.opGet("/v1/policy"))
	for _, s := range seen {
		for _, c := range canaries {
			if strings.Contains(s, c) {
				t.Fatalf("canary %q leaked:\n%s", c, s)
			}
		}
	}
	// the agent's answers never carry a path, a flag or a plan
	for _, s := range seen[:4] {
		for _, bad := range []string{"missing_path", "ungrantable_kind", "already_granted", "restricted", "shared/prod", "plan", "db/admin"} {
			if strings.Contains(s, bad) {
				t.Fatalf("agent-visible response mentions %q:\n%s", bad, s)
			}
		}
	}
}

// ---- contract scenarios (responses validated against the OpenAPI schemas) ----

func requestScenarios() map[string]scenario {
	mk := func(t *testing.T) *env { return newAccessEnv(t).env }
	file := func(t *testing.T, a *agent, p string) string {
		return a.mustFile(p).ID
	}
	return map[string]scenario{
		"createAgentAccessRequest": {env: mk, negative: "all", calls: func(*testing.T, *env, *agent) []call {
			return []call{
				jsonCall("POST", "/v1/agent/access-requests", "agent", 202, fileBody("shared/prod/cf/KEY")),
				jsonCall("POST", "/v1/agent/access-requests", "agent", 202, fileBody("shared/prod/cf/KEY")), // identical: the pending one
				jsonCall("POST", "/v1/agent/access-requests", "agent", 202, fileBody("folder:shared/prod/dns")),
				jsonCall("POST", "/v1/agent/access-requests", "agent", 202, fileBody("db/admin")),
				jsonCall("POST", "/v1/agent/access-requests", "agent", 429, fileBody("restricted/a/b")),
				jsonCall("POST", "/v1/agent/access-requests", "agent", 400, fileBody("shared/*")),
				jsonCall("POST", "/v1/agent/access-requests", "anon", 0, fileBody("shared/prod/cf/KEY")),
			}
		}},
		"getAgentAccessRequest": {env: mk, calls: func(t *testing.T, e *env, a *agent) []call {
			id := file(t, a, "shared/prod/cf/KEY")
			return []call{
				jsonCall("GET", "/v1/agent/access-requests/"+id, "agent", 200, nil),
				jsonCall("GET", "/v1/agent/access-requests/acr_nope", "agent", 404, nil),
				jsonCall("GET", "/v1/agent/access-requests/"+id, "anon", 0, nil),
			}
		}},
		"listAccessRequests": {env: mk, calls: func(t *testing.T, e *env, a *agent) []call {
			file(t, a, "shared/prod/cf/KEY")
			return []call{
				jsonCall("GET", "/v1/access/requests", "opstale", 200, nil),
				jsonCall("GET", "/v1/access/requests?status=pending", "opstale", 200, nil),
				jsonCall("GET", "/v1/access/requests?status=bogus", "opstale", 400, nil),
				jsonCall("GET", "/v1/access/requests", "agent", 403, nil),
				jsonCall("GET", "/v1/access/requests", "anon", 401, nil),
			}
		}},
		"getAccessRequest": {env: mk, calls: func(t *testing.T, e *env, a *agent) []call {
			id := file(t, a, "shared/prod/cf/KEY")
			return []call{
				jsonCall("GET", "/v1/access/requests/"+id, "opstale", 200, nil),
				jsonCall("GET", "/v1/access/requests/acr_nope", "opstale", 404, nil),
				jsonCall("GET", "/v1/access/requests/"+id, "agent", 403, nil),
			}
		}},
		"previewAccessRequest": {env: mk, calls: func(t *testing.T, e *env, a *agent) []call {
			id := file(t, a, "shared/prod/cf/KEY")
			blocked := file(t, a, "db/admin")
			return []call{
				jsonCall("GET", "/v1/access/requests/"+id+"/plan", "opstale", 200, nil),
				jsonCall("GET", "/v1/access/requests/"+id+"/plan?tier=immediate", "opstale", 200, nil),
				jsonCall("GET", "/v1/access/requests/"+blocked+"/plan", "opstale", 200, nil),
				jsonCall("GET", "/v1/access/requests/"+id+"/plan?tier=none", "opstale", 400, nil),
				jsonCall("GET", "/v1/access/requests/acr_nope/plan", "opstale", 404, nil),
				jsonCall("GET", "/v1/access/requests/"+id+"/plan", "agent", 403, nil),
			}
		}},
		"approveAccessRequest": {env: mk, negative: "all", calls: func(t *testing.T, e *env, a *agent) []call {
			id := file(t, a, "shared/prod/cf/KEY")
			pl := e.reqPlan(id, "ask")
			body := api.AccessRequestApproval{Tier: "ask", PlanDigest: pl.PlanDigest, PolicyVersion: pl.PolicyVersion, PolicySHA256: pl.PolicySHA256}
			path := "/v1/access/requests/" + id + "/approve"
			return []call{
				jsonCall("POST", path, "opstale", 401, body),
				jsonCall("POST", path, "agent", 403, body),
				jsonCall("POST", path, "anon", 401, body),
				jsonCall("POST", path, "op", 200, body),
				jsonCall("POST", path, "op", 409, body),
				jsonCall("POST", "/v1/access/requests/acr_nope/approve", "op", 404, body),
			}
		}},
		"rejectAccessRequest": {env: mk, calls: func(t *testing.T, e *env, a *agent) []call {
			id := file(t, a, "shared/prod/cf/KEY")
			path := "/v1/access/requests/" + id + "/reject"
			return []call{
				jsonCall("POST", path, "agent", 403, map[string]string{"reason": "x"}),
				jsonCall("POST", path, "opstale", 200, map[string]string{"reason": "not now"}),
				jsonCall("POST", path, "opstale", 409, nil),
				jsonCall("POST", "/v1/access/requests/acr_nope/reject", "opstale", 404, nil),
			}
		}},
	}
}

// One request's digest, version and sha must not approve another request, even
// for an identical path set under the same profile.
func TestAccessRequestDigestBindsTheRequest(t *testing.T) {
	e := newAccessEnv(t)
	idA := e.a.mustFile("shared/prod/cf/KEY").ID
	idB := e.b.mustFile("shared/prod/cf/KEY").ID
	plA := e.reqPlan(idA, "ask")
	before := e.version()
	wantCode(t, e.approveReq("op-fresh", idB, plA), contract.CodeConflict)
	if e.version() != before {
		t.Fatal("a foreign digest changed the policy")
	}
	for _, id := range []string{idA, idB} {
		if v := decode[api.AccessRequestAdminView](t, e.opGet("/v1/access/requests/"+id)); v.Status != "pending" {
			t.Fatalf("%s is %s", id, v.Status)
		}
	}
	// the tier is bound too: an ask digest does not approve immediate
	wantCode(t, e.approveReq("op-fresh", idA, plA, func(b *api.AccessRequestApproval) { b.Tier = "immediate" }), contract.CodeConflict)
	if e.version() != before {
		t.Fatal("a tier swap changed the policy")
	}
}

// The access.request.approve audit append fails closed on its own: policy.apply
// keeps working, so only this guard can stop the change.
func TestAccessRequestApproveAuditFailsClosedAlone(t *testing.T) {
	var fa *failActionAudit
	e := newAccessEnvWith(t, func(c *api.Config) {
		fa = &failActionAudit{failAudit: failAudit{inner: c.Audit}, action: "access.request.approve"}
		c.Audit = fa
	})
	id := e.a.mustFile("shared/prod/cf/KEY").ID
	pl := e.reqPlan(id, "ask")
	before := e.version()
	fa.fail.Store(true)
	wantCode(t, e.approveReq("op-fresh", id, pl), contract.CodeInternal)
	fa.fail.Store(false)
	if e.version() != before {
		t.Fatal("policy changed without an access.request.approve record")
	}
	if v := decode[api.AccessRequestAdminView](t, e.opGet("/v1/access/requests/"+id)); v.Status != "pending" {
		t.Fatalf("status %s", v.Status)
	}
}

// Concurrent filings cannot slip past the pending cap: the check and the insert are one step.
func TestAccessRequestPendingCapHoldsUnderConcurrency(t *testing.T) {
	e := newAccessEnv(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := e.a.fileRequest(fmt.Sprintf("shared/prod/race/S%d", i))
			mu.Lock()
			codes[rec.Code]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if codes[202] != contract.AccessRequestMaxPending || codes[429] != 12-contract.AccessRequestMaxPending {
		t.Fatalf("status counts: %v", codes)
	}
}
