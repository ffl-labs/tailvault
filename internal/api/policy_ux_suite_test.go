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
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// Policy UX card C13: the cross-cutting E2E and attack suite. Every other
// access*_test.go file proves one route; this one runs the whole click flow through
// the real handler (real store, audit chain, policy engine, agent authn; only the
// passkey layer is stubbed) and then attacks it. The per-route tests stay where they
// are: this file's job is the sweep (no new route or audit event escapes it) and the
// attacks that cross routes.

// uxNewRoutes says which spec operations are "the policy UX routes": the sweep below
// fails when one of them is declared but never answered 2xx by the journey, so a new
// route cannot ship without a place in this suite.
func uxNewRoute(path string) bool {
	return strings.HasPrefix(path, "/v1/access/") || strings.HasPrefix(path, "/v1/agent/access-requests")
}

// uxAuditActions are the audit events the policy UX flows write.
var uxAuditActions = []string{
	"access.change", "policy.apply", "agent.profile.change",
	"access.request.create", "access.request.approve", "access.request.reject", "access.request.expire",
}

// ledger records, for every request that reaches a handler, the spec operation it
// matched and the status it got, and keeps every response body for the canary scan.
type ledger struct {
	t       *testing.T
	sp      *spec
	ops     []opInfo
	hits    map[string][]int // "method path-template" -> statuses
	bodies  []string
	actions map[string]int // audit action -> count seen across every env
}

func newLedger(t *testing.T) *ledger {
	sp := loadSpec(t)
	return &ledger{t: t, sp: sp, ops: allOps(sp), hits: map[string][]int{}, actions: map[string]int{}}
}

type teeWriter struct {
	http.ResponseWriter
	status int
	buf    strings.Builder
}

func (w *teeWriter) WriteHeader(c int) { w.status = c; w.ResponseWriter.WriteHeader(c) }
func (w *teeWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	w.buf.Write(b)
	return w.ResponseWriter.Write(b)
}

// watch routes every request of e through the ledger.
func (l *ledger) watch(e *env) {
	inner := e.h
	e.h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tw := &teeWriter{ResponseWriter: w}
		inner.ServeHTTP(tw, r)
		l.bodies = append(l.bodies, tw.buf.String())
		for _, op := range l.ops {
			if strings.EqualFold(op.method, r.Method) && templateRE(op.path).MatchString(r.URL.Path) {
				k := strings.ToUpper(op.method) + " " + op.path
				l.hits[k] = append(l.hits[k], tw.status)
			}
		}
	})
}

// sweepAudit counts the audit actions of e and fails when the log holds a canary.
func (l *ledger) sweepAudit(e *env, canaries []string) {
	l.t.Helper()
	rec := e.do("GET", "/v1/audit?limit=1000", nil, asOp("op-stale"))
	if rec.Code != 200 {
		l.t.Fatalf("audit: %d %s", rec.Code, rec.Body)
	}
	for _, c := range canaries {
		if strings.Contains(rec.Body.String(), c) {
			l.t.Fatalf("the audit log holds canary %q", c)
		}
	}
	for _, ev := range decode[[]contract.Event](l.t, rec) {
		l.actions[ev.Action]++
	}
}

func (l *ledger) scanBodies(canaries []string) {
	l.t.Helper()
	for _, b := range l.bodies {
		for _, c := range canaries {
			if strings.Contains(b, c) {
				l.t.Fatalf("a response holds canary %q: %.300s", c, b)
			}
		}
	}
}

var uxCanaries = []string{canaryDNS, canaryDeep, canaryCF, canaryDB, canaryAgent, "CANARY", "oracle-CANARY"}

// TestPolicyUXJourneyCanary walks every new route and every new audit event once,
// as an operator and an agent would, and checks that no secret value reaches a
// response or the audit log on the way.
func TestPolicyUXJourneyCanary(t *testing.T) {
	l := newLedger(t)

	// ---- stage 1: views, grant, revoke, dedupe, same access as, on the shared-list fixture ----
	e := newSameAsEnv(t)
	l.watch(e.env)
	for _, target := range []string{
		"/v1/access/secret?path=shared/prod/dns/TOKEN",
		"/v1/access/secret?path=shared/prod/dns&scope=folder",
		"/v1/access/agent/" + e.a.id,
		"/v1/access/protected",
	} {
		if rec := e.opGet(target); rec.Code != 200 {
			t.Fatalf("GET %s: %d %s", target, rec.Code, rec.Body)
		}
	}
	grant := grantIntent("idle", "ask", target("folder", "shared/prod/dns"))
	gp := e.plan(grant)
	applyOK(t, e, grant)
	// revoke what was just granted: a narrowing, so a passkey again
	rv := revokeIntent("idle", target("folder", "shared/prod/dns"))
	rp := e.plan(rv)
	if rec := e.applyRec("op-fresh", rv, rp.PlanDigest); rec.Code != 200 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	if gp.PlanDigest == "" {
		t.Fatal("no plan digest")
	}
	applyOK(t, e, dedupeIntent("dns-common", "builder", "twin"))
	cp := copyIntent(e.r.id, "builder")
	if p := e.plan(cp); p.NoAccessChange {
		t.Fatalf("a widening copy claims no access change: %+v", p)
	}
	applyOK(t, e, cp)
	l.sweepAudit(e.env, uxCanaries)

	// ---- stage 2: access requests: file, inbox, plan, approve, reject, expire ----
	q := newAccessEnv(t)
	l.watch(q.env)
	idApprove := q.a.mustFile("shared/prod/cf/KEY").ID
	idReject := q.b.mustFile("shared/prod/cf/KEY").ID
	idExpire := q.r.mustFile("shared/prod/dns/OTHER").ID
	if rec := q.a.do("GET", "/v1/agent/access-requests/"+idApprove, nil); rec.Code != 200 {
		t.Fatalf("agent poll: %d %s", rec.Code, rec.Body)
	}
	if rec := q.opGet("/v1/access/requests"); rec.Code != 200 {
		t.Fatalf("inbox: %d %s", rec.Code, rec.Body)
	}
	if rec := q.opGet("/v1/access/requests/" + idApprove); rec.Code != 200 {
		t.Fatalf("one request: %d %s", rec.Code, rec.Body)
	}
	pl := q.reqPlan(idApprove, "ask")
	if rec := q.approveReq("op-fresh", idApprove, pl); rec.Code != 200 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if rec := q.rejectReq("op-stale", idReject); rec.Code != 200 {
		t.Fatalf("reject: %d %s", rec.Code, rec.Body)
	}
	q.clock.Advance(contract.AccessRequestTTL + time.Second)
	q.srv.SweepAccessRequests(context.Background()) // the server's ticker, run once
	if rec := q.a.do("GET", "/v1/agent/access-requests/"+idExpire, nil); rec.Code != 401 && rec.Code != 200 {
		t.Fatalf("poll of an expired request: %d", rec.Code)
	}
	if rec := q.opGet("/v1/access/requests?status=expired"); rec.Code != 200 {
		t.Fatalf("expired list: %d %s", rec.Code, rec.Body)
	}
	if rec := q.opGet("/v1/access/requests"); rec.Code != 200 {
		t.Fatalf("inbox after ttl: %d %s", rec.Code, rec.Body)
	}
	l.sweepAudit(q.env, uxCanaries)

	// ---- stage 3: split ----
	s, _ := newSplitEnv(t)
	l.watch(s.env)
	sp := splitIntent(s.b.id, "solo")
	spp := s.plan(sp)
	if rec := s.applyRec("op-fresh", sp, spp.PlanDigest); rec.Code != 200 {
		t.Fatalf("split: %d %s", rec.Code, rec.Body)
	}
	l.sweepAudit(s.env, uxCanaries)

	// ---- the sweep: every new route answered 2xx, every audit event written, no canary anywhere ----
	var missed []string
	for _, op := range l.ops {
		if !uxNewRoute(op.path) {
			continue
		}
		k := strings.ToUpper(op.method) + " " + op.path
		ok := false
		for _, st := range l.hits[k] {
			ok = ok || (st >= 200 && st < 300)
		}
		if !ok {
			missed = append(missed, k)
		}
	}
	sort.Strings(missed)
	if len(missed) > 0 {
		t.Errorf("new routes the journey never got a 2xx from (extend the journey): %v", missed)
	}
	for _, a := range uxAuditActions {
		if l.actions[a] == 0 {
			t.Errorf("audit event %q was never written by the journey", a)
		}
	}
	l.scanBodies(uxCanaries)
}

// TestPolicyUXAgentTokenOnEveryOperatorRoute: an agent credential, alone and next to a
// bogus operator cookie, is refused on every operator route the spec declares for the
// policy surface, and nothing changes. The route list comes from the spec so a new route
// is covered the day it is declared.
func TestPolicyUXAgentTokenOnEveryOperatorRoute(t *testing.T) {
	e := newAccessEnv(t)
	reqID := e.a.mustFile("shared/prod/cf/KEY").ID
	// Every in-scope op is an operator route unless it is on this exact allowlist: public,
	// agent-credential, either-credential, or served by a layer this rig stubs. An op in
	// neither set, or an allowlist entry matching no op, fails the test.
	notOperator := map[string]string{
		"GET /llms.txt": "public", "GET /download/{name}": "public", "GET /openapi.json": "public",
		"GET /v1/system/status":  "out of rig",
		"POST /v1/system/unseal": "out of rig", "POST /v1/system/operator-recovery": "out of rig",
		"GET /v1/whoami": "either", "POST /v1/enroll": "public (enroll token)",
		"POST /v1/enrollments": "public (enrollment request)", "GET /v1/enrollments/{id}": "public (poll)",
		"POST /v1/enrollments/{id}/join": "public (join)",
		"POST /v1/auth/session":          "out of rig", "POST /v1/auth/logout": "out of rig",
		"POST /v1/auth/passkey/register/begin": "out of rig", "POST /v1/auth/passkey/register/finish": "out of rig",
		"POST /v1/auth/passkey/login/begin": "out of rig", "POST /v1/auth/passkey/login/finish": "out of rig",
		"POST /v1/auth/passkey/stepup/begin": "out of rig", "POST /v1/auth/passkey/stepup/finish": "out of rig",
		"GET /v1/operator/passkeys": "out of rig", "PATCH /v1/operator/passkeys/{id}": "out of rig",
		"DELETE /v1/operator/passkeys/{id}": "out of rig", "POST /v1/operator/sessions/revoke-others": "out of rig",
		"GET /v1/operator/alerts": "out of rig", "POST /v1/operator/alerts/ack": "out of rig",
		"GET /v1/services":      "either",
		"GET /v1/agent/secrets": "agent", "POST /v1/agent/secrets": "agent",
		"POST /v1/agent/secrets/{path}/versions": "agent", "POST /v1/agent/secret-env": "agent",
		"POST /v1/agent/access-requests": "agent", "GET /v1/agent/access-requests/{id}": "agent",
		"GET /v1/approvals": "either", "POST /v1/approvals": "agent", "GET /v1/approvals/{id}": "either",
		"GET /v1/leases": "either", "POST /v1/leases": "agent", "DELETE /v1/leases/{id}": "either",
	}
	usedAllow := map[string]bool{}
	ids := map[string]string{"id": "x", "name": "builder"}
	before := e.version()
	decisions := map[string]int{}
	for _, a := range []string{"access.change", "policy.apply", "access.request.approve", "access.request.reject", "agent.profile.change"} {
		decisions[a] = len(e.auditEvents(a))
	}
	covered := map[string]bool{}
	for _, op := range allOps(loadSpec(t)) {
		if outOfScope(op) {
			continue
		}
		key := strings.ToUpper(op.method) + " " + op.path
		if _, ok := notOperator[key]; ok {
			usedAllow[key] = true
			continue
		}
		var target string
		switch {
		case strings.HasPrefix(op.path, "/v1/access/requests/{id}"):
			target = strings.ReplaceAll(op.path, "{id}", reqID)
		case strings.HasPrefix(op.path, "/v1/access/agent/{id}"):
			target = strings.ReplaceAll(op.path, "{id}", e.b.id)
		case strings.HasPrefix(op.path, "/v1/agents/{id}"):
			target = strings.ReplaceAll(op.path, "{id}", e.b.id) // a bypass would revoke b: the check below would see it
		default:
			target = strings.ReplaceAll(strings.ReplaceAll(op.path, "{id}", ids["id"]), "{name}", ids["name"])
		}
		method := strings.ToUpper(op.method)
		var body any
		switch {
		case strings.HasSuffix(op.path, "/changes/preview") || strings.HasSuffix(op.path, "/changes/apply"):
			in := grantIntent("idle", "ask", target2("folder", "shared/prod/dns"))
			body = api.AccessChangeApplyRequest{Intent: in, PlanDigest: strings.Repeat("0", 64)}
		case strings.HasSuffix(op.path, "/approve") && strings.Contains(op.path, "/access/requests/"):
			pl := e.reqPlan(reqID, "ask")
			body = api.AccessRequestApproval{Tier: "ask", PlanDigest: pl.PlanDigest, PolicyVersion: pl.PolicyVersion, PolicySHA256: pl.PolicySHA256}
		case method != "GET" && method != "DELETE":
			body = map[string]any{}
		}
		for name, extra := range map[string][]reqOpt{
			"agent token":                    nil,
			"agent token plus bogus cookie":  {asOp("nope")},
			"agent token plus stale cookie":  {asOp("nope-stale")},
			"agent token, If-Match: *":       {withHeader("If-Match", "*")},
			"agent token, If-None-Match: *":  {withHeader("If-None-Match", "*")},
			"agent token, forged step-up":    {withHeader("X-Tailvault-Step-Up", "1")},
			"agent token, operator override": {withHeader("X-Tailvault-Operator", "op-fresh")},
		} {
			rec := e.a.do(method, target, body, extra...)
			if rec.Code != 401 && rec.Code != 403 {
				t.Errorf("%s %s with %s: %d (want 401/403): %.200s", method, target, name, rec.Code, rec.Body)
			}
		}
		covered[method+" "+op.path] = true
	}
	for k := range notOperator {
		if !usedAllow[k] {
			t.Errorf("allowlist entry %q matches no spec op (stale)", k)
		}
	}
	// the sweep really covered the new routes (a prefix typo must not make this vacuous)
	for _, want := range []string{
		"POST /v1/approvals/{id}/decide", "GET /v1/enrollments", "GET /v1/enrollments/{id}/plan",
		"POST /v1/enrollments/{id}/approve", "POST /v1/enrollments/{id}/reject",
		"PUT /v1/services/{name}", "DELETE /v1/services/{name}",
		"GET /v1/enrollment-join-credential", "PUT /v1/enrollment-join-credential", "DELETE /v1/enrollment-join-credential",
		"GET /v1/access/secret", "GET /v1/access/agent/{id}", "GET /v1/access/protected",
		"POST /v1/access/changes/preview", "POST /v1/access/changes/apply",
		"GET /v1/access/requests", "GET /v1/access/requests/{id}", "GET /v1/access/requests/{id}/plan",
		"POST /v1/access/requests/{id}/approve", "POST /v1/access/requests/{id}/reject",
		"PUT /v1/policy", "POST /v1/policy/profiles", "PUT /v1/policy/profiles/{name}", "DELETE /v1/policy/profiles/{name}",
	} {
		if !covered[want] {
			t.Errorf("route %q was not exercised", want)
		}
	}
	if e.version() != before {
		t.Fatalf("policy version moved %d -> %d", before, e.version())
	}
	// nothing the agent did was audited as an operator decision
	for a, was := range decisions {
		if n := len(e.auditEvents(a)); n != was {
			t.Errorf("agent attempts wrote %d %q events", n-was, a)
		}
	}
	// the agent b is still alive
	if rec := e.b.do("GET", "/v1/whoami", nil); rec.Code != 200 {
		t.Fatalf("agent b after the sweep: %d", rec.Code)
	}
}

func target2(kind, p string) api.AccessTarget { return api.AccessTarget{Path: p, Kind: kind} }

// allowed counts the audit events of one action that record a granted decision.
func allowed(e *env, action string) int {
	n := 0
	for _, ev := range e.auditEvents(action) {
		if ev.Decision == "allow" {
			n++
		}
	}
	return n
}

// TestPolicyUXStaleDigest: a digest taken before the policy moved is refused on every
// apply route (changes, request approval), the plan is never applied as something else,
// and nothing is written.
func TestPolicyUXStaleDigest(t *testing.T) {
	e := newSameAsEnv(t)
	moveOn := func() { // somebody else changes the policy
		other := grantIntent("idle", "ask", target("secret", "shared/prod/cf/KEY"))
		applyOK(t, e, other)
	}
	intents := map[string]api.AccessIntent{
		"grant":  grantIntent("idle", "ask", target("folder", "shared/prod/dns")),
		"revoke": revokeIntent("builder", target("secret", "shared/prod/dns/TOKEN")),
		"share":  shareIntent(e.r.id, "builder"),
		"copy":   copyIntent(e.r.id, "builder"),
		"dedupe": dedupeIntent("dns-common", "builder", "twin"),
	}
	names := make([]string, 0, len(intents))
	for n := range intents {
		names = append(names, n)
	}
	sort.Strings(names)
	digests := map[string]string{}
	for _, n := range names {
		digests[n] = e.plan(intents[n]).PlanDigest
	}
	moveOn()
	before := e.state()
	for _, n := range names {
		wantCode(t, e.applyRec("op-fresh", intents[n], digests[n]), contract.CodeConflict)
	}
	e.mustNotChange(before, "stale digests")
	// a digest from another intent, and a mangled one, never apply either
	wantCode(t, e.applyRec("op-fresh", intents["grant"], e.plan(intents["copy"]).PlanDigest), contract.CodeConflict)
	for _, bad := range []string{"", "0", strings.Repeat("0", 64), strings.Repeat("Z", 64), strings.Repeat("a", 65)} {
		rec := e.applyRec("op-fresh", intents["grant"], bad)
		if rec.Code != 409 && rec.Code != 400 {
			t.Errorf("digest %q: %d", bad, rec.Code)
		}
	}
	e.mustNotChange(before, "wrong digests")
	// fresh digests still work: the guard refuses stale plans, not every plan
	applyOK(t, e, intents["grant"])

	// access requests: the plan was drawn at version N, the policy moved
	q := newAccessEnv(t)
	id := q.a.mustFile("shared/prod/cf/KEY").ID
	pl := q.reqPlan(id, "ask")
	in := grantIntent("idle", "ask", target("folder", "shared/prod/dns"))
	applyOK(t, q, in)
	v := q.version()
	wantCode(t, q.approveReq("op-fresh", id, pl), contract.CodeConflict)
	if q.version() != v {
		t.Fatal("a stale approval moved the policy")
	}
	// the stale plan's own fields, forged to look current, still do not match the digest
	cur := q.reqPlan(id, "ask")
	forged := q.approveReq("op-fresh", id, pl, func(a *api.AccessRequestApproval) {
		a.PolicyVersion, a.PolicySHA256 = cur.PolicyVersion, cur.PolicySHA256
	})
	wantCode(t, forged, contract.CodeConflict)
	if q.version() != v {
		t.Fatal("a forged approval moved the policy")
	}
	if rec := q.approveReq("op-fresh", id, cur); rec.Code != 200 {
		t.Fatalf("fresh approval: %d %s", rec.Code, rec.Body)
	}
}

// TestPolicyUXApproveAfterPolicyMoved: an approval whose plan was valid when drawn is
// refused after any kind of move: another grant, a raw document replacement, the
// agent's profile changing under it, the agent being revoked. Nothing is granted.
func TestPolicyUXApproveAfterPolicyMoved(t *testing.T) {
	moves := map[string]func(e *accessEnv){
		"another grant of the same path": func(e *accessEnv) {
			applyOK(t, e, grantIntent("builder", "ask", target("secret", "shared/prod/cf/KEY")))
		},
		"an unrelated grant": func(e *accessEnv) {
			applyOK(t, e, grantIntent("idle", "ask", target("folder", "shared/prod/dns")))
		},
		"a raw document replacement": func(e *accessEnv) {
			doc := e.do("GET", "/v1/policy", nil, asOp("op-fresh")).Body.String()
			if rec := e.putPolicy(strings.NewReader(doc + "  extra:\n    tailnet: { tags: [tag:extra] }\n    enrollment: approve\n    services: {}\n")); rec.Code != 200 {
				t.Fatalf("raw replace: %d %s", rec.Code, rec.Body)
			}
		},
		"the agent's profile moved": func(e *accessEnv) { e.moveAgent(e.a.id, "revealer") },
		"the agent was revoked": func(e *accessEnv) {
			if rec := e.do("POST", "/v1/agents/"+e.a.id+"/revoke", nil, asOp("op-fresh")); rec.Code != 204 {
				t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
			}
		},
	}
	names := make([]string, 0, len(moves))
	for n := range moves {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			e := newAccessEnv(t)
			id := e.a.mustFile("shared/prod/cf/KEY").ID
			pl := e.reqPlan(id, "ask")
			moves[name](e)
			v := e.version()
			grants := allowed(e.env, "access.request.approve")
			rec := e.approveReq("op-fresh", id, pl)
			if rec.Code != http.StatusConflict {
				t.Fatalf("approval after %q: %d %s", name, rec.Code, rec.Body)
			}
			if e.version() != v || allowed(e.env, "access.request.approve") != grants { // a refusal is audited as a deny, never as an allow
				t.Fatal("a refused approval wrote something")
			}
			if got := decode[api.AccessRequestAdminView](t, e.opGet("/v1/access/requests/"+id)); got.Status == "approved" {
				t.Fatalf("the request reads %q", got.Status)
			}
		})
	}
}

// TestPolicyUXForgedAcknowledge: acknowledgements are checked against the flags the
// server raised for exactly this plan, on every apply route. A flag the plan did not
// raise, a missing flag, a wrong confirm_count and an acknowledgement smuggled to the
// agent-side filing route all fail, and nothing is written.
func TestPolicyUXForgedAcknowledge(t *testing.T) {
	e := newAccessEnv(t)
	e.seedSecrets("bulk/many", policy.ReachConfirmThreshold)
	n := policy.ReachConfirmThreshold
	wrong := n - 1
	plain := grantIntent("idle", "ask", target("folder", "shared/prod/dns"))
	prot := grantIntent("idle", "immediate", target("secret", "shared/prod/cf/KEY"))
	wide := grantIntent("idle", "ask", target("folder", "bulk/many"))
	prot2 := grantIntent("idle", "immediate", target("secret", "shared/prod/dns/OTHER"))
	if err := saveProtected(e.env, "shared/prod/cf/*", "shared/prod/dns/OTHER"); err != nil {
		t.Fatal(err)
	}
	before := e.state()
	type ackCase struct {
		in     api.AccessIntent
		ack    []string
		count  *int
		wantOK bool
	}
	cases := map[string]ackCase{
		"flag the plan did not raise (plain grant)": {plain, []string{"protected_immediate"}, nil, false},
		"wide_reach on a plain grant":               {plain, []string{"wide_reach"}, &n, false},
		"unknown flag":                              {plain, []string{"i_am_sure"}, nil, false},
		"protected_immediate not acknowledged":      {prot, nil, nil, false},
		"protected_immediate, wrong flag":           {prot, []string{"wide_reach"}, &n, false},
		"wide_reach not acknowledged":               {wide, nil, nil, false},
		"wide_reach without confirm_count":          {wide, []string{"wide_reach"}, nil, false},
		"wide_reach with the wrong confirm_count":   {wide, []string{"wide_reach"}, &wrong, false},
		"wide_reach with a zero confirm_count":      {wide, []string{"wide_reach"}, new(int), false},
		"wide_reach with the exact confirm_count":   {wide, []string{"wide_reach"}, &n, true},
		"protected_immediate acknowledged":          {prot, []string{"protected_immediate"}, nil, true},
		"duplicate acknowledgements of a real flag": {prot2, []string{"protected_immediate", "protected_immediate"}, nil, true},
		"real flag plus one the plan did not raise": {prot, []string{"protected_immediate", "wide_reach"}, &n, false},
		"acknowledge as a case variant of the flag": {prot, []string{"PROTECTED_IMMEDIATE"}, nil, false},
		"acknowledge with padding around the flag":  {prot, []string{" protected_immediate "}, nil, false},
		"acknowledge an empty flag":                 {prot, []string{""}, nil, false},
	}
	// refusals first (they must not depend on state a success leaves behind), then the successes
	var order []string
	for _, wantOK := range []bool{false, true} {
		var names []string
		for name, c := range cases {
			if c.wantOK == wantOK {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		order = append(order, names...)
	}
	for _, name := range order {
		c := cases[name]
		in := c.in
		// the digest comes from the plain preview: acknowledgement is part of the intent, so refusing must not depend on it
		digest := e.plan(c.in).PlanDigest
		in.Acknowledge, in.ConfirmCount = c.ack, c.count
		if c.wantOK {
			// a fresh env state per positive case would be cleaner; here each positive case is a different target
			if rec := e.applyRec("op-fresh", in, digest); rec.Code != 200 {
				t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
			}
			before = e.state()
			continue
		}
		rec := e.applyRec("op-fresh", in, digest)
		if rec.Code < 400 || rec.Code >= 500 {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
		e.mustNotChange(before, name)
	}

	// the same on request approval: a flag the plan did not raise is refused, a real one is needed
	q := newAccessEnv(t)
	if err := saveProtected(q.env, "shared/prod/cf/*"); err != nil {
		t.Fatal(err)
	}
	id := q.a.mustFile("shared/prod/cf/KEY").ID
	pl := q.reqPlan(id, "immediate")
	v := q.version()
	for _, ack := range [][]string{nil, {"wide_reach"}, {"nonsense"}, {"PROTECTED_IMMEDIATE"}} {
		wantCode(t, q.approveReq("op-fresh", id, pl, func(a *api.AccessRequestApproval) { a.Acknowledge = ack }), contract.CodeInvalidRequest)
	}
	// the agent cannot file an acknowledgement or a tier: unknown fields are refused
	for _, body := range []string{
		`{"paths":[{"path":"shared/prod/cf/KEY"}],"reason":"` + reqReason + `","acknowledge":["protected_immediate"]}`,
		`{"paths":[{"path":"shared/prod/cf/KEY"}],"reason":"` + reqReason + `","tier":"immediate","acknowledge":["protected_immediate"]}`,
	} {
		if rec := q.a.do("POST", "/v1/agent/access-requests", body); rec.Code != 400 {
			t.Errorf("agent filed %s: %d", body, rec.Code)
		}
	}
	if q.version() != v {
		t.Fatal("the policy moved")
	}
}

// TestPolicyUXNarrowingNeedsAPasskey: narrowing is a change too. Every apply route
// refuses a stale session (no fresh passkey assertion), an agent credential and no
// credential, for the narrowing intents as well as the widening ones, and nothing moves.
func TestPolicyUXNarrowingNeedsAPasskey(t *testing.T) {
	e := newSameAsEnv(t)
	e.seedSecrets("bulk/many", 1)
	narrow := map[string]api.AccessIntent{
		"revoke one secret":  revokeIntent("builder", target("secret", "shared/prod/dns/TOKEN")),
		"revoke a folder":    revokeIntent("builder", target("folder", "shared/prod/dns")),
		"dedupe (no change)": dedupeIntent("dns-common", "builder", "twin"),
	}
	before := e.state()
	for name, in := range narrow {
		pl := e.plan(in) // previewing needs no passkey
		wantCode(t, e.applyRec("op-stale", in, pl.PlanDigest), contract.CodeStepUpRequired)
		if rec := e.do("POST", "/v1/access/changes/apply", jsonBody(api.AccessChangeApplyRequest{Intent: in, PlanDigest: pl.PlanDigest}), from(nodeStranger)); rec.Code != 401 && rec.Code != 403 {
			t.Errorf("%s with no session: %d", name, rec.Code)
		}
		if rec := e.a.do("POST", "/v1/access/changes/apply", api.AccessChangeApplyRequest{Intent: in, PlanDigest: pl.PlanDigest}); rec.Code != 403 {
			t.Errorf("%s with an agent token: %d", name, rec.Code)
		}
		e.mustNotChange(before, name)
	}
	// a request approval and the policy write need one too; a rejection does not widen anything
	q := newAccessEnv(t)
	id := q.a.mustFile("shared/prod/cf/KEY").ID
	pl := q.reqPlan(id, "ask")
	wantCode(t, q.approveReq("op-stale", id, pl), contract.CodeStepUpRequired)
	if q.version() != 1 {
		t.Fatal("approval without a passkey moved the policy")
	}
	// a step-up older than its TTL is no better than none
	q.ops.mu.Lock()
	q.ops.sessions["op-aged"] = contract.Caller{Kind: contract.CallerOperator, OperatorID: "op_1", NodeID: "nOp", NodeName: "laptop", Login: "me@example.com",
		StepUpAt: time.Now().Add(-contract.StepUpTTL - time.Minute).Unix()}
	q.ops.mu.Unlock()
	wantCode(t, q.approveReq("op-aged", id, pl), contract.CodeStepUpRequired)
	if q.version() != 1 {
		t.Fatal("approval with an aged step-up moved the policy")
	}
	// the split narrows the agent's profile: it needs the same assertion
	s, _ := newSplitEnv(t)
	sin := splitIntent(s.b.id, "solo")
	sp := s.plan(sin)
	wantCode(t, s.applyRec("op-stale", sin, sp.PlanDigest), contract.CodeStepUpRequired)
	if s.agentProfile(s.b.id) != "revealer" || s.profileRows("solo") != 0 {
		t.Fatal("a split without a passkey changed state")
	}
}

// TestPolicyUXDedupeThatWouldChangeReachIsRefused: dedupe is a pure refactor. When the
// planned document would change what any listed profile can obtain, for any reason
// (forced here through the reach assertion's seam), the plan is refused on preview and
// on apply and nothing is written; when the profiles do not actually share entries it
// is refused before it gets that far.
func TestPolicyUXDedupeThatWouldChangeReachIsRefused(t *testing.T) {
	e := newSameAsEnv(t)
	in := dedupeIntent("dns-common", "builder", "twin")
	plan := e.plan(in)
	before := e.state()
	setsBefore := len(e.engine.Source().SecretSets)

	for name, force := range map[string]policy.ReachDelta{
		"a profile gains a secret":  {NewlyUsable: []policy.Reachable{{Path: "x/y"}}},
		"a profile loses a secret":  {NoLongerUsable: []policy.Reachable{{Path: "x/y"}}},
		"a secret changes its tier": {TierChanged: []policy.TierChange{{Path: "x/y", From: secretwrite.TierAsk, To: secretwrite.TierImmediate}}},
	} {
		for _, victim := range []string{"builder", "twin"} { // either listed profile
			restore := api.SetReachDiffForTest(func(_, _ contract.SecretPolicy, c contract.Caller, _ []secretwrite.SecretMeta) policy.ReachDelta {
				if c.Profile == victim {
					return force
				}
				return policy.ReachDelta{}
			})
			wantCode(t, e.applyRec("op-fresh", in, plan.PlanDigest), contract.CodeConflict)
			wantCode(t, e.previewRec(in), contract.CodeConflict)
			restore()
			e.mustNotChange(before, name+" ("+victim+")")
			if len(e.engine.Source().SecretSets) != setsBefore {
				t.Fatalf("%s (%s): a set was written", name, victim)
			}
		}
	}
	// profiles whose lists are different tiers of the same paths share nothing to extract
	wantCode(t, e.previewRec(dedupeIntent("tiers", "builder", "strict")), contract.CodeInvalidRequest)
	e.mustNotChange(before, "a dedupe of profiles that share nothing")
	// control: with the real reach assertion the same intent is a clean refactor
	if p := e.plan(in); !p.NoAccessChange {
		t.Fatalf("control plan: %+v", p)
	}
	applyOK(t, e, in)
}

// TestPolicyUXRequestsAreIndistinguishable: what an agent sees of a filed request is the
// same for a path that exists, one that does not, restricted/, an ssh_ca secret and a
// path the profile already holds: status, headers, body shape, the poll and the store work
// behind them. Only the operator's plan tells them apart (positive control).
func TestPolicyUXRequestsAreIndistinguishable(t *testing.T) {
	e, rs := newRequestEnv(t)
	for _, s := range []struct{ path, kind string }{{"infra/ca/ssh", "ssh_ca"}, {"restricted/ops/key", "api_key"}} {
		if rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": s.path, "kind": s.kind, "value": "oracle-CANARY-" + s.kind}), asOp("op-fresh")); rec.Code != 201 {
			t.Fatalf("seed %s: %d %s", s.path, rec.Code, rec.Body)
		}
	}
	cases := []struct{ name, path string }{
		{"existing, grantable", "shared/prod/cf/KEY"},
		{"absent", "shared/prod/never/there"},
		{"restricted, existing", "restricted/ops/key"},
		{"restricted, absent", "restricted/never/there"},
		{"ssh_ca, existing", "infra/ca/ssh"},
		{"ssh_ca path, absent", "infra/ca/ghost"},
		{"db_admin", "db/admin"},
		{"already held", "shared/prod/dns/OTHER"},
		{"folder, existing", "folder:shared/prod/cf"},
		{"folder, restricted", "folder:restricted/ops"},
		{"folder, absent", "folder:never/there"},
	}
	var want shape
	var wantCalls []string
	var wantPoll map[string]any
	plans := map[string]string{}
	for i, tc := range cases {
		rs.reset()
		rec := e.a.fileRequest(tc.path)
		calls := rs.reset()
		if rec.Code != http.StatusAccepted {
			t.Fatalf("%s: %d %s", tc.name, rec.Code, rec.Body)
		}
		got := shapeOf(t, rec)
		id := decode[contract.AccessRequest](t, rec).ID
		poll := e.a.do("GET", "/v1/agent/access-requests/"+id, nil)
		var pm map[string]any
		_ = json.Unmarshal(poll.Body.Bytes(), &pm)
		delete(pm, "id")
		delete(pm, "expires_at")
		if i == 0 {
			want, wantCalls, wantPoll = got, calls, pm
		} else {
			if got.status != want.status || !slices.Equal(got.headers, want.headers) || fmt.Sprint(got.body) != fmt.Sprint(want.body) {
				t.Errorf("%s: filing response differs from %q:\n got %+v\nwant %+v", tc.name, cases[0].name, got, want)
			}
			if !slices.Equal(calls, wantCalls) {
				t.Errorf("%s: store calls %v differ from %v", tc.name, calls, wantCalls)
			}
			if fmt.Sprint(pm) != fmt.Sprint(wantPoll) || poll.Code != 200 {
				t.Errorf("%s: poll %d %v differs from %v", tc.name, poll.Code, pm, wantPoll)
			}
		}
		// the operator sees the difference, the agent never does
		if pl := e.reqPlan(id, "ask"); pl.PlanDigest != "" {
			plans[tc.name] = fmt.Sprint(pl.Approvable) + "/" + pl.Blocked
		}
		if rec := e.rejectReq("op-stale", id); rec.Code != 200 {
			t.Fatalf("reject: %d %s", rec.Code, rec.Body)
		}
	}
	if plans["existing, grantable"] == plans["restricted, existing"] || plans["existing, grantable"] == plans["absent"] {
		t.Errorf("positive control: the operator's plans do not differ: %v", plans)
	}
	// the same answer to a request with a bad shape, whichever kind of path it names
	var bad shape
	for i, p := range []string{"restricted/ops/*", "shared/prod/*", "infra/ca/*"} {
		got := shapeOf(t, e.a.fileRequest(p))
		if got.status != 400 {
			t.Fatalf("%s: %d", p, got.status)
		}
		if i == 0 {
			bad = got
		} else if fmt.Sprint(got.body) != fmt.Sprint(bad.body) {
			// the offending path is echoed by name at most; the shape and code must not vary
			if got.body["code"] != bad.body["code"] || got.status != bad.status {
				t.Errorf("bad-shape refusals differ: %v vs %v", got.body, bad.body)
			}
		}
	}
}

// TestPolicyUXRequestFlood: the limits hold whichever kind of path is requested (a
// restricted path does not get a cheaper or dearer limit), they are per agent, they come with
// a retry hint, an oversized body is refused outright, and the refusals are audited without
// flooding the log.
func TestPolicyUXRequestFlood(t *testing.T) {
	e := newAccessEnv(t)
	kinds := []string{"shared/prod/flood/S0", "restricted/ops/key", "db/admin", "shared/prod/cf/KEY", "shared/prod/never/there"}
	for i := 0; i < contract.AccessRequestMaxPending; i++ {
		e.a.mustFile(fmt.Sprintf("shared/prod/flood/S%d", i))
	}
	for _, p := range kinds {
		rec := e.a.fileRequest(p + "x")
		pr := wantCode(t, rec, contract.CodeRateLimited)
		if pr.RetryAfterS < 1 || rec.Header().Get("Retry-After") == "" {
			t.Errorf("%s: no retry hint: %+v", p, pr)
		}
	}
	// hammering does not grow the audit log without bound
	before := len(e.auditEvents("access.request.create"))
	for i := 0; i < 200; i++ {
		_ = e.a.fileRequest(fmt.Sprintf("shared/prod/flood/Z%d", i))
	}
	if grew := len(e.auditEvents("access.request.create")) - before; grew > 2 {
		t.Errorf("200 refused filings wrote %d audit events", grew)
	}
	// the limit is per agent: b and r are unaffected by a's flood
	if rec := e.b.fileRequest("shared/prod/flood/S0"); rec.Code != 202 {
		t.Errorf("another agent of the same profile: %d %s", rec.Code, rec.Body)
	}
	if rec := e.r.fileRequest("shared/prod/flood/S0"); rec.Code != 202 {
		t.Errorf("an agent of another profile: %d %s", rec.Code, rec.Body)
	}
	// the operator's inbox stays bounded
	inbox := decode[[]api.AccessRequestAdminView](t, e.opGet("/v1/access/requests"))
	if len(inbox) > contract.AccessRequestMaxPending*3 {
		t.Errorf("inbox holds %d requests after the flood", len(inbox))
	}
	// oversized and malformed bodies are refused before anything is stored
	big := `{"paths":[{"path":"a/b"}],"reason":"` + strings.Repeat("x", contract.AccessRequestMaxBody+10) + `"}`
	if rec := e.b.do("POST", "/v1/agent/access-requests", big); rec.Code < 400 || rec.Code >= 500 {
		t.Errorf("oversized body: %d", rec.Code)
	}
	if rec := e.b.do("POST", "/v1/agent/access-requests", `{"paths":`); rec.Code != 400 {
		t.Errorf("truncated JSON: %d", rec.Code)
	}
	// operator side: a request that expands to far more than the cap is blocked, not truncated
	e.seedSecrets("bulk/many", 60)
	for i := 0; i < 3; i++ {
		id := decode[contract.AccessRequest](t, e.r.do("POST", "/v1/agent/access-requests", fileBody("folder:bulk/many"))).ID
		if id == "" {
			break
		}
		if pl := e.reqPlan(id, "ask"); pl.Approvable {
			t.Errorf("a 60-secret folder request is approvable: %+v", pl.Blocked)
		}
		_ = e.rejectReq("op-stale", id)
	}
	// and after the hour passes, the agent files again
	e.clock.Advance(contract.AccessRequestTTL + time.Minute)
	e.a.session()
	if rec := e.a.fileRequest("shared/prod/flood/again"); rec.Code != 202 {
		t.Errorf("after the window: %d %s", rec.Code, rec.Body)
	}
}

// httptest import guard: the recorder type is part of the helpers' signatures.
var _ = httptest.NewRecorder
