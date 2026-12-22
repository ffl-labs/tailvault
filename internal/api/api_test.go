// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"crypto/ed25519"
	"github.com/ffl-labs/tailvault/internal/api"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

func seeded(t *testing.T) (*env, *agent) {
	t.Helper()
	e := newEnv(t)
	e.seed()
	return e, e.bootstrap(nodeBuilder, "builder")
}

func TestWhoAmIDescribesEverythingTheAgentCanDo(t *testing.T) {
	_, a := seeded(t)
	rec := a.do("GET", "/v1/whoami", nil)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	w := decode[contract.WhoAmI](t, rec)
	if w.Kind != contract.CallerAgent || w.Agent != a.id || w.Profile != "builder" || w.Node != "builder-1" || len(w.Tags) != 1 {
		t.Fatalf("identity: %+v", w)
	}
	if w.SessionExpiresAt == nil || w.SessionExpiresAt.IsZero() {
		t.Fatal("session_expires_at missing")
	}
	var gh *contract.ServiceCapability
	for i := range w.Services {
		if w.Services[i].Name == "github" {
			gh = &w.Services[i]
		}
	}
	if gh == nil {
		t.Fatalf("github missing from %+v", w.Services)
	}
	if gh.BaseURL != "https://tailvault.example.ts.net:8443/b/github" || gh.Rate != "600/h" {
		t.Fatalf("github: %+v", gh)
	}
	if !contains(gh.Allowed, "GET /repos/acme/**") || !contains(gh.NeedsApproval, "DELETE /repos/acme/**") {
		t.Fatalf("github rules: %+v", gh)
	}
	var pg *contract.LeaseCapability
	for i := range w.Leases {
		if w.Leases[i].Name == "pg-analytics" {
			pg = &w.Leases[i]
		}
	}
	if pg == nil || pg.Mode != contract.LeaseDynamic || pg.Approve || !strings.Contains(pg.Command, "tailvault run --lease pg-analytics") {
		t.Fatalf("lease caps: %+v", w.Leases)
	}
	// Another profile's grants are never visible.
	if raw := rec.Body.String(); strings.Contains(raw, "revealer") {
		t.Fatalf("whoami leaks other profiles: %s", raw)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestNotEnrolledTellsTheExactEnrollCommand(t *testing.T) {
	e := newEnv(t)
	e.seed()
	for _, target := range []string{"/v1/whoami", "/v1/services", "/v1/leases", "/b/github/repos/acme/x"} {
		rec := e.do("GET", target, nil, from(nodeNoEnroll))
		p := wantCode(t, rec, contract.CodeNotEnrolled)
		if p.NextAction == nil || p.NextAction.Kind != "enroll" || p.NextAction.Command != "tailvault enroll --profile builder" {
			t.Fatalf("%s: next_action %+v", target, p.NextAction)
		}
	}
}

func TestEnrollmentPendingUntilOperatorApproves(t *testing.T) {
	e := newEnv(t)
	e.seed()
	a := e.newAgent(nodeOther)
	_ = a
	// Enroll without approval.
	b := e.bootstrapNoApprove(nodeOther, "builder")
	rec := e.do("GET", "/v1/whoami", nil, from(nodeOther))
	p := wantCode(t, rec, contract.CodeEnrollmentPending)
	if p.NextAction == nil || p.NextAction.Kind != "retry" {
		t.Fatalf("next_action %+v", p.NextAction)
	}
	_ = b
}

func TestSessionExpiredPointsAtSessionEndpoint(t *testing.T) {
	_, a := seeded(t)
	// Enrolled node, but no token on the request.
	rec := a.e.do("GET", "/v1/whoami", nil, from(a.addr))
	p := wantCode(t, rec, contract.CodeSessionExpired)
	if p.NextAction == nil || p.NextAction.Kind != "refresh_session" || p.NextAction.Call != "POST /v1/auth/session" {
		t.Fatalf("next_action %+v", p.NextAction)
	}
	// Garbage token with an Authorization header present.
	rec = a.e.do("GET", "/v1/whoami", nil, from(a.addr), withHeader("Authorization", "Tailvault nope"), withHeader(contract.HeaderSignature, "t=1,n=aaaaaaaaaaaaaaaaaaaaaaaa,s=AAAA"))
	if p := problemOf(t, rec); p.Code != contract.CodeBadSignature && p.Code != contract.CodeSessionExpired {
		t.Fatalf("garbage credentials: %+v", p)
	}
}

func TestBadSignatureAndStrangerNode(t *testing.T) {
	e, a := seeded(t)
	opts := a.sign("GET", "/v1/whoami", nil)
	opts = append(opts, withHeader(contract.HeaderSignature, "t=1,n=aaaaaaaaaaaaaaaaaaaaaaaa,s="+strings.Repeat("A", 86)))
	p := wantCode(t, e.do("GET", "/v1/whoami", nil, opts...), contract.CodeBadSignature)
	if p.NextAction == nil || p.NextAction.Kind != "refresh_session" {
		t.Fatalf("next_action %+v", p.NextAction)
	}
	// A node with no Tailvault grant gets not_granted from enroll.
	ts := time.Now().Unix()
	rec := e.do("POST", "/v1/enroll", jsonBody(contract.EnrollRequest{Profile: "builder", PublicKey: a.pub, TS: ts,
		Signature: ed25519.Sign(a.priv, contract.EnrollSigningString("builder", a.fp(), ts))}), from(nodeStranger))
	p = wantCode(t, rec, contract.CodeNotGranted)
	if p.NextAction == nil || p.NextAction.Kind != "stop" || !strings.Contains(p.NextAction.Message, "Do not edit the tailnet policy") {
		t.Fatalf("next_action %+v", p.NextAction)
	}
}

func TestBrokerErrorsCarryNextAction(t *testing.T) {
	_, a := seeded(t)
	// path_not_allowed: the next_action is a ready-to-POST approval request.
	rec := a.do("GET", "/b/github/orgs/other/repos", nil)
	p := wantCode(t, rec, contract.CodePathNotAllowed)
	if p.NextAction == nil || p.NextAction.Kind != "request_approval" || p.NextAction.Call != "POST /v1/approvals" {
		t.Fatalf("next_action %+v", p.NextAction)
	}
	body, _ := p.NextAction.Body.(map[string]any)
	if body["service"] != "github" || body["method"] != "GET" || body["path"] != "/orgs/other/repos" || body["reason"] == nil {
		t.Fatalf("approval body %+v", body)
	}
	if len(p.Allowed) == 0 {
		t.Fatal("allowed patterns missing")
	}
	// method_not_allowed
	p = wantCode(t, a.do("POST", "/b/github/repos/acme/x", `{}`), contract.CodeMethodNotAllowed)
	if p.NextAction == nil || p.NextAction.Kind != "request_approval" {
		t.Fatalf("next_action %+v", p.NextAction)
	}
	// service_unknown
	p = wantCode(t, a.do("GET", "/b/nosuch/x", nil), contract.CodeServiceUnknown)
	if p.NextAction == nil || p.NextAction.Kind != "list_services" {
		t.Fatalf("next_action %+v", p.NextAction)
	}
	// upstream_error (retry) and upstream_blocked (nothing to do)
	p = wantCode(t, a.do("GET", "/b/github/boom", nil), contract.CodeUpstreamError)
	if p.NextAction == nil || p.NextAction.Kind != "retry" {
		t.Fatalf("next_action %+v", p.NextAction)
	}
	p = wantCode(t, a.do("GET", "/b/github/blocked", nil), contract.CodeUpstreamBlocked)
	if p.NextAction != nil {
		t.Fatalf("upstream_blocked should carry no next_action, got %+v", p.NextAction)
	}
	// rate_limited: 1/h service, second call.
	if rec := a.do("GET", "/b/limited/x", nil); rec.Code != 200 {
		t.Fatalf("first limited call: %d %s", rec.Code, rec.Body)
	}
	p = wantCode(t, a.do("GET", "/b/limited/x", nil), contract.CodeRateLimited)
	if p.NextAction == nil || p.NextAction.Kind != "retry" || p.RetryAfterS <= 0 {
		t.Fatalf("rate_limited: %+v", p)
	}
}

func TestSecretNeverInBrokerResponseAndPlainHTTPSurface(t *testing.T) {
	e, a := seeded(t)
	rec := a.do("GET", "/b/github/repos/acme/x", nil)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), secretGitHub) {
		t.Fatalf("broker: %d %s", rec.Code, rec.Body)
	}
	// The plain-HTTP surface serves /b/ only.
	for _, target := range []string{"/v1/whoami", "/llms.txt", "/ui/"} {
		req := a.sign("GET", target, nil)
		rr := serveOn(e.srv.BrokerHandler(), "GET", target, req...)
		wantCode(t, rr, contract.CodeNotFound)
	}
	rr := serveOn(e.srv.BrokerHandler(), "GET", "/b/github/repos/acme/x", a.sign("GET", "/b/github/repos/acme/x", nil)...)
	if rr.Code != 200 {
		t.Fatalf("plain broker: %d %s", rr.Code, rr.Body)
	}
}

func TestApprovalLifecycleThroughTheAPI(t *testing.T) {
	e, a := seeded(t)
	other := e.bootstrap(nodeOther, "builder")

	// DELETE needs approval: 202 with the single wire shape.
	rec := a.do("DELETE", "/b/github/repos/acme/x", nil, withHeader(contract.HeaderReason, "cleanup of stale repo"))
	if rec.Code != 202 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	pa := decode[contract.PendingApproval](t, rec)
	if pa.Status != "pending_approval" || pa.ApprovalID == "" || pa.PollAfterS <= 0 {
		t.Fatalf("pending body %+v", pa)
	}

	// The agent polls; another agent cannot see it.
	rec = a.do("GET", "/v1/approvals/"+pa.ApprovalID, nil)
	ap := decode[contract.Approval](t, rec)
	if rec.Code != 200 || ap.Status != contract.ApprovalPending || ap.Reason != "cleanup of stale repo" {
		t.Fatalf("poll: %d %+v", rec.Code, ap)
	}
	wantCode(t, other.do("GET", "/v1/approvals/"+pa.ApprovalID, nil), contract.CodeNotFound)
	if l := decode[[]contract.Approval](t, other.do("GET", "/v1/approvals", nil)); len(l) != 0 {
		t.Fatalf("other agent sees %d approvals", len(l))
	}
	if l := decode[[]contract.Approval](t, a.do("GET", "/v1/approvals?status=pending", nil)); len(l) != 1 {
		t.Fatalf("own pending approvals: %d", len(l))
	}

	// An agent cannot decide; a stale operator is told to step up; a fresh one decides.
	wantCode(t, a.do("POST", "/v1/approvals/"+pa.ApprovalID+"/decide", contract.ApprovalDecision{Verdict: contract.VerdictApprove, Scope: contract.Scope{Mode: contract.ScopeOnce}}), contract.CodeNotGranted)
	decide := contract.ApprovalDecision{Verdict: contract.VerdictApprove, Scope: contract.Scope{Mode: contract.ScopeOnce}}
	p := wantCode(t, e.do("POST", "/v1/approvals/"+pa.ApprovalID+"/decide", jsonBody(decide), asOp("op-stale")), contract.CodeStepUpRequired)
	if p.NextAction == nil || p.NextAction.Kind != "step_up" {
		t.Fatalf("next_action %+v", p.NextAction)
	}
	wantCode(t, e.do("POST", "/v1/approvals/"+pa.ApprovalID+"/decide", jsonBody(map[string]any{"verdict": "maybe", "scope": map[string]any{"mode": "once"}}), asOp("op-fresh")), contract.CodeInvalidRequest)
	wantCode(t, e.do("POST", "/v1/approvals/apr_nope/decide", jsonBody(decide), asOp("op-fresh")), contract.CodeNotFound)
	if rec := e.do("POST", "/v1/approvals/"+pa.ApprovalID+"/decide", jsonBody(decide), asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("decide: %d %s", rec.Code, rec.Body)
	}
	if ap := decode[contract.Approval](t, a.do("GET", "/v1/approvals/"+pa.ApprovalID, nil)); ap.Status != contract.ApprovalApproved {
		t.Fatalf("status %s", ap.Status)
	}
	// The blocked call now goes through exactly once.
	if rec := a.do("DELETE", "/b/github/repos/acme/x", nil); rec.Code != 200 {
		t.Fatalf("retry after approval: %d %s", rec.Code, rec.Body)
	}
	if rec := a.do("DELETE", "/b/github/repos/acme/x", nil); rec.Code != 202 {
		t.Fatalf("once-approval reused: %d %s", rec.Code, rec.Body)
	}
	// Operators see all approvals.
	if l := decode[[]contract.Approval](t, e.do("GET", "/v1/approvals", nil, asOp("op-stale"))); len(l) < 2 {
		t.Fatalf("operator list: %d", len(l))
	}
}

func TestDirectApprovalRequest(t *testing.T) {
	_, a := seeded(t)
	req := contract.ApprovalRequest{Service: "github", Method: "delete", Path: "/orgs/x", Reason: "need to"}
	rec := a.do("POST", "/v1/approvals", req)
	if rec.Code != 202 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	pa := decode[contract.PendingApproval](t, rec)
	ap := decode[contract.Approval](t, a.do("GET", "/v1/approvals/"+pa.ApprovalID, nil))
	if ap.Action.Kind != contract.ActionHTTP || ap.Action.Method != "DELETE" || ap.RuleID != "" {
		t.Fatalf("approval %+v", ap)
	}
	// Needs a reason; allowed actions need no approval; unknown services are service_unknown.
	wantCode(t, a.do("POST", "/v1/approvals", contract.ApprovalRequest{Service: "github", Method: "GET", Path: "/repos/acme/x"}), contract.CodeInvalidRequest)
	wantCode(t, a.do("POST", "/v1/approvals", contract.ApprovalRequest{Service: "github", Method: "GET", Path: "/repos/acme/x", Reason: "r"}), contract.CodeInvalidRequest)
	wantCode(t, a.do("POST", "/v1/approvals", contract.ApprovalRequest{Service: "nosuch", Method: "GET", Path: "/x", Reason: "r"}), contract.CodeServiceUnknown)
	wantCode(t, a.do("POST", "/v1/approvals", contract.ApprovalRequest{Reason: "r"}), contract.CodeInvalidRequest)
	wantCode(t, a.do("POST", "/v1/approvals", contract.ApprovalRequest{Service: "github", Method: "BREW", Path: "/x", Reason: "r"}), contract.CodeInvalidRequest)
	wantCode(t, a.do("POST", "/v1/approvals", contract.ApprovalRequest{Service: "github", Method: "GET", Path: "no-slash", Reason: "r"}), contract.CodeInvalidRequest)
	wantCode(t, a.do("POST", "/v1/approvals", contract.ApprovalRequest{Lease: "nosuch", Reason: "r"}), contract.CodeNotGranted)
	wantCode(t, a.do("POST", "/v1/approvals", contract.ApprovalRequest{Lease: "pg-analytics", Service: "github", Reason: "r"}), contract.CodeInvalidRequest)
	wantCode(t, a.do("POST", "/v1/approvals", `{"reason":"x","bogus":1}`), contract.CodeInvalidRequest)
}

func TestLeaseMetadataByDefaultMaterialOnRequest(t *testing.T) {
	e, a := seeded(t)
	rec := a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "pg-analytics", TTL: contract.Duration(10 * 60e9), Reason: "report"})
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), secretLease) || strings.Contains(rec.Body.String(), "PGPASSWORD") {
		t.Fatalf("metadata response leaked material: %s", rec.Body)
	}
	lr := decode[contract.LeaseResponse](t, rec)
	if lr.Material != nil || lr.Lease.Status != contract.LeaseActive || lr.Lease.AgentID != a.id || !strings.Contains(lr.Command, "tailvault run --lease pg-analytics") {
		t.Fatalf("lease response %+v", lr)
	}
	if e.dyn.lastSpecTTL.Minutes() != 10 {
		t.Fatalf("requested TTL not honoured: %s", e.dyn.lastSpecTTL)
	}
	// deliver=material hands the value to the caller.
	rec = a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "pg-analytics", Deliver: "material"})
	lr = decode[contract.LeaseResponse](t, rec)
	if rec.Code != 200 || lr.Material == nil || lr.Material.Env["PGPASSWORD"] != secretLease {
		t.Fatalf("material: %d %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("cache-control %q", rec.Header().Get("Cache-Control"))
	}
	// Default TTL applied when none is requested.
	if e.dyn.lastSpecTTL.Minutes() != 30 {
		t.Fatalf("default TTL: %s", e.dyn.lastSpecTTL)
	}
	// The audit log never holds the lease value.
	evs, _ := e.audit.Read(t.Context(), 0, 1000)
	issued := 0
	for _, ev := range evs {
		if ev.Action == "lease.issue" {
			issued++
		}
		if b := encode(ev); strings.Contains(b, secretLease) {
			t.Fatalf("audit leaks lease material: %s", b)
		}
	}
	if issued != 2 {
		t.Fatalf("lease.issue events: %d", issued)
	}
	// Listing and self-revocation.
	if l := decode[[]contract.Lease](t, a.do("GET", "/v1/leases", nil)); len(l) != 2 {
		t.Fatalf("own leases: %d", len(l))
	}
	id := lr.Lease.ID
	other := e.bootstrap(nodeOther, "builder")
	wantCode(t, other.do("DELETE", "/v1/leases/"+id, nil), contract.CodeNotFound)
	if l := decode[[]contract.Lease](t, other.do("GET", "/v1/leases", nil)); len(l) != 0 {
		t.Fatalf("other agent sees %d leases", len(l))
	}
	if rec := a.do("DELETE", "/v1/leases/"+id, nil); rec.Code != 204 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	if len(e.dyn.revoked) != 1 || e.dyn.revoked[0] != id {
		t.Fatalf("provider not asked to revoke: %v", e.dyn.revoked)
	}
	wantCode(t, a.do("DELETE", "/v1/leases/lse_nope", nil), contract.CodeNotFound)
}

func TestLeaseRefusals(t *testing.T) {
	e, a := seeded(t)
	wantCode(t, a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "nosuch"}), contract.CodeNotGranted)
	wantCode(t, a.do("POST", "/v1/leases", contract.LeaseRequest{}), contract.CodeInvalidRequest)
	wantCode(t, a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "pg-analytics", TTL: contract.Duration(5 * 3600e9)}), contract.CodeInvalidRequest)
	wantCode(t, a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "pg-analytics", Deliver: "everything"}), contract.CodeInvalidRequest)
	wantCode(t, a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "pg-analytics", Reveal: true}), contract.CodeInvalidRequest)
	// --reveal needs allow_reveal on the profile (builder: no).
	wantCode(t, a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "pg-analytics", Deliver: "material", Reveal: true}), contract.CodeNotGranted)
	rv := e.bootstrap(nodeReveal, "revealer")
	rec := rv.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "pg-analytics", Deliver: "material", Reveal: true})
	if rec.Code != 200 {
		t.Fatalf("revealer: %d %s", rec.Code, rec.Body)
	}
	// Provider down.
	e.dyn.fail = true
	p := wantCode(t, a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "pg-analytics"}), contract.CodeLeaseUnavailable)
	if p.NextAction == nil || p.NextAction.Kind != "retry" {
		t.Fatalf("next_action %+v", p.NextAction)
	}
	e.dyn.fail = false
	// Operators cannot issue leases.
	wantCode(t, e.do("POST", "/v1/leases", jsonBody(contract.LeaseRequest{Lease: "pg-analytics"}), asOp("op-fresh")), contract.CodeSessionExpired)
}

func TestLeaseNeedingApprovalThenIssued(t *testing.T) {
	e, a := seeded(t)
	// Needs a reason to ask a human.
	wantCode(t, a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "pg-approve"}), contract.CodeInvalidRequest)
	rec := a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "pg-approve", Reason: "incident 42"})
	if rec.Code != 202 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	pa := decode[contract.PendingApproval](t, rec)
	if len(e.dyn.issued) != 0 {
		t.Fatal("lease issued before approval")
	}
	decide := contract.ApprovalDecision{Verdict: contract.VerdictApprove, Scope: contract.Scope{Mode: contract.ScopeOnce}}
	if rec := e.do("POST", "/v1/approvals/"+pa.ApprovalID+"/decide", jsonBody(decide), asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("decide: %d %s", rec.Code, rec.Body)
	}
	if rec := a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "pg-approve", Reason: "incident 42"}); rec.Code != 200 {
		t.Fatalf("issue after approval: %d %s", rec.Code, rec.Body)
	}
	if len(e.dyn.issued) != 1 {
		t.Fatalf("issued %d", len(e.dyn.issued))
	}
}

func TestStaticLeaseApprovalHandledByProvider(t *testing.T) {
	e, a := seeded(t)
	// Reason is mandatory for static leases (provider rule).
	wantCode(t, a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "legacy-smtp"}), contract.CodeInvalidRequest)
	rec := a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "legacy-smtp", Reason: "send the report", Deliver: "material"})
	if rec.Code != 202 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	pa := decode[contract.PendingApproval](t, rec)
	decide := contract.ApprovalDecision{Verdict: contract.VerdictApprove, Scope: contract.Scope{Mode: contract.ScopeOnce}}
	if rec := e.do("POST", "/v1/approvals/"+pa.ApprovalID+"/decide", jsonBody(decide), asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("decide: %d %s", rec.Code, rec.Body)
	}
	// The API must not have spent the approval before the provider could.
	rec = a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "legacy-smtp", Reason: "send the report", Deliver: "material"})
	lr := decode[contract.LeaseResponse](t, rec)
	if rec.Code != 200 || lr.Material == nil || lr.Material.Env[staticValueEnv] != secretSMTP {
		t.Fatalf("static lease: %d %s", rec.Code, rec.Body)
	}
	// Metadata-only delivery of a static lease never includes the value.
	rec = a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "legacy-smtp", Reason: "again"})
	if rec.Code != 202 {
		t.Fatalf("second request must need a new approval: %d %s", rec.Code, rec.Body)
	}
	pa = decode[contract.PendingApproval](t, rec)
	_ = e.do("POST", "/v1/approvals/"+pa.ApprovalID+"/decide", jsonBody(decide), asOp("op-fresh"))
	rec = a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "legacy-smtp", Reason: "again"})
	if rec.Code != 200 || strings.Contains(rec.Body.String(), secretSMTP) {
		t.Fatalf("metadata static lease: %d %s", rec.Code, rec.Body)
	}
}

const staticValueEnv = "TAILVAULT_LEASE_VALUE"

func TestSealedVaultRefusesEveryRouteWithRetry(t *testing.T) {
	e := newEnv(t)
	e.seed()
	g := newSealedGate(t, e)
	for _, target := range []string{"/v1/whoami", "/v1/secrets", "/b/github/x", "/openapi.json"} {
		rec := serveOn(g, "GET", target, from(nodeBuilder))
		p := wantCode(t, rec, contract.CodeSealed)
		if p.NextAction == nil || p.NextAction.Kind != "retry" {
			t.Fatalf("%s: next_action %+v", target, p.NextAction)
		}
	}
	// Status still answers while sealed.
	if rec := serveOn(g, "GET", "/v1/system/status", from(nodeBuilder)); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"sealed":true`) {
		t.Fatalf("status: %d %s", rec.Code, rec.Body)
	}
}

func TestPanicBecomesInternalProblemWithoutLeak(t *testing.T) {
	e := newEnv(t)
	h := e.srv.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("secret-panic-detail " + secretGitHub) }))
	rec := serveOn(h, "GET", "/v1/whoami")
	p := wantCode(t, rec, contract.CodeInternal)
	if strings.Contains(rec.Body.String(), "secret-panic-detail") || p.NextAction == nil || p.NextAction.Kind != "retry" {
		t.Fatalf("panic response: %s", rec.Body)
	}
}

func TestEveryErrorCodeGetsItsNextAction(t *testing.T) {
	e := newEnv(t)
	for _, code := range contract.ErrorCodes() {
		code := code
		h := e.srv.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			p := contract.NewProblem(code, "synthetic")
			p.Service, p.Method, p.Path, p.ApprovalID, p.PollAfterS = "github", "DELETE", "/x", "apr_1", 3
			contract.WriteProblem(w, p)
		}))
		rec := serveOn(h, "GET", "/x", from(nodeBuilder))
		if code == contract.CodePendingApproval {
			if rec.Code != 202 {
				t.Fatalf("pending: %d", rec.Code)
			}
			continue
		}
		p := wantCode(t, rec, code)
		if got := p.NextAction != nil; got != apiApplies(code) {
			t.Errorf("%s: next_action present=%v, table says %v", code, got, apiApplies(code))
		}
	}
}

func TestLeaseNotDeliveredWhenAuditFails(t *testing.T) {
	var failing failAudit
	e := newEnv(t, func(c *api.Config) { failing = failAudit{inner: c.Audit}; c.Audit = &failing })
	e.seed()
	a := e.bootstrap(nodeBuilder, "builder")
	failing.fail.Store(true)
	rec := a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "pg-analytics", Deliver: "material"})
	wantCode(t, rec, contract.CodeLeaseUnavailable)
	if strings.Contains(rec.Body.String(), secretLease) {
		t.Fatalf("material delivered without an audit trail: %s", rec.Body)
	}
	// The unaudited lease was revoked at the provider.
	if len(e.dyn.issued) != 1 || len(e.dyn.revoked) != 1 || e.dyn.revoked[0] != e.dyn.issued[0].ID {
		t.Fatalf("issued=%d revoked=%v", len(e.dyn.issued), e.dyn.revoked)
	}
}
