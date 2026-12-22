// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/enrollment"
)

const enrollAuthority = "tailvault.example.ts.net:8443" // host of the test BaseURL

type enroller struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	addr string
}

func newEnroller(addr string) *enroller {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &enroller{pub: pub, priv: priv, addr: addr}
}

func (a *enroller) fp() string { return contract.KeyFingerprint(a.pub) }

func (a *enroller) request(name string, acc contract.EnrollmentAccess, now time.Time) contract.EnrollmentRequest {
	r := contract.EnrollmentRequest{Name: name, Host: "devbox", Reason: "Build and review PRs", Access: acc, PublicKey: a.pub, TS: now.Unix(),
		Join: &contract.EnrollJoin{Recipient: "age1throwaway"}}
	r.Signature = ed25519.Sign(a.priv, contract.EnrollRequestSigningString(enrollAuthority, r))
	return r
}

func (a *enroller) proofHeader(id, method, path string, now time.Time) string {
	sig := ed25519.Sign(a.priv, contract.EnrollProofSigningString(enrollAuthority, id, method, path, now.Unix()))
	return "v1 ts=" + strconv.FormatInt(now.Unix(), 10) + ",sig=" + base64.StdEncoding.EncodeToString(sig)
}

func acc(kind, name string) contract.EnrollmentAccess {
	return contract.EnrollmentAccess{Kind: kind, Name: name}
}

func (e *env) fileEnrollment(a *enroller, name string, ac contract.EnrollmentAccess) contract.Enrollment {
	e.t.Helper()
	rec := e.do("POST", "/v1/enrollments", jsonBody(a.request(name, ac, time.Now())), from(a.addr))
	if rec.Code != 201 {
		e.t.Fatalf("create enrollment: %d %s", rec.Code, rec.Body)
	}
	return decode[contract.Enrollment](e.t, rec)
}

func (e *env) previewEnrollment(id, query string) contract.EnrollmentPlan {
	e.t.Helper()
	rec := e.do("GET", "/v1/enrollments/"+id+"/plan"+query, nil, asOp("op-fresh"))
	if rec.Code != 200 {
		e.t.Fatalf("preview: %d %s", rec.Code, rec.Body)
	}
	return decode[contract.EnrollmentPlan](e.t, rec)
}

func approvalBody(p contract.EnrollmentPlan) contract.EnrollmentApproval {
	return contract.EnrollmentApproval{PlanDigest: p.PlanDigest, PolicyVersion: p.PolicyVersion, PolicySHA256: p.PolicySHA256,
		Mode: p.Mode, ExcludeServices: p.ExcludeServices, AccessOverride: p.AccessOverride}
}

func (e *env) approveEnrollment(id string, p contract.EnrollmentPlan, who string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do("POST", "/v1/enrollments/"+id+"/approve", jsonBody(approvalBody(p)), asOp(who))
}

func (e *env) pollEnrollment(a *enroller, id string) *httptest.ResponseRecorder {
	path := "/v1/enrollments/" + id
	return e.do("GET", path, nil, from(a.addr), withHeader(contract.HeaderEnrollProof, a.proofHeader(id, "GET", path, time.Now())))
}

func enrollmentScenarios() map[string]scenario {
	// Each scenario files its own request in the env so the calls are independent.
	filed := func(e *env, addr, name string, ac contract.EnrollmentAccess) (*enroller, contract.Enrollment) {
		a := newEnroller(addr)
		return a, e.fileEnrollment(a, name, ac)
	}
	return map[string]scenario{
		"createEnrollment": {env: seededAgentEnv, negative: "malformed", calls: func(t *testing.T, e *env, _ *agent) []call {
			a := newEnroller(nodeEnroll)
			good := a.request("claude-devbox", acc("same_as", "builder"), time.Now())
			bad := newEnroller(nodeEnroll2).request("other", acc("same_as", "ghost"), time.Now())
			return []call{
				{method: "POST", target: "/v1/enrollments", body: good, who: "anon", addr: nodeEnroll, expect: 201},
				{method: "POST", target: "/v1/enrollments", body: good, who: "anon", addr: nodeEnroll, expect: 200}, // idempotent
				{method: "POST", target: "/v1/enrollments", body: bad, who: "anon", addr: nodeEnroll2, expect: 404},
				{method: "POST", target: "/v1/enrollments", body: a.request("x", acc("same_as", "builder"), time.Now()), who: "anon", addr: nodeStranger2, expect: 403},
			}
		}},
		"listEnrollments": {env: seededAgentEnv, calls: func(t *testing.T, e *env, _ *agent) []call {
			filed(e, nodeEnroll, "claude-devbox", acc("same_as", "builder"))
			return []call{
				{method: "GET", target: "/v1/enrollments", who: "op", expect: 200},
				{method: "GET", target: "/v1/enrollments?status=pending", who: "opstale", expect: 200},
				{method: "GET", target: "/v1/enrollments?status=bogus", who: "op", expect: 400},
				{method: "GET", target: "/v1/enrollments", who: "anon", expect: 401},
			}
		}},
		"getEnrollment": {env: seededAgentEnv, calls: func(t *testing.T, e *env, _ *agent) []call {
			a, en := filed(e, nodeEnroll, "claude-devbox", acc("same_as", "builder"))
			path := "/v1/enrollments/" + en.ID
			return []call{
				{method: "GET", target: path, who: "anon", addr: nodeEnroll, expect: 200,
					headers: map[string]string{contract.HeaderEnrollProof: a.proofHeader(en.ID, "GET", path, time.Now())}},
				{method: "GET", target: path, who: "anon", addr: nodeEnroll, expect: 404}, // no proof
				{method: "GET", target: path, who: "anon", addr: nodeEnroll2, expect: 404,
					headers: map[string]string{contract.HeaderEnrollProof: a.proofHeader(en.ID, "GET", path, time.Now())}}, // another node
				{method: "GET", target: path, who: "anon", addr: nodeStranger2, expect: 403},
			}
		}},
		"claimEnrollmentJoin": {env: seededAgentEnv, calls: func(t *testing.T, e *env, _ *agent) []call {
			a, en := filed(e, nodeEnroll, "claude-devbox", acc("same_as", "builder"))
			path := "/v1/enrollments/" + en.ID + "/join"
			return []call{
				// A tagged node needs no join key; the request says so instead of minting anything.
				{method: "POST", target: path, who: "anon", addr: nodeEnroll, expect: 409,
					headers: map[string]string{contract.HeaderEnrollProof: a.proofHeader(en.ID, "POST", path, time.Now())}},
				{method: "POST", target: path, who: "anon", addr: nodeEnroll, expect: 404},
			}
		}},
		"previewEnrollmentPlan": {env: seededAgentEnv, calls: func(t *testing.T, e *env, _ *agent) []call {
			_, en := filed(e, nodeEnroll, "claude-devbox", acc("same_as", "builder"))
			base := "/v1/enrollments/" + en.ID + "/plan"
			return []call{
				{method: "GET", target: base, who: "op", expect: 200},
				{method: "GET", target: base + "?mode=copy&exclude=limited", who: "opstale", expect: 200},
				{method: "GET", target: base + "?access_kind=template&access_name=hermes-like&param=services:github", who: "op", expect: 200},
				{method: "GET", target: base + "?access_kind=template&access_name=ghost", who: "op", expect: 404},
				{method: "GET", target: base + "?mode=bogus", who: "op", expect: 400},
				{method: "GET", target: "/v1/enrollments/enr_NOPE/plan", who: "op", expect: 404},
				{method: "GET", target: base, who: "anon", expect: 401},
			}
		}},
		"approveEnrollment": {env: seededAgentEnv, negative: "malformed", calls: func(t *testing.T, e *env, _ *agent) []call {
			_, en := filed(e, nodeEnroll, "claude-devbox", acc("same_as", "builder"))
			p := e.previewEnrollment(en.ID, "")
			target := "/v1/enrollments/" + en.ID + "/approve"
			return []call{
				{method: "POST", target: target, body: approvalBody(p), who: "opstale", expect: 401}, // step_up_required
				{method: "POST", target: target, body: approvalBody(p), who: "anon", expect: 401},
				{method: "POST", target: target, body: approvalBody(p), who: "op", expect: 200},
				{method: "POST", target: target, body: approvalBody(p), who: "op", expect: 409}, // replay
			}
		}},
		"rejectEnrollment": {env: seededAgentEnv, negative: "malformed", calls: func(t *testing.T, e *env, _ *agent) []call {
			_, en := filed(e, nodeEnroll, "claude-devbox", acc("same_as", "builder"))
			target := "/v1/enrollments/" + en.ID + "/reject"
			return []call{
				{method: "POST", target: target, body: map[string]any{"reason": "wrong host"}, who: "opstale", expect: 200}, // no step-up needed
				{method: "POST", target: target, body: map[string]any{"reason": "again"}, who: "op", expect: 409},
				{method: "POST", target: "/v1/enrollments/enr_NOPE/reject", who: "op", expect: 404},
				{method: "POST", target: target, who: "anon", expect: 401},
			}
		}},
		"getJoinCredential": {env: joinEnv, calls: func(t *testing.T, e *env, _ *agent) []call {
			return []call{
				{method: "GET", target: "/v1/enrollment-join-credential", who: "opstale", expect: 200},
				{method: "GET", target: "/v1/enrollment-join-credential", who: "anon", expect: 401},
			}
		}},
		"putJoinCredential": {env: joinEnv, negative: "malformed", calls: func(t *testing.T, e *env, _ *agent) []call {
			good := api.JoinCredentialBody{ClientID: tsClientID, ClientSecret: tsClientSecret}
			return []call{
				{method: "PUT", target: "/v1/enrollment-join-credential", body: good, who: "opstale", expect: 401}, // step_up_required
				{method: "PUT", target: "/v1/enrollment-join-credential", body: good, who: "anon", expect: 401},
				{method: "PUT", target: "/v1/enrollment-join-credential", body: api.JoinCredentialBody{ClientID: tsClientID, ClientSecret: "tskey-client-wrong"}, who: "op", expect: 400},
				{method: "PUT", target: "/v1/enrollment-join-credential", body: good, who: "op", expect: 200},
			}
		}},
		"deleteJoinCredential": {env: joinEnv, calls: func(t *testing.T, e *env, _ *agent) []call {
			return []call{
				{method: "DELETE", target: "/v1/enrollment-join-credential", who: "opstale", expect: 401},
				{method: "DELETE", target: "/v1/enrollment-join-credential", who: "op", expect: 204},
				{method: "DELETE", target: "/v1/enrollment-join-credential", who: "anon", expect: 401},
			}
		}},
	}
}

// The whole flow over HTTP, and the new identity actually works: an enroll-only node becomes an
// agent whose access comes from the approved profile, not from the tailnet policy.
func TestEnrollmentEndToEnd(t *testing.T) {
	e := newEnv(t)
	e.seed()
	a := newEnroller(nodeEnroll)
	en := e.fileEnrollment(a, "claude-devbox", acc("same_as", "builder"))
	if en.Status != contract.EnrollPending || en.Fingerprint != a.fp() || en.JoinRequired {
		t.Fatalf("filed: %+v", en)
	}

	// Pending: the session answers with the fixed message and the request id.
	ts, n := time.Now().Unix(), nonce()
	rec := e.do("POST", "/v1/auth/session", jsonBody(contract.SessionRequest{KeyFP: a.fp(), TS: ts, Nonce: n,
		Signature: ed25519.Sign(a.priv, contract.SessionSigningString(a.fp(), ts, n))}), from(a.addr))
	p := wantCode(t, rec, contract.CodeEnrollmentPending)
	if !strings.Contains(p.Detail, en.ID) || p.NextAction == nil || p.NextAction.Kind != "poll_approval" || p.NextAction.Command != "tailvault enroll --resume "+en.ID {
		t.Fatalf("pending message: %+v", p)
	}

	// The operator's list carries who, which host, the key, and the server-computed plan.
	rec = e.do("GET", "/v1/enrollments?status=pending", nil, asOp("op-fresh"))
	views := decode[[]contract.EnrollmentAdminView](t, rec)
	if len(views) != 1 {
		t.Fatalf("%d views: %s", len(views), rec.Body)
	}
	v := views[0]
	if v.Requester.NodeName != "devbox" || v.Declared.Host != "devbox" || v.Fingerprint != a.fp() || v.Plan == nil || v.Plan.Profile != "builder" ||
		v.Plan.Action != contract.ActionAttachProfile || len(v.Plan.Summary) == 0 || v.Path != "tagged" {
		t.Fatalf("view: %+v", v)
	}
	plan := e.previewEnrollment(en.ID, "")
	if plan.PlanDigest != v.Plan.PlanDigest {
		t.Fatal("list and preview disagree on the digest")
	}

	// Step-up is required to approve.
	wantCode(t, e.approveEnrollment(en.ID, plan, "op-stale"), contract.CodeStepUpRequired)
	if rec := e.pollEnrollment(a, en.ID); decode[contract.Enrollment](t, rec).Status != contract.EnrollPending {
		t.Fatalf("a refused approval changed the request: %s", rec.Body)
	}
	rec = e.approveEnrollment(en.ID, plan, "op-fresh")
	if rec.Code != 200 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	done := decode[contract.Enrollment](t, rec)
	if done.Status != contract.EnrollApproved || done.AgentID == "" {
		t.Fatalf("approved: %+v", done)
	}
	time.Sleep(2100 * time.Millisecond) // the per-request poll limit
	if got := decode[contract.Enrollment](t, e.pollEnrollment(a, en.ID)); got.Status != contract.EnrollApproved || got.AgentID != done.AgentID {
		t.Fatalf("poll: %+v", got)
	}

	// The agent now has a session from its enroll-only node, and the profile's access.
	ag := &agent{e: e, addr: nodeEnroll, pub: a.pub, priv: a.priv, id: done.AgentID}
	ag.session()
	rec = ag.do("GET", "/v1/whoami", nil)
	who := decode[contract.WhoAmI](t, rec)
	if rec.Code != 200 || who.Profile != "builder" || who.Agent != done.AgentID || len(who.Services) == 0 {
		t.Fatalf("whoami: %d %s", rec.Code, rec.Body)
	}
	if rec := ag.do("GET", "/b/github/repos/acme/x", nil); rec.Code != 200 {
		t.Fatalf("brokered call: %d %s", rec.Code, rec.Body)
	}
	if rec := ag.do("DELETE", "/b/github/repos/acme/x", nil); rec.Code == 200 {
		t.Fatalf("DELETE must still need approval: %d", rec.Code)
	}
	// An enroll-only node cannot use the legacy enroll route (it needs a profiles grant) (B3).
	b := newEnroller(nodeEnroll)
	ets := time.Now().Unix()
	rec = e.do("POST", "/v1/enroll", jsonBody(contract.EnrollRequest{Profile: "builder", PublicKey: b.pub, TS: ets,
		Signature: ed25519.Sign(b.priv, contract.EnrollSigningString("builder", b.fp(), ets))}), from(nodeEnroll))
	wantCode(t, rec, contract.CodeNotGranted)
	// The agent row is the new kind, and the list shows who approved.
	rec = e.do("GET", "/v1/agents", nil, asOp("op-fresh"))
	var agents []contract.Agent
	_ = json.Unmarshal(rec.Body.Bytes(), &agents)
	found := false
	for _, x := range agents {
		if x.ID == done.AgentID {
			found = x.Origin == contract.AgentOriginEnrollment && x.EnrolledBy == "op_1" && x.Status == contract.AgentActive
		}
	}
	if !found {
		t.Fatalf("agents: %s", rec.Body)
	}
	// Audit: request, approval and the agent event, no secrets.
	var acts []string
	blob := ""
	evs, _ := e.audit.Read(t.Context(), 1, 0)
	for _, ev := range evs {
		acts = append(acts, ev.Action+":"+ev.Decision)
		raw, _ := json.Marshal(ev)
		blob += string(raw)
	}
	for _, want := range []string{"enrollment.request:pending", "enrollment.approve:allow", "agent.approve:allow"} {
		if !strings.Contains(strings.Join(acts, " "), want) {
			t.Fatalf("audit lacks %s: %v", want, acts)
		}
	}
	if strings.Contains(blob, base64.StdEncoding.EncodeToString(a.priv)) || strings.Contains(blob, "age1throwaway") {
		t.Fatal("secret material in the audit chain")
	}
}

func TestEnrollmentCreateCallerMatrix(t *testing.T) {
	e := newEnv(t)
	e.seed()
	for _, tc := range []struct {
		name string
		addr string
		want contract.ErrorCode
	}{
		{"tagged node with the enroll grant", nodeEnroll, ""},
		{"tagged node with only a profiles grant", nodeBuilder, contract.CodeNotGranted},
		{"tagged node with no grant at all", nodeStranger, contract.CodeNotGranted},
		{"untagged device of a stranger", nodeStranger2, contract.CodeNotGranted},
		{"operator's own device, no join credential", nodeUserDev, contract.CodeJoinUnavailable},
		{"address that is not a tailnet node", "203.0.113.9", contract.CodeNotGranted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newEnroller(tc.addr)
			rec := e.do("POST", "/v1/enrollments", jsonBody(a.request("n-"+strings.ReplaceAll(tc.addr, ".", "-"), acc("same_as", "builder"), time.Now())), from(tc.addr))
			if tc.want == "" {
				if rec.Code != 201 {
					t.Fatalf("%d %s", rec.Code, rec.Body)
				}
				return
			}
			p := wantCode(t, rec, tc.want)
			// Fixed messages, one next step, nothing about YAML or ACL edits.
			low := strings.ToLower(p.Detail + " " + p.NextAction.Message)
			if p.NextAction == nil || (!strings.Contains(low, "do not edit the tailnet policy") && !strings.Contains(low, "do not mint auth keys")) {
				t.Fatalf("message: %+v", p)
			}
		})
	}
	// Nothing but the one accepted request exists, and no agent or policy change.
	if rec := e.do("GET", "/v1/enrollments", nil, asOp("op-fresh")); len(decode[[]contract.EnrollmentAdminView](t, rec)) != 1 {
		t.Fatalf("%s", rec.Body)
	}
}

func TestEnrollmentPathBNeedsAJoinCredential(t *testing.T) {
	e := newEnv(t, func(c *api.Config) {
		c.Enroll.Join = fakeBroker{}
	})
	e.seed()
	a := newEnroller(nodeUserDev)
	rec := e.do("POST", "/v1/enrollments", jsonBody(a.request("claude-devbox", acc("same_as", "builder"), time.Now())), from(nodeUserDev))
	if rec.Code != 201 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	en := decode[contract.Enrollment](t, rec)
	if !en.JoinRequired || !en.JoinAvailable {
		t.Fatalf("%+v", en)
	}
	rec = e.do("GET", "/v1/enrollments", nil, asOp("op-fresh"))
	if v := decode[[]contract.EnrollmentAdminView](t, rec)[0]; v.Path != "private_node" {
		t.Fatalf("path: %s", v.Path)
	}
}

type fakeBroker struct{}

func (fakeBroker) Available() bool { return true }
func (fakeBroker) Claim(_ context.Context, _ contract.EnrollmentRecord) (contract.EnrollmentJoin, error) {
	return contract.EnrollmentJoin{}, nil
}

// M3: poll and join are the requester's alone, and every refusal looks the same.
func TestEnrollmentPollUniformRefusals(t *testing.T) {
	e := newEnv(t)
	e.seed()
	a := newEnroller(nodeEnroll)
	en := e.fileEnrollment(a, "claude-devbox", acc("same_as", "builder"))
	path := "/v1/enrollments/" + en.ID
	other := newEnroller(nodeEnroll)
	bodies := map[string]string{}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"other node":  e.do("GET", path, nil, from(nodeEnroll2), withHeader(contract.HeaderEnrollProof, a.proofHeader(en.ID, "GET", path, time.Now()))),
		"other key":   e.do("GET", path, nil, from(nodeEnroll), withHeader(contract.HeaderEnrollProof, other.proofHeader(en.ID, "GET", path, time.Now()))),
		"unknown id":  e.do("GET", "/v1/enrollments/enr_NOPE", nil, from(nodeEnroll), withHeader(contract.HeaderEnrollProof, a.proofHeader("enr_NOPE", "GET", "/v1/enrollments/enr_NOPE", time.Now()))),
		"no proof":    e.do("GET", path, nil, from(nodeEnroll)),
		"stale proof": e.do("GET", path, nil, from(nodeEnroll), withHeader(contract.HeaderEnrollProof, a.proofHeader(en.ID, "GET", path, time.Now().Add(-10*time.Minute)))),
	} {
		p := wantCode(t, rec, contract.CodeNotFound)
		bodies[name] = p.Detail
	}
	for name, d := range bodies {
		if d != bodies["unknown id"] {
			t.Fatalf("%s: message %q differs from the unknown-id one %q", name, d, bodies["unknown id"])
		}
	}
	// The requester still gets through.
	if rec := e.pollEnrollment(a, en.ID); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestEnrollmentRejectIsVisibleToTheAgent(t *testing.T) {
	e := newEnv(t)
	e.seed()
	a := newEnroller(nodeEnroll)
	en := e.fileEnrollment(a, "claude-devbox", acc("same_as", "builder"))
	rec := e.do("POST", "/v1/enrollments/"+en.ID+"/reject", jsonBody(map[string]string{"reason": "not this host"}), asOp("op-stale"))
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if got := decode[contract.Enrollment](t, e.pollEnrollment(a, en.ID)); got.Status != contract.EnrollRejected || got.Reason != "not this host" {
		t.Fatalf("%+v", got)
	}
	ts, n := time.Now().Unix(), nonce()
	rec = e.do("POST", "/v1/auth/session", jsonBody(contract.SessionRequest{KeyFP: a.fp(), TS: ts, Nonce: n,
		Signature: ed25519.Sign(a.priv, contract.SessionSigningString(a.fp(), ts, n))}), from(a.addr))
	p := wantCode(t, rec, contract.CodeApprovalDenied)
	if p.NextAction == nil || p.NextAction.Kind != "stop" || !strings.Contains(p.Detail, "Do not file another request") {
		t.Fatalf("%+v", p)
	}
	if rec.Code != 403 || contract.CodeApprovalDenied.ExitCode() != 20 {
		t.Fatal("status/exit")
	}
}

func TestEnrollmentExpiry(t *testing.T) {
	clock := (*shiftClock)(nil)
	e := newEnv(t)
	clock = e.clock
	e.seed()
	a := newEnroller(nodeEnroll)
	rec := e.do("POST", "/v1/enrollments", jsonBody(a.request("claude-devbox", acc("same_as", "builder"), clock.Now())), from(a.addr))
	if rec.Code != 201 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	en := decode[contract.Enrollment](t, rec)
	if d := en.ExpiresAt.Sub(clock.Now()); d < contract.EnrollTTL-5*time.Second || d > contract.EnrollTTL {
		t.Fatalf("ttl %v", d)
	}
	plan := e.previewEnrollment(en.ID, "")
	clock.Advance(contract.EnrollTTL + time.Second)
	// The operator's stale card cannot be approved, and says why.
	p := wantCode(t, e.approveEnrollment(en.ID, plan, "op-fresh"), contract.CodeConflict)
	if !strings.Contains(p.Detail, "expired") && !strings.Contains(p.Detail, "not pending") {
		t.Fatalf("%q", p.Detail)
	}
	// The agent learns the fixed expired message from its next session attempt.
	ts, n := clock.Now().Unix(), nonce()
	rec = e.do("POST", "/v1/auth/session", jsonBody(contract.SessionRequest{KeyFP: a.fp(), TS: ts, Nonce: n,
		Signature: ed25519.Sign(a.priv, contract.SessionSigningString(a.fp(), ts, n))}), from(a.addr))
	p = wantCode(t, rec, contract.CodeNotEnrolled)
	if !strings.Contains(p.Detail, "expired before it was approved") || !strings.Contains(p.Detail, "tailvault enroll https://tailvault.example.ts.net:8443") {
		t.Fatalf("%q", p.Detail)
	}
}

// The stale-apply bug class: a concurrent policy edit is never silently reverted by an approval, and
// an approval is never applied over an edit it did not see.
func TestApprovalNeverRevertsAConcurrentPolicyEdit(t *testing.T) {
	e := newEnv(t)
	e.seed()
	a := newEnroller(nodeEnroll)
	en := e.fileEnrollment(a, "claude-devbox", acc("template", "builder-namespace-only"))
	plan := e.previewEnrollment(en.ID, "")

	// An operator edits the policy through the API (If-Match from the document they opened).
	cur := e.do("GET", "/v1/policy", nil, asOp("op-fresh"))
	etag := cur.Header().Get("ETag")
	edited := cur.Body.String() + "\n# edited by another operator\n"
	rec := e.do("PUT", "/v1/policy", strings.NewReader(edited), asOp("op-fresh"), withHeader("If-Match", etag))
	if rec.Code != 200 {
		t.Fatalf("edit: %d %s", rec.Code, rec.Body)
	}
	// The stale plan is refused and nothing is applied.
	wantCode(t, e.approveEnrollment(en.ID, plan, "op-fresh"), contract.CodeConflict)
	after := e.do("GET", "/v1/policy", nil, asOp("op-fresh"))
	if after.Body.String() != edited || strings.Contains(after.Body.String(), "builder-namespace-only-claude-devbox") {
		t.Fatal("a refused approval changed the policy")
	}
	// A fresh preview applies on top of the edit.
	plan2 := e.previewEnrollment(en.ID, "")
	if rec := e.approveEnrollment(en.ID, plan2, "op-fresh"); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	final := e.do("GET", "/v1/policy", nil, asOp("op-fresh")).Body.String()
	if !strings.Contains(final, "builder-namespace-only-claude-devbox") || !strings.Contains(final, "builder:") || !strings.Contains(final, "revealer:") {
		t.Fatalf("approval lost part of the policy:\n%s", final)
	}
	if got := e.engine.Current(); got.Profiles["builder-namespace-only-claude-devbox"].Name == "" {
		t.Fatalf("the engine did not load the approved profile: %v", got.Profiles)
	}
	// And the other direction: an edit made from the document read BEFORE the approval is refused (If-Match).
	rec = e.do("PUT", "/v1/policy", strings.NewReader(edited), asOp("op-fresh"), withHeader("If-Match", etag))
	wantCode(t, rec, contract.CodeConflict)
}

// Approve racing a policy edit: exactly one of them wins, and the loser changes nothing.
func TestApprovalRacingAPolicyEdit(t *testing.T) {
	for range 8 {
		e := newEnv(t)
		e.seed()
		a := newEnroller(nodeEnroll)
		en := e.fileEnrollment(a, "claude-devbox", acc("template", "builder-namespace-only"))
		plan := e.previewEnrollment(en.ID, "")
		cur := e.do("GET", "/v1/policy", nil, asOp("op-fresh"))
		etag, edited := cur.Header().Get("ETag"), cur.Body.String()+"\n# racing edit\n"
		var wg sync.WaitGroup
		var approve, edit *httptest.ResponseRecorder
		wg.Add(2)
		go func() { defer wg.Done(); approve = e.approveEnrollment(en.ID, plan, "op-fresh") }()
		go func() {
			defer wg.Done()
			edit = e.do("PUT", "/v1/policy", strings.NewReader(edited), asOp("op-fresh"), withHeader("If-Match", etag))
		}()
		wg.Wait()
		if (approve.Code == 200) == (edit.Code == 200) {
			t.Fatalf("approve=%d edit=%d: exactly one may win; approve %s edit %s", approve.Code, edit.Code, approve.Body, edit.Body)
		}
		final := e.do("GET", "/v1/policy", nil, asOp("op-fresh")).Body.String()
		hasProfile, hasEdit := strings.Contains(final, "builder-namespace-only-claude-devbox"), strings.Contains(final, "racing edit")
		if hasProfile == hasEdit || hasProfile != (approve.Code == 200) {
			t.Fatalf("final policy does not match the winner: approve=%d edit=%d profile=%v edit=%v", approve.Code, edit.Code, hasProfile, hasEdit)
		}
	}
}

func TestEnrollmentOperatorRoutesNeedAnOperator(t *testing.T) {
	e := newEnv(t)
	e.seed()
	a := newEnroller(nodeEnroll)
	en := e.fileEnrollment(a, "claude-devbox", acc("same_as", "builder"))
	plan := e.previewEnrollment(en.ID, "")
	body := encode(approvalBody(plan))
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"list as the agent node":    e.do("GET", "/v1/enrollments", nil, from(nodeEnroll)),
		"preview as the agent node": e.do("GET", "/v1/enrollments/"+en.ID+"/plan", nil, from(nodeEnroll)),
		"approve as the agent node": e.do("POST", "/v1/enrollments/"+en.ID+"/approve", strings.NewReader(body), from(nodeEnroll)),
		"reject as the agent node":  e.do("POST", "/v1/enrollments/"+en.ID+"/reject", nil, from(nodeEnroll)),
		"approve cross-site":        e.do("POST", "/v1/enrollments/"+en.ID+"/approve", strings.NewReader(body), asOp("op-fresh"), withHeader("Sec-Fetch-Site", "cross-site")),
		"approve cross-origin":      e.do("POST", "/v1/enrollments/"+en.ID+"/approve", strings.NewReader(body), asOp("op-fresh"), withHeader("Origin", "https://evil.example")),
	} {
		if rec.Code < 400 {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	// None of it decided anything.
	if got := decode[contract.Enrollment](t, e.pollEnrollment(a, en.ID)); got.Status != contract.EnrollPending {
		t.Fatalf("%+v", got)
	}
}

func TestEnrollmentDisabledAndOversized(t *testing.T) {
	off := newEnv(t, func(c *api.Config) { c.Enroll = nil })
	a := newEnroller(nodeEnroll)
	rec := off.do("POST", "/v1/enrollments", jsonBody(a.request("x", acc("same_as", "builder"), time.Now())), from(nodeEnroll))
	wantCode(t, rec, contract.CodeNotFound)

	e := newEnv(t)
	e.seed()
	big := a.request("x", acc("same_as", "builder"), time.Now())
	big.Reason = strings.Repeat("x", contract.EnrollMaxBody)
	rec = e.do("POST", "/v1/enrollments", jsonBody(big), from(nodeEnroll))
	wantCode(t, rec, contract.CodeInvalidRequest)
	// Unknown fields are refused rather than ignored (no smuggled policy text).
	rec = e.do("POST", "/v1/enrollments", strings.NewReader(`{"name":"x","policy":"profiles: {}"}`), from(nodeEnroll))
	wantCode(t, rec, contract.CodeInvalidRequest)
}

func TestEnrollmentPlanOptionsOverHTTP(t *testing.T) {
	e := newEnv(t)
	e.seed()
	a := newEnroller(nodeEnroll)
	en := e.fileEnrollment(a, "claude-devbox", acc("same_as", "builder"))
	attach := e.previewEnrollment(en.ID, "")
	cp := e.previewEnrollment(en.ID, "?mode=copy&exclude=limited")
	if attach.PlanDigest == cp.PlanDigest || cp.Action != contract.ActionCreateProfile || cp.Profile != "builder--claude-devbox" || len(cp.Diff) == 0 {
		t.Fatalf("attach %+v copy %+v", attach, cp)
	}
	ov := e.previewEnrollment(en.ID, "?access_kind=template&access_name=hermes-like&param=services:github&param=namespace:work/devbox")
	if ov.AccessOverride == nil || ov.Effective.Name != "hermes-like" || !strings.Contains(strings.Join(ov.Summary, "\n"), "work/devbox/**") {
		t.Fatalf("override: %+v", ov)
	}
	// The option used for a preview is the option approved: a swapped option is a conflict.
	bad := approvalBody(cp)
	bad.ExcludeServices = nil
	wantCode(t, e.do("POST", "/v1/enrollments/"+en.ID+"/approve", jsonBody(bad), asOp("op-fresh")), contract.CodeConflict)
	if rec := e.approveEnrollment(en.ID, cp, "op-fresh"); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	pol := e.do("GET", "/v1/policy", nil, asOp("op-fresh")).Body.String()
	if !strings.Contains(pol, "builder--claude-devbox:") {
		t.Fatalf("copy missing from the policy")
	}
	// The source profile is unchanged by the copy.
	if _, ok := e.engine.Current().Profiles["builder"].Services["limited"]; !ok {
		t.Fatal("the source profile lost a service")
	}
}

func TestEnrollmentErrorBodiesCarryOnlyFixedText(t *testing.T) {
	e := newEnv(t)
	e.seed()
	a := newEnroller(nodeEnroll)
	rec := e.do("POST", "/v1/enrollments", jsonBody(a.request("claude-devbox", acc("same_as", "very-secret-profile-name"), time.Now())), from(nodeEnroll))
	p := wantCode(t, rec, contract.CodeProfileUnknown)
	if strings.Contains(rec.Body.String(), "very-secret-profile-name") {
		t.Fatalf("the refusal echoes the requested name: %s", rec.Body)
	}
	if p.NextAction == nil || !strings.Contains(p.NextAction.Message, "--template builder-namespace-only") {
		t.Fatalf("%+v", p)
	}
	_ = enrollment.TemplateNames
	_ = fmt.Sprint
}
