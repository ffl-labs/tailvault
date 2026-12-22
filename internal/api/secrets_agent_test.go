// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

const canary = "CANARY-s26-VALUE-0123456789abcdef"

// Acceptance 1: an agent can create in an allowed namespace and is refused
// with a documented code outside it, including every namespace-escape trick.
func TestAgentCreateNamespace(t *testing.T) {
	e := newSecretsEnv(t, spo{})
	code, resp, body := e.create("agents/builder/ok", map[string]any{"kind": "api_key", "generate": map[string]any{}})
	if code != 201 || resp.Status != "active" || resp.Version != 1 || resp.VersionStatus != contract.VersionActive || !strings.HasPrefix(resp.Fingerprint, "fp:") || resp.Origin != contract.OriginAgent {
		t.Fatalf("create: %d %s", code, body)
	}
	for _, path := range []string{"apps/other", "agents/other/x", "agents/builder2/x", "agents", "github/pat-new", "agents/Builder/x"} {
		code, _, body := e.create(path, map[string]any{"kind": "api_key", "value": "v"})
		if code != 403 {
			t.Errorf("create %q outside the namespace: %d %s, want 403", path, code, body)
			continue
		}
		p := problemFrom(t, body)
		if p.Code != contract.CodePathNotAllowed || len(p.Allowed) == 0 || p.NextAction == nil {
			t.Errorf("create %q: code=%q allowed=%v next=%v, want path_not_allowed with allowed list", path, p.Code, p.Allowed, p.NextAction)
		}
	}
	// Escapes never reach policy or storage: they are invalid paths.
	for _, path := range []string{"agents/builder/../x", "agents/builder/../../apps/x", "agents/builder/%2e%2e/x", "agents/builder//x", "agents/builder/", "/agents/builder/x",
		"agents/builder/x\\y", "agents/builder/*", "agents/builder/**", "agents/builder/x y", "agents/builder/é", "agents/builder/./x", "agents/builder/x\x00y", ""} {
		code, _, body := e.create(path, map[string]any{"kind": "api_key", "value": "v"})
		if code != 400 && code != 404 && code != 301 && code != 307 && code != 308 {
			t.Errorf("create %q: %d %s, want a refusal", path, code, body)
		}
		if _, ok := e.secretByPath(path); ok && path != "" {
			t.Errorf("path %q was stored", path)
		}
	}
	// A profile without a secrets block is refused with not_granted.
	other := e.bootstrap(nodeReveal, "revealer")
	rec := other.do("POST", "/v1/agent/secrets", map[string]any{"path": "agents/builder/x", "kind": "generic", "value": "v", "reason": "r"})
	wantCode(t, rec, contract.CodeNotGranted)
	// Writes need a reason and exactly one value source.
	rec = e.a.do("POST", "/v1/agent/secrets", map[string]any{"path": "agents/builder/r1", "kind": "generic", "value": "v"})
	wantCode(t, rec, contract.CodeInvalidRequest)
	rec = e.a.do("POST", "/v1/agent/secrets", map[string]any{"path": "agents/builder/r2", "kind": "generic", "value": "v", "generate": map[string]any{}, "reason": "r"})
	wantCode(t, rec, contract.CodeInvalidRequest)
	rec = e.a.do("POST", "/v1/agent/secrets", map[string]any{"path": "agents/builder/r3", "kind": "generic", "reason": "r"})
	wantCode(t, rec, contract.CodeInvalidRequest)
	// The reason may come from the header.
	rec = e.a.do("POST", "/v1/agent/secrets", map[string]any{"path": "agents/builder/hdr", "kind": "generic", "value": "v"}, withHeader(contract.HeaderReason, "from header"))
	if rec.Code != 201 {
		t.Errorf("reason header: %d %s", rec.Code, rec.Body)
	}
	// An operator session cannot use the agent route; an unauthenticated one neither.
	if rec := e.do("POST", "/v1/agent/secrets", jsonBody(map[string]any{"path": "agents/builder/op", "kind": "generic", "value": "v", "reason": "r"}), asOp("op-fresh")); rec.Code < 400 {
		t.Errorf("operator on the agent route: %d", rec.Code)
	}
}

func problemFrom(t *testing.T, body string) contract.Problem {
	t.Helper()
	var p contract.Problem
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		t.Fatalf("not a problem document: %q", body)
	}
	return p
}

// Acceptance 2: create on an existing path is a conflict; an operator secret
// that is not under a rotate rule can never be overwritten.
func TestCreateConflictAndOperatorSecretsProtected(t *testing.T) {
	e := newSecretsEnv(t, spo{})
	if code, _, body := e.create("agents/builder/dup", map[string]any{"kind": "generic", "value": "first-value"}); code != 201 {
		t.Fatalf("first create: %d %s", code, body)
	}
	code, _, body := e.create("agents/builder/dup", map[string]any{"kind": "generic", "value": "second-value"})
	if code != 409 {
		t.Fatalf("duplicate create: %d %s, want 409", code, body)
	}
	if p := problemFrom(t, body); p.Code != contract.CodeConflict || p.NextAction == nil || p.NextAction.Kind != "rotate" {
		t.Errorf("conflict problem: %+v", p)
	}
	sec, _ := e.secretByPath("agents/builder/dup")
	if got := e.reveal(sec.ID); got != "first-value" {
		t.Errorf("a conflicting create changed the value to %q", got)
	}

	// An operator secret inside the agent's create namespace is a conflict, not an overwrite.
	rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "agents/builder/operator-owned", "kind": "api_key", "value": "operator-value"}), asOp("op-fresh"))
	if rec.Code != 201 {
		t.Fatal(rec.Body)
	}
	opSec := decode[contract.Secret](t, rec)
	if code, _, _ := e.create("agents/builder/operator-owned", map[string]any{"kind": "api_key", "value": "agent-value"}); code != 409 {
		t.Errorf("create over an operator secret: %d", code)
	}
	// Operator secrets outside any rotate rule: smtp/pass, db/admin.
	for _, path := range []string{"smtp/pass", "db/admin"} {
		code, _, body := e.rotate(path, map[string]any{"value": "pwned"})
		if code != 403 {
			t.Errorf("rotate %s: %d %s, want 403", path, code, body)
		}
		if p := problemFrom(t, body); p.Code != contract.CodePathNotAllowed {
			t.Errorf("rotate %s: code %q", path, p.Code)
		}
	}
	if got := e.reveal(opSec.ID); got != "operator-value" {
		t.Errorf("operator secret changed to %q", got)
	}
	// Rotating something that does not exist is not_found (create it first).
	if code, _, _ := e.rotate("apps/nothing-here", map[string]any{"value": "v"}); code != 404 {
		t.Errorf("rotate missing: %d", code)
	}
}

// Overwrite race: many concurrent creates of one path yield exactly one
// success, and the stored value is that winner's.
func TestCreateRaceHasSingleWinner(t *testing.T) {
	e := newSecretsEnv(t, spo{})
	const n = 12
	var wg sync.WaitGroup
	codes := make([]int, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := e.a.do("POST", "/v1/agent/secrets", map[string]any{"path": "agents/builder/race", "kind": "generic", "value": "value-" + strings.Repeat("x", i), "reason": "race"})
			codes[i] = rec.Code
		}()
	}
	wg.Wait()
	wins := 0
	for _, c := range codes {
		switch c {
		case 201:
			wins++
		case 409:
		default:
			t.Errorf("unexpected status %d", c)
		}
	}
	if wins != 1 {
		t.Fatalf("%d winners (%v), want exactly one", wins, codes)
	}
	vs, _ := e.st.ListSecretVersions(context.Background(), mustSecret(t, e, "agents/builder/race").ID)
	if len(vs) != 1 {
		t.Errorf("%d versions after the race, want 1", len(vs))
	}
}

func mustSecret(t *testing.T, e *senv, path string) contract.Secret {
	t.Helper()
	s, ok := e.secretByPath(path)
	if !ok {
		t.Fatalf("no secret at %s", path)
	}
	return s
}

// Acceptance 3 + 4: no agent-facing response, log line or audit event ever
// contains a written value (canary scan after writes), a generated value is
// never returned or logged yet is usable through `run --secret` and the broker.
func TestNoValueReadBackAnywhere(t *testing.T) {
	e := newSecretsEnv(t, spo{})
	var transcript strings.Builder
	rec := func(r *httptest.ResponseRecorder) *httptest.ResponseRecorder {
		transcript.WriteString(r.Body.String())
		for k, v := range r.Header() {
			transcript.WriteString(k + ": " + strings.Join(v, ",") + "\n")
		}
		return r
	}
	// Writes with an explicit canary value (the way a CLI pipe would): create, rotate, a refused write, a conflict, a pending write.
	for _, w := range []struct {
		method, target string
		body           map[string]any
	}{
		{"POST", "/v1/agent/secrets", map[string]any{"path": "agents/builder/can", "kind": "api_key", "value": canary, "reason": "canary " + "r1"}},
		{"POST", "/v1/agent/secrets", map[string]any{"path": "agents/builder/can", "kind": "api_key", "value": canary, "reason": "conflict"}},
		{"POST", "/v1/agent/secrets", map[string]any{"path": "apps/outside", "kind": "api_key", "value": canary, "reason": "outside"}},
		{"POST", "/v1/agent/secrets", map[string]any{"path": "agents/builder/ssh", "kind": "ssh_ca", "value": canary, "reason": "kind"}},
		{"POST", "/v1/agent/secrets", map[string]any{"path": "agents/builder/meta", "kind": "generic", "value": canary + "meta", "metadata": map[string]any{"v": canary + "meta"}, "reason": "metadata"}},
		{"POST", "/v1/agent/secrets/agents/builder/can/versions", map[string]any{"value": canary + "2", "reason": "rotate"}},
		{"POST", "/v1/agent/secrets/agents/builder/can/versions", map[string]any{"value": canary + "3", "reason": "rotate again"}},
	} {
		rec(e.a.do(w.method, w.target, w.body))
	}
	e.operatorRotateApprove(t, "apps/canary-op", canary+"op") // an operator-owned secret under a rotate rule
	rec(e.a.do("POST", "/v1/agent/secrets/apps/canary-op/versions", map[string]any{"value": canary + "4", "reason": "pending"}))
	g := rec(e.a.do("POST", "/v1/agent/secrets", map[string]any{"path": "agents/builder/gen-key", "kind": "api_key", "generate": map[string]any{"length": 40}, "reason": "generated"}))
	if g.Code != 201 {
		t.Fatalf("generate: %d %s", g.Code, g.Body)
	}
	genSec := mustSecret(t, e, "agents/builder/gen-key")
	genValue := e.reveal(genSec.ID)
	if len(genValue) != 40 {
		t.Fatalf("generated value has length %d, want 40", len(genValue))
	}

	// Every agent-facing read endpoint, after the writes.
	for _, ep := range []string{"/v1/whoami", "/v1/services", "/v1/approvals", "/v1/leases", "/v1/agent/secrets", "/llms.txt", "/openapi.json"} {
		who := e.a.sign("GET", ep, nil)
		rec(e.do("GET", ep, nil, who...))
	}
	for _, ap := range decode[[]contract.Approval](t, e.a.do("GET", "/v1/approvals", nil)) {
		rec(e.a.do("GET", "/v1/approvals/"+ap.ID, nil))
	}
	// The broker response for the generated secret's service (the upstream sees the value, the caller must not).
	br := rec(e.a.do("GET", "/b/gen/anything", nil))
	if br.Code != 200 {
		t.Fatalf("broker via generated secret: %d %s", br.Code, br.Body)
	}
	if got := e.up.last("X-Gen"); got != genValue {
		t.Errorf("broker injected %q, want the generated value", got)
	}

	all := transcript.String()
	for _, secret := range []string{canary, genValue} {
		if strings.Contains(all, secret) {
			t.Errorf("an agent-facing response contains a written value")
		}
	}
	// The server log and the audit trail never carry values either.
	if strings.Contains(e.log.String(), canary) || strings.Contains(e.log.String(), genValue) {
		t.Errorf("server log contains a value")
	}
	audit := e.do("GET", "/v1/audit?format=jsonl&limit=1000", nil, asOp("op-fresh")).Body.String()
	if audit == "" || strings.Contains(audit, canary) || strings.Contains(audit, genValue) {
		t.Errorf("audit export is empty or contains a value")
	}
	// Operator listings are metadata only too.
	for _, ep := range []string{"/v1/secrets", "/v1/secrets/" + genSec.ID, "/v1/secrets/" + genSec.ID + "/versions"} {
		if b := e.do("GET", ep, nil, asOp("op-fresh")).Body.String(); strings.Contains(b, canary) || strings.Contains(b, genValue) {
			t.Errorf("%s contains a value", ep)
		}
	}
}

// operatorRotateApprove creates an operator-owned secret.
func (e *senv) operatorRotateApprove(t *testing.T, path, value string) contract.Secret {
	t.Helper()
	rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": path, "kind": "api_key", "value": value}), asOp("op-fresh"))
	if rec.Code != 201 {
		t.Fatalf("operator secret: %d %s", rec.Code, rec.Body)
	}
	return decode[contract.Secret](t, rec)
}

// Acceptance 4: a generated value works through `run --secret` delivery and
// the broker injects it upstream; only agent-written secrets under a use rule
// are released, only once they are active.
func TestGeneratedValueRunSecretAndBroker(t *testing.T) {
	e := newSecretsEnv(t, spo{})
	if code, _, body := e.create("agents/builder/gen-key", map[string]any{"kind": "api_key", "generate": map[string]any{"length": 24, "charset": "hex"}}); code != 201 {
		t.Fatalf("%d %s", code, body)
	}
	sec := mustSecret(t, e, "agents/builder/gen-key")
	value := e.reveal(sec.ID)
	if len(value) != 24 || strings.Trim(value, "0123456789abcdef") != "" {
		t.Fatalf("generated value %q does not match length/charset", value)
	}
	rec := e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "agents/builder/gen-key", Env: "MY_KEY"}}, Reason: "run"})
	if rec.Code != 200 {
		t.Fatalf("secret-env: %d %s", rec.Code, rec.Body)
	}
	if got := decode[contract.SecretEnvResponse](t, rec).Material.Env["MY_KEY"]; got != value {
		t.Errorf("run --secret delivered %q, want the generated value", got)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("secret-env must not be cacheable")
	}
	// The broker injects the same value into the upstream request.
	if rec := e.a.do("GET", "/b/gen/x", nil); rec.Code != 200 || e.up.last("X-Gen") != value {
		t.Errorf("broker: %d, injected %q", rec.Code, e.up.last("X-Gen"))
	}
	// Refusals: outside the use rule, an operator-owned secret (even inside the namespace), unknown env names.
	for _, it := range []contract.SecretEnvItem{{Path: "smtp/pass", Env: "X"}, {Path: "agents/other/x", Env: "X"}, {Path: "agents/builder/missing", Env: "X"}} {
		rec := e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{it}})
		if rec.Code < 400 || strings.Contains(rec.Body.String(), secretSMTP) {
			t.Errorf("secret-env %q: %d %s", it.Path, rec.Code, rec.Body)
		}
	}
	e.operatorRotateApprove(t, "agents/builder/op-made", "op-secret-value")
	rec = e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "agents/builder/op-made", Env: "X"}}})
	if rec.Code != 404 || strings.Contains(rec.Body.String(), "op-secret-value") {
		t.Errorf("an operator secret must not be released by run --secret: %d %s", rec.Code, rec.Body)
	}
	rec = e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "agents/builder/gen-key", Env: "LD_PRELOAD x"}}})
	wantCode(t, rec, contract.CodeInvalidRequest)
	// Exactly one audit event per release, never with the value.
	n := 0
	evs, _ := e.audit.Read(context.Background(), 0, 1000)
	for _, ev := range evs {
		if ev.Action == "secret.use" {
			n++
			b, _ := json.Marshal(ev)
			if strings.Contains(string(b), value) {
				t.Errorf("secret.use event contains the value")
			}
		}
	}
	if n != 1 {
		t.Errorf("%d secret.use events, want 1", n)
	}
}

// Acceptance 5: activate: approve → 202 + approval; the version is unusable
// until approved with step-up; deny and expiry never make it current.
func TestApproveActivation(t *testing.T) {
	e := newSecretsEnv(t, spo{createMode: "approve"})
	code, resp, body := e.create("agents/builder/gen-key", map[string]any{"kind": "api_key", "generate": map[string]any{}, "reason": "needs a key for the demo"})
	if code != 202 || resp.Status != "pending_approval" || resp.ApprovalID == "" || resp.VersionStatus != contract.VersionPending {
		t.Fatalf("create with approve: %d %s", code, body)
	}
	sec := mustSecret(t, e, "agents/builder/gen-key")
	if sec.CurrentVersion != 0 {
		t.Fatalf("pending secret has current_version %d, want 0", sec.CurrentVersion)
	}
	// Not usable: broker, run --secret and the operator reveal all see nothing.
	if rec := e.a.do("GET", "/b/gen/x", nil); rec.Code == 200 || e.up.last("X-Gen") != "" {
		t.Errorf("a pending secret was injected: %d", rec.Code)
	}
	if rec := e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "agents/builder/gen-key", Env: "K"}}}); rec.Code != 404 {
		t.Errorf("run --secret on a pending secret: %d", rec.Code)
	}
	// The approval shows path, version, fingerprint and reason, never a value.
	ap := decode[contract.Approval](t, e.do("GET", "/v1/approvals/"+resp.ApprovalID, nil, asOp("op-fresh")))
	if ap.Kind != contract.ApprovalSecret || ap.Action.SecretPath != "agents/builder/gen-key" || ap.Action.Fingerprint != resp.Fingerprint || ap.Reason != "needs a key for the demo" || ap.Action.BodyPreview == "" {
		t.Errorf("approval card: %+v", ap)
	}
	// Step-up is required.
	stale := e.do("POST", "/v1/approvals/"+resp.ApprovalID+"/decide", jsonBody(contract.ApprovalDecision{Verdict: contract.VerdictApprove, Scope: contract.Scope{Mode: contract.ScopeOnce}}), asOp("op-stale"))
	wantCode(t, stale, contract.CodeStepUpRequired)
	if s := mustSecret(t, e, "agents/builder/gen-key"); s.CurrentVersion != 0 {
		t.Fatalf("activated without step-up")
	}
	// A window scope cannot be used to approve a secret write: it is forced to once.
	rec := e.do("POST", "/v1/approvals/"+resp.ApprovalID+"/decide", jsonBody(contract.ApprovalDecision{Verdict: contract.VerdictApprove, Scope: contract.Scope{Mode: contract.ScopeWindow, Duration: contract.Duration(time.Hour)}}), asOp("op-fresh"))
	if rec.Code != 204 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if s := mustSecret(t, e, "agents/builder/gen-key"); s.CurrentVersion != 1 {
		t.Fatalf("after approval current_version = %d, want 1", s.CurrentVersion)
	}
	if rec := e.a.do("GET", "/b/gen/x", nil); rec.Code != 200 || e.up.last("X-Gen") == "" {
		t.Errorf("approved secret not usable: %d", rec.Code)
	}
	// Deciding twice is refused (the approval is no longer pending).
	if e.decide(resp.ApprovalID, "approve") == 204 {
		t.Errorf("a settled approval was decided again")
	}

	// Deny: the version never becomes current and a never-activated create frees its path.
	_, d, _ := e.create("agents/builder/denied", map[string]any{"kind": "generic", "value": "will-be-denied"})
	if e.decide(d.ApprovalID, "deny") != 204 {
		t.Fatal("deny")
	}
	if _, ok := e.secretByPath("agents/builder/denied"); ok {
		t.Errorf("a denied create left a secret behind")
	}
	if code, _, _ := e.create("agents/builder/denied", map[string]any{"kind": "generic", "value": "second try"}); code != 202 {
		t.Errorf("path not free after a denial: %d", code)
	}

	// Expiry: an unanswered activation never becomes current either.
	_, x, _ := e.create("agents/builder/expiring", map[string]any{"kind": "generic", "value": "expires"})
	e.advance(contract.ApprovalTTL + time.Minute)
	if rec := e.a.do("GET", "/v1/agent/secrets", nil); rec.Code != 200 {
		t.Fatal(rec.Body)
	}
	if _, ok := e.secretByPath("agents/builder/expiring"); ok {
		t.Errorf("an expired create left a secret behind")
	}
	if e.decide(x.ApprovalID, "approve") == 204 {
		t.Errorf("an expired approval could be approved")
	}
	if _, ok := e.secretByPath("agents/builder/expiring"); ok {
		t.Errorf("approving an expired approval created a secret")
	}
}

// A rotation under approve mode keeps the old version current until approved;
// deny and expiry leave it untouched; a second write while pending conflicts.
func TestRotateApproveDenyExpire(t *testing.T) {
	e := newSecretsEnv(t, spo{})
	op := e.operatorRotateApprove(t, "apps/svc-key", "original")
	code, r1, body := e.rotate("apps/svc-key", map[string]any{"value": "agent-v2"})
	if code != 202 || r1.Version != 2 {
		t.Fatalf("rotate: %d %s", code, body)
	}
	if got := e.reveal(op.ID); got != "original" {
		t.Fatalf("pending rotation changed the current value to %q", got)
	}
	if code, _, _ := e.rotate("apps/svc-key", map[string]any{"value": "agent-v3"}); code != 409 {
		t.Errorf("second rotate while pending: %d, want 409", code)
	}
	// The operator cannot silently stack another version over a pending one.
	if rec := e.do("POST", "/v1/secrets/"+op.ID+"/versions", jsonBody(map[string]any{"value": "operator-v3"}), asOp("op-fresh")); rec.Code != 400 {
		t.Errorf("operator rotate over a pending version: %d", rec.Code)
	}
	if e.decide(r1.ApprovalID, "deny") != 204 {
		t.Fatal("deny")
	}
	if got := e.reveal(op.ID); got != "original" {
		t.Errorf("denied rotation changed the value to %q", got)
	}
	// Expired.
	_, r2, _ := e.rotate("apps/svc-key", map[string]any{"value": "agent-v3"})
	if r2.Version != 3 {
		t.Errorf("version after a rejected one = %d, want 3 (numbers are never reused)", r2.Version)
	}
	e.advance(contract.ApprovalTTL + time.Minute)
	e.a.do("GET", "/v1/agent/secrets", nil)
	if e.decide(r2.ApprovalID, "approve") == 204 {
		t.Errorf("approved an expired approval")
	}
	if got := e.reveal(op.ID); got != "original" {
		t.Errorf("expired rotation changed the value to %q", got)
	}
	// Approved: becomes current.
	_, r3, _ := e.rotate("apps/svc-key", map[string]any{"value": "agent-v4"})
	if e.decide(r3.ApprovalID, "approve") != 204 {
		t.Fatal("approve")
	}
	if got := e.reveal(op.ID); got != "agent-v4" {
		t.Errorf("approved rotation: current value %q", got)
	}
}

// Acceptance 6: rotation keeps the old version, the operator can roll back.
func TestRotationKeepsOldVersionAndRollback(t *testing.T) {
	e := newSecretsEnv(t, spo{rotateMode: "auto"})
	if code, _, body := e.create("agents/builder/rot", map[string]any{"kind": "api_key", "value": "v-one"}); code != 201 {
		t.Fatalf("%d %s", code, body)
	}
	sec := mustSecret(t, e, "agents/builder/rot")
	code, r, body := e.rotate("agents/builder/rot", map[string]any{"value": "v-two"})
	if code != 200 || r.Version != 2 || r.Status != "active" {
		t.Fatalf("auto rotate: %d %s", code, body)
	}
	if got := e.reveal(sec.ID); got != "v-two" {
		t.Fatalf("current value %q after rotation", got)
	}
	vs := decode[[]api.SecretVersionInfo](t, e.do("GET", "/v1/secrets/"+sec.ID+"/versions", nil, asOp("op-fresh")))
	if len(vs) != 2 || vs[0].Version != 2 || !vs[0].Current || vs[1].Version != 1 || vs[1].Current || !vs[1].CanRollback || vs[1].CreatedBy != e.a.id || vs[1].Fingerprint == "" || vs[1].Fingerprint == vs[0].Fingerprint {
		t.Fatalf("versions: %+v", vs)
	}
	// Rollback needs step-up, a real earlier version, and is audited.
	rb := func(who reqOpt, v int) int {
		return e.do("POST", "/v1/secrets/"+sec.ID+"/rollback", jsonBody(api.SecretRollback{Version: v}), who).Code
	}
	if c := rb(asOp("op-stale"), 1); c != 401 {
		t.Errorf("rollback without step-up: %d", c)
	}
	if c := rb(asOp("op-fresh"), 2); c != 400 {
		t.Errorf("rollback to the current version: %d", c)
	}
	if c := rb(asOp("op-fresh"), 9); c != 404 {
		t.Errorf("rollback to a missing version: %d", c)
	}
	if c := rb(asOp("op-fresh"), 1); c != 200 {
		t.Fatalf("rollback: %d", c)
	}
	if got := e.reveal(sec.ID); got != "v-one" {
		t.Errorf("after rollback current value is %q, want v-one", got)
	}
	// A new rotation after a rollback gets version 3 (never reuses a number).
	if code, r, body := e.rotate("agents/builder/rot", map[string]any{"value": "v-three"}); code != 200 || r.Version != 3 {
		t.Errorf("rotate after rollback: %d %s", code, body)
	}
	if got := e.reveal(sec.ID); got != "v-three" {
		t.Errorf("current %q", got)
	}
	// The rollback window is 30 days from the last rotation.
	if c := e.countAudit("secret.rollback"); c != 1 {
		t.Errorf("%d rollback audit events", c)
	}
}

func (e *senv) countAudit(action string) int {
	n := 0
	evs, _ := e.audit.Read(context.Background(), 0, 10000)
	for _, ev := range evs {
		if ev.Action == action && (ev.ActorType == contract.ActorAgent || action == "secret.rollback") {
			n++
		}
	}
	return n
}

// Acceptance 7: a broker call using a rotated service secret uses the new
// version immediately after activation (and the old one until then).
func TestBrokerUsesRotatedVersionAfterActivation(t *testing.T) {
	e := newSecretsEnv(t, spo{})
	if rec := e.a.do("GET", "/b/github/repos/acme/x", nil); rec.Code != 200 || e.up.last("Authorization") != "Bearer "+secretGitHub {
		t.Fatalf("baseline broker call: %d %q", rec.Code, e.up.last("Authorization"))
	}
	code, r, body := e.rotate("github/pat", map[string]any{"value": "ghp_ROTATED_BY_AGENT"})
	if code != 202 {
		t.Fatalf("rotate: %d %s", code, body)
	}
	e.a.do("GET", "/b/github/repos/acme/x", nil)
	if got := e.up.last("Authorization"); got != "Bearer "+secretGitHub {
		t.Errorf("before activation the broker used %q, want the old secret", got)
	}
	if e.decide(r.ApprovalID, "approve") != 204 {
		t.Fatal("approve")
	}
	if rec := e.a.do("GET", "/b/github/repos/acme/x", nil); rec.Code != 200 {
		t.Fatalf("%d", rec.Code)
	}
	if got := e.up.last("Authorization"); got != "Bearer ghp_ROTATED_BY_AGENT" {
		t.Errorf("after activation the broker used %q, want the rotated secret", got)
	}
}

// Acceptance 8: rate limit, size limit, kind restrictions and the namespace
// secret cap are enforced.
func TestLimits(t *testing.T) {
	t.Run("rate", func(t *testing.T) {
		e := newSecretsEnv(t, spo{rate: "2/h"})
		for i, want := range []int{201, 201, 429} {
			code, _, body := e.create("agents/builder/r"+strings.Repeat("x", i), map[string]any{"kind": "generic", "value": "v"})
			if code != want {
				t.Fatalf("write %d: %d %s, want %d", i, code, body, want)
			}
			if want == 429 {
				p := problemFrom(t, body)
				if p.Code != contract.CodeRateLimited || p.RetryAfterS < 1 {
					t.Errorf("rate problem: %+v", p)
				}
			}
		}
		// Refused attempts (outside the namespace) do not consume the budget of a profile.
		e2 := newSecretsEnv(t, spo{rate: "2/h"})
		for range 5 {
			e2.create("apps/nope", map[string]any{"kind": "generic", "value": "v"})
		}
		if code, _, _ := e2.create("agents/builder/fine", map[string]any{"kind": "generic", "value": "v"}); code != 201 {
			t.Errorf("denied writes consumed the rate budget: %d", code)
		}
	})
	t.Run("size", func(t *testing.T) {
		e := newSecretsEnv(t, spo{})
		big := strings.Repeat("a", 64<<10+1)
		code, _, body := e.create("agents/builder/big", map[string]any{"kind": "generic", "value": big})
		if code != 400 {
			t.Fatalf("oversize value: %d %.200s", code, body)
		}
		if _, ok := e.secretByPath("agents/builder/big"); ok {
			t.Errorf("oversize value stored")
		}
		if code, _, body := e.create("agents/builder/max", map[string]any{"kind": "generic", "value": strings.Repeat("a", 64<<10)}); code != 201 {
			t.Errorf("64 KiB value: %d %.200s", code, body)
		}
		if code, _, _ := e.create("agents/builder/gen-long", map[string]any{"kind": "generic", "generate": map[string]any{"length": 5000}}); code != 400 {
			t.Errorf("generate length 5000: %d", code)
		}
		if code, _, _ := e.create("agents/builder/gen-short", map[string]any{"kind": "generic", "generate": map[string]any{"length": 4}}); code != 400 {
			t.Errorf("generate length 4: %d", code)
		}
		if code, _, _ := e.create("agents/builder/gen-cs", map[string]any{"kind": "generic", "generate": map[string]any{"charset": "emoji"}}); code != 400 {
			t.Errorf("generate charset emoji: %d", code)
		}
	})
	t.Run("kinds", func(t *testing.T) {
		e := newSecretsEnv(t, spo{})
		for _, k := range []string{"ssh_ca", "db_admin"} {
			code, _, body := e.create("agents/builder/k-"+k, map[string]any{"kind": k, "value": "v"})
			if code != 403 {
				t.Errorf("kind %s: %d %s, want 403", k, code, body)
			}
		}
		if code, _, _ := e.create("agents/builder/k-bad", map[string]any{"kind": "root", "value": "v"}); code != 400 {
			t.Errorf("unknown kind: %d", code)
		}
		for _, k := range []string{"api_key", "password", "generic"} {
			if code, _, body := e.create("agents/builder/k-"+k, map[string]any{"kind": k, "value": "v"}); code != 201 {
				t.Errorf("kind %s: %d %s", k, code, body)
			}
		}
		// Policy can explicitly allow db_admin.
		e.applyPolicy(spo{kinds: "[api_key, db_admin]"})
		if code, _, body := e.create("agents/builder/k-db", map[string]any{"kind": "db_admin", "value": "v"}); code != 201 {
			t.Errorf("explicitly allowed db_admin: %d %s", code, body)
		}
		if code, _, _ := e.create("agents/builder/k-pw2", map[string]any{"kind": "password", "value": "v"}); code != 403 {
			t.Errorf("password after kinds narrowed: %d", code)
		}
	})
	t.Run("namespace cap", func(t *testing.T) {
		e := newSecretsEnv(t, spo{maxSecrets: 2})
		for i, want := range []int{201, 201, 403} {
			code, _, body := e.create("agents/builder/c"+strings.Repeat("x", i), map[string]any{"kind": "generic", "value": "v"})
			if code != want {
				t.Fatalf("secret %d: %d %s, want %d", i, code, body, want)
			}
		}
	})
}

// Acceptance 9: exactly one audit event per write, the chain verifies, and a
// write whose audit event cannot be written does not happen.
func TestAuditOneEventPerWriteAndChainVerifies(t *testing.T) {
	e := newSecretsEnv(t, spo{})
	e.create("agents/builder/a1", map[string]any{"kind": "api_key", "generate": map[string]any{}, "reason": "first"})
	e.create("agents/builder/a2", map[string]any{"kind": "api_key", "value": canary})
	e.operatorRotateApprove(t, "apps/a3", "x")
	e.rotate("apps/a3", map[string]any{"value": canary + "r", "reason": "rotate reason"})
	e.create("agents/builder/a1", map[string]any{"kind": "api_key", "value": "dup"}) // conflict: no write
	e.create("apps/denied", map[string]any{"kind": "api_key", "value": "dup"})       // denied: secret.deny, not a write
	if got := e.countAudit("secret.create"); got != 2 {
		t.Errorf("%d secret.create events, want 2", got)
	}
	if got := e.countAudit("secret.rotate"); got != 1 {
		t.Errorf("%d secret.rotate events, want 1", got)
	}
	if got := e.countAudit("secret.deny"); got < 1 {
		t.Errorf("no secret.deny event for the refused write")
	}
	evs, _ := e.audit.Read(context.Background(), 0, 1000)
	for _, ev := range evs {
		if (ev.Action != "secret.create" && ev.Action != "secret.rotate") || ev.ActorType != contract.ActorAgent {
			continue
		}
		m := ev.Meta
		if ev.ActorType != contract.ActorAgent || ev.ActorID != e.a.id || m["fingerprint"] == nil || m["activation"] == nil || m["reason"] == nil || m["version"] == nil || ev.Target == "" {
			t.Errorf("incomplete audit event: %+v", ev)
		}
		if b, _ := json.Marshal(ev); strings.Contains(string(b), canary) {
			t.Errorf("audit event contains a value")
		}
	}
	if rec := e.do("POST", "/v1/audit/verify", nil, asOp("op-fresh")); rec.Code != 200 || !decode[api.VerifyResult](t, rec).OK {
		t.Errorf("audit chain does not verify: %s", rec.Body)
	}
}

func TestWriteIsUndoneWhenAuditFails(t *testing.T) {
	var fa *failAudit
	e := newSecretsEnv(t, spo{}, func(c *api.Config) { fa = &failAudit{inner: c.Audit}; c.Audit = fa })
	fa.fail.Store(true)
	code, _, body := e.create("agents/builder/noaudit", map[string]any{"kind": "generic", "value": "v"})
	if code != 500 {
		t.Fatalf("create with audit down: %d %s", code, body)
	}
	if _, ok := e.secretByPath("agents/builder/noaudit"); ok {
		t.Errorf("a write that could not be audited was kept")
	}
	fa.fail.Store(false)
	if code, _, body := e.create("agents/builder/noaudit", map[string]any{"kind": "generic", "value": "v"}); code != 201 {
		t.Errorf("retry after audit recovered: %d %s", code, body)
	}
	// A rotation that cannot be audited does not become current.
	op := e.operatorRotateApprove(t, "apps/audited", "orig")
	fa.fail.Store(true)
	e.rotate("apps/audited", map[string]any{"value": "changed"})
	fa.fail.Store(false)
	if got := e.reveal(op.ID); got != "orig" {
		t.Errorf("unaudited rotation took effect: %q", got)
	}
}

// whoami lists the profile's writable namespaces; list_my_secrets-style
// listing shows metadata (and fingerprints) only.
func TestWhoamiAndListSecrets(t *testing.T) {
	e := newSecretsEnv(t, spo{})
	w := decode[contract.WhoAmI](t, e.a.do("GET", "/v1/whoami", nil))
	if w.Secrets == nil || len(w.Secrets.Create) != 1 || w.Secrets.Create[0] != "agents/builder/**" || w.Secrets.CreateMode != "auto" || w.Secrets.RotateMode != "approve" ||
		len(w.Secrets.Namespaces) < 2 || len(w.Secrets.Use) != 1 || strings.Join(w.Secrets.Kinds, ",") != "api_key,password,generic" {
		t.Errorf("whoami secrets: %+v", w.Secrets)
	}
	if rw := decode[contract.WhoAmI](t, e.bootstrap(nodeReveal, "revealer").do("GET", "/v1/whoami", nil)); rw.Secrets != nil {
		t.Errorf("profile without rules sees secrets: %+v", rw.Secrets)
	}
	_, w1, _ := e.create("agents/builder/mine", map[string]any{"kind": "api_key", "value": canary})
	e.operatorRotateApprove(t, "apps/shared", "x")
	e.operatorRotateApprove(t, "unrelated/secret", "y")
	list := decode[[]contract.AgentSecret](t, e.a.do("GET", "/v1/agent/secrets", nil))
	got := map[string]contract.AgentSecret{}
	for _, s := range list {
		got[s.Path] = s
	}
	if _, leaked := got["unrelated/secret"]; leaked || len(got) != 3 { // mine, apps/shared, github/pat (rotate rule)
		t.Errorf("list leaks other namespaces or misses its own: %v", list)
	}
	if m := got["agents/builder/mine"]; m.Fingerprint != w1.Fingerprint || m.Origin != contract.OriginAgent || !m.CanUse || !m.CanRotate {
		t.Errorf("mine: %+v", m)
	}
	if s := got["apps/shared"]; s.Origin != contract.OriginOperator || s.CanUse || !s.CanRotate {
		t.Errorf("shared: %+v", s)
	}
}

// Operator console: origin, status, per-version author and the pending state.
func TestOperatorSecretsViewShowsOriginAndPending(t *testing.T) {
	e := newSecretsEnv(t, spo{createMode: "approve"})
	e.operatorRotateApprove(t, "apps/op-made", "x")
	_, r, _ := e.create("agents/builder/pend", map[string]any{"kind": "api_key", "value": "v"})
	rows := decode[[]api.SecretSummary](t, e.do("GET", "/v1/secrets", nil, asOp("op-fresh")))
	by := map[string]api.SecretSummary{}
	for _, s := range rows {
		by[s.Path] = s
	}
	if s := by["apps/op-made"]; s.Origin != contract.OriginOperator || s.Status != "active" || s.AgentWritten || s.CurrentFingerprint == "" {
		t.Errorf("operator secret row: %+v", s)
	}
	if s := by["agents/builder/pend"]; s.Origin != contract.OriginAgent || s.Status != "pending_activation" || !s.AgentWritten || s.PendingVersion != 1 || s.PendingApprovalID != r.ApprovalID || len(s.Writers) != 1 || s.Writers[0] != e.a.id {
		t.Errorf("pending agent secret row: %+v", s)
	}
	if c := e.decide(r.ApprovalID, "approve"); c != 204 {
		t.Fatalf("approve: %d", c)
	}
	rows = decode[[]api.SecretSummary](t, e.do("GET", "/v1/secrets", nil, asOp("op-fresh")))
	for _, s := range rows {
		if s.Path == "agents/builder/pend" && (s.Status != "active" || s.PendingVersion != 0 || s.CurrentCreatedBy != e.a.id) {
			t.Errorf("activated row: %+v", s)
		}
	}
}

// An approval can only activate the exact version (and agent) it was issued for.
func TestApprovalCannotActivateAnotherVersion(t *testing.T) {
	e := newSecretsEnv(t, spo{createMode: "approve"})
	_, a, _ := e.create("agents/builder/one", map[string]any{"kind": "generic", "value": "one"})
	_, b, _ := e.create("agents/builder/two", map[string]any{"kind": "generic", "value": "two"})
	if e.decide(a.ApprovalID, "approve") != 204 {
		t.Fatal("approve one")
	}
	if s := mustSecret(t, e, "agents/builder/one"); s.CurrentVersion != 1 {
		t.Errorf("one: %d", s.CurrentVersion)
	}
	if s := mustSecret(t, e, "agents/builder/two"); s.CurrentVersion != 0 {
		t.Errorf("approving one activated two (current_version %d)", s.CurrentVersion)
	}
	_ = b
	// Rotating while another agent's approval... a forged approval id on a version is not possible:
	// the store refuses to settle a version whose approval id or fingerprint differ.
	vs, _ := e.st.ListSecretVersions(context.Background(), mustSecret(t, e, "agents/builder/two").ID)
	if len(vs) != 1 || vs[0].ApprovalID != b.ApprovalID || vs[0].Status != contract.VersionPending {
		t.Errorf("two's version: %+v", vs)
	}
}
