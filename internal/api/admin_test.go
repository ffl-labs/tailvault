// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

func TestOperatorEndpointsRefuseAgentsAndAnonymous(t *testing.T) {
	e, a := seeded(t)
	for _, c := range []struct{ method, target string }{
		{"GET", "/v1/agents"}, {"GET", "/v1/policy"}, {"GET", "/v1/audit"}, {"POST", "/v1/audit/verify"},
		{"GET", "/v1/secrets"}, {"GET", "/v1/secrets/sec_x"}, {"POST", "/v1/secrets/sec_x/reveal"},
		{"POST", "/v1/policy/diff"}, {"PUT", "/v1/services/x"},
	} {
		// An agent's credentials are not an operator session.
		p := wantCode(t, a.do(c.method, c.target, nil), contract.CodeNotGranted)
		if p.NextAction == nil {
			t.Errorf("%s %s: no next_action", c.method, c.target)
		}
		wantCode(t, e.do(c.method, c.target, nil), contract.CodeSessionExpired)
	}
}

func TestCrossOriginOperatorMutationsRefused(t *testing.T) {
	e, _ := seeded(t)
	body := jsonBody(map[string]any{"path": "x/y", "kind": "generic", "value": "v"})
	for _, h := range [][2]string{{"Origin", "https://evil.example"}, {"Origin", "null"}, {"Sec-Fetch-Site", "cross-site"}} {
		rec := e.do("POST", "/v1/secrets", body, asOp("op-fresh"), withHeader(h[0], h[1]), withHeader("Host", "tailvault.example.ts.net"))
		wantCode(t, rec, contract.CodeNotGranted)
	}
	// Same-origin is accepted.
	req := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "x/y", "kind": "generic", "value": "v"}), asOp("op-fresh"), withHeader("Origin", "http://example.com"))
	if req.Code != 201 { // httptest.NewRequest uses Host example.com
		t.Fatalf("same-origin: %d %s", req.Code, req.Body)
	}
}

func TestSecretsLifecycleAndRevealRules(t *testing.T) {
	e := newEnv(t)
	create := func(path, value string) (int, string) {
		rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": path, "kind": "api_key", "value": value}), asOp("op-stale"))
		return rec.Code, rec.Body.String()
	}
	code, body := create("svc/key", "canary-VALUE-1")
	if code != 201 || strings.Contains(body, "canary-VALUE-1") {
		t.Fatalf("create: %d %s", code, body)
	}
	sec := decodeStr[contract.Secret](t, body)
	if sec.CurrentVersion != 1 || sec.Path != "svc/key" || sec.Kind != contract.SecretAPIKey {
		t.Fatalf("secret %+v", sec)
	}
	// duplicate path, bad paths, bad kind, empty value
	wantCode(t, e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "svc/key", "kind": "api_key", "value": "x"}), asOp("op-stale")), contract.CodeInvalidRequest)
	for _, bad := range []string{"", "/abs", "a//b", "a/../b", "a/./b", "trailing/", "sp ace", "ünï", strings.Repeat("a", 201)} {
		p := wantCode(t, e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": bad, "kind": "api_key", "value": "x"}), asOp("op-stale")), contract.CodeInvalidRequest)
		if len(p.Errors) == 0 || p.Errors[0].Path != "/path" {
			t.Errorf("path %q: errors %+v", bad, p.Errors)
		}
	}
	wantCode(t, e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "k/k", "kind": "nope", "value": "x"}), asOp("op-stale")), contract.CodeInvalidRequest)
	wantCode(t, e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "k/k", "kind": "generic", "value": ""}), asOp("op-stale")), contract.CodeInvalidRequest)

	// list/get never carry values
	rec := e.do("GET", "/v1/secrets?prefix=svc/", nil, asOp("op-stale"))
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "canary-VALUE-1") || len(decode[[]contract.Secret](t, rec)) != 1 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do("GET", "/v1/secrets/"+sec.ID, nil, asOp("op-stale")); rec.Code != 200 || strings.Contains(rec.Body.String(), "canary-VALUE-1") {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	wantCode(t, e.do("GET", "/v1/secrets/sec_nope", nil, asOp("op-stale")), contract.CodeNotFound)

	// rotate
	wantCode(t, e.do("POST", "/v1/secrets/"+sec.ID+"/versions", jsonBody(map[string]any{"value": "canary-VALUE-2"}), asOp("op-stale")), contract.CodeStepUpRequired)
	rec = e.do("POST", "/v1/secrets/"+sec.ID+"/versions", jsonBody(map[string]any{"value": "canary-VALUE-2"}), asOp("op-fresh"))
	if rec.Code != 200 || decode[contract.Secret](t, rec).CurrentVersion != 2 || strings.Contains(rec.Body.String(), "canary-VALUE-2") {
		t.Fatalf("rotate: %d %s", rec.Code, rec.Body)
	}
	wantCode(t, e.do("POST", "/v1/secrets/sec_nope/versions", jsonBody(map[string]any{"value": "x"}), asOp("op-fresh")), contract.CodeNotFound)

	// reveal needs step-up and is audited before the value is read
	p := wantCode(t, e.do("POST", "/v1/secrets/"+sec.ID+"/reveal", nil, asOp("op-stale")), contract.CodeStepUpRequired)
	if p.NextAction == nil || p.NextAction.Kind != "step_up" {
		t.Fatalf("next_action %+v", p.NextAction)
	}
	rec = e.do("POST", "/v1/secrets/"+sec.ID+"/reveal", nil, asOp("op-fresh"))
	sv := decode[api.SecretValue](t, rec)
	if rec.Code != 200 || sv.Value != "canary-VALUE-2" || sv.Version != 2 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("reveal: %d %s", rec.Code, rec.Body)
	}
	evs, _ := e.audit.Read(t.Context(), 0, 1000)
	var actions []string
	for _, ev := range evs {
		actions = append(actions, ev.Action)
		if b := encode(ev); strings.Contains(b, "canary-VALUE") {
			t.Fatalf("audit leaks secret: %s", b)
		}
	}
	if !containsAll(actions, "secret.create", "secret.rotate", "secret.reveal") {
		t.Fatalf("audit actions: %v", actions)
	}

	// delete needs step-up
	wantCode(t, e.do("DELETE", "/v1/secrets/"+sec.ID, nil, asOp("op-stale")), contract.CodeStepUpRequired)
	if rec := e.do("DELETE", "/v1/secrets/"+sec.ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	wantCode(t, e.do("GET", "/v1/secrets/"+sec.ID, nil, asOp("op-stale")), contract.CodeNotFound)
}

func containsAll(have []string, want ...string) bool {
	for _, w := range want {
		if !contains(have, w) {
			return false
		}
	}
	return true
}

func decodeStr[T any](t *testing.T, s string) T {
	t.Helper()
	rec := newRecorderWith(s)
	return decode[T](t, rec)
}

func TestRevealFailsClosedWhenAuditFails(t *testing.T) {
	var failing failAudit
	e := newEnv(t, func(c *api.Config) { failing = failAudit{inner: c.Audit}; c.Audit = &failing })
	rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "a/b", "kind": "generic", "value": "never-leave"}), asOp("op-fresh"))
	sec := decode[contract.Secret](t, rec)
	failing.fail.Store(true)
	rec = e.do("POST", "/v1/secrets/"+sec.ID+"/reveal", nil, asOp("op-fresh"))
	if rec.Code == 200 || strings.Contains(rec.Body.String(), "never-leave") {
		t.Fatalf("revealed without an audit trail: %d %s", rec.Code, rec.Body)
	}
	problemOf(t, rec)
}

func TestSecretInUseCannotBeDeleted(t *testing.T) {
	e := newEnv(t)
	e.seed()
	secs := decode[[]contract.Secret](t, e.do("GET", "/v1/secrets", nil, asOp("op-fresh")))
	var gh contract.Secret
	for _, s := range secs {
		if s.Path == "github/pat" {
			gh = s
		}
	}
	p := wantCode(t, e.do("DELETE", "/v1/secrets/"+gh.ID, nil, asOp("op-fresh")), contract.CodeInvalidRequest)
	if !strings.Contains(p.Detail, "policy service") {
		t.Fatalf("detail %q", p.Detail)
	}
}

// A single delete is refused while a lease or a stored service still uses the secret, and the secret stays.
func TestSecretUsedByLeaseOrStoredServiceCannotBeDeleted(t *testing.T) {
	e := newEnv(t)
	e.seed()
	rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "stored/token", "kind": "api_key", "value": "stored-CANARY"}), asOp("op-fresh"))
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	svc := map[string]any{"upstream": "https://api.example.com", "inject": map[string]any{"header": "Authorization", "format": "Bearer {{secret}}"}, "secret": "stored/token"}
	if rec := e.do("PUT", "/v1/services/stored-svc", jsonBody(svc), asOp("op-fresh")); rec.Code != 200 {
		t.Fatalf("service: %d %s", rec.Code, rec.Body)
	}
	ids := map[string]string{}
	for _, s := range decode[[]contract.Secret](t, e.do("GET", "/v1/secrets", nil, asOp("op-fresh"))) {
		ids[s.Path] = s.ID
	}
	for path, want := range map[string]string{"smtp/pass": "lease legacy-smtp of profile builder", "stored/token": "service stored-svc"} {
		p := wantCode(t, e.do("DELETE", "/v1/secrets/"+ids[path], nil, asOp("op-fresh")), contract.CodeInvalidRequest)
		if !strings.Contains(p.Detail, want) {
			t.Fatalf("%s: detail %q, want %q", path, p.Detail, want)
		}
		if rec := e.do("GET", "/v1/secrets/"+ids[path], nil, asOp("op-stale")); rec.Code != 200 {
			t.Fatalf("%s was deleted after a refusal: %d", path, rec.Code)
		}
	}
}

func TestPolicyApplyDiffDryRunAndStepUp(t *testing.T) {
	e := newEnv(t)
	// invalid documents are rejected with located errors
	p := wantCode(t, e.putPolicy(strings.NewReader("version: 1\nprofiles:\n  x: { bogus: 1 }\n")), contract.CodeInvalidRequest)
	if len(p.Errors) == 0 {
		t.Fatal("no validation errors")
	}
	wantCode(t, e.putPolicy(strings.NewReader("")), contract.CodeInvalidRequest)
	wantCode(t, e.do("PUT", "/v1/policy?dry_run=maybe", strings.NewReader(testPolicy), asOp("op-fresh")), contract.CodeInvalidRequest)
	wantCode(t, e.do("GET", "/v1/policy", nil, asOp("op-fresh")), contract.CodeNotFound)

	// applying needs step-up; a dry run does not and stores nothing
	wantCode(t, e.do("PUT", "/v1/policy", strings.NewReader(testPolicy), asOp("op-stale")), contract.CodeStepUpRequired)
	rec := e.do("PUT", "/v1/policy?dry_run=true", strings.NewReader(testPolicy), asOp("op-stale"))
	res := decode[api.PolicyApplyResult](t, rec)
	if rec.Code != 200 || !res.DryRun || res.Version != 1 || res.SHA256 == "" || len(res.Changes) == 0 {
		t.Fatalf("dry run: %d %s", rec.Code, rec.Body)
	}
	wantCode(t, e.do("GET", "/v1/policy", nil, asOp("op-fresh")), contract.CodeNotFound)
	if len(e.engine.Current().Profiles) != 0 {
		t.Fatal("dry run activated the policy")
	}

	// apply
	rec = e.putPolicy(strings.NewReader(testPolicy))
	res = decode[api.PolicyApplyResult](t, rec)
	if rec.Code != 200 || res.Version != 1 || res.DryRun {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	if _, ok := e.engine.Current().Profiles["builder"]; !ok {
		t.Fatal("policy not activated")
	}
	rec = e.do("GET", "/v1/policy", nil, asOp("op-stale"))
	if rec.Code != 200 || rec.Body.String() != testPolicy || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/yaml") {
		t.Fatalf("get policy: %d ct=%s", rec.Code, rec.Header().Get("Content-Type"))
	}
	// profiles are materialised
	if _, err := e.st.GetProfileByName(t.Context(), "builder"); err != nil {
		t.Fatalf("profile row: %v", err)
	}

	// diff against the active policy marks widening
	wider := strings.Replace(testPolicy, `paths: ["/repos/acme/**", "/boom", "/blocked"]`, `paths: ["/**"]`, 1)
	rec = e.do("POST", "/v1/policy/diff", strings.NewReader(wider), asOp("op-stale"))
	res = decode[api.PolicyApplyResult](t, rec)
	widened := 0
	for _, c := range res.Changes {
		if c.Direction == "widened" {
			widened++
		}
	}
	if rec.Code != 200 || widened == 0 {
		t.Fatalf("diff: %d %s", rec.Code, rec.Body)
	}
	if rec := e.putPolicy(strings.NewReader(wider)); decode[api.PolicyApplyResult](t, rec).Version != 2 {
		t.Fatalf("second apply: %d %s", rec.Code, rec.Body)
	}
	evs, _ := e.audit.Read(t.Context(), 0, 100)
	n := 0
	for _, ev := range evs {
		if ev.Action == "policy.apply" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("policy.apply events: %d", n)
	}
}

func TestPolicyApplyFailsClosedWhenAuditFails(t *testing.T) {
	var failing failAudit
	e := newEnv(t, func(c *api.Config) { failing = failAudit{inner: c.Audit}; c.Audit = &failing })
	failing.fail.Store(true)
	rec := e.putPolicy(strings.NewReader(testPolicy))
	if rec.Code == 200 {
		t.Fatalf("policy applied without an audit trail: %s", rec.Body)
	}
	if len(e.engine.Current().Profiles) != 0 {
		t.Fatal("policy activated despite audit failure")
	}
	wantCode(t, e.do("GET", "/v1/policy", nil, asOp("op-fresh")), contract.CodeNotFound)
}

func TestAgentAdminRequiresStepUpForApprove(t *testing.T) {
	e := newEnv(t)
	e.seed()
	a := e.bootstrapNoApprove(nodeBuilder, "builder")
	list := decode[[]contract.Agent](t, e.do("GET", "/v1/agents?status=pending", nil, asOp("op-stale")))
	if len(list) != 1 || list[0].ID != a.id || len(list[0].PubKeyEd25519) != 0 {
		t.Fatalf("pending agents: %+v", list)
	}
	wantCode(t, e.do("POST", "/v1/agents/"+a.id+"/approve", nil, asOp("op-stale")), contract.CodeStepUpRequired)
	wantCode(t, e.do("POST", "/v1/agents/agt_nope/approve", nil, asOp("op-fresh")), contract.CodeNotFound)
	wantCode(t, e.do("GET", "/v1/agents?status=weird", nil, asOp("op-stale")), contract.CodeInvalidRequest)
	if rec := e.do("POST", "/v1/agents/"+a.id+"/approve", nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	a.session()
	if rec := a.do("GET", "/v1/whoami", nil); rec.Code != 200 {
		t.Fatalf("whoami after approve: %d %s", rec.Code, rec.Body)
	}
	// Revoke: the live session dies on the very next request.
	if rec := e.do("POST", "/v1/agents/"+a.id+"/revoke", nil, asOp("op-stale")); rec.Code != 204 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	wantCode(t, a.do("GET", "/v1/whoami", nil), contract.CodeSessionExpired)
}

func TestAuditListExportVerify(t *testing.T) {
	e, _ := seeded(t)
	rec := e.do("GET", "/v1/audit?limit=5", nil, asOp("op-stale"))
	evs := decode[[]contract.Event](t, rec)
	if rec.Code != 200 || len(evs) == 0 || len(evs) > 5 || evs[0].Seq != 1 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	for _, bad := range []string{"limit=0", "limit=1001", "limit=x", "from=-1", "from=x", "format=xml"} {
		wantCode(t, e.do("GET", "/v1/audit?"+bad, nil, asOp("op-fresh")), contract.CodeInvalidRequest)
	}
	// export needs step-up and is itself audited
	wantCode(t, e.do("GET", "/v1/audit?format=jsonl", nil, asOp("op-stale")), contract.CodeStepUpRequired)
	rec = e.do("GET", "/v1/audit?format=jsonl&limit=3", nil, asOp("op-fresh"))
	lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
	if rec.Code != 200 || len(lines) != 3 || rec.Header().Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("jsonl: %d %q", rec.Code, rec.Body)
	}
	v := decode[api.VerifyResult](t, e.do("POST", "/v1/audit/verify", nil, asOp("op-stale")))
	if !v.OK || v.HeadSeq < 3 {
		t.Fatalf("verify: %+v", v)
	}
	// Tamper with a row: verify reports the broken sequence number.
	if _, err := e.rawDB().Exec("UPDATE audit_events SET target = 'tampered' WHERE seq = 2"); err != nil {
		t.Fatalf("cannot tamper: %v", err)
	}
	v = decode[api.VerifyResult](t, e.do("POST", "/v1/audit/verify", nil, asOp("op-stale")))
	if v.OK || v.BrokenAt != 2 {
		t.Fatalf("tamper not detected: %+v", v)
	}
}

func TestStoredServicesAreValidatedAndAudited(t *testing.T) {
	e := newEnv(t)
	e.seed()
	good := map[string]any{"upstream": "https://api.example.com", "inject": map[string]any{"header": "Authorization", "format": "Bearer {{secret}}"}, "secret": "github/pat"}
	wantCode(t, e.do("PUT", "/v1/services/example", jsonBody(good), asOp("op-stale")), contract.CodeStepUpRequired)
	rec := e.do("PUT", "/v1/services/example", jsonBody(good), asOp("op-fresh"))
	if rec.Code != 200 {
		t.Fatalf("put: %d %s", rec.Code, rec.Body)
	}
	// operators see it in the service list
	caps := decode[[]contract.ServiceCapability](t, e.do("GET", "/v1/services", nil, asOp("op-stale")))
	names := []string{}
	for _, c := range caps {
		names = append(names, c.Name)
	}
	if !containsAll(names, "example", "github", "limited") {
		t.Fatalf("operator service list: %v", names)
	}
	for name, body := range map[string]map[string]any{
		"github":    good, // defined in policy
		"Bad Name":  good,
		"nosecret":  {"upstream": "https://a.example", "inject": good["inject"], "secret": "does/not/exist"},
		"both":      {"upstream": "https://a.example", "inject": map[string]any{"header": "A", "query": "k", "format": "{{secret}}"}, "secret": "github/pat"},
		"noformat":  {"upstream": "https://a.example", "inject": map[string]any{"header": "A", "format": "plain"}, "secret": "github/pat"},
		"plainhttp": {"upstream": "http://a.example", "inject": good["inject"], "secret": "github/pat"},
		"empty":     {},
	} {
		if rec := e.do("PUT", "/v1/services/"+strings.ReplaceAll(name, " ", "%20"), jsonBody(body), asOp("op-fresh")); rec.Code != 400 {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		} else if p := problemOf(t, rec); p.Code != contract.CodeInvalidRequest || len(p.Errors) == 0 {
			t.Errorf("%s: %+v", name, p)
		}
	}
	wantCode(t, e.do("PUT", "/v1/services/example", jsonBody(map[string]any{"upstream": "https://x.example", "unknown": 1}), asOp("op-fresh")), contract.CodeInvalidRequest)
	if rec := e.do("DELETE", "/v1/services/example", nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	wantCode(t, e.do("DELETE", "/v1/services/example", nil, asOp("op-fresh")), contract.CodeNotFound)
}

func TestDiscoveryEndpoints(t *testing.T) {
	e := newEnv(t)
	rec := e.do("GET", "/llms.txt", nil, from(nodeStranger))
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("llms: %d %s", rec.Code, rec.Header())
	}
	txt := rec.Body.String()
	if strings.Contains(strings.ToLower(txt), "latch") {
		t.Error("llms.txt still says Latch")
	}
	for _, c := range contract.ErrorCodes() {
		if !strings.Contains(txt, string(c)) {
			t.Errorf("llms.txt does not document error code %s", c)
		}
	}
	for _, k := range api.NextActionKinds {
		if !strings.Contains(txt, k) {
			t.Errorf("llms.txt does not document next_action kind %s", k)
		}
	}
	rec = e.do("GET", "/openapi.json", nil, from(nodeStranger))
	var doc map[string]any
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/json" || decodeInto(rec.Body.Bytes(), &doc) != nil || doc["openapi"] != "3.1.0" {
		t.Fatalf("openapi: %d", rec.Code)
	}
	wantCode(t, e.do("GET", "/v1/nope", nil), contract.CodeNotFound)
	wantCode(t, e.do("PATCH", "/v1/whoami", nil), contract.CodeNotFound)
	if rec := e.do("GET", "/ui/", nil); rec.Code != http.StatusOK && rec.Code != http.StatusNotFound {
		t.Fatalf("ui: %d", rec.Code)
	}
}

func TestPasskeyRoutesAreMounted(t *testing.T) {
	hit := ""
	stub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = r.Method + " " + r.URL.Path; w.WriteHeader(204) })
	e := newEnv(t, func(c *api.Config) {
		c.PasskeyRoutes = stub
		c.PasskeyPatterns = []string{"POST /v1/auth/passkey/login/begin", "POST /v1/auth/logout"}
	})
	if rec := e.do("POST", "/v1/auth/passkey/login/begin", strings.NewReader("{}")); rec.Code != 204 || hit != "POST /v1/auth/passkey/login/begin" {
		t.Fatalf("login/begin: %d %q", rec.Code, hit)
	}
	if rec := e.do("POST", "/v1/auth/logout", nil); rec.Code != 204 {
		t.Fatalf("logout: %d", rec.Code)
	}
	wantCode(t, e.do("GET", "/v1/auth/passkey/login/begin", nil), contract.CodeNotFound)
}

// PUT /v1/policy honours If-Match so a document built from a stale
// read (e.g. a YAML import previewed earlier) cannot silently revert a newer change.
func TestPolicyPutIfMatch(t *testing.T) {
	e := newEnv(t)
	// no stored policy yet: any If-Match precondition fails
	wantCode(t, e.do("PUT", "/v1/policy", strings.NewReader(testPolicy), asOp("op-fresh"), withHeader("If-Match", `"abc"`)), contract.CodeConflict)
	if r := e.putPolicy(strings.NewReader(testPolicy)); r.Code != 200 {
		t.Fatal(r.Body)
	}
	etag := e.do("GET", "/v1/policy", nil, asOp("op-fresh")).Header().Get("ETag")
	wider := strings.Replace(testPolicy, `paths: ["/repos/acme/**", "/boom", "/blocked"]`, `paths: ["/**"]`, 1)
	// stale tag: 409, nothing stored
	wantCode(t, e.do("PUT", "/v1/policy", strings.NewReader(wider), asOp("op-fresh"), withHeader("If-Match", `"deadbeef"`)), contract.CodeConflict)
	if got := e.do("GET", "/v1/policy", nil, asOp("op-fresh")).Body.String(); got != testPolicy {
		t.Fatal("conflicting PUT changed the stored policy")
	}
	// dry run is guarded too
	wantCode(t, e.do("PUT", "/v1/policy?dry_run=true", strings.NewReader(wider), asOp("op-fresh"), withHeader("If-Match", `"deadbeef"`)), contract.CodeConflict)
	// current tag applies; the same tag is then stale
	if r := e.do("PUT", "/v1/policy", strings.NewReader(wider), asOp("op-fresh"), withHeader("If-Match", etag)); r.Code != 200 {
		t.Fatalf("matching If-Match: %d %s", r.Code, r.Body)
	}
	wantCode(t, e.do("PUT", "/v1/policy", strings.NewReader(testPolicy), asOp("op-fresh"), withHeader("If-Match", etag)), contract.CodeConflict)
}

// Applies commit to the store before the engine loads, so the engine can lag
// the store. The diff's ETag must name the document the diff compared against:
// diffing the old policy while the store already holds a wider one must show
// the wider document's removal, not "no changes" under the wider ETag.
func TestPolicyDiffETagMatchesComparedDocument(t *testing.T) {
	e := newEnv(t)
	e.seed()
	wider := strings.Replace(testPolicy, `paths: ["/repos/acme/**", "/boom", "/blocked"]`, `paths: ["/**"]`, 1)
	if wider == testPolicy {
		t.Fatal("test policy fixture changed: wider doc is identical")
	}
	// Store ahead of the engine: insert v2 without an engine Load.
	sum := sha256.Sum256([]byte(wider))
	if err := e.st.InsertPolicyDoc(t.Context(), contract.PolicyDoc{Version: 2, YAML: []byte(wider), SHA256: hex.EncodeToString(sum[:]), AppliedBy: "op", AppliedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	rec := e.do("POST", "/v1/policy/diff", strings.NewReader(testPolicy), asOp("op-fresh"))
	if rec.Code != 200 {
		t.Fatalf("diff: %d %s", rec.Code, rec.Body)
	}
	res := decode[api.PolicyApplyResult](t, rec)
	if got, want := rec.Header().Get("ETag"), `"`+hex.EncodeToString(sum[:])+`"`; got != want {
		t.Fatalf("ETag = %s, want the stored document's %s", got, want)
	}
	narrowed := 0
	for _, c := range res.Changes {
		if c.Direction == "narrowed" {
			narrowed++
		}
	}
	if narrowed == 0 {
		t.Fatalf("diff against the stored v2 shows no narrowing (compared against the stale engine?): %s", rec.Body)
	}
}

// If-None-Match: * on PUT /v1/policy is the create-only precondition for the
// first policy: a policy applied between a UI preview and confirm is not
// overwritten.
func TestPolicyPutIfNoneMatch(t *testing.T) {
	e := newEnv(t)
	// bad values and the contradictory combination are rejected
	wantCode(t, e.do("PUT", "/v1/policy", strings.NewReader(testPolicy), asOp("op-fresh"), withHeader("If-None-Match", `"abc"`)), contract.CodeInvalidRequest)
	wantCode(t, e.do("PUT", "/v1/policy", strings.NewReader(testPolicy), asOp("op-fresh"), withHeader("If-None-Match", "*"), withHeader("If-Match", `"abc"`)), contract.CodeInvalidRequest)
	// no policy yet: applies
	if r := e.do("PUT", "/v1/policy", strings.NewReader(testPolicy), asOp("op-fresh"), withHeader("If-None-Match", "*")); r.Code != 200 {
		t.Fatalf("first apply with If-None-Match: %d %s", r.Code, r.Body)
	}
	// a policy now exists: conflict, nothing stored (real and dry run)
	wider := strings.Replace(testPolicy, `paths: ["/repos/acme/**", "/boom", "/blocked"]`, `paths: ["/**"]`, 1)
	wantCode(t, e.do("PUT", "/v1/policy", strings.NewReader(wider), asOp("op-fresh"), withHeader("If-None-Match", "*")), contract.CodeConflict)
	wantCode(t, e.do("PUT", "/v1/policy?dry_run=true", strings.NewReader(wider), asOp("op-fresh"), withHeader("If-None-Match", "*")), contract.CodeConflict)
	if got := e.do("GET", "/v1/policy", nil, asOp("op-fresh")).Body.String(); got != testPolicy {
		t.Fatal("conflicting PUT changed the stored policy")
	}
	// the helper (current ETag) overwrites; a bare PUT is 428 (policy_precondition_test.go)
	if r := e.putPolicy(strings.NewReader(wider)); r.Code != 200 {
		t.Fatalf("plain PUT: %d %s", r.Code, r.Body)
	}
}
