// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package mcp_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ffl-labs/tailvault/internal/contract"
)

func TestInspectorListsTools(t *testing.T) {
	e := newEnv(t)
	cs := e.bootstrap().connect(t)
	res, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	desc := map[string]string{}
	for _, tl := range res.Tools {
		names = append(names, tl.Name)
		desc[tl.Name] = tl.Description
		if tl.InputSchema == nil {
			t.Errorf("%s has no input schema", tl.Name)
		}
	}
	slices.Sort(names)
	want := []string{"check_approval", "create_lease", "create_secret", "describe_service", "http_request", "list_my_secrets", "list_services", "request_approval", "revoke_lease", "rotate_secret", "whoami"}
	if !slices.Equal(names, want) {
		t.Fatalf("tools = %v, want %v", names, want)
	}
	// descriptions embed the caller's policy summary
	for _, n := range []string{"http_request", "list_services", "describe_service"} {
		for _, frag := range []string{`Service "github"`, "GET /repos/acme/**", "DELETE /repos/acme/**", "rate 600/h"} {
			if !strings.Contains(desc[n], frag) {
				t.Errorf("%s description lacks %q: %s", n, frag, desc[n])
			}
		}
	}
	for _, n := range []string{"create_lease", "request_approval"} {
		if !strings.Contains(desc[n], `Lease "pg-analytics"`) || !strings.Contains(desc[n], "needs human approval") {
			t.Errorf("%s description lacks lease policy: %s", n, desc[n])
		}
	}
	// The raw wire shape (what Inspector sees) also lists them.
	rec := e.rawMCP(t, e.bootstrap(), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"http_request"`) {
		t.Fatalf("raw tools/list: %d %s", rec.Code, rec.Body)
	}
}

// rawMCP posts one signed JSON-RPC message to /mcp.
func (e *env) rawMCP(t *testing.T, a *agent, body string) *httptest.ResponseRecorder {
	t.Helper()
	req, _ := http.NewRequest("POST", e.srv.URL+"/mcp", bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := (&http.Client{Transport: signer{a, http.DefaultTransport}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rec := httptest.NewRecorder()
	rec.WriteHeader(resp.StatusCode)
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	_, _ = rec.Write(buf.Bytes())
	return rec
}

func TestHTTPRequestRespectsPolicy(t *testing.T) {
	e := newEnv(t)
	cs := e.bootstrap().connect(t)

	// allowed
	res, text := call(t, cs, "http_request", map[string]any{"service": "github", "method": "GET", "path": "/repos/acme/x", "query": map[string]any{"page": "2"}, "reason": "look"})
	if res.IsError {
		t.Fatalf("allowed request failed: %s", text)
	}
	out := decode[struct {
		Status    int               `json:"status"`
		Headers   map[string]string `json:"headers"`
		Body      string            `json:"body"`
		Truncated bool              `json:"truncated"`
	}](t, text)
	if out.Status != 200 || !strings.Contains(out.Body, `"path":"/repos/acme/x"`) || !strings.Contains(out.Body, "page=2") {
		t.Fatalf("unexpected result: %+v", out)
	}
	if _, bad := out.Headers["Set-Cookie"]; bad {
		t.Fatal("Set-Cookie leaked to the model")
	}
	if e.up.seen[len(e.up.seen)-1] != "GET /repos/acme/x?page=2" {
		t.Fatalf("upstream saw %v", e.up.seen)
	}

	// a method the rules do not list
	upBefore := len(e.up.seen)
	res, text = call(t, cs, "http_request", map[string]any{"service": "github", "method": "PUT", "path": "/repos/acme/x"})
	if c := problemCode(t, res, text); c != contract.CodeMethodNotAllowed && c != contract.CodePathNotAllowed {
		t.Fatalf("PUT code = %s", c)
	}
	// a path outside the globs
	res, text = call(t, cs, "http_request", map[string]any{"service": "github", "method": "GET", "path": "/orgs/other/secrets"})
	if c := problemCode(t, res, text); c != contract.CodePathNotAllowed {
		t.Fatalf("path code = %s", c)
	}
	p := decode[contract.Problem](t, text)
	if !slices.Contains(p.Allowed, "GET /repos/acme/**") {
		t.Fatalf("problem lacks allowed list: %+v", p)
	}
	// traversal cannot escape the glob
	res, text = call(t, cs, "http_request", map[string]any{"service": "github", "method": "GET", "path": "/repos/acme/../../orgs/other"})
	if res.IsError == false && strings.Contains(text, "/orgs/other") && strings.Contains(text, `"status": 200`) {
		t.Fatalf("traversal reached upstream: %s", text)
	}
	// unknown service
	res, text = call(t, cs, "http_request", map[string]any{"service": "nope", "method": "GET", "path": "/x"})
	if c := problemCode(t, res, text); c != contract.CodeServiceUnknown && c != contract.CodeNotGranted {
		t.Fatalf("unknown service code = %s", c)
	}
	// service that exists but is not in the profile
	// malformed inputs never reach the broker
	for _, bad := range []map[string]any{
		{"service": "github", "method": "GET", "path": "repos"},
		{"service": "github", "method": "GET", "path": "/a?x=1"},
		{"service": "../x", "method": "GET", "path": "/a"},
		{"service": "github", "method": "TRACE", "path": "/a"},
		{"service": "github", "method": "GET", "path": "//evil.example/a"},
	} {
		res, text = call(t, cs, "http_request", bad)
		if c := problemCode(t, res, text); c != contract.CodeInvalidRequest {
			t.Fatalf("%v: code %s", bad, c)
		}
	}
	for _, s := range e.up.seen[upBefore:] {
		if strings.Contains(s, "orgs/other") || strings.Contains(s, "evil") {
			t.Fatalf("policy-denied request reached upstream: %v", e.up.seen[upBefore:])
		}
	}

	// approval-needed: 202 with approval id, nothing forwarded
	upBefore = len(e.up.seen)
	res, text = call(t, cs, "http_request", map[string]any{"service": "github", "method": "DELETE", "path": "/repos/acme/x", "reason": "cleanup"})
	pend := decode[struct {
		Status     int    `json:"status"`
		ApprovalID string `json:"approval_id"`
	}](t, text)
	if res.IsError && problemCode(t, res, text) != contract.CodePendingApproval {
		t.Fatalf("delete: %s", text)
	}
	if !res.IsError && (pend.Status != 202 || pend.ApprovalID == "") {
		t.Fatalf("delete should be pending approval: %s", text)
	}
	if len(e.up.seen) != upBefore {
		t.Fatal("approval-needed request was forwarded before approval")
	}
	// the broker's own audit saw the denials
	evs, _ := e.audit.Read(t.Context(), 0, 500)
	var denied int
	for _, ev := range evs {
		if ev.Action == "broker.request" && ev.Decision == "deny" {
			denied++
		}
	}
	if denied < 2 {
		t.Fatalf("expected broker deny audit events, got %d", denied)
	}
}

func TestHTTPRequestTruncatesAt64KB(t *testing.T) {
	e := newEnv(t)
	cs := e.bootstrap().connect(t)
	res, text := call(t, cs, "http_request", map[string]any{"service": "github", "method": "GET", "path": "/big"})
	if res.IsError {
		t.Fatal(text)
	}
	out := decode[struct {
		Body      string `json:"body"`
		Truncated bool   `json:"truncated"`
		BodyBytes int    `json:"body_bytes"`
	}](t, text)
	if !out.Truncated || len(out.Body) != 64*1024 || out.BodyBytes != 200_000 {
		t.Fatalf("truncated=%v len=%d total=%d", out.Truncated, len(out.Body), out.BodyBytes)
	}
	res, text = call(t, cs, "http_request", map[string]any{"service": "github", "method": "GET", "path": "/repos/acme/small"})
	if o := decode[struct{ Truncated bool }](t, text); res.IsError || o.Truncated {
		t.Fatalf("small body flagged truncated: %s", text)
	}
	// non-UTF-8 comes back as base64, not mangled
	_, text = call(t, cs, "http_request", map[string]any{"service": "github", "method": "GET", "path": "/bin"})
	if o := decode[struct {
		Body string `json:"body"`
		Enc  string `json:"body_encoding"`
	}](t, text); o.Enc != "base64" || o.Body != "//4AAQ==" {
		t.Fatalf("binary body: %s", text)
	}
}

// The upstream echoes the injected Authorization header; the broker must
// redact it, and every other tool must avoid values too.
func TestCanaryScanNoSecretInToolOutput(t *testing.T) {
	e := newEnv(t)
	a := e.bootstrap()
	cs := a.connect(t)

	_, text := call(t, cs, "http_request", map[string]any{"service": "github", "method": "POST", "path": "/echo", "body": "hello"})
	if strings.Contains(text, secretGitHub) {
		t.Fatalf("injected credential reached the model: %s", text)
	}
	if !strings.Contains(text, "hello") {
		t.Fatalf("echo body missing, test is not exercising the upstream: %s", text)
	}
	// an agent that tries to smuggle its own credential header gets it stripped
	call(t, cs, "http_request", map[string]any{"service": "github", "method": "GET", "path": "/echo", "headers": map[string]any{"Authorization": "Bearer attacker", "X-Api-Key": "k"}})

	call(t, cs, "whoami", nil)
	call(t, cs, "list_services", nil)
	call(t, cs, "describe_service", map[string]any{"service": "github"})

	// dynamic lease: provider returns a password in Material; MCP must not.
	res, text := call(t, cs, "create_lease", map[string]any{"lease": "pg-analytics", "ttl": "10m", "reason": "report"})
	if res.IsError {
		t.Fatal(text)
	}
	lo := decode[map[string]any](t, text)
	if lo["status"] != "issued" || lo["lease_id"] == "" || lo["command"] != "tailvault run --lease pg-analytics -- <command>" {
		t.Fatalf("lease output: %s", text)
	}
	for k := range lo {
		switch k {
		case "status", "lease_id", "name", "kind", "target", "external_ref", "issued_at", "expires_at", "command", "note":
		default:
			t.Fatalf("unexpected lease output field %q", k)
		}
	}
	if strings.Contains(text, secretLease) || strings.Contains(strings.ToLower(text), "password") && strings.Contains(text, "PGPASSWORD") {
		t.Fatalf("lease output leaks material: %s", text)
	}

	// static lease: needs approval, then issues the stored SMTP password
	res, text = call(t, cs, "create_lease", map[string]any{"lease": "legacy-smtp", "reason": "send mail"})
	if res.IsError {
		t.Fatal(text)
	}
	po := decode[map[string]any](t, text)
	if po["status"] != "pending_approval" || po["approval_id"] == "" {
		t.Fatalf("static lease should be pending: %s", text)
	}
	id := po["approval_id"].(string)
	_, text = call(t, cs, "check_approval", map[string]any{"approval_id": id})
	if s := decode[map[string]any](t, text)["status"]; s != "pending" {
		t.Fatalf("approval status %v", s)
	}
	rec := e.op("POST", "/v1/approvals/"+id+"/decide", map[string]any{"verdict": "approve", "scope": map[string]any{"mode": "once"}})
	if rec.Code != 204 {
		t.Fatalf("decide: %d %s", rec.Code, rec.Body)
	}
	_, text = call(t, cs, "check_approval", map[string]any{"approval_id": id})
	if s := decode[map[string]any](t, text)["status"]; s != "approved" {
		t.Fatalf("approval status %v: %s", s, text)
	}
	res, text = call(t, cs, "create_lease", map[string]any{"lease": "legacy-smtp", "reason": "send mail"})
	if res.IsError || decode[map[string]any](t, text)["status"] != "issued" {
		t.Fatalf("approved static lease: %s", text)
	}
	if strings.Contains(text, secretSMTP) {
		t.Fatalf("static lease value leaked: %s", text)
	}

	call(t, cs, "request_approval", map[string]any{"service": "github", "method": "DELETE", "path": "/repos/acme/y", "reason": "r"})
	// also the failure paths
	call(t, cs, "create_lease", map[string]any{"lease": "nope"})
	call(t, cs, "revoke_lease", map[string]any{"lease_id": "lse_missing"})
	call(t, cs, "check_approval", map[string]any{"approval_id": "apr_missing"})
}

func TestLeaseRevokeAndOwnership(t *testing.T) {
	e := newEnv(t)
	a := e.bootstrap()
	cs := a.connect(t)
	_, text := call(t, cs, "create_lease", map[string]any{"lease": "pg-analytics"})
	id := decode[map[string]any](t, text)["lease_id"].(string)

	// a second agent cannot see or revoke it
	b := e.bootstrap()
	cs2 := b.connect(t)
	res, text2 := call(t, cs2, "revoke_lease", map[string]any{"lease_id": id})
	if c := problemCode(t, res, text2); c != contract.CodeNotFound {
		t.Fatalf("other agent revoke: %s", c)
	}
	if len(e.dyn.revoked) != 0 {
		t.Fatal("foreign revoke reached the provider")
	}
	res, text = call(t, cs, "revoke_lease", map[string]any{"lease_id": id})
	if res.IsError || decode[map[string]any](t, text)["status"] != "revoked" {
		t.Fatalf("revoke: %s", text)
	}
	if len(e.dyn.revoked) != 1 || e.dyn.revoked[0] != id {
		t.Fatalf("provider revokes = %v", e.dyn.revoked)
	}
}

func TestApprovalOwnershipAndRequest(t *testing.T) {
	e := newEnv(t)
	a, b := e.bootstrap(), e.bootstrap()
	csA, csB := a.connect(t), b.connect(t)
	res, text := call(t, csA, "request_approval", map[string]any{"service": "github", "method": "DELETE", "path": "/repos/acme/z", "reason": "need to"})
	if res.IsError {
		t.Fatal(text)
	}
	id := decode[map[string]any](t, text)["approval_id"].(string)
	// no reason is refused
	res, text = call(t, csA, "request_approval", map[string]any{"service": "github", "method": "DELETE", "path": "/repos/acme/z"})
	// (the tool schema marks reason required, so the SDK rejects it first)
	if !res.IsError || !strings.Contains(text, "reason") {
		t.Fatalf("missing reason accepted: %s", text)
	}
	res, text = call(t, csA, "request_approval", map[string]any{"service": "github", "method": "DELETE", "path": "/repos/acme/z", "reason": "   "})
	if c := problemCode(t, res, text); c != contract.CodeInvalidRequest {
		t.Fatalf("blank reason code %s", c)
	}
	// another agent's approval looks like a missing one
	res, text = call(t, csB, "check_approval", map[string]any{"approval_id": id})
	if c := problemCode(t, res, text); c != contract.CodeNotFound {
		t.Fatalf("foreign approval: %s", c)
	}
	// already-allowed actions need none
	res, text = call(t, csA, "request_approval", map[string]any{"service": "github", "method": "GET", "path": "/repos/acme/z", "reason": "r"})
	if c := problemCode(t, res, text); c != contract.CodeInvalidRequest {
		t.Fatalf("allowed action: %s", c)
	}
}

func TestDescribeService(t *testing.T) {
	e := newEnv(t)
	cs := e.bootstrap().connect(t)
	res, text := call(t, cs, "describe_service", map[string]any{"service": "github"})
	if res.IsError {
		t.Fatal(text)
	}
	d := decode[struct {
		Service  contract.ServiceCapability `json:"service"`
		Examples []struct {
			Tool      string         `json:"tool"`
			Arguments map[string]any `json:"arguments"`
		} `json:"examples"`
	}](t, text)
	if d.Service.Name != "github" || !strings.HasSuffix(d.Service.BaseURL, "/b/github") || len(d.Service.NeedsApproval) == 0 || len(d.Examples) == 0 || d.Examples[0].Tool != "http_request" {
		t.Fatalf("describe: %s", text)
	}
	res, text = call(t, cs, "describe_service", map[string]any{"service": "other"})
	if c := problemCode(t, res, text); c != contract.CodeServiceUnknown {
		t.Fatalf("code %s", c)
	}
	_, text = call(t, cs, "whoami", nil)
	w := decode[contract.WhoAmI](t, text)
	if w.Kind != contract.CallerAgent || w.Profile != "builder" || len(w.Services) != 1 || len(w.Leases) != 2 {
		t.Fatalf("whoami: %s", text)
	}
}

func TestAuthRequired(t *testing.T) {
	e := newEnv(t)
	a := e.bootstrap()
	init := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	post := func(mut func(*http.Request)) *http.Response {
		req, _ := http.NewRequest("POST", e.srv.URL+"/mcp", strings.NewReader(init))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		mut(req)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	// anonymous
	if r := post(func(*http.Request) {}); r.StatusCode < 400 {
		t.Fatalf("anonymous status %d", r.StatusCode)
	}
	// token without signature
	if r := post(func(r *http.Request) { r.Header.Set("Authorization", contract.AuthScheme+" "+a.token) }); r.StatusCode < 400 {
		t.Fatalf("unsigned status %d", r.StatusCode)
	}
	// operator cookie is not an agent
	if r := post(func(r *http.Request) { r.AddCookie(&http.Cookie{Name: contract.OperatorCookie, Value: "op"}) }); r.StatusCode < 400 {
		t.Fatalf("operator cookie status %d", r.StatusCode)
	}
	// signature for different body
	r := post(func(r *http.Request) {
		r.Header.Set("Authorization", contract.AuthScheme+" "+a.token)
		sig := contract.SignatureHeader{TS: nowUnix(), Nonce: "bm9uY2Utbm9uY2Utbm9uY2U", Sig: signRaw(a, "POST", "/mcp", []byte("other"), "bm9uY2Utbm9uY2Utbm9uY2U")}
		r.Header.Set(contract.HeaderSignature, sig.Format())
	})
	if r.StatusCode < 400 {
		t.Fatalf("bad-body signature status %d", r.StatusCode)
	}
	// the same signed message works
	rec := e.rawMCP(t, a, init)
	if rec.Code != 200 {
		t.Fatalf("signed status %d %s", rec.Code, rec.Body)
	}
}

// Two agents hit /mcp concurrently; each tool call acts as the agent that
// signed its own request.
func TestConcurrentCallersStayIsolated(t *testing.T) {
	e := newEnv(t)
	as := []*agent{e.bootstrap(), e.bootstrap(), e.bootstrap()}
	var wg sync.WaitGroup
	for _, a := range as {
		cs := a.connect(t)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				res, err := cs.CallTool(t.Context(), &sdk.CallToolParams{Name: "whoami"})
				if err != nil || res.IsError {
					t.Errorf("whoami: %v %+v", err, res)
					return
				}
				var w contract.WhoAmI
				b, _ := json.Marshal(res.StructuredContent)
				_ = json.Unmarshal(b, &w)
				if w.Agent != a.id {
					t.Errorf("agent %s got identity %q", a.id, w.Agent)
				}
			}
		}()
	}
	wg.Wait()
}

func TestStatelessNoSessionID(t *testing.T) {
	e := newEnv(t)
	a := e.bootstrap()
	req, _ := http.NewRequest("POST", e.srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := (&http.Client{Transport: signer{a, http.DefaultTransport}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Mcp-Session-Id") != "" {
		t.Fatalf("status %d session %q: a session id would be a bearer capability", resp.StatusCode, resp.Header.Get("Mcp-Session-Id"))
	}
}

// Must run last in the file's order: scans everything every tool ever returned.
func TestZZNoSecretInAnyOutput(t *testing.T) {
	if len(scanned) < 20 {
		t.Skip("run the whole package: the scan covers outputs of the other tests")
	}
	for i, s := range scanned {
		for _, c := range canaries {
			if strings.Contains(s, c) {
				t.Fatalf("output #%d contains canary %q: %.300s", i, c, s)
			}
		}
	}
	t.Logf("scanned %d tool results", len(scanned))
}

// Two spellings of one header would otherwise be resolved by map order, and an
// approval is bound to the headers.
func TestHTTPRequestRefusesDuplicateHeaderNames(t *testing.T) {
	e := newEnv(t)
	cs := e.bootstrap().connect(t)
	res, text := call(t, cs, "http_request", map[string]any{"service": "github", "method": "GET", "path": "/repos/acme/x",
		"headers": map[string]any{"X-Mode": "a", "x-mode": "b"}})
	if c := problemCode(t, res, text); c != contract.CodeInvalidRequest {
		t.Fatalf("code %s: %s", c, text)
	}
}

// request_approval names no body and no headers; the approval is consumed by
// the http_request that has neither, and by no other.
func TestPreRequestedApprovalIsConsumedByHTTPRequest(t *testing.T) {
	e := newEnv(t)
	cs := e.bootstrap().connect(t)
	_, text := call(t, cs, "request_approval", map[string]any{"service": "github", "method": "DELETE", "path": "/repos/acme/x", "reason": "r"})
	id := decode[map[string]any](t, text)["approval_id"].(string)
	if rec := e.op("POST", "/v1/approvals/"+id+"/decide", map[string]any{"verdict": "approve", "scope": map[string]any{"mode": "once"}}); rec.Code != 204 {
		t.Fatalf("decide: %d %s", rec.Code, rec.Body)
	}
	for i, tc := range []struct {
		extra map[string]any
		want  float64
	}{
		{map[string]any{"body": "{}"}, 202},
		{map[string]any{"headers": map[string]any{"X-Force": "1"}}, 202},
		{map[string]any{"reason": "now"}, 200},
		{nil, 202}, // spent
	} {
		args := map[string]any{"service": "github", "method": "DELETE", "path": "/repos/acme/x"}
		for k, v := range tc.extra {
			args[k] = v
		}
		_, text := call(t, cs, "http_request", args)
		if got := decode[map[string]any](t, text)["status"]; got != tc.want {
			t.Fatalf("call %d: status %v, want %v: %s", i, got, tc.want, text)
		}
	}
}
