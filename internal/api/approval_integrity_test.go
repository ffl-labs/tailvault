// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

// SEC-4 regression tests (docs/security/findings-access-input.md, AUTH-1 and
// AUTH-2), promoted from the securityaudit-tagged PoCs.

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/broker"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// auditUpstream records what the broker actually sends upstream.
type auditUpstream struct {
	mu   sync.Mutex
	reqs []*http.Request
	body []string
}

func (u *auditUpstream) Do(req *http.Request, _ contract.ServiceSpec) (*http.Response, error) {
	var b []byte
	if req.Body != nil {
		b, _ = io.ReadAll(req.Body)
	}
	u.mu.Lock()
	u.reqs = append(u.reqs, req)
	u.body = append(u.body, string(b))
	u.mu.Unlock()
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(`{"ok":true}`)), Request: req}, nil
}

func (u *auditUpstream) last() (*http.Request, string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.reqs) == 0 {
		return nil, ""
	}
	return u.reqs[len(u.reqs)-1], u.body[len(u.body)-1]
}

func withUpstream(up broker.Upstream) func(*api.Config) {
	return func(c *api.Config) {
		c.Broker = broker.New(broker.Config{
			Auth: api.WithEnrollmentHints(c.Agents, c.Store, c.Identity), Policy: c.Policy, Approvals: c.Approvals,
			Audit: c.Audit, Store: c.Store, Keyring: c.Keyring, Upstream: up, Clock: contract.SystemClock{},
		})
	}
}

// AUTH-1: the method allow-list is enforced on the request line only. The
// broker forwards method-override headers, which Google APIs, Rails/Rack,
// Laravel, Express method-override, ASP.NET and many API gateways honour, so
// an agent allowed only GET (or POST) can make the upstream execute DELETE
// with the vault's credential.
func TestAuditBrokerDropsMethodOverrideHeaders(t *testing.T) {
	up := &auditUpstream{}
	e := newEnv(t, withUpstream(up))
	e.seed()
	a := e.bootstrap(nodeBuilder, "builder")
	for _, h := range []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override", "X_HTTP_Method_Override"} {
		rec := a.do("GET", "/b/github/repos/acme/x", nil, withHeader(h, "DELETE"))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"invalid_request"`) {
			t.Errorf("%s: want 400 invalid_request, got %d %s", h, rec.Code, rec.Body)
		}
	}
	// query-string override: the default deny_query is [_method]
	for _, q := range []string{"?_method=DELETE", "?a=1&_METHOD=DELETE", "?%5Fmethod=DELETE", "?.method=DELETE", "?%20_method=DELETE", "?[method=DELETE", "?_method%00=DELETE", "?_method%00%zz=DELETE", "?_metho%64%00%=DELETE"} {
		rec := a.do("GET", "/b/github/repos/acme/x"+q, nil)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"invalid_request"`) {
			t.Errorf("%s: want 400 invalid_request, got %d %s", q, rec.Code, rec.Body)
		}
	}
	if req, _ := up.last(); req != nil {
		t.Errorf("a method-override request reached the upstream: %s %s", req.Method, req.URL)
	}
	// a plain request still works
	if rec := a.do("GET", "/b/github/repos/acme/x?page=2", nil); rec.Code != http.StatusOK {
		t.Fatalf("plain GET: %d %s", rec.Code, rec.Body)
	}
}

// AUTH-2: a once-scoped approval is bound to Action{..., BodyPreview}, and
// BodyPreview is only the first 512 (redacted) bytes. After the operator
// approves request A, the agent can spend the approval on request B that
// shares A's first 512 bytes but carries a different payload.
func TestAuditOnceApprovalBindsWholeBody(t *testing.T) {
	up := &auditUpstream{}
	e := newEnv(t, withUpstream(up))
	e.seed()
	a := e.bootstrap(nodeBuilder, "builder")

	pad := `{"note":"` + strings.Repeat("x", 520) + `",`
	bodyA := pad + `"ref":"refs/heads/feature-123"}`
	bodyB := pad + `"ref":"refs/heads/main"}`

	rec := a.do("DELETE", "/b/github/repos/acme/x", bodyA)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("want 202 pending_approval, got %d %s", rec.Code, rec.Body)
	}
	pa := decode[contract.PendingApproval](t, rec)
	if rec := e.do("POST", "/v1/approvals/"+pa.ApprovalID+"/decide",
		jsonBody(contract.ApprovalDecision{Verdict: contract.VerdictApprove, Scope: contract.Scope{Mode: contract.ScopeOnce}}), asOp("op-fresh")); rec.Code != http.StatusNoContent {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}

	rec = a.do("DELETE", "/b/github/repos/acme/x", bodyB)
	if rec.Code == http.StatusOK {
		_, sent := up.last()
		t.Errorf("operator approved body ending %q, but the approval was spent on a different body; upstream received ...%q",
			bodyA[len(bodyA)-30:], sent[len(sent)-26:])
	}
}

// TestOnceApprovalBindsBodyHashSameLength closes the gap left by
// TestAuditOnceApprovalBindsWholeBody: its two bodies differ in length, so
// something other than the body hash can tell them apart. Here both bodies
// have the same length, the same 512-byte preview and the same method, path
// and query; only bytes past the preview window differ, so only the full-body
// SHA-256 in the approval action separates them. Removing the
// `action.BodySHA256` assignment in internal/broker/broker.go turns this red.
func TestOnceApprovalBindsBodyHashSameLength(t *testing.T) {
	up := &auditUpstream{}
	e := newEnv(t, withUpstream(up))
	e.seed()
	a := e.bootstrap(nodeBuilder, "builder")

	pad := `{"note":"` + strings.Repeat("x", 700) + `",`
	bodyA := pad + `"ref":"refs/heads/feature-123"}`
	bodyB := pad + `"ref":"refs/heads/feature-999"}`
	if len(bodyA) != len(bodyB) || len(bodyA) < 600 || bodyA == bodyB {
		t.Fatalf("test setup: bodies must be same-length, distinct and well past the 512-byte preview (%d/%d)", len(bodyA), len(bodyB))
	}

	rec := a.do("DELETE", "/b/github/repos/acme/x", bodyA)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("want 202 pending_approval, got %d %s", rec.Code, rec.Body)
	}
	pa := decode[contract.PendingApproval](t, rec)
	if rec := e.do("POST", "/v1/approvals/"+pa.ApprovalID+"/decide",
		jsonBody(contract.ApprovalDecision{Verdict: contract.VerdictApprove, Scope: contract.Scope{Mode: contract.ScopeOnce}}), asOp("op-fresh")); rec.Code != http.StatusNoContent {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}

	// The swapped body must not spend the approval.
	rec = a.do("DELETE", "/b/github/repos/acme/x", bodyB)
	if rec.Code == http.StatusOK {
		t.Fatalf("approval for body A was spent on a same-length body B that differs only past the preview window")
	}
	if rec.Code != http.StatusAccepted {
		t.Errorf("swapped body: want a fresh 202 pending_approval, got %d %s", rec.Code, rec.Body)
	}
	if _, sent := up.last(); sent != "" {
		t.Errorf("upstream received a body for the unapproved request (%d bytes)", len(sent))
	}

	// The approved body itself still goes through exactly once.
	rec = a.do("DELETE", "/b/github/repos/acme/x", bodyA)
	if rec.Code != http.StatusOK {
		t.Fatalf("approved body A: want 200, got %d %s", rec.Code, rec.Body)
	}
}
