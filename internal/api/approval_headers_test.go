// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

func withHeaders(h http.Header) reqOpt {
	return func(r *http.Request) {
		for k, vv := range h {
			r.Header[k] = vv
		}
	}
}

func (e *env) approve(t *testing.T, id string, sc contract.Scope) {
	t.Helper()
	if rec := e.do("POST", "/v1/approvals/"+id+"/decide",
		jsonBody(contract.ApprovalDecision{Verdict: contract.VerdictApprove, Scope: sc}), asOp("op-fresh")); rec.Code != http.StatusNoContent {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
}

const gatedPath = "/b/github/repos/acme/x"

// F-11: a once-approval covers the forwarded request headers.
func TestOnceApprovalBindsHeaders(t *testing.T) {
	base := func() http.Header {
		return http.Header{
			"Content-Type": {"application/json"}, "Accept": {"application/json"},
			"Idempotency-Key": {"example-1"}, "X-Mode": {"dry-run", "verbose"},
			"User-Agent": {"agent/1"}, "X-Request-Id": {"r1"},
		}
	}
	for _, tc := range []struct {
		name    string
		change  func(http.Header)
		consume bool
	}{
		{"same", func(http.Header) {}, true},
		{"user agent and trace ids", func(h http.Header) {
			h["User-Agent"] = []string{"agent/2"}
			h["X-Request-Id"] = []string{"r2"}
			h["X-Correlation-Id"] = []string{"c2"}
			h["Traceparent"] = []string{"00-1-2-01"}
			h["Tracestate"] = []string{"a=b"}
		}, true},
		{"headers never forwarded", func(h http.Header) {
			h["X-Forwarded-For"] = []string{"100.64.0.1"}
			h["X-Tailvault-Reason"] = []string{"another reason"}
		}, true},
		{"changed", func(h http.Header) { h["X-Mode"] = []string{"apply", "verbose"} }, false},
		{"value order", func(h http.Header) { h["X-Mode"] = []string{"verbose", "dry-run"} }, false},
		{"values joined", func(h http.Header) { h["X-Mode"] = []string{"dry-run, verbose"} }, false},
		{"added", func(h http.Header) { h["X-Force"] = []string{"1"} }, false},
		{"removed", func(h http.Header) { delete(h, "X-Mode") }, false},
		{"removed through Connection", func(h http.Header) { h["Connection"] = []string{"x-mode"} }, false},
		{"content type", func(h http.Header) { h["Content-Type"] = []string{"text/plain"} }, false},
		{"accept", func(h http.Header) { h["Accept"] = []string{"text/plain"} }, false},
		{"idempotency key", func(h http.Header) { h["Idempotency-Key"] = []string{"example-2"} }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := &auditUpstream{}
			e := newEnv(t, withUpstream(up))
			e.seed()
			a := e.bootstrap(nodeBuilder, "builder")
			rec := a.do("DELETE", gatedPath, "{}", withHeaders(base()))
			if rec.Code != http.StatusAccepted {
				t.Fatalf("want 202, got %d %s", rec.Code, rec.Body)
			}
			id := decode[contract.PendingApproval](t, rec).ApprovalID
			e.approve(t, id, contract.Scope{Mode: contract.ScopeOnce})

			h := base()
			tc.change(h)
			rec = a.do("DELETE", gatedPath, "{}", withHeaders(h))
			if tc.consume {
				if rec.Code != http.StatusOK {
					t.Fatalf("approval not consumed: %d %s", rec.Code, rec.Body)
				}
				return
			}
			if rec.Code != http.StatusAccepted {
				t.Fatalf("approval spent on different headers: %d %s", rec.Code, rec.Body)
			}
			if id2 := decode[contract.PendingApproval](t, rec).ApprovalID; id2 == id || id2 == "" {
				t.Fatalf("want a new pending approval, got %q (first %q)", id2, id)
			}
			if req, _ := up.last(); req != nil {
				t.Fatal("unapproved request reached the upstream")
			}
			if rec = a.do("DELETE", gatedPath, "{}", withHeaders(base())); rec.Code != http.StatusOK {
				t.Fatalf("the approved request itself: %d %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestWindowApprovalIgnoresHeaders(t *testing.T) {
	e := newEnv(t, withUpstream(&auditUpstream{}))
	e.seed()
	a := e.bootstrap(nodeBuilder, "builder")
	rec := a.do("DELETE", gatedPath, "{}", withHeaders(http.Header{"X-Mode": {"a"}}))
	e.approve(t, decode[contract.PendingApproval](t, rec).ApprovalID,
		contract.Scope{Mode: contract.ScopeWindow, Duration: contract.Duration(15 * time.Minute)})
	for _, mode := range []string{"b", "c"} {
		if rec := a.do("DELETE", gatedPath, `{"m":"`+mode+`"}`, withHeaders(http.Header{"X-Mode": {mode}})); rec.Code != http.StatusOK {
			t.Fatalf("window approval: %d %s", rec.Code, rec.Body)
		}
	}
}

// An approval requested ahead of time names no body and no headers, so the
// operator approves exactly that: the plain request.
func TestPreRequestedApprovalCoversThePlainRequestOnly(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		h          http.Header
		want       int
	}{
		{"plain", "", http.Header{"User-Agent": {"agent/1"}}, http.StatusOK},
		{"with a body", `{"force":true}`, nil, http.StatusAccepted},
		{"with a header", "", http.Header{"X-Force": {"1"}}, http.StatusAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, withUpstream(&auditUpstream{}))
			e.seed()
			a := e.bootstrap(nodeBuilder, "builder")
			rec := a.do("POST", "/v1/approvals", contract.ApprovalRequest{Service: "github", Method: "DELETE", Path: "/repos/acme/x", Reason: "cleanup"})
			if rec.Code != http.StatusAccepted {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			e.approve(t, decode[contract.PendingApproval](t, rec).ApprovalID, contract.Scope{Mode: contract.ScopeOnce})
			if rec = a.do("DELETE", gatedPath, tc.body, withHeaders(tc.h)); rec.Code != tc.want {
				t.Fatalf("got %d, want %d: %s", rec.Code, tc.want, rec.Body)
			}
		})
	}
}

// The approval card gets a masked preview; no output may carry the canary.
func TestApprovalHeadersPreviewMasksCredentials(t *testing.T) {
	const canary = "CANARY-example-secret"
	e := newEnv(t, withUpstream(&auditUpstream{}))
	e.seed()
	a := e.bootstrap(nodeBuilder, "builder")
	rec := a.do("DELETE", gatedPath, "{}", withHeaders(http.Header{
		"X-Vendor-Secret": {canary}, "X-Note": {"Bearer " + canary}, "X-Mode": {"dry-run"},
	}))
	id := decode[contract.PendingApproval](t, rec).ApprovalID
	rec = a.do("GET", "/v1/approvals/"+id, nil)
	act := decode[contract.Approval](t, rec).Action
	if strings.Contains(rec.Body.String(), "CANARY") {
		t.Fatalf("canary in approval: %s", rec.Body)
	}
	if len(act.HeadersSHA256) != 64 || !strings.Contains(act.HeadersPreview, "X-Mode: dry-run") || !strings.Contains(act.HeadersPreview, "X-Vendor-Secret: ***") {
		t.Fatalf("action %+v", act)
	}
	if rec = e.do("GET", "/v1/audit?limit=100", nil, asOp("op-fresh")); rec.Code != 200 || strings.Contains(rec.Body.String(), "CANARY") {
		t.Fatalf("audit: %d, or it carries the canary", rec.Code)
	}
}
