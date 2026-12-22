// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Policy UX C6: every write of the policy document needs a precondition.
package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// A real write with no If-Match / If-None-Match is 428 precondition_required on
// every route that changes the document, and changes nothing.
func TestPolicyWritesWithoutPreconditionAre428(t *testing.T) {
	e := newEnv(t)
	e.seed()
	before := e.do("GET", "/v1/policy", nil, asOp("op-fresh")).Body.String()
	svc := map[string]any{"name": "web", "upstream": "https://example.com", "secret": "github/pat",
		"inject": map[string]any{"header": "Authorization", "format": "Bearer {{secret}}"}}
	for _, c := range []struct {
		name, method, target string
		body                 string
	}{
		{"PUT /v1/policy", "PUT", "/v1/policy", testPolicy},
		{"create profile", "POST", "/v1/policy/profiles", encode(ciProfile())},
		{"update profile", "PUT", "/v1/policy/profiles/builder", encode(renamed(ciProfile(), "builder"))},
		{"delete profile", "DELETE", "/v1/policy/profiles/builder", ""},
		{"create service", "POST", "/v1/policy/services", encode(svc)},
		{"update service", "PUT", "/v1/policy/services/github", encode(renamed(svc, "github"))},
		{"delete service", "DELETE", "/v1/policy/services/github", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := e.do(c.method, c.target, strings.NewReader(c.body), asOp("op-fresh"))
			p := wantCode(t, rec, contract.CodePreconditionRequired)
			if rec.Code != http.StatusPreconditionRequired {
				t.Fatalf("status %d, want 428", rec.Code)
			}
			if p.NextAction == nil || p.NextAction.Call != "GET /v1/policy" {
				t.Fatalf("next_action = %+v", p.NextAction)
			}
		})
	}
	if got := e.do("GET", "/v1/policy", nil, asOp("op-fresh")).Body.String(); got != before {
		t.Fatal("a refused write changed the stored policy")
	}
}

// 428 is for a missing precondition only: a stale one is 409, dry runs and the
// step-up check are unaffected, and the first policy needs If-None-Match: *.
func TestPolicyPreconditionEdges(t *testing.T) {
	e := newEnv(t)
	e.seed()
	wider := strings.Replace(testPolicy, `paths: ["/repos/acme/**", "/boom", "/blocked"]`, `paths: ["/**"]`, 1)
	// dry runs stay unconditional
	if r := e.do("PUT", "/v1/policy?dry_run=true", strings.NewReader(wider), asOp("op-fresh")); r.Code != 200 {
		t.Fatalf("dry run without precondition: %d %s", r.Code, r.Body)
	}
	if r := e.do("POST", "/v1/policy/profiles?dry_run=true", pbody(ciProfile()), asOp("op-fresh")); r.Code != 200 {
		t.Fatalf("structured dry run without precondition: %d %s", r.Code, r.Body)
	}
	// step-up is still checked before the precondition
	wantCode(t, e.do("PUT", "/v1/policy", strings.NewReader(wider), asOp("op-stale")), contract.CodeStepUpRequired)
	// stale is a conflict, not 428
	wantCode(t, e.do("POST", "/v1/policy/profiles", pbody(ciProfile()), asOp("op-fresh"), withHeader("If-Match", `"deadbeef"`)), contract.CodeConflict)
	// structured writes accept the ETag and the response carries the next one
	rec := e.do("POST", "/v1/policy/profiles", pbody(ciProfile()), asOp("op-fresh"), e.cond())
	if rec.Code != 200 {
		t.Fatalf("structured write with ETag: %d %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("ETag") == "" {
		t.Fatal("write response has no ETag")
	}
}

func TestPolicyFirstWriteNeedsIfNoneMatch(t *testing.T) {
	e := newEnv(t)
	wantCode(t, e.do("PUT", "/v1/policy", strings.NewReader(testPolicy), asOp("op-fresh")), contract.CodePreconditionRequired)
	// If-Match: * matches only an existing representation (RFC 9110)
	wantCode(t, e.do("PUT", "/v1/policy", strings.NewReader(testPolicy), asOp("op-fresh"), withHeader("If-Match", "*")), contract.CodeConflict)
	if r := e.do("PUT", "/v1/policy", strings.NewReader(testPolicy), asOp("op-fresh"), withHeader("If-None-Match", "*")); r.Code != 200 {
		t.Fatalf("first apply: %d %s", r.Code, r.Body)
	}
}

// If-Match: * overwrites the existing document on PUT /v1/policy only, and is
// audited as unconditional; the structured routes refuse it.
func TestPolicyIfMatchStarOnlyOnWholeDocument(t *testing.T) {
	e := newEnv(t)
	e.seed()
	wider := strings.Replace(testPolicy, `paths: ["/repos/acme/**", "/boom", "/blocked"]`, `paths: ["/**"]`, 1)
	wantCode(t, e.do("POST", "/v1/policy/profiles", pbody(ciProfile()), asOp("op-fresh"), withHeader("If-Match", "*")), contract.CodePreconditionRequired)
	wantCode(t, e.do("DELETE", "/v1/policy/services/github", nil, asOp("op-fresh"), withHeader("If-Match", "*")), contract.CodePreconditionRequired)
	if r := e.do("PUT", "/v1/policy", strings.NewReader(wider), asOp("op-fresh"), withHeader("If-Match", "*")); r.Code != 200 {
		t.Fatalf("If-Match: *: %d %s", r.Code, r.Body)
	}
	if got := e.do("GET", "/v1/policy", nil, asOp("op-fresh")).Body.String(); got != wider {
		t.Fatal("If-Match: * did not replace the document")
	}
	evs, _ := e.audit.Read(t.Context(), 0, 1000)
	var star, normal int
	for _, ev := range evs {
		if ev.Action != "policy.apply" {
			continue
		}
		if u, _ := ev.Meta["unconditional"].(bool); u {
			star++
		} else {
			normal++
		}
	}
	if star != 1 || normal == 0 {
		t.Fatalf("policy.apply audit: %d unconditional, %d conditional (want 1 and the seed apply)", star, normal)
	}
}

// POST /v1/policy/diff returns the ETag of the document it diffed against, so a
// client can apply against exactly what it showed.
func TestPolicyDiffReturnsETag(t *testing.T) {
	e := newEnv(t)
	e.seed()
	want := e.do("GET", "/v1/policy", nil, asOp("op-fresh")).Header().Get("ETag")
	if want == "" {
		t.Fatal("GET /v1/policy has no ETag")
	}
	rec := e.do("POST", "/v1/policy/diff", strings.NewReader(strings.Replace(testPolicy, `paths: ["/repos/acme/**", "/boom", "/blocked"]`, `paths: ["/**"]`, 1)), asOp("op-fresh"))
	if rec.Code != 200 || rec.Header().Get("ETag") != want {
		t.Fatalf("diff: %d ETag %q, want %q", rec.Code, rec.Header().Get("ETag"), want)
	}
	// applying with it works once, and the same ETag is then stale
	doc := strings.Replace(testPolicy, `paths: ["/repos/acme/**", "/boom", "/blocked"]`, `paths: ["/**"]`, 1)
	if r := e.do("PUT", "/v1/policy", strings.NewReader(doc), asOp("op-fresh"), withHeader("If-Match", want)); r.Code != 200 {
		t.Fatalf("apply with the diff's ETag: %d %s", r.Code, r.Body)
	}
	wantCode(t, e.do("PUT", "/v1/policy", strings.NewReader(testPolicy), asOp("op-fresh"), withHeader("If-Match", want)), contract.CodeConflict)
}

func TestPolicyDiffWithNoPolicyHasNoETag(t *testing.T) {
	e := newEnv(t)
	rec := e.do("POST", "/v1/policy/diff", strings.NewReader(testPolicy), asOp("op-fresh"))
	if rec.Code != 200 || rec.Header().Get("ETag") != "" {
		t.Fatalf("diff with no policy: %d ETag %q", rec.Code, rec.Header().Get("ETag"))
	}
}
