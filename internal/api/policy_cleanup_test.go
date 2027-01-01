// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/secretdelete"
)

func (e *senv) cleanupPreview(body map[string]any) api.PolicyCleanupResult {
	e.t.Helper()
	rec := e.do("POST", "/v1/policy/cleanup?dry_run=true", jsonBody(body), asOp("op-stale"))
	if rec.Code != 200 {
		e.t.Fatalf("cleanup preview: %d %s", rec.Code, rec.Body)
	}
	return decode[api.PolicyCleanupResult](e.t, rec)
}

// leftoverEnv: team/app/one was deleted some other way and its entries stayed;
// ghost/never and team/staged/new were never secrets.
func leftoverEnv(t *testing.T) *senv {
	t.Helper()
	e := entryEnv(t)
	p := strings.Replace(entryPolicy(), `operator_paths: ["team/app/one", "team/app/two"]`, `operator_paths: ["team/app/one", "team/app/two", "ghost/never", "team/wild/*"]`, 1)
	p = strings.Replace(p, `create: { paths: ["agents/builder/**"]`, `create: { paths: ["agents/builder/**", "team/staged/new"]`, 1)
	if rec := e.putPolicy(strings.NewReader(p)); rec.Code != 200 {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	if err := e.st.DeleteSecret(context.Background(), e.mustSecret("team/app/one").ID); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestPolicyCleanupListsLeftoversWithDefaults(t *testing.T) {
	e := leftoverEnv(t)
	pre := e.cleanupPreview(map[string]any{})
	if !pre.OK || pre.PlanDigest == "" {
		t.Fatalf("preview: %+v", pre)
	}
	by := map[string]secretdelete.Entry{}
	for _, en := range pre.Entries {
		by[en.List+" "+en.Entry] = en
	}
	one, ghost, staged := by["use.operator_paths team/app/one"], by["use.operator_paths ghost/never"], by["create.paths team/staged/new"]
	if one.Entry == "" || !one.Seen || !one.Selected {
		t.Fatalf("a leftover of a real secret is ticked by default: %+v", one)
	}
	if ghost.Entry == "" || ghost.Seen || ghost.Selected {
		t.Fatalf("an entry that never matched a secret is off by default: %+v", ghost)
	}
	if staged.Entry == "" || staged.Selected {
		t.Fatalf("a create entry is off by default: %+v", staged)
	}
	for _, en := range pre.Entries {
		if strings.Contains(en.Entry, "*") {
			t.Fatalf("a wildcard entry is never listed: %+v", en)
		}
	}
	if _, ok := by["use.operator_paths team/app/two"]; ok {
		t.Fatal("an entry of a live secret is listed")
	}
}

func TestPolicyCleanupApply(t *testing.T) {
	e := leftoverEnv(t)
	pre := e.cleanupPreview(nil)
	before := e.policyDoc()
	nAudit := len(e.auditEvents(""))
	one := secretdelete.Ref{List: "use.operator_paths", Entry: "team/app/one", Profile: "builder"}
	apply := func(body map[string]any, opts ...reqOpt) int {
		body["plan_digest"] = pre.PlanDigest
		all := append([]reqOpt{asOp("op-fresh"), withHeader("If-Match", `"`+pre.PolicySHA256+`"`)}, opts...)
		return e.do("POST", "/v1/policy/cleanup", jsonBody(body), all...).Code
	}
	if c := apply(map[string]any{}); c != 400 {
		t.Fatalf("nothing selected: %d", c)
	}
	if c := apply(map[string]any{"remove": []secretdelete.Ref{{List: "use.operator_paths", Entry: "team/wild/*", Profile: "builder"}}}); c != 409 {
		t.Fatalf("a wildcard was not offered: %d", c)
	}
	if rec := e.do("POST", "/v1/policy/cleanup", jsonBody(map[string]any{"remove": []secretdelete.Ref{one}}), asOp("op-fresh"), withHeader("If-Match", `"`+pre.PolicySHA256+`"`)); rec.Code != 400 {
		t.Fatalf("no digest: %d", rec.Code)
	}
	if rec := e.do("POST", "/v1/policy/cleanup", jsonBody(map[string]any{"remove": []secretdelete.Ref{one}, "plan_digest": pre.PlanDigest}), asOp("op-fresh")); rec.Code != 428 {
		t.Fatalf("no If-Match: %d", rec.Code)
	}
	if rec := e.do("POST", "/v1/policy/cleanup", jsonBody(map[string]any{"remove": []secretdelete.Ref{one}, "plan_digest": pre.PlanDigest}), asOp("op-stale"), withHeader("If-Match", `"`+pre.PolicySHA256+`"`)); rec.Code != 401 {
		t.Fatalf("no step-up: %d", rec.Code)
	}
	if e.policyDoc().Version != before.Version || len(e.auditEvents("")) != nAudit {
		t.Fatal("a refused clean-up changed something")
	}
	if c := apply(map[string]any{"remove": []secretdelete.Ref{one}}); c != 200 {
		t.Fatalf("apply: %d", c)
	}
	txt := e.policyText()
	if strings.Contains(txt, "team/app/one") {
		t.Fatalf("entry left:\n%s", txt)
	}
	for _, keep := range []string{"ghost/never", "team/wild/*", "team/staged/new", "team/app/two"} {
		if !strings.Contains(txt, keep) {
			t.Fatalf("%s removed although not ticked:\n%s", keep, txt)
		}
	}
	if e.policyDoc().Version != before.Version+1 {
		t.Fatal("one policy version expected")
	}
	evs := e.auditEvents("")[nAudit:]
	if len(evs) != 2 || evs[0].Action != "policy.cleanup" || evs[1].Action != "policy.apply" {
		t.Fatalf("audit: %+v", evs)
	}
	// The same preview is stale now.
	if c := apply(map[string]any{"remove": []secretdelete.Ref{one}}); c != 409 {
		t.Fatalf("replay: %d", c)
	}
}

func TestPolicyCleanupNeedsAnExistingPolicyAndFreshPlan(t *testing.T) {
	e := leftoverEnv(t)
	pre := e.cleanupPreview(nil)
	// A policy edit between the preview and the apply makes the plan stale.
	if rec := e.putPolicy(strings.NewReader(entryPolicy())); rec.Code != 200 {
		t.Fatal(rec.Body)
	}
	rec := e.do("POST", "/v1/policy/cleanup", jsonBody(map[string]any{"remove": []secretdelete.Ref{{List: "use.operator_paths", Entry: "team/app/one", Profile: "builder"}}, "plan_digest": pre.PlanDigest}),
		asOp("op-fresh"), withHeader("If-Match", `"`+pre.PolicySHA256+`"`))
	if rec.Code != 409 {
		t.Fatalf("stale plan: %d %s", rec.Code, rec.Body)
	}
}
