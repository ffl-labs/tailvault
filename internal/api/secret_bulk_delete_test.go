// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

func (e *senv) bulkSecret(path string) contract.Secret {
	e.t.Helper()
	rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": path, "kind": "generic", "value": "bulk-CANARY-value"}), asOp("op-fresh"))
	if rec.Code != 201 {
		e.t.Fatalf("create %s: %d %s", path, rec.Code, rec.Body)
	}
	return decode[contract.Secret](e.t, rec)
}

func (e *senv) secretExists(path string) bool {
	_, err := e.st.GetSecretByPath(context.Background(), path)
	return err == nil
}

func TestBulkDeleteByPrefixAndPath(t *testing.T) {
	e := moveEnv(t)
	e.bulkSecret("bulk/a")
	e.bulkSecret("bulk/sub/b")
	e.bulkSecret("bulkother/c")
	e.bulkSecret("single/d")
	nAudit := len(e.auditEvents("secret.delete"))

	body := map[string]any{"prefixes": []string{"bulk/"}, "paths": []string{"single/d"}}
	// A dry run needs no step-up and deletes nothing.
	rec := e.do("POST", "/v1/secrets/delete?dry_run=true", jsonBody(body), asOp("op-stale"))
	if rec.Code != 200 {
		t.Fatalf("dry run: %d %s", rec.Code, rec.Body)
	}
	plan := decode[api.SecretBulkDeleteResult](t, rec)
	if !plan.OK || !plan.DryRun || len(plan.Secrets) != 3 {
		t.Fatalf("plan: %+v", plan)
	}
	if !e.secretExists("bulk/a") || len(e.auditEvents("secret.delete")) != nAudit {
		t.Fatal("dry run changed something")
	}
	// A real run needs a fresh step-up.
	if rec := e.do("POST", "/v1/secrets/delete", jsonBody(body), asOp("op-stale")); rec.Code != 401 {
		t.Fatalf("stale session: %d", rec.Code)
	}
	rec = e.do("POST", "/v1/secrets/delete", jsonBody(body), asOp("op-fresh"))
	if rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	for _, p := range []string{"bulk/a", "bulk/sub/b", "single/d"} {
		if e.secretExists(p) {
			t.Errorf("%s survived", p)
		}
	}
	if !e.secretExists("bulkother/c") {
		t.Error("bulk/ prefix deleted a sibling folder")
	}
	if got := len(e.auditEvents("secret.delete")) - nAudit; got != 3 {
		t.Errorf("audit events: %d, want 3", got)
	}
}

func TestBulkDeleteIsAllOrNothing(t *testing.T) {
	e := moveEnv(t)
	a := e.bulkSecret("atomic/a")
	nAudit := len(e.auditEvents("secret.delete"))

	// A referenced secret (smtp/pass is in the policy's operator_paths and used by a profile
	// lease in other fixtures) is not guaranteed to be "in use"; an unknown id always is a problem.
	rec := e.do("POST", "/v1/secrets/delete", jsonBody(map[string]any{"ids": []string{a.ID, "sec_missing"}}), asOp("op-fresh"))
	if rec.Code != 409 {
		t.Fatalf("unknown id: %d %s", rec.Code, rec.Body)
	}
	if !e.secretExists("atomic/a") || len(e.auditEvents("secret.delete")) != nAudit {
		t.Fatal("a refused batch changed something")
	}
	rec = e.do("POST", "/v1/secrets/delete?dry_run=true", jsonBody(map[string]any{"ids": []string{a.ID, "sec_missing"}}), asOp("op-stale"))
	plan := decode[api.SecretBulkDeleteResult](t, rec)
	if rec.Code != 200 || plan.OK || len(plan.Problems) != 1 || plan.Problems[0].Code != "not_found" {
		t.Fatalf("dry run problems: %d %+v", rec.Code, plan)
	}
	for name, body := range map[string]map[string]any{
		"empty":         {},
		"bare prefix":   {"prefixes": []string{"atomic"}},
		"empty prefix":  {"prefixes": []string{""}},
		"unknown field": {"ids": []string{a.ID}, "all": true},
	} {
		if rec := e.do("POST", "/v1/secrets/delete", jsonBody(body), asOp("op-fresh")); rec.Code != 400 {
			t.Errorf("%s: %d, want 400", name, rec.Code)
		}
	}
}

func TestBulkDeleteRefusesAReferencedSecret(t *testing.T) {
	e := moveEnv(t)
	e.bulkSecret("inuse/free")
	e.bulkSecret("inuse/token")
	svc := map[string]any{"upstream": "https://api.example.com", "inject": map[string]any{"header": "Authorization", "format": "Bearer {{secret}}"}, "secret": "inuse/token"}
	if rec := e.do("PUT", "/v1/services/inuse-svc", jsonBody(svc), asOp("op-fresh")); rec.Code != 200 {
		t.Fatalf("service: %d %s", rec.Code, rec.Body)
	}
	body := map[string]any{"prefixes": []string{"inuse/"}}
	plan := decode[api.SecretBulkDeleteResult](t, e.do("POST", "/v1/secrets/delete?dry_run=true", jsonBody(body), asOp("op-stale")))
	if plan.OK || len(plan.Problems) != 1 || plan.Problems[0].Path != "inuse/token" || plan.Problems[0].Code != "conflict" {
		t.Fatalf("plan: %+v", plan)
	}
	if rec := e.do("POST", "/v1/secrets/delete", jsonBody(body), asOp("op-fresh")); rec.Code != 409 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	if !e.secretExists("inuse/free") || !e.secretExists("inuse/token") {
		t.Fatal("a refused batch deleted the unreferenced secret")
	}
}
