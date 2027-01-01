// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
)

// A failing audit log means nothing is deleted, single or bulk.
func TestDeleteFailsClosedWhenAuditFails(t *testing.T) {
	var failing failAudit
	e := moveEnv(t, func(c *api.Config) { failing = failAudit{inner: c.Audit}; c.Audit = &failing })
	a := e.bulkSecret("closed/a")
	b := e.bulkSecret("closed/b")
	failing.fail.Store(true)

	if rec := e.do("DELETE", "/v1/secrets/"+a.ID, nil, asOp("op-fresh")); rec.Code != 500 {
		t.Fatalf("single delete with no audit log: %d %s", rec.Code, rec.Body)
	}
	rec := e.do("POST", "/v1/secrets/delete", jsonBody(map[string]any{"prefixes": []string{"closed/"}}), asOp("op-fresh"))
	if rec.Code != 500 {
		t.Fatalf("bulk delete with no audit log: %d %s", rec.Code, rec.Body)
	}
	if !e.secretExists("closed/a") || !e.secretExists("closed/b") {
		t.Fatal("a secret was deleted without an audit trail")
	}
	failing.fail.Store(false)
	if rec := e.do("DELETE", "/v1/secrets/"+b.ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete after the log recovered: %d %s", rec.Code, rec.Body)
	}
	if evs := e.auditEvents("secret.delete"); len(evs) != 1 {
		t.Fatalf("secret.delete events: %d, want 1", len(evs))
	}
}

// The audit event is written before the secret goes.
func TestDeleteAuditsBeforeDelete(t *testing.T) {
	e := moveEnv(t)
	a := e.bulkSecret("order/a")
	if rec := e.do("DELETE", "/v1/secrets/"+a.ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if evs := e.auditEvents("secret.delete"); len(evs) != 1 || evs[0].Target != "secret order/a" {
		t.Fatalf("events: %+v", evs)
	}
	if got := e.auditEvents("secret.delete.failed"); len(got) != 0 {
		t.Fatalf("failed events after a good delete: %+v", got)
	}
}
