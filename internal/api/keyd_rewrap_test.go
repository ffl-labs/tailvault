// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

type fakeRewrap struct {
	calls int
	err   error
}

func (f *fakeRewrap) RewrapKeyd(context.Context) error { f.calls++; return f.err }

func TestKeydRewrapNeedsFreshStepUpAndIsAudited(t *testing.T) {
	fr := &fakeRewrap{}
	e := moveEnv(t, func(c *api.Config) { c.Rewrap = fr })
	n := len(e.auditEvents("system.keyd_rewrap"))

	// Stale session: refused before anything runs.
	if rec := e.do("POST", "/v1/system/keyd-rewrap", jsonBody(map[string]any{}), asOp("op-stale")); rec.Code != 401 || fr.calls != 0 {
		t.Fatalf("stale: %d calls=%d", rec.Code, fr.calls)
	}
	// No operator session at all.
	if rec := e.do("POST", "/v1/system/keyd-rewrap", jsonBody(map[string]any{})); rec.Code < 400 || fr.calls != 0 {
		t.Fatalf("agent: %d calls=%d", rec.Code, fr.calls)
	}
	// Failure from the re-wrap is returned and not audited as a success.
	fr.err = contract.NewProblem(contract.CodeInternal, "keyd returned a different key for the new blob; the stored blob was not changed")
	if rec := e.do("POST", "/v1/system/keyd-rewrap", jsonBody(map[string]any{}), asOp("op-fresh")); rec.Code != 500 || len(e.auditEvents("system.keyd_rewrap")) != n {
		t.Fatalf("failure: %d %s", rec.Code, rec.Body)
	}
	fr.err = nil
	rec := e.do("POST", "/v1/system/keyd-rewrap", jsonBody(map[string]any{}), asOp("op-fresh"))
	if rec.Code != 200 || !decode[api.KeydRewrapResult](t, rec).Rewrapped {
		t.Fatalf("fresh: %d %s", rec.Code, rec.Body)
	}
	if got := len(e.auditEvents("system.keyd_rewrap")) - n; got != 1 {
		t.Fatalf("audit events: %d, want 1", got)
	}
}
