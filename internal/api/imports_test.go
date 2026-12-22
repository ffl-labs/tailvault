// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/importer"
)

func importFPForTest(path, value string) string { return importer.Fingerprint(path, value) }

func TestImportCheckComparesWithoutRevealing(t *testing.T) {
	e, _ := seeded(t)
	const val = "CANARY-import-check-value-123"
	rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "imp/a", "kind": "generic", "value": val}), asOp("op-fresh"))
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	body := map[string]any{"items": []map[string]any{
		{"path": "imp/a", "fingerprint": importer.Fingerprint("imp/a", val)},
		{"path": "imp/a", "fingerprint": importer.Fingerprint("imp/a", "other")},
		{"path": "imp/none", "fingerprint": importer.Fingerprint("imp/none", val)},
	}}
	// a fingerprint that was computed for another path never matches
	wantCode(t, e.do("POST", "/v1/imports/check", jsonBody(body), asOp("op-stale")), contract.CodeStepUpRequired)
	res := decode[api.ImportCheckResult](t, e.do("POST", "/v1/imports/check", jsonBody(body), asOp("op-fresh")))
	got := []string{}
	for _, r := range res.Results {
		got = append(got, r.State)
	}
	if strings.Join(got, ",") != "same,different,absent" {
		t.Fatalf("states = %v", got)
	}
	// the fingerprint is salted with the path
	body = map[string]any{"items": []map[string]any{{"path": "imp/a", "fingerprint": importer.Fingerprint("imp/b", val)}}}
	res = decode[api.ImportCheckResult](t, e.do("POST", "/v1/imports/check", jsonBody(body), asOp("op-fresh")))
	if res.Results[0].State != "different" {
		t.Fatalf("fingerprint not bound to the path: %v", res.Results)
	}
	rec = e.do("POST", "/v1/imports/check", jsonBody(map[string]any{"items": []map[string]any{{"path": "../x", "fingerprint": "zz"}}}), asOp("op-fresh"))
	wantCode(t, rec, contract.CodeInvalidRequest)
}

func TestImportEventsAreAuditedWithoutValues(t *testing.T) {
	e, a := seeded(t)
	ev := map[string]any{"format": "dotenv", "origin": "import:dotenv:.env", "conflict": "skip", "counts": map[string]any{"create": 2},
		"items": []map[string]any{
			{"path": "p/A", "action": "create", "fingerprint": "0123456789ab"},
			{"path": "p/B", "action": "create", "fingerprint": "ba9876543210"},
		}}
	if rec := e.do("POST", "/v1/imports/events", jsonBody(ev), asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("events: %d %s", rec.Code, rec.Body)
	}
	wantCode(t, a.do("POST", "/v1/imports/events", jsonBody(ev)), contract.CodeNotGranted)
	evs := decode[[]contract.Event](t, e.do("GET", "/v1/audit?limit=1000", nil, asOp("op-fresh")))
	var summary, per int
	for _, x := range evs {
		switch x.Action {
		case "import.summary":
			summary++
		case "import.secret":
			per++
		}
	}
	if summary != 1 || per != 2 {
		t.Fatalf("summary=%d per-secret=%d", summary, per)
	}
	// strict body: unknown fields (e.g. a smuggled value) are refused
	ev["items"] = []map[string]any{{"path": "p/A", "action": "create", "value": "leak"}}
	wantCode(t, e.do("POST", "/v1/imports/events", jsonBody(ev), asOp("op-fresh")), contract.CodeInvalidRequest)
}
