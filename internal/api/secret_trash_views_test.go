// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// Import, export and the use report see live secrets only; the trash is
// invisible to them, and a restored secret keeps its history.

func TestImportToATrashedPathIsAnOrdinaryCreate(t *testing.T) {
	e := trashEnv(t)
	old := e.mk("imp/a", "generic", "first-CANARY", nil)
	if rec := e.do("DELETE", "/v1/secrets/"+old.ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete: %d", rec.Code)
	}
	rec := e.rawImport("old/", []api.TransferImportItem{{Path: "old/imp/a", Kind: "generic", Value: "imported-CANARY"}})
	if rec.Code != 200 {
		t.Fatalf("import to a path that only the trash holds: %d %s", rec.Code, rec.Body)
	}
	got := e.mustSecret("imp/a")
	if got.ID == old.ID || got.Origin != contract.OriginImport {
		t.Fatalf("the import did not create a new secret: %+v", got)
	}
	if got := e.reveal(got.ID); got != "imported-CANARY" {
		t.Fatalf("imported value: %q", got)
	}
	// The trashed copy is still there, and now conflicts with the live one.
	if pre := e.restorePreview(map[string]any{"ids": []string{old.ID}}); pre.OK {
		t.Fatalf("restore over an imported secret: %+v", pre)
	}
}

func TestAlreadyImportedLooksAtLiveSecretsOnly(t *testing.T) {
	e := trashEnv(t)
	items := []api.TransferImportItem{{Path: "old/imp/a", Kind: "generic", Value: "imported-CANARY"}}
	if rec := e.rawImport("old/", items); rec.Code != 200 {
		t.Fatalf("import: %d %s", rec.Code, rec.Body)
	}
	// The same transfer again is "already imported" while the secret is live.
	dry := api.SecretImportBatchRequest{TransferID: strings.Repeat("12", 16), Strip: "old/", FileSHA256: strings.Repeat("34", 32), Items: []api.TransferImportItem{{Path: "old/imp/a", Kind: "generic"}}}
	if rec := e.do("POST", "/v1/secrets/import-batch?dry_run=true", jsonBody(dry), asOp("op-stale")); rec.Code != 200 || !decode[api.SecretImportBatchResult](t, rec).AlreadyImported {
		t.Fatalf("not reported as already imported: %d %s", rec.Code, rec.Body)
	}
	// Once it is in the trash it is not: the file imports again.
	if rec := e.do("DELETE", "/v1/secrets/"+e.mustSecret("imp/a").ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete: %d", rec.Code)
	}
	rec := e.do("POST", "/v1/secrets/import-batch?dry_run=true", jsonBody(dry), asOp("op-stale"))
	if res := decode[api.SecretImportBatchResult](t, rec); rec.Code != 200 || res.AlreadyImported || !res.OK {
		t.Fatalf("a trashed import is reported as already imported: %d %+v", rec.Code, res)
	}
}

func TestExportDoesNotCarryTrashedSecrets(t *testing.T) {
	e := trashEnv(t)
	e.mk("exp/live", "generic", "live-CANARY", nil)
	gone := e.mk("exp/gone", "generic", "gone-CANARY", nil)
	if rec := e.do("DELETE", "/v1/secrets/"+gone.ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete: %d", rec.Code)
	}
	rec := e.do("POST", "/v1/secrets/export?dry_run=true", jsonBody(api.SecretExportRequest{Prefix: "exp/"}), asOp("op-stale"))
	if rec.Code != 200 {
		t.Fatalf("export preview: %d %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "exp/live") || strings.Contains(body, "exp/gone") {
		t.Fatalf("export plan: %s", body)
	}
}

func TestUseReportIgnoresTheTrashAndKeepsHistoryAcrossARestore(t *testing.T) {
	e := trashEnv(t)
	if code, body := e.useSecret("smtp/pass"); code != 200 {
		t.Fatalf("use: %d %s", code, body)
	}
	sec := e.mustSecret("smtp/pass")
	if u := findUse(e.useReport(""), "smtp/pass"); u == nil || u.Uses90d != 1 || u.LastUsedAt == nil {
		t.Fatalf("before: %+v", u)
	}
	// Trashed, a secret is not listed at all, and so not as unused either.
	if err := e.st.TrashSecret(context.Background(), sec.ID, contract.TrashInfo{At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	rep := e.useReport("?idle_days=1")
	if u := findUse(rep, "smtp/pass"); u != nil {
		t.Fatalf("a trashed secret is in the use report: %+v", u)
	}
	if u := findUse(e.useReport(""), "smtp/pass"); u != nil {
		t.Fatalf("a trashed secret is in the use report: %+v", u)
	}
	// Restored under the same id, it has its history back.
	body := map[string]any{"paths": []string{"smtp/pass"}}
	pre := e.restorePreview(body)
	if rec := e.restoreApply(body, pre); rec.Code != 200 {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body)
	}
	u := findUse(e.useReport(""), "smtp/pass")
	if u == nil || u.ID != sec.ID || u.Uses90d != 1 || u.LastUsedAt == nil || u.LastUsedVia != "run" {
		t.Fatalf("after the restore: %+v", u)
	}
}
