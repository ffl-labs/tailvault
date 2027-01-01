// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/importer"
)

type oneItem struct{ items []importer.Item }

func (oneItem) Format() string                                   { return "test" }
func (s oneItem) Items(context.Context) ([]importer.Item, error) { return s.items, nil }

// An import that lands a secret where an agent profile can write new versions tells the
// operator, through the same vault client the import commands use.
func TestImportWarnsWhenTheSecretLandsInAnAgentWritableFolder(t *testing.T) {
	e := newAccessEnv(t)
	in := api.AccessIntent{Action: "write_folder", AgentID: e.r.id, Folder: "team/builds"}
	if rec := e.applyRec("op-fresh", in, e.plan(in).PlanDigest); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = nodeBuilder + ":5000" // the operator console reaches the server from a tailnet address
		e.h.ServeHTTP(w, r)
	}))
	defer srv.Close()
	client := importer.NewVaultClient(srv.URL, "op-fresh", nil)

	items := []importer.Item{
		{Path: "builds", Name: "TOKEN", Value: "imp-CANARY-1", Origin: "import:test:f"},
		{Path: "quiet", Name: "OTHER", Value: "imp-CANARY-2", Origin: "import:test:f"},
	}
	rep, err := importer.Run(context.Background(), oneItem{items}, client, importer.Options{Prefix: "team"})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if rep.Counts[importer.ActionCreate] != 2 {
		t.Fatalf("counts: %+v items %+v", rep.Counts, rep.Items)
	}
	if len(rep.Warnings) != 1 || !strings.Contains(rep.Warnings[0], "team/builds/TOKEN") || !strings.Contains(rep.Warnings[0], "revealer") {
		t.Fatalf("want one warning naming the folder secret and the profile, got %q", rep.Warnings)
	}
	for _, w := range rep.Warnings {
		if strings.Contains(w, "CANARY") {
			t.Fatalf("a warning carried a value: %q", w)
		}
	}
}
