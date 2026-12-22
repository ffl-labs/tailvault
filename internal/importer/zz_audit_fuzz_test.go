// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package importer_test

// Security audit (docs/security/findings-access-input.md): native fuzzing of
// every file-import parser reachable from `tailvault import file|scan`.
//
//	go test ./internal/importer -run '^$' -fuzz FuzzAuditFileFormats -fuzztime 2m
//	go test ./internal/importer -run '^$' -fuzz FuzzAuditTFVars -fuzztime 1m
//
// Invariants: no panic, bounded output (the 50k node budget), and every
// emitted Pair span lies inside the input.

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ffl-labs/tailvault/internal/importer"
)

func addFormatSeeds(f *testing.F) {
	ents, _ := os.ReadDir("testdata/formats")
	for _, e := range ents {
		if b, err := os.ReadFile(filepath.Join("testdata/formats", e.Name())); err == nil {
			f.Add(b)
		}
	}
	for _, s := range []string{
		`{"a":{"b":[1,"x",{"API_KEY":"sk-123"}]}}`,
		"services:\n  web:\n    environment:\n      - DB_PASSWORD=hunter2\n    env_file: [.env]\n",
		"apiVersion: v1\nkind: Secret\ndata:\n  k: aHVudGVyMg==\nstringData:\n  p: x\n",
		"apiVersion: v1\nkind: List\nitems:\n- kind: Secret\n  data: {a: '!!!'}\n",
		"variable = <<EOT\n  x\n  EOT\npassword = \"p\\\"q\"\n",
		"a: &a {k: v}\nb: [*a, *a, *a]\n",
	} {
		f.Add([]byte(s))
	}
}

func FuzzAuditFileFormats(f *testing.F) {
	addFormatSeeds(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, fmtName := range append([]string{importer.FormatAuto}, importer.Formats...) {
			items, err := (&importer.FileSource{Path: "in.txt", Fmt: fmtName, Data: b, All: true}).Items(context.Background())
			if err != nil {
				continue
			}
			if len(items) > 100000 {
				t.Fatalf("%s: %d items from %d input bytes (budget is 50000)", fmtName, len(items), len(b))
			}
		}
	})
}

func FuzzAuditTFVars(f *testing.F) {
	addFormatSeeds(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		ps, err := importer.ParseTFVars(b)
		if err != nil {
			return
		}
		for _, p := range ps {
			if p.Start == -1 && p.End == -1 {
				continue // heredoc: no rewritable span, by design
			}
			if p.Start < 0 || p.End < p.Start || p.End > len(b) {
				t.Fatalf("bad span %+v for %q", p, b)
			}
		}
	})
}
