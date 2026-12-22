// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package importer

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// STORE-2: neither the text report nor --json prints a value-derived hash.
func TestReportOutputHasNoValueHash(t *testing.T) {
	const value = "hunter2"
	rep, err := Plan(context.Background(), []Item{{Name: "DB_PASSWORD", Value: value, Origin: "import:dotenv:.env", Line: 1}},
		auditSink{}, Options{Prefix: "app", DryRun: true, Format: "dotenv"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Items) != 1 {
		t.Fatalf("items = %d", len(rep.Items))
	}
	fp := Fingerprint(rep.Items[0].Target, value)
	for _, js := range []bool{false, true} {
		var out bytes.Buffer
		if err := (CLI{Stdout: &out, JSON: js}).print(rep, true); err != nil {
			t.Fatal(err)
		}
		s := out.String()
		if !strings.Contains(s, rep.Items[0].Target) {
			t.Errorf("json=%v: report lost its target: %q", js, s)
		}
		if fp == "" || strings.Contains(s, fp) || strings.Contains(s, "sha256") || strings.Contains(s, value) {
			t.Errorf("json=%v: report leaks a value-derived hash or the value: %q (fp %q)", js, s, fp)
		}
	}
}
