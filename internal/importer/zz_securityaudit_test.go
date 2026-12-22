// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Security-audit regression tests (docs/security/findings-crypto-storage.md,
// STORE-2): they now guard the fix, run by default.
package importer

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// auditSink is an empty vault: every item plans as "create".
type auditSink struct{}

func (auditSink) List(context.Context, string) ([]contract.Secret, error) { return nil, nil }
func (auditSink) Create(context.Context, CreateRequest) error             { return nil }
func (auditSink) Rotate(context.Context, string, string) error            { return nil }
func (auditSink) Check(context.Context, []CheckItem) (map[string]string, error) {
	return map[string]string{}, nil
}
func (auditSink) Events(context.Context, EventBatch) error { return nil }

// STORE-2: every import report (text "sha256:<fp>" and --json "fingerprint")
// carries SHA-256(target NUL value)[:12]: unkeyed, unsalted beyond the
// (public) path. Pasted into a CI log or ticket it is an offline guessing
// oracle for low-entropy values. The server refuses to persist this exact
// value for that reason (api/imports.go:225); the CLI prints it anyway.
func TestSecurityAudit_STORE2_ImportReportPrintsUnkeyedValueHash(t *testing.T) {
	items := []Item{{Name: "DB_PASSWORD", Value: "hunter2", Origin: "import:dotenv:.env", Line: 1}}
	rep, err := Plan(context.Background(), items, auditSink{}, Options{Prefix: "app", DryRun: true, Format: "dotenv"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(rep)
	var out struct {
		Items []struct {
			Target      string `json:"target"`
			Fingerprint string `json:"fingerprint"`
		} `json:"items"`
	}
	_ = json.Unmarshal(b, &out)
	if len(out.Items) != 1 || out.Items[0].Fingerprint == "" {
		return // fixed: no value-derived hash in the report
	}
	leak := out.Items[0]
	for _, guess := range strings.Fields("123456 password letmein hunter2 qwerty") {
		if Fingerprint(leak.Target, guess) == leak.Fingerprint {
			t.Fatalf("STORE-2: import report fingerprint %s for %s recovered offline from a 5-word dictionary: %q",
				leak.Fingerprint, leak.Target, guess)
		}
	}
}
