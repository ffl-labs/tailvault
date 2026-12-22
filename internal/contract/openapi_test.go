// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract_test

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// The OpenAPI ErrorCode enum must list exactly contract.ErrorCodes().
func TestOpenAPIErrorCodeEnumMatchesContract(t *testing.T) {
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	spec := string(raw)
	_, after, ok := strings.Cut(spec, "    ErrorCode:\n")
	if !ok {
		t.Fatal("ErrorCode schema not found")
	}
	_, enum, ok := strings.Cut(after, "      enum:\n")
	if !ok {
		t.Fatal("ErrorCode enum not found")
	}
	got := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^        - (\w+)$`).FindAllStringSubmatch(strings.SplitN(enum, "\n    NextAction:", 2)[0], -1) {
		got[m[1]] = true
	}
	for _, c := range contract.ErrorCodes() {
		if !got[string(c)] {
			t.Errorf("openapi missing code %s", c)
		}
		delete(got, string(c))
	}
	for extra := range got {
		t.Errorf("openapi has code %s not in contract", extra)
	}
	if strings.Contains(strings.ToLower(spec), "latch") {
		t.Error("openapi still mentions Latch")
	}
	for _, p := range []string{"/v1/whoami", "/b/{service}/{path}", "/mcp", "/llms.txt", "/openapi.json", "/v1/wrap", "/v1/unwrap", "/v1/checkpoint", "/v1/health"} {
		if !strings.Contains(spec, "\n  "+p+":\n") {
			t.Errorf("openapi missing path %s", p)
		}
	}
}
