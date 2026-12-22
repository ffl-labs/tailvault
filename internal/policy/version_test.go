// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy_test

import (
	"os"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/policy"
)

const versionBody = `profiles:
  example-agent:
    tailnet: { tags: ["tag:example-agent"] }
    services:
      example-api:
        allow: [{ methods: [GET], paths: ["/v1/**"] }]
services:
  example-api:
    upstream: https://api.example.com
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: example/api-key
`

func TestPolicyVersioning(t *testing.T) {
	cases := []struct {
		name, doc, wantMsg string
		wantPath           string
	}{
		{"versioned v1 loads", "version: 1\n" + versionBody, "", ""},
		{"missing version is rejected", versionBody, "version is required", "/version"},
		{"version zero is rejected", "version: 0\n" + versionBody, "version is required", "/version"},
		{"negative version is rejected", "version: -1\n" + versionBody, "positive integer", "/version"},
		{"future version is rejected", "version: 2\n" + versionBody, "unsupported policy schema version 2", "/version"},
		{"future version with unknown keys reports the version only", "version: 2\nnew_v2_key: {}\n" + versionBody, "unsupported policy schema version 2", "/version"},
		{"unknown key is rejected (strict)", "version: 1\nbogus: 1\n" + versionBody, "", "/bogus"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errs := policy.NewEngine().Validate([]byte(tc.doc))
			if tc.wantPath == "" {
				if len(errs) != 0 {
					t.Fatalf("want valid, got %v", errs)
				}
				return
			}
			if len(errs) == 0 {
				t.Fatal("want errors, got none")
			}
			var found bool
			for _, e := range errs {
				if e.Path == tc.wantPath && strings.Contains(e.Message, tc.wantMsg) {
					found = true
				}
			}
			if !found {
				t.Fatalf("want %q at %s, got %v", tc.wantMsg, tc.wantPath, errs)
			}
			if tc.name == "future version with unknown keys reports the version only" && len(errs) != 1 {
				t.Fatalf("want exactly one error, got %v", errs)
			}
		})
	}
}

// The example in docs/policy-schema.md must keep loading.
func TestSchemaDocExampleLoads(t *testing.T) {
	raw, err := os.ReadFile("../../docs/policy-schema.md")
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(raw), "## Example")
	if !ok {
		t.Fatal("no Example section")
	}
	_, body, _ := strings.Cut(after, "```yaml\n")
	doc, _, _ := strings.Cut(body, "```")
	if errs := policy.NewEngine().Validate([]byte(doc)); len(errs) != 0 {
		t.Fatalf("doc example invalid: %v", errs)
	}
	if !strings.HasPrefix(doc, "version: 1\n") {
		t.Fatal("doc example must start with version: 1")
	}
}

func TestStoredLegacyVersion(t *testing.T) {
	legacy := "# keep me\nversion: 8 # old revision counter\n" + versionBody
	if errs := policy.NewEngine().Validate([]byte(legacy)); len(errs) == 0 || !strings.Contains(errs[0].Message, "set `version: 1`") {
		t.Fatalf("apply/validate must reject legacy value with an actionable message: %+v", errs)
	}
	p, got, errs := policy.ParseStored([]byte(legacy))
	if len(errs) > 0 || got != 8 || p.Version != 1 || p.SHA256 == "" {
		t.Fatalf("ParseStored: %+v legacy=%d errs=%+v", p, got, errs)
	}
	e := policy.NewEngine()
	if _, got, err := e.LoadStored(t.Context(), []byte(legacy)); err != nil || got != 8 {
		t.Fatalf("LoadStored: %v legacy=%d", err, got)
	}
	if _, ok := e.Current().Services["example-api"]; !ok {
		t.Fatal("legacy doc not active")
	}
	// A genuine newer-schema document (unknown key) is still refused.
	future := "version: 2\nnew_feature: true\n" + versionBody
	if _, got, errs := policy.ParseStored([]byte(future)); len(errs) == 0 || got != 0 {
		t.Fatalf("future-schema doc must stay refused: legacy=%d errs=%+v", got, errs)
	}
	if _, _, err := policy.NewEngine().LoadStored(t.Context(), []byte(future)); err == nil {
		t.Fatal("future-schema doc loaded")
	}
	// An ordinary missing-version doc stays rejected.
	if _, _, err := policy.NewEngine().LoadStored(t.Context(), []byte(versionBody)); err == nil {
		t.Fatal("missing version accepted")
	}
}
