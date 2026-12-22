// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy_test

import (
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

const schemaPath = "../../api/policy.schema.json"

func compileSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	raw, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("schema is not valid JSON: %v", err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("policy.schema.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("policy.schema.json")
	if err != nil {
		t.Fatalf("schema does not compile: %v", err)
	}
	return s
}

func yamlToJSONValue(t *testing.T, doc string) any {
	t.Helper()
	var v any
	if err := yaml.Unmarshal([]byte(doc), &v); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSchemaAcceptsValidDocuments(t *testing.T) {
	s := compileSchema(t)
	for name, doc := range map[string]string{"testdata": baseDoc(t), "spec example": specExample} {
		if err := s.Validate(yamlToJSONValue(t, doc)); err != nil {
			t.Errorf("%s rejected by schema: %v", name, err)
		}
	}
}

// For structural mistakes the schema and the Go validator must agree, so the
// editor-side schema never promises something Load will refuse (or vice versa).
func TestSchemaAndValidatorAgree(t *testing.T) {
	s := compileSchema(t)
	base := baseDoc(t)
	cases := []struct{ name, old, new string }{
		{"unknown top-level", "version: 1", "version: 1\nextra: 1"},
		{"unknown profile field", "    enrollment: approve\n", "    enrollment: approve\n    bogus: true\n"},
		{"unknown rule field", `{ methods: [GET], paths: ["/pages/*", "/search"] }`, `{ method: [GET], paths: ["/pages/*"] }`},
		{"unknown lease field", `legacy-smtp: { mode: static, ttl: 5m, approve: true }`, `legacy-smtp: { mode: static, ttl: 5m, approve: true, reason: x }`},
		{"unknown service field", "    secret: llm/anthropic\n", "    secret: llm/anthropic\n    timeout: 5s\n"},
		{"unknown inject field", `inject: { query: token, format: "{{secret}}" }`, `inject: { query: token, format: "{{secret}}", extra: 1 }`},
		{"bad rate", "rate: 600/h", "rate: 600/w"},
		{"zero rate", "rate: 2/s", "rate: 0/s"},
		{"bad duration", "ttl: 30m, max_ttl: 4h", "ttl: 30mm, max_ttl: 4h"},
		{"lowercase method", "methods: [DELETE]", "methods: [delete]"},
		{"empty methods", "methods: [DELETE]", "methods: []"},
		{"path without slash", `"/repos/acme/**", "/user"`, `"/repos/acme/**", "user"`},
		{"regex glob", `"/repos/acme/**", "/user"`, `"/repos/acme/[a-z]", "/user"`},
		{"bad enrollment", "enrollment: auto", "enrollment: yolo"},
		{"auto without key_ttl", "    key_ttl: 24h\n", ""},
		{"bad tag", `["tag:ci"]`, `["ci"]`},
		{"static without approve", "legacy-smtp: { mode: static, ttl: 15m, approve: true }", "legacy-smtp: { mode: static, ttl: 15m }"},
		{"ssh without principals", "principals: [deploy], ", ""},
		{"dynamic without role", "role: readonly, ", ""},
		{"role injection", "role: readonly", `role: "readonly; DROP ROLE x"`},
		{"bad lease mode", "mode: dynamic, role: readonly", "mode: teleport, role: readonly"},
		{"no inject target", `inject: { header: x-api-key, format: "{{secret}}" }`, `inject: { format: "{{secret}}" }`},
		{"two inject targets", `inject: { header: x-api-key, format: "{{secret}}" }`, `inject: { header: x-api-key, query: k, format: "{{secret}}" }`},
		{"missing placeholder", `format: "Bearer {{secret}}"`, `format: "Bearer"`},
		{"missing secret", "    secret: llm/anthropic\n", ""},
		{"version zero", "version: 1", "version: 0"},
		{"profile name", "  idle:\n", "  Idle Profile:\n"},
		{"secret traversal-ish", "secret: github/pat-acme", "secret: ../github"},
		{"missing tailnet", "    tailnet: { tags: [\"tag:idle\"] }\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := edit(t, base, tc.old, tc.new)
			schemaErr := s.Validate(yamlToJSONValue(t, doc))
			goErrs := policy.NewEngine().Validate([]byte(doc))
			if schemaErr == nil {
				t.Errorf("schema accepted an invalid document")
			}
			if len(goErrs) == 0 {
				t.Errorf("validator accepted an invalid document")
			}
		})
	}
}

// Every field of the Go policy types must be in the schema (and vice versa),
// at the right depth, so the two cannot silently drift apart.
func TestSchemaFieldsMatchGoTypes(t *testing.T) {
	raw, _ := os.ReadFile(schemaPath)
	var sch map[string]any
	if err := json.Unmarshal(raw, &sch); err != nil {
		t.Fatal(err)
	}
	defs := sch["$defs"].(map[string]any)
	props := func(m map[string]any) []string {
		var out []string
		for k := range m["properties"].(map[string]any) {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	yamlFields := func(v any) []string {
		rt := reflect.TypeOf(v)
		var out []string
		for i := range rt.NumField() {
			tag, _, _ := strings.Cut(rt.Field(i).Tag.Get("yaml"), ",")
			if tag != "-" && tag != "" {
				out = append(out, tag)
			}
		}
		sort.Strings(out)
		return out
	}
	check := func(name string, got []string, goType any) {
		if want := yamlFields(goType); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: schema properties %v != Go yaml fields %v", name, got, want)
		}
	}
	check("root", props(sch), contract.Policy{})
	check("profile", props(defs["profile"].(map[string]any)), contract.ProfileSpec{})
	check("tailnet", props(defs["profile"].(map[string]any)["properties"].(map[string]any)["tailnet"].(map[string]any)), contract.TailnetMatch{})
	check("rule", props(defs["rule"].(map[string]any)), contract.Rule{})
	check("secretSet", props(defs["secretSet"].(map[string]any)), contract.SecretSet{})
	check("secretRules", props(defs["secretRules"].(map[string]any)), contract.SecretRules{})
	check("secretRules.use", props(defs["secretRules"].(map[string]any)["properties"].(map[string]any)["use"].(map[string]any)), contract.SecretUse{})
	check("serviceRules", props(defs["serviceRules"].(map[string]any)), contract.ServiceRules{})
	check("lease", props(defs["lease"].(map[string]any)), contract.LeaseSpec{})
	check("service", props(defs["service"].(map[string]any)), contract.ServiceSpec{})
	check("inject", props(defs["service"].(map[string]any)["properties"].(map[string]any)["inject"].(map[string]any)), contract.InjectSpec{})
	// additionalProperties:false everywhere a Go struct stands.
	for _, name := range []string{"rule", "serviceRules", "lease", "profile", "service", "secretSet", "secretRules"} {
		if defs[name].(map[string]any)["additionalProperties"] != false {
			t.Errorf("%s must set additionalProperties:false", name)
		}
	}
	if sch["additionalProperties"] != false {
		t.Error("root must set additionalProperties:false")
	}
}

// The schema and the Go validator both refuse restricted/ in operator_paths
// and approve_operator_paths, and both accept an ordinary path.
func TestSchemaAndValidatorAgreeOnRestrictedOperatorPaths(t *testing.T) {
	s := compileSchema(t)
	base := baseDoc(t)
	for _, key := range []string{"operator_paths", "approve_operator_paths"} {
		for _, entry := range []string{"restricted/prod/*", "restricted/x"} {
			doc := edit(t, base, "    enrollment: approve\n", "    enrollment: approve\n    secrets: { use: { "+key+": [\""+entry+"\"] } }\n")
			if s.Validate(yamlToJSONValue(t, doc)) == nil {
				t.Errorf("schema accepted %s: %s", key, entry)
			}
			if len(policy.NewEngine().Validate([]byte(doc))) == 0 {
				t.Errorf("validator accepted %s: %s", key, entry)
			}
		}
		doc := edit(t, base, "    enrollment: approve\n", "    enrollment: approve\n    secrets: { use: { "+key+": [\"shared/prod/x\"] } }\n")
		if err := s.Validate(yamlToJSONValue(t, doc)); err != nil {
			t.Errorf("schema rejected ordinary %s entry: %v", key, err)
		}
		if errs := policy.NewEngine().Validate([]byte(doc)); len(errs) != 0 {
			t.Errorf("validator rejected ordinary %s entry: %v", key, errs)
		}
	}
}
