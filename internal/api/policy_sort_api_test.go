// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

const unsortedPathsPolicy = `# hand-written comment
version: 1
profiles:
  hermes:
    tailnet: { tags: [tag:hermes] }
    enrollment: approve
    services: {}
    secrets:
      create: { paths: ["agents/hermes/z/**", "agents/hermes/a/**"], activate: auto }
      use:
        paths: ["agents/hermes/z/**", "agents/hermes/a/**"]
        operator_paths: ["shared/prod/mail/SMTP", "shared/prod/dns/TOKEN", "shared/prod/mail/SMTP"]
`

func TestAdvancedApplyKeepsTextAsTypedStructuredWriteSorts(t *testing.T) {
	e := newEnv(t)
	if rec := e.putPolicy(strings.NewReader(unsortedPathsPolicy)); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	stored := e.do("GET", "/v1/policy", nil, asOp("op-fresh")).Body.String()
	if stored != unsortedPathsPolicy {
		t.Fatalf("an Advanced apply must store the text as typed:\n%s", stored)
	}

	// Any structured write re-serialises the document with the lists sorted.
	prof := decode[api.ProfileList](t, e.do("GET", "/v1/policy/profiles", nil, asOp("op-fresh"))).Profiles[0]
	if rec := e.do("PUT", "/v1/policy/profiles/"+prof.Name, strings.NewReader(encode(prof)), asOp("op-fresh"), e.cond()); rec.Code != 200 {
		t.Fatalf("structured write: %d %s", rec.Code, rec.Body)
	}
	after := e.do("GET", "/v1/policy", nil, asOp("op-fresh")).Body.String()
	for _, pair := range [][2]string{
		{"agents/hermes/a/**", "agents/hermes/z/**"},
		{"shared/prod/dns/TOKEN", "shared/prod/mail/SMTP"},
	} {
		first, second := strings.Index(after, pair[0]), strings.Index(after, pair[1])
		if first < 0 || second < 0 || first > second {
			t.Fatalf("%s should come before %s:\n%s", pair[0], pair[1], after)
		}
	}
	if strings.Count(after, "shared/prod/mail/SMTP") != 1 {
		t.Fatalf("an exact repeat was kept:\n%s", after)
	}
}

// Validation errors are reported against the lists as the client sent them,
// not the sorted, de-duplicated form that would be stored.
func TestStructuredWriteErrorsIndexTheSentLists(t *testing.T) {
	e := newEnv(t)
	e.seed()
	for _, c := range []struct {
		name  string
		field string
		set   func(b map[string]any, paths []string)
		paths []string
		want  string
	}{
		{"bad entry after one that sorts later", "use.paths", nil, []string{"agents/ci/z/**", "agents/ci/a**"}, "secrets.use.paths[1]"},
		{"repeat before the bad entry", "use.paths", nil, []string{"agents/ci/z/**", "agents/ci/z/**", "agents/ci/a**"}, "secrets.use.paths[2]"},
		{"operator paths", "use.operator_paths", nil, []string{"zz/team/KEY", "zz/team/OTHER", "restricted/a/b"}, "secrets.use.operator_paths[2]"},
	} {
		b := ciProfile()
		sec := map[string]any{}
		if s, ok := b["secrets"].(map[string]any); ok {
			sec = s
		}
		use := map[string]any{}
		if u, ok := sec["use"].(map[string]any); ok {
			use = u
		}
		key := strings.TrimPrefix(c.field, "use.")
		use[key] = c.paths
		sec["use"] = use
		b["secrets"] = sec
		p := wantCode(t, e.do("POST", "/v1/policy/profiles", pbody(b), asOp("op-fresh"), e.cond()), contract.CodeInvalidRequest)
		if p.Fields[c.want] == "" || len(p.Fields) != 1 {
			t.Errorf("%s: want only %s, got %v", c.name, c.want, p.Fields)
		}
	}
}
