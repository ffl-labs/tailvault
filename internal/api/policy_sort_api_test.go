// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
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
