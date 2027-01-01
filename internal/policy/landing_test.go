// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

func TestRotatableByAndOperatorLanding(t *testing.T) {
	pol := contract.Policy{Profiles: map[string]contract.ProfileSpec{
		"builder": {Secrets: contract.SecretRules{Rotate: contract.SecretWrite{Paths: []string{"team/builds/**", "agents/*/notes"}}}},
		"ops":     {Secrets: contract.SecretRules{Rotate: contract.SecretWrite{Paths: []string{"team/**"}}}},
		"reader":  {Secrets: contract.SecretRules{Use: contract.SecretUse{Paths: []string{"team/builds/**"}}}},
		// a create rule alone cannot replace an existing secret
		"maker": {Secrets: contract.SecretRules{Create: contract.SecretWrite{Paths: []string{"team/builds/**"}}}},
	}}
	cases := []struct {
		path string
		want []string
	}{
		{"team/builds/TOKEN", []string{"builder", "ops"}},
		{"team/builds/deep/er/TOKEN", []string{"builder", "ops"}},
		{"team/other/TOKEN", []string{"ops"}},
		{"agents/a/notes", []string{"builder"}},
		{"shared/prod/KEY", nil},
	}
	for _, tc := range cases {
		if got := RotatableBy(pol, tc.path); !slices.Equal(got, tc.want) {
			t.Errorf("RotatableBy(%s) = %v, want %v", tc.path, got, tc.want)
		}
		d := OperatorLanding(pol, tc.path)
		if (d != "") != (len(tc.want) > 0) {
			t.Errorf("OperatorLanding(%s) = %q", tc.path, d)
		}
	}
	if d := OperatorLanding(pol, "team/builds/TOKEN"); !strings.Contains(d, "builder, ops") || strings.Contains(d, "reader") {
		t.Errorf("detail %q", d)
	}
	// an unreadable pattern fails closed
	bad := contract.Policy{Profiles: map[string]contract.ProfileSpec{"odd": {Secrets: contract.SecretRules{Rotate: contract.SecretWrite{Paths: []string{"a b"}}}}}}
	if got := RotatableBy(bad, "anything/at/all"); !slices.Equal(got, []string{"odd"}) {
		t.Errorf("a pattern that does not compile must count as matching: %v", got)
	}
}
