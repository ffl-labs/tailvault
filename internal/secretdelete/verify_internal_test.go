// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package secretdelete

import (
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

func verifyPol(t *testing.T, secrets string) contract.Policy {
	t.Helper()
	doc := "version: 1\nprofiles:\n  alpha:\n    tailnet: {tags: [tag:a]}\n    secrets:\n" + secrets
	c, errs := policy.CompileDoc([]byte(doc))
	if len(errs) > 0 {
		t.Fatalf("fixture policy: %v\n%s", errs, doc)
	}
	return c.Source()
}

func verifyMetas(paths ...string) []secretwrite.SecretMeta {
	out := make([]secretwrite.SecretMeta, len(paths))
	for i, p := range paths {
		out[i] = secretwrite.SecretMeta{Path: p, Origin: contract.OriginOperator, Kind: contract.SecretAPIKey, Usable: true}
	}
	return out
}

// verify is handed a hand-made widening edit; it must answer with an access_change.
func TestVerifyRefusesWideningEdits(t *testing.T) {
	const use = "      use:\n"
	cases := []struct {
		name     string
		old, new string
		secrets  []string
		deleted  []string
		wantPath string
	}{
		{
			name:     "use gain",
			old:      use + "        operator_paths: [p/f/one]\n",
			new:      use + "        operator_paths: [p/f/one, p/f/two]\n",
			secrets:  []string{"p/f/one", "p/f/two"},
			deleted:  []string{"p/f/one"},
			wantPath: "p/f/two",
		},
		{
			name:     "ask to immediate",
			old:      use + "        operator_paths: [p/f/*]\n        approve_operator_paths: [p/f/two]\n",
			new:      use + "        operator_paths: [p/f/*]\n",
			secrets:  []string{"p/f/one", "p/f/two"},
			deleted:  []string{"p/f/one"},
			wantPath: "p/f/two",
		},
		{
			name:     "remaining secret lost",
			old:      use + "        operator_paths: [p/f/one, p/f/two]\n",
			new:      use + "        operator_paths: [p/f/one]\n",
			secrets:  []string{"p/f/one", "p/f/two"},
			deleted:  []string{"p/f/one"},
			wantPath: "p/f/two",
		},
		{
			name:     "create deny to allow",
			old:      use + "        operator_paths: [p/f/one]\n",
			new:      "      create: {paths: [p/f/one], activate: approve}\n" + use + "        operator_paths: [p/f/one]\n",
			secrets:  []string{"p/f/one"},
			deleted:  []string{"p/f/one"},
			wantPath: "p/f/one",
		},
		{
			name:     "create approve to auto",
			old:      "      create: {paths: [p/f/one], activate: approve}\n",
			new:      "      create: {paths: [p/f/one], activate: auto}\n",
			secrets:  []string{"p/f/one"},
			deleted:  []string{"p/f/one"},
			wantPath: "p/f/one",
		},
		{
			name:     "rotate deny to allow",
			old:      use + "        operator_paths: [p/f/one]\n",
			new:      "      rotate: {paths: [p/f/one], activate: approve}\n" + use + "        operator_paths: [p/f/one]\n",
			secrets:  []string{"p/f/one"},
			deleted:  []string{"p/f/one"},
			wantPath: "p/f/one",
		},
		{
			name:     "rotate approve to auto",
			old:      "      rotate: {paths: [p/f/one], activate: approve}\n",
			new:      "      rotate: {paths: [p/f/one], activate: auto}\n",
			secrets:  []string{"p/f/one"},
			deleted:  []string{"p/f/one"},
			wantPath: "p/f/one",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := Input{Policy: verifyPol(t, tc.old), Secrets: verifyMetas(tc.secrets...), Deleted: tc.deleted}
			pl := &Plan{Policy: verifyPol(t, tc.new), Problems: []Problem{}}
			verify(in, pl)
			if len(pl.Problems) == 0 {
				t.Fatal("widening edit accepted")
			}
			found := false
			for _, p := range pl.Problems {
				if p.Code != CodeAccessChange {
					t.Fatalf("unexpected problem: %+v", p)
				}
				found = found || p.Path == tc.wantPath
			}
			if !found {
				t.Fatalf("no problem for %s: %+v", tc.wantPath, pl.Problems)
			}
		})
	}
}

// An edit that only narrows passes verify: the refusals above are not a
// verify that always fails.
func TestVerifyAcceptsNarrowingEdit(t *testing.T) {
	in := Input{
		Policy:  verifyPol(t, "      use:\n        operator_paths: [p/f/one, p/f/two]\n"),
		Secrets: verifyMetas("p/f/one", "p/f/two"),
		Deleted: []string{"p/f/one"},
	}
	pl := &Plan{Policy: verifyPol(t, "      use:\n        operator_paths: [p/f/two]\n"), Problems: []Problem{}}
	verify(in, pl)
	if len(pl.Problems) != 0 {
		t.Fatalf("problems: %+v", pl.Problems)
	}
}
