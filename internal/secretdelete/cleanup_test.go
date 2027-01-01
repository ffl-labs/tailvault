// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package secretdelete_test

import (
	"testing"

	"github.com/ffl-labs/tailvault/internal/secretdelete"
)

const cleanupGuardProfile = `version: 1
profiles:
  alpha:
    tailnet: {tags: [tag:a]}
    secrets:
      use:
        operator_paths: [p/f/*]
        approve_operator_paths: [p/f/one]
`

const cleanupGuardSet = `version: 1
secret_sets:
  shared:
    approve_operator_paths: [p/f/one]
profiles:
  alpha:
    tailnet: {tags: [tag:a]}
    secrets:
      use:
        operator_paths: [p/f/*]
        sets: [shared]
`

// An approval entry that holds back a wildcard grant is kept by a clean-up,
// even when its path was seen, and cannot be named for removal.
func TestCleanupKeepsGuardingApprovalEntry(t *testing.T) {
	for name, tc := range map[string]struct {
		doc string
		ref secretdelete.Ref
	}{
		"profile": {cleanupGuardProfile, secretdelete.Ref{List: secretdelete.ListUseApproveOperator, Entry: "p/f/one", Profile: "alpha"}},
		"set":     {cleanupGuardSet, secretdelete.Ref{List: secretdelete.SetApproveOperator, Entry: "p/f/one", Set: "shared"}},
	} {
		t.Run(name, func(t *testing.T) {
			in := secretdelete.CleanupInput{
				Policy:      pol(t, tc.doc),
				Secrets:     metas("p/f/two"),
				Seen:        map[string]bool{"p/f/one": true},
				UseDefaults: true,
			}
			pl := secretdelete.BuildCleanup(in)
			if !pl.OK() || pl.Changed || len(pl.Entries) != 0 {
				t.Fatalf("guarded entry offered: %+v", pl)
			}
			if len(pl.Kept) != 1 || pl.Kept[0].Ref() != tc.ref {
				t.Fatalf("kept: %+v", pl.Kept)
			}
			in.UseDefaults = false
			in.Remove = []secretdelete.Ref{tc.ref}
			pl = secretdelete.BuildCleanup(in)
			if pl.OK() || len(pl.Problems) != 1 || pl.Problems[0].Code != secretdelete.CodeUnknownEntry || pl.Changed {
				t.Fatalf("naming a guarded entry must be refused: %+v", pl)
			}
		})
	}
}

// Create entries are never ticked unasked; a seen use entry is.
func TestCleanupDefaultsSkipCreate(t *testing.T) {
	doc := `version: 1
profiles:
  alpha:
    tailnet: {tags: [tag:a]}
    secrets:
      create: {paths: [p/f/new], activate: approve}
      use:
        operator_paths: [p/f/gone, p/f/live]
`
	pl := secretdelete.BuildCleanup(secretdelete.CleanupInput{
		Policy:      pol(t, doc),
		Secrets:     metas("p/f/live"),
		Seen:        map[string]bool{"p/f/new": true, "p/f/gone": true},
		UseDefaults: true,
	})
	if !pl.OK() || len(pl.Entries) != 2 {
		t.Fatalf("plan: %+v", pl)
	}
	for _, e := range pl.Entries {
		want := e.List != secretdelete.ListCreate
		if !e.Seen || e.Selected != want {
			t.Errorf("%s %s: seen=%v selected=%v, want selected=%v", e.List, e.Entry, e.Seen, e.Selected, want)
		}
	}
	if !pl.Changed {
		t.Fatal("seen use leftover not selected")
	}
	if got := pl.Policy.Profiles["alpha"].Secrets.Create.Paths; len(got) != 1 || got[0] != "p/f/new" {
		t.Fatalf("create path removed: %v", got)
	}
}
