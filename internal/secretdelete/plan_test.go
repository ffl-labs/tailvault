// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package secretdelete_test

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretdelete"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

func metas(paths ...string) []secretwrite.SecretMeta {
	out := make([]secretwrite.SecretMeta, len(paths))
	for i, p := range paths {
		out[i] = secretwrite.SecretMeta{Path: p, Origin: contract.OriginOperator, Kind: contract.SecretAPIKey, Usable: true}
	}
	return out
}

func pol(t *testing.T, doc string) contract.Policy {
	t.Helper()
	c, errs := policy.CompileDoc([]byte(doc))
	if len(errs) > 0 {
		t.Fatalf("fixture policy: %v", errs)
	}
	return c.Source()
}

const base = `version: 1
secret_sets:
  shared:
    operator_paths: [team/app/one, team/app/*]
    approve_operator_paths: [team/app/one]
profiles:
  alpha:
    tailnet: {tags: [tag:a]}
    secrets:
      create: {paths: [team/app/one], activate: auto}
      rotate: {paths: [team/app/one], activate: auto}
      use:
        paths: [team/app/one, team/other/*]
        operator_paths: [team/app/one, team/app/two]
        approve_operator_paths: [team/app/one]
        sets: [shared]
  beta:
    tailnet: {tags: [tag:b]}
    secrets:
      use:
        sets: [shared]
`

func TestLiteralEntriesRemovedEverywhere(t *testing.T) {
	in := secretdelete.Input{Policy: pol(t, base), Secrets: metas("team/app/one", "team/app/two"), Deleted: []string{"team/app/one"}}
	pl := secretdelete.Build(in)
	if !pl.OK() || !pl.Changed {
		t.Fatalf("plan: %+v", pl)
	}
	var got []string
	for _, e := range pl.Removed {
		who := e.Profile
		if e.Set != "" {
			who = "set " + e.Set
		}
		got = append(got, fmt.Sprintf("%s %s %s %s", who, e.List, e.Entry, e.Tier))
	}
	want := []string{
		"set shared operator_paths team/app/one immediate",
		"alpha create.paths team/app/one auto",
		"alpha rotate.paths team/app/one auto",
		"alpha use.operator_paths team/app/one immediate",
		"alpha use.paths team/app/one immediate",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("removed:\n%q\nwant\n%q", got, want)
	}
	// The approval entries still hold back the set's wildcard grant: kept, and said so.
	if len(pl.Kept) != 2 || pl.Kept[0].Set != "shared" || pl.Kept[1].List != "use.approve_operator_paths" {
		t.Fatalf("kept: %+v", pl.Kept)
	}
	for _, e := range pl.Removed {
		if e.Set != "" && !slices.Equal(e.Profiles, []string{"alpha", "beta"}) {
			t.Errorf("set entry must name every profile that uses the set: %+v", e)
		}
	}
	// The wildcard of the set still covers team/app/two, so it is neither removed nor offered.
	if len(pl.Empty) != 0 || !slices.Contains(pl.Policy.SecretSets["shared"].OperatorPaths, "team/app/*") {
		t.Fatalf("wildcard touched: %+v %+v", pl.Empty, pl.Policy.SecretSets)
	}
	a := pl.Policy.Profiles["alpha"].Secrets
	if !slices.Equal(a.Use.OperatorPaths, []string{"team/app/two"}) || !slices.Equal(a.Use.Paths, []string{"team/other/*"}) {
		t.Fatalf("alpha lists: %+v", a.Use)
	}
	// The input is not modified.
	if len(in.Policy.Profiles["alpha"].Secrets.Use.OperatorPaths) != 2 {
		t.Fatal("input policy modified")
	}
}

func TestLastCreateAndRotatePathClearActivate(t *testing.T) {
	pl := secretdelete.Build(secretdelete.Input{Policy: pol(t, base), Secrets: metas("team/app/one"), Deleted: []string{"team/app/one"}})
	if !pl.OK() {
		t.Fatalf("plan refused: %+v", pl.Problems)
	}
	a := pl.Policy.Profiles["alpha"].Secrets
	if len(a.Create.Paths) != 0 || a.Create.Activate != "" || len(a.Rotate.Paths) != 0 || a.Rotate.Activate != "" {
		t.Fatalf("activate must go with the last path: %+v %+v", a.Create, a.Rotate)
	}
	if !slices.Equal(pl.Cleared, []string{"profile alpha create", "profile alpha rotate"}) {
		t.Fatalf("cleared: %v", pl.Cleared)
	}
	// The edited document compiles and survives a structured write.
	if _, errs := policy.Compile(pl.Policy); len(errs) > 0 {
		t.Fatalf("edited policy: %v", errs)
	}
}

func TestKeepCreateLeavesCreateEntries(t *testing.T) {
	pl := secretdelete.Build(secretdelete.Input{Policy: pol(t, base), Secrets: metas("team/app/one"), Deleted: []string{"team/app/one"}, Options: secretdelete.Options{KeepCreate: true}})
	if !pl.OK() {
		t.Fatalf("%+v", pl.Problems)
	}
	a := pl.Policy.Profiles["alpha"].Secrets
	if !slices.Equal(a.Create.Paths, []string{"team/app/one"}) || a.Create.Activate != "auto" {
		t.Fatalf("create changed: %+v", a.Create)
	}
	for _, e := range pl.Removed {
		if e.List == secretdelete.ListCreate {
			t.Fatalf("create entry listed: %+v", e)
		}
	}
}

func TestSetLeftEmptyStillCompiles(t *testing.T) {
	doc := `version: 1
secret_sets:
  solo:
    operator_paths: [team/app/one]
profiles:
  alpha:
    tailnet: {tags: [tag:a]}
    secrets:
      use: {sets: [solo]}
`
	pl := secretdelete.Build(secretdelete.Input{Policy: pol(t, doc), Secrets: metas("team/app/one"), Deleted: []string{"team/app/one"}})
	if !pl.OK() || len(pl.Removed) != 1 || pl.Removed[0].Set != "solo" {
		t.Fatalf("plan: %+v", pl)
	}
	if len(pl.Policy.SecretSets["solo"].OperatorPaths) != 0 {
		t.Fatalf("set not emptied: %+v", pl.Policy.SecretSets)
	}
}

func TestWildcardOfferedNeverRemovedUnlessTicked(t *testing.T) {
	doc := `version: 1
profiles:
  alpha:
    tailnet: {tags: [tag:a]}
    secrets:
      use:
        operator_paths: [team/gone/*, team/kept/*]
`
	in := secretdelete.Input{Policy: pol(t, doc), Secrets: metas("team/gone/x", "team/kept/y"), Deleted: []string{"team/gone/x"}}
	pl := secretdelete.Build(in)
	if !pl.OK() || pl.Changed || len(pl.Removed) != 0 {
		t.Fatalf("nothing literal to remove: %+v", pl)
	}
	if len(pl.Empty) != 1 || pl.Empty[0].Entry != "team/gone/*" || pl.Empty[0].Selected || !slices.Equal(pl.Empty[0].Paths, []string{"team/gone/x"}) {
		t.Fatalf("empty: %+v", pl.Empty)
	}
	if !slices.Equal(pl.Policy.Profiles["alpha"].Secrets.Use.OperatorPaths, []string{"team/gone/*", "team/kept/*"}) {
		t.Fatal("wildcard removed unasked")
	}
	in.Options.ClearEmpty = []secretdelete.Ref{pl.Empty[0].Ref()}
	pl = secretdelete.Build(in)
	if !pl.OK() || !pl.Changed || !slices.Equal(pl.Policy.Profiles["alpha"].Secrets.Use.OperatorPaths, []string{"team/kept/*"}) {
		t.Fatalf("ticked: %+v", pl)
	}
	// A tick for something the plan does not offer is refused, never applied.
	in.Options.ClearEmpty = []secretdelete.Ref{{List: secretdelete.ListUseOperator, Entry: "team/kept/*", Profile: "alpha"}}
	if pl = secretdelete.Build(in); pl.OK() || pl.Problems[0].Code != secretdelete.CodeUnknownEntry {
		t.Fatalf("unknown tick: %+v", pl)
	}
}

func TestDigestCoversWhatWillHappen(t *testing.T) {
	in := secretdelete.Input{Policy: pol(t, base), Secrets: metas("team/app/one", "team/app/two"), Deleted: []string{"team/app/one"}}
	p1 := secretdelete.Build(in)
	d1 := secretdelete.Digest([]string{"a"}, p1, "base")
	if d1 != secretdelete.Digest([]string{"a"}, secretdelete.Build(in), "base") {
		t.Fatal("digest not stable")
	}
	keep := in
	keep.Options.KeepCreate = true
	for name, d := range map[string]string{
		"ids":    secretdelete.Digest([]string{"a", "b"}, p1, "base"),
		"base":   secretdelete.Digest([]string{"a"}, p1, "other"),
		"create": secretdelete.Digest([]string{"a"}, secretdelete.Build(keep), "base"),
	} {
		if d == d1 {
			t.Errorf("digest ignores %s", name)
		}
	}
}

// Which offered wildcard entries are ticked is the operator's choice at apply
// time: it must not change the digest of the preview.
func TestDigestIgnoresTicks(t *testing.T) {
	doc := "version: 1\nprofiles:\n  alpha:\n    tailnet: {tags: [tag:a]}\n    secrets:\n      use:\n        operator_paths: [team/gone/*]\n"
	in := secretdelete.Input{Policy: pol(t, doc), Secrets: metas("team/gone/x"), Deleted: []string{"team/gone/x"}}
	p0 := secretdelete.Build(in)
	in.Options.ClearEmpty = []secretdelete.Ref{p0.Empty[0].Ref()}
	p1 := secretdelete.Build(in)
	if secretdelete.Digest(nil, p0, "b") != secretdelete.Digest(nil, p1, "b") {
		t.Fatal("ticking an offered entry changed the digest")
	}
}

// Random policies and batches: the edited policy never widens use, create or
// rotate for any profile, and never removes a wildcard unasked.
func TestRandomBatchesNeverWiden(t *testing.T) {
	rng := rand.New(rand.NewSource(9))
	paths := []string{"p/a/x", "p/a/y", "p/b/x", "p/b/y", "p/c/z"}
	pick := func() []string {
		var out []string
		for _, p := range paths {
			if rng.Intn(3) == 0 {
				out = append(out, p)
			}
		}
		if rng.Intn(2) == 0 {
			out = append(out, []string{"p/a/*", "p/b/*", "p/c/*"}[rng.Intn(3)])
		}
		return out
	}
	probe := append(slices.Clone(paths), "p/a/new")
	yamlList := func(l []string) string { return "[" + strings.Join(l, ", ") + "]" }
	var checked, ticked, refused int
	for i := 0; i < 400; i++ {
		c, r, op, ap := pick(), pick(), pick(), pick()
		sop, sap := pick(), pick()
		sec := "      use:\n        operator_paths: " + yamlList(op) + "\n        approve_operator_paths: " + yamlList(ap) + "\n"
		doc := "version: 1\n"
		useSet := rng.Intn(2) == 0
		if useSet {
			doc += "secret_sets:\n  shared:\n    operator_paths: " + yamlList(sop) + "\n    approve_operator_paths: " + yamlList(sap) + "\n"
			sec += "        sets: [shared]\n"
		}
		if len(c) > 0 {
			sec = "      create: {paths: " + yamlList(c) + ", activate: " + []string{"auto", "approve"}[rng.Intn(2)] + "}\n" + sec
		}
		if len(r) > 0 {
			sec = "      rotate: {paths: " + yamlList(r) + ", activate: " + []string{"auto", "approve"}[rng.Intn(2)] + "}\n" + sec
		}
		doc += "profiles:\n  alpha:\n    tailnet: {tags: [tag:a]}\n    secrets:\n" + sec
		if useSet {
			doc += "  beta:\n    tailnet: {tags: [tag:b]}\n    secrets:\n      use:\n        sets: [shared]\n"
		}
		cp, errs := policy.CompileDoc([]byte(doc))
		if len(errs) > 0 {
			continue // an invalid random overlap; not what this test is about
		}
		var del []string
		for _, p := range paths {
			if rng.Intn(2) == 0 {
				del = append(del, p)
			}
		}
		in := secretdelete.Input{Policy: cp.Source(), Secrets: metas(paths...), Deleted: del, Options: secretdelete.Options{KeepCreate: rng.Intn(2) == 0}}
		// Tick a random subset of what the plain plan offers.
		for _, e := range secretdelete.Build(in).Empty {
			if rng.Intn(2) == 0 {
				in.Options.ClearEmpty = append(in.Options.ClearEmpty, e.Ref())
			}
		}
		ticked += len(in.Options.ClearEmpty)
		pl := secretdelete.Build(in)
		if !pl.OK() {
			// Ticking a wildcard can widen (for example the approve wildcard that
			// held back an immediate one). Build must then refuse, never apply.
			if len(in.Options.ClearEmpty) == 0 {
				t.Fatalf("iteration %d refused a plain narrowing: %+v\n%s", i, pl.Problems, doc)
			}
			for _, p := range pl.Problems {
				if p.Code != secretdelete.CodeAccessChange {
					t.Fatalf("iteration %d: unexpected refusal %+v\n%s", i, p, doc)
				}
			}
			refused++
			continue
		}
		for _, e := range pl.Removed {
			if strings.Contains(e.Entry, "*") {
				t.Fatalf("wildcard removed: %+v", e)
			}
		}
		if !pl.Changed {
			continue
		}
		checked++
		oldC, errs := policy.Compile(in.Policy)
		if len(errs) > 0 {
			t.Fatalf("old policy: %v", errs)
		}
		newC, errs := policy.Compile(pl.Policy)
		if len(errs) > 0 {
			t.Fatalf("iteration %d: edited policy invalid: %v\n%s", i, errs, doc)
		}
		all := metas(paths...)
		for _, name := range []string{"alpha", "beta"} {
			caller := contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_x", Profile: name, EnrollmentOrigin: true}
			d := policy.ReachDiff(oldC, newC, caller, all)
			if len(d.NewlyUsable) > 0 {
				t.Fatalf("iteration %d: %s gained use: %+v\n%s", i, name, d.NewlyUsable, doc)
			}
			for _, tc := range d.TierChanged {
				if tc.Widened() {
					t.Fatalf("iteration %d: %s tier widened: %+v\n%s", i, name, tc, doc)
				}
			}
			for _, p := range probe {
				for _, op := range []contract.SecretOp{contract.SecretOpCreate, contract.SecretOpRotate} {
					for _, k := range []contract.SecretKind{"", contract.SecretAPIKey} {
						a := contract.SecretAction{Op: op, Path: p, Kind: k}
						od, nd := oldC.DecideSecret(caller, a), newC.DecideSecret(caller, a)
						deniedToAllowed := od.Effect != contract.EffectAllow && nd.Effect == contract.EffectAllow
						approveToAuto := od.Effect == contract.EffectAllow && od.Activate != contract.ActivateAuto && nd.Effect == contract.EffectAllow && nd.Activate == contract.ActivateAuto
						if deniedToAllowed || approveToAuto {
							t.Fatalf("iteration %d: %s %s %s widened %+v -> %+v\n%s", i, name, op, p, od, nd, doc)
						}
					}
				}
			}
		}
	}
	if checked < 50 || ticked == 0 {
		t.Fatalf("property test too weak: %d changed plans checked, %d ticks, %d refused", checked, ticked, refused)
	}
}
