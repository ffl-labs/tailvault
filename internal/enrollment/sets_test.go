// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package enrollment_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/enrollment"
	"github.com/ffl-labs/tailvault/internal/policy"
)

// setsSeed is seedPolicy plus a set and two profiles whose operator secrets come
// ONLY from it (ops-sets) or from the same entries written inline (ops-inline).
const setsSeed = seedPolicy + `
secret_sets:
  dns-ops:
    operator_paths: ["shared/prod/example-dns/*"]
    approve_operator_paths: ["shared/prod/example-app/EXAMPLE_API_TOKEN"]
`

// applyWithSets adds the two profiles to the seed (profiles precede services in
// the seed, so the document is rebuilt around them).
func applyWithSets(f *fixture) {
	f.t.Helper()
	doc := strings.Replace(setsSeed, "  quiet:\n", `  ops-sets:
    tailnet: { tags: [tag:ops-sets] }
    secrets: { use: { sets: [dns-ops] } }
  ops-inline:
    tailnet: { tags: [tag:ops-inline] }
    secrets:
      use:
        operator_paths: ["shared/prod/example-dns/*"]
        approve_operator_paths: ["shared/prod/example-app/EXAMPLE_API_TOKEN"]
  quiet:
`, 1)
	f.host.apply(f.t, doc)
}

// An attach onto a profile whose secrets come only from a set must show them
// and flag them exactly as it would for the same entries written inline: without
// expansion the plan shows NO secret line and no widening (the ADR's T5, "grants
// more than displayed").
func TestAttachPlanShowsSetEntries(t *testing.T) {
	f := newFixture(t)
	applyWithSets(f)
	_, e1 := f.file("nA", "via-set", profileAcc("ops-sets"))
	_, e2 := f.file("nB", "inline", profileAcc("ops-inline"))
	ps, pi := f.plan(e1.ID), f.plan(e2.ID)

	text := strings.Join(ps.Summary, "\n")
	for _, want := range []string{"shared/prod/example-dns/*", "shared/prod/example-app/EXAMPLE_API_TOKEN", "after approval each time"} {
		if !strings.Contains(text, want) {
			t.Errorf("summary hides %q: %v", want, ps.Summary)
		}
	}
	if !contains(ps.Widens, enrollment.FlagSecretWrite) {
		t.Errorf("an attach onto a sets-only profile raises no secret_write flag: %v", ps.Widens)
	}
	// Same lines and flags as inline, apart from the lines naming each profile's own tag.
	if !slices.Equal(ps.Widens, pi.Widens) {
		t.Errorf("widens differ: sets %v, inline %v", ps.Widens, pi.Widens)
	}
	strip := func(in []string) []string {
		var out []string
		for _, l := range in {
			if !strings.HasPrefix(l, "Profile is pinned") && !strings.HasPrefix(l, "Nodes tagged") {
				out = append(out, l)
			}
		}
		return out
	}
	if !slices.Equal(strip(ps.Summary), strip(pi.Summary)) {
		t.Errorf("summaries differ:\n sets   %v\n inline %v", ps.Summary, pi.Summary)
	}
	if strings.Contains(text, "named sets") {
		t.Errorf("the plan summarised an unexpanded spec: %v", ps.Summary)
	}
}

// Summarize and Widens are public and take a bare spec: handed one that still
// names sets, they must never show LESS than a spec with the same entries.
func TestSummarizeNeverHidesUnexpandedSets(t *testing.T) {
	spec := contract.ProfileSpec{Tailnet: contract.TailnetMatch{Tags: []string{"tag:x"}},
		Secrets: contract.SecretRules{Use: contract.SecretUse{Sets: []string{"dns-ops"}}}}
	if got := strings.Join(enrollment.Summarize(spec), "\n"); !strings.Contains(got, "dns-ops") {
		t.Errorf("an unexpanded spec summarises as nothing: %q", got)
	}
	if !contains(enrollment.Widens(spec), enrollment.FlagSecretWrite) {
		t.Error("an unexpanded spec raises no secret_write flag")
	}
	exp := policy.ExpandSpec(map[string]contract.SecretSet{"dns-ops": {OperatorPaths: []string{"shared/prod/x/*"}}}, spec)
	if got := strings.Join(enrollment.Summarize(exp), "\n"); !strings.Contains(got, "shared/prod/x/*") || strings.Contains(got, "named sets") {
		t.Errorf("expanded spec: %q", got)
	}
}

// copy must INLINE the expanded entries and drop the reference: copying a
// profile with `sets:` would otherwise quietly turn a copy into a share.
func TestCopyInlinesSetsAndDropsTheReference(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	applyWithSets(f)
	_, e := f.file("nA", "copycat", sameAs("ops-sets"))
	p, err := f.svc.Preview(ctx, f.op(), e.ID, contract.EnrollmentPreviewOptions{Mode: contract.ModeCopy})
	if err != nil {
		t.Fatal(err)
	}
	if p.Action != contract.ActionCreateProfile {
		t.Fatalf("plan: %+v", p)
	}
	if strings.Contains(p.ProfileYAML, "sets:") {
		t.Errorf("the profile YAML the operator approves still references a set:\n%s", p.ProfileYAML)
	}
	for _, want := range []string{"shared/prod/example-dns/*", "shared/prod/example-app/EXAMPLE_API_TOKEN"} {
		if !strings.Contains(p.ProfileYAML, want) || !strings.Contains(strings.Join(p.Summary, "\n"), want) {
			t.Errorf("copy plan does not show %q:\nyaml:\n%s\nsummary: %v", want, p.ProfileYAML, p.Summary)
		}
	}
	var viaSet bool
	for _, r := range p.Diff {
		viaSet = viaSet || r.Via != ""
	}
	if viaSet {
		t.Errorf("a copy is not a share, but the plan diff names a set: %+v", p.Diff)
	}
	if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p)); err != nil {
		t.Fatal(err)
	}
	cp, ok := f.storedProfile("ops-sets--copycat")
	if !ok {
		t.Fatal("copy not stored")
	}
	if len(cp.Secrets.Use.Sets) != 0 {
		t.Fatalf("the copy still references sets: %+v", cp.Secrets.Use)
	}
	if !slices.Equal(cp.Secrets.Use.OperatorPaths, []string{"shared/prod/example-dns/*"}) || !slices.Equal(cp.Secrets.Use.ApproveOperatorPaths, []string{"shared/prod/example-app/EXAMPLE_API_TOKEN"}) {
		t.Fatalf("the copy lost the set entries: %+v", cp.Secrets.Use)
	}
	// The source still shares, the document still has the set, and the copy no longer follows it.
	src, _ := f.storedProfile("ops-sets")
	if !slices.Equal(src.Secrets.Use.Sets, []string{"dns-ops"}) {
		t.Errorf("source profile changed: %+v", src.Secrets.Use)
	}
	st, _ := f.host.State(ctx)
	if len(st.Policy.SecretSets) != 1 {
		t.Errorf("secret_sets lost from the stored document: %+v", st.Policy.SecretSets)
	}
}

// A copy of a profile that mixes own entries and set entries keeps all of them.
func TestCopyKeepsOwnAndSetEntries(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	doc := strings.Replace(setsSeed, "  quiet:\n", `  mixed:
    tailnet: { tags: [tag:mixed] }
    secrets:
      use:
        sets: [dns-ops]
        operator_paths: ["agents/prod/own/*"]
  quiet:
`, 1)
	f.host.apply(t, doc)
	_, e := f.file("nA", "mixcopy", sameAs("mixed"))
	p, err := f.svc.Preview(ctx, f.op(), e.ID, contract.EnrollmentPreviewOptions{Mode: contract.ModeCopy})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p)); err != nil {
		t.Fatal(err)
	}
	cp, _ := f.storedProfile("mixed--mixcopy")
	if want := []string{"agents/prod/own/*", "shared/prod/example-dns/*"}; !slices.Equal(cp.Secrets.Use.OperatorPaths, want) || len(cp.Secrets.Use.Sets) != 0 {
		t.Errorf("copy = %+v, want operator_paths %v and no sets", cp.Secrets.Use, want)
	}
}
