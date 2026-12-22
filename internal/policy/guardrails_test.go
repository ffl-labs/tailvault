// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy_test

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

func compileUse(t *testing.T, use contract.SecretUse) *policy.Compiled {
	t.Helper()
	comp, errs := policy.Compile(contract.Policy{Version: 1, Profiles: map[string]contract.ProfileSpec{"hermes": {
		Name: "hermes", Tailnet: contract.TailnetMatch{Tags: []string{"tag:agent-b"}}, Secrets: contract.SecretRules{Use: use},
	}}})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	return comp
}

var hermes = contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_h", Profile: "hermes", Tags: []string{"tag:agent-b"}}

func opMeta(path string) secretwrite.SecretMeta {
	return secretwrite.SecretMeta{Path: path, Origin: contract.OriginOperator, Kind: contract.SecretAPIKey, Usable: true}
}

func metasOf(paths ...string) []secretwrite.SecretMeta {
	var out []secretwrite.SecretMeta
	for _, p := range paths {
		out = append(out, opMeta(p))
	}
	return out
}

func tiers(rs []policy.Reachable) map[string]string {
	m := map[string]string{}
	for _, r := range rs {
		m[r.Path] = string(r.Tier) + "@" + r.Via
	}
	return m
}

// docs/design/policy-ux.md §2 item 1: a path in both lists needs approval, so
// "ask" on one secret under an immediate folder entry is an extra approve entry.
func TestReachApprovalWins(t *testing.T) {
	paths := []string{"shared/prod/dns/TOKEN", "shared/prod/dns/OTHER"}
	for _, tc := range []struct {
		name string
		use  contract.SecretUse
		want map[string]string
	}{
		{"immediate folder only", contract.SecretUse{OperatorPaths: []string{"shared/prod/dns/*"}},
			map[string]string{"shared/prod/dns/TOKEN": "immediate@shared/prod/dns/*", "shared/prod/dns/OTHER": "immediate@shared/prod/dns/*"}},
		{"approve literal overrides immediate folder",
			contract.SecretUse{OperatorPaths: []string{"shared/prod/dns/*"}, ApproveOperatorPaths: []string{"shared/prod/dns/TOKEN"}},
			map[string]string{"shared/prod/dns/TOKEN": "ask@shared/prod/dns/TOKEN", "shared/prod/dns/OTHER": "immediate@shared/prod/dns/*"}},
		{"same literal in both lists needs approval",
			contract.SecretUse{OperatorPaths: []string{"shared/prod/dns/TOKEN"}, ApproveOperatorPaths: []string{"shared/prod/dns/TOKEN"}},
			map[string]string{"shared/prod/dns/TOKEN": "ask@shared/prod/dns/TOKEN"}},
		{"approve folder beats immediate literal",
			contract.SecretUse{OperatorPaths: []string{"shared/prod/dns/TOKEN"}, ApproveOperatorPaths: []string{"shared/prod/dns/*"}},
			map[string]string{"shared/prod/dns/TOKEN": "ask@shared/prod/dns/*", "shared/prod/dns/OTHER": "ask@shared/prod/dns/*"}},
		{"approve only", contract.SecretUse{ApproveOperatorPaths: []string{"shared/prod/dns/OTHER"}},
			map[string]string{"shared/prod/dns/OTHER": "ask@shared/prod/dns/OTHER"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tiers(policy.Reach(compileUse(t, tc.use), hermes, metasOf(paths...)))
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

func TestReachDiffTierChangesAreWideningOrNarrowing(t *testing.T) {
	paths := metasOf("shared/prod/dns/TOKEN", "shared/prod/dns/OTHER")
	imm := compileUse(t, contract.SecretUse{OperatorPaths: []string{"shared/prod/dns/*"}})
	ask := compileUse(t, contract.SecretUse{OperatorPaths: []string{"shared/prod/dns/*"}, ApproveOperatorPaths: []string{"shared/prod/dns/TOKEN"}})
	none := compileUse(t, contract.SecretUse{})

	d := policy.ReachDiff(imm, ask, hermes, paths) // immediate -> ask on TOKEN: narrowing
	if len(d.TierChanged) != 1 || d.TierChanged[0].Path != "shared/prod/dns/TOKEN" || d.TierChanged[0].Widened() || len(d.NewlyUsable)+len(d.NoLongerUsable) != 0 {
		t.Fatalf("narrowing: %+v", d)
	}
	d = policy.ReachDiff(ask, imm, hermes, paths) // ask -> immediate: widening
	if len(d.TierChanged) != 1 || !d.TierChanged[0].Widened() {
		t.Fatalf("widening: %+v", d)
	}
	d = policy.ReachDiff(imm, none, hermes, paths)
	if len(d.NoLongerUsable) != 2 || len(d.NewlyUsable) != 0 {
		t.Fatalf("revoke: %+v", d)
	}
	// A different entry reaching the same tier is not a change (split / set extraction assertion).
	lit := compileUse(t, contract.SecretUse{OperatorPaths: []string{"shared/prod/dns/TOKEN", "shared/prod/dns/OTHER"}})
	if d := policy.ReachDiff(imm, lit, hermes, paths); !d.Empty() {
		t.Fatalf("folder -> literals with the same reach must be empty: %+v", d)
	}
}

// §2 item 2: a folder entry covers direct children only.
func TestReachFolderCoversDirectChildrenOnly(t *testing.T) {
	existing := []string{
		"shared/prod/dns/A", "shared/prod/dns/B", "shared/prod/dns/sub/DEEP", "shared/prod/dns/sub/deeper/X",
		"shared/prod/dnsx/C", "shared/prod/other/D",
	}
	comp := compileUse(t, contract.SecretUse{OperatorPaths: []string{"shared/prod/dns/*"}})
	var got []string
	for _, r := range policy.Reach(comp, hermes, metasOf(existing...)) {
		got = append(got, r.Path)
	}
	want := []string{"shared/prod/dns/A", "shared/prod/dns/B"}
	if !slices.Equal(got, want) {
		t.Fatalf("reach %v want %v", got, want)
	}
	if dc := policy.DirectChildren("shared/prod/dns", existing); !slices.Equal(dc, want) {
		t.Fatalf("DirectChildren %v want %v", dc, want)
	}
	if dc := policy.DirectChildren("shared/prod/dns/", existing); !slices.Equal(dc, want) {
		t.Fatalf("trailing slash: %v", dc)
	}
	if sf := policy.Subfolders("shared/prod/dns", existing); !slices.Equal(sf, []string{"shared/prod/dns/sub"}) {
		t.Fatalf("Subfolders %v", sf)
	}
	if dc := policy.DirectChildren("shared", existing); len(dc) != 0 {
		t.Fatalf("shared has no direct children: %v", dc)
	}
	// DirectChildren is exactly what the engine's folder entry covers.
	for _, p := range existing {
		in := slices.Contains(policy.DirectChildren("shared/prod/dns", existing), p)
		if reached := slices.ContainsFunc(policy.Reach(comp, hermes, metasOf(p)), func(r policy.Reachable) bool { return r.Path == p }); in != reached {
			t.Fatalf("DirectChildren and Reach disagree on %s", p)
		}
	}
	// "N secrets directly inside" feeds the folder-grant warning.
	var many []string
	for i := range policy.ReachWarnThreshold {
		many = append(many, fmt.Sprintf("shared/prod/big/S%02d", i))
	}
	if !policy.WideFolderGrant("shared/prod/big", many) || policy.WideFolderGrant("shared/prod/big", many[1:]) {
		t.Fatal("folder warning must trigger at exactly the threshold")
	}
}

func TestMissingEntries(t *testing.T) {
	existing := []string{"shared/prod/dns/A", "shared/prod/dns/sub/DEEP"}
	got := policy.MissingEntries([]string{"shared/prod/dns/*", "shared/prod/dns/A", "shared/prod/dns/Z", "shared/prod/mail/*", "shared/prod/dns/sub/*"}, existing)
	if !slices.Equal(got, []string{"shared/prod/dns/Z", "shared/prod/mail/*"}) {
		t.Fatalf("%v", got)
	}
}

func TestResolveUseTable(t *testing.T) {
	comp := compileUse(t, contract.SecretUse{
		Paths: []string{"agents/hermes/**"}, OperatorPaths: []string{"shared/prod/dns/*", "shared/prod/ca/KEY"},
		ApproveOperatorPaths: []string{"shared/prod/dns/TOKEN"}, FromProfiles: nil,
	})
	agentVer := secretwrite.VersionWriter{AADVersion: contract.SecretAADVersion2, CreatedBy: "agt_h", Profile: "hermes"}
	for _, tc := range []struct {
		name string
		m    secretwrite.SecretMeta
		out  secretwrite.Outcome
		why  secretwrite.NotFoundReason
	}{
		{"operator immediate", opMeta("shared/prod/dns/OTHER"), secretwrite.OutcomeReleased, ""},
		{"operator ask", opMeta("shared/prod/dns/TOKEN"), secretwrite.OutcomeNeedsApproval, ""},
		{"ssh_ca never released raw", secretwrite.SecretMeta{Path: "shared/prod/ca/KEY", Origin: contract.OriginOperator, Kind: contract.SecretSSHCA, Usable: true}, secretwrite.OutcomeNotFound, secretwrite.ReasonLeaseKind},
		{"db_admin never released raw", secretwrite.SecretMeta{Path: "shared/prod/ca/KEY", Origin: contract.OriginImport, Kind: contract.SecretDBAdmin, Usable: true}, secretwrite.OutcomeNotFound, secretwrite.ReasonLeaseKind},
		{"not activated", secretwrite.SecretMeta{Path: "shared/prod/dns/OTHER", Origin: contract.OriginOperator, Kind: contract.SecretAPIKey}, secretwrite.OutcomeNotFound, secretwrite.ReasonNotUsable},
		{"agent-written own", secretwrite.SecretMeta{Path: "agents/hermes/K", Origin: contract.OriginAgent, Kind: contract.SecretAPIKey, Usable: true, Writer: agentVer}, secretwrite.OutcomeReleased, ""},
		{"agent-written, other writer profile", secretwrite.SecretMeta{Path: "agents/hermes/K", Origin: contract.OriginAgent, Kind: contract.SecretAPIKey, Usable: true,
			Writer: secretwrite.VersionWriter{AADVersion: contract.SecretAADVersion2, CreatedBy: "agt_x", Profile: "other"}}, secretwrite.OutcomeNotFound, secretwrite.ReasonVersionNotAllowed},
		{"agent-written, operator rotated", secretwrite.SecretMeta{Path: "agents/hermes/K", Origin: contract.OriginAgent, Kind: contract.SecretAPIKey, Usable: true,
			Writer: secretwrite.VersionWriter{AADVersion: contract.SecretAADVersion2, CreatedBy: "opr_1"}}, secretwrite.OutcomeNotFound, secretwrite.ReasonVersionNotAllowed},
		{"agent-written, v1 row", secretwrite.SecretMeta{Path: "agents/hermes/K", Origin: contract.OriginAgent, Kind: contract.SecretAPIKey, Usable: true,
			Writer: secretwrite.VersionWriter{CreatedBy: "agt_h", Profile: "hermes"}}, secretwrite.OutcomeNotFound, secretwrite.ReasonVersionNotAllowed},
		{"use.paths never releases an operator secret", opMeta("agents/hermes/K"), secretwrite.OutcomeNotFound, secretwrite.ReasonWrongClass},
		{"operator grant never releases an agent secret", secretwrite.SecretMeta{Path: "shared/prod/dns/OTHER", Origin: contract.OriginAgent, Kind: contract.SecretAPIKey, Usable: true, Writer: agentVer}, secretwrite.OutcomeNotFound, secretwrite.ReasonWrongClass},
		{"no grant", opMeta("elsewhere/x/Y"), secretwrite.OutcomeNotFound, secretwrite.ReasonNoGrant},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rel := secretwrite.ResolveUse(comp, hermes, tc.m)
			if rel.Outcome != tc.out || rel.Reason != tc.why {
				t.Fatalf("got %+v want %s/%s", rel, tc.out, tc.why)
			}
		})
	}
	// A caller without the profile's tag reaches nothing.
	if rel := secretwrite.ResolveUse(comp, contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_h", Profile: "hermes"}, opMeta("shared/prod/dns/OTHER")); rel.Usable() {
		t.Fatal("missing tag must not release")
	}
}

func TestAssessThresholds(t *testing.T) {
	ap := contract.Policy{Profiles: map[string]contract.ProfileSpec{"p": {Secrets: contract.SecretRules{Use: contract.SecretUse{
		ApproveOperatorPaths: []string{"shared/prod/example-app/EXAMPLE_API_TOKEN"}}}}}}
	prot := policy.NewProtected(ap, ap, []string{"shared/prod/billing/*"})
	newly := func(n int, tier secretwrite.UseTier) policy.ReachDelta {
		var d policy.ReachDelta
		for i := range n {
			d.NewlyUsable = append(d.NewlyUsable, policy.Reachable{Path: fmt.Sprintf("shared/prod/x/S%03d", i), Class: secretwrite.ClassOperator, Tier: tier})
		}
		return d
	}
	for _, tc := range []struct {
		name          string
		d             policy.ReachDelta
		warn, confirm bool
		flags         []policy.Flag
	}{
		{"none", policy.ReachDelta{}, false, false, nil},
		{"9 is quiet", newly(9, secretwrite.TierAsk), false, false, nil},
		{"10 warns", newly(10, secretwrite.TierAsk), true, false, nil},
		{"49 warns, no typed confirm", newly(49, secretwrite.TierImmediate), true, false, nil},
		{"50 needs typed confirm", newly(50, secretwrite.TierAsk), true, true, []policy.Flag{policy.FlagWideReach}},
		{"protected made immediate", policy.ReachDelta{NewlyUsable: []policy.Reachable{{Path: "shared/prod/example-app/EXAMPLE_API_TOKEN", Class: secretwrite.ClassOperator, Tier: secretwrite.TierImmediate}}},
			false, true, []policy.Flag{policy.FlagProtectedImmediate}},
		{"protected granted as ask is fine", policy.ReachDelta{NewlyUsable: []policy.Reachable{{Path: "shared/prod/example-app/EXAMPLE_API_TOKEN", Class: secretwrite.ClassOperator, Tier: secretwrite.TierAsk}}},
			false, false, nil},
		{"stored-list protected, ask -> immediate", policy.ReachDelta{TierChanged: []policy.TierChange{{Path: "shared/prod/billing/INV", Class: secretwrite.ClassOperator, From: secretwrite.TierAsk, To: secretwrite.TierImmediate}}},
			false, true, []policy.Flag{policy.FlagProtectedImmediate}},
		{"immediate -> ask is narrowing", policy.ReachDelta{TierChanged: []policy.TierChange{{Path: "shared/prod/billing/INV", Class: secretwrite.ClassOperator, From: secretwrite.TierImmediate, To: secretwrite.TierAsk}}},
			false, false, nil},
		{"50 incl. protected immediate", func() policy.ReachDelta {
			d := newly(49, secretwrite.TierImmediate)
			d.NewlyUsable = append(d.NewlyUsable, policy.Reachable{Path: "shared/prod/billing/INV", Class: secretwrite.ClassOperator, Tier: secretwrite.TierImmediate})
			return d
		}(), true, true, []policy.Flag{policy.FlagProtectedImmediate, policy.FlagWideReach}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := policy.Assess(tc.d, prot)
			if a.Warn != tc.warn || a.ConfirmRequired != tc.confirm || !slices.Equal(a.Flags, tc.flags) {
				t.Fatalf("got %+v", a)
			}
			for _, f := range a.Flags {
				if !f.Valid() {
					t.Fatalf("flag %q outside the enum", f)
				}
			}
		})
	}
	if policy.Assess(newly(50, secretwrite.TierAsk), nil).ConfirmRequired != true {
		t.Fatal("nil Protected must still apply the reach thresholds")
	}
	if got := fmt.Sprint(policy.Flags); got != "[protected_immediate wide_reach shared_profile grants_missing_path auto_activate]" {
		t.Fatalf("flag enum changed: %s", got)
	}
	if policy.ReachWarnThreshold != 10 || policy.ReachConfirmThreshold != 50 {
		t.Fatal("accepted defaults are 10 and 50")
	}
}

func TestProtectedUnionAndCoverage(t *testing.T) {
	pol := contract.Policy{Profiles: map[string]contract.ProfileSpec{
		"a": {Secrets: contract.SecretRules{Use: contract.SecretUse{ApproveOperatorPaths: []string{"shared/prod/example-app/EXAMPLE_API_TOKEN"}, OperatorPaths: []string{"shared/prod/dns/*"}}}},
		"b": {Secrets: contract.SecretRules{Use: contract.SecretUse{ApproveOperatorPaths: []string{"shared/prod/vault/*"}}}},
	}}
	p := policy.NewProtected(pol, pol, []string{"shared/prod/billing/*", "shared/prod/dns/ROOT"})
	for path, want := range map[string]bool{
		"shared/prod/example-app/EXAMPLE_API_TOKEN": true,  // inferred from approve_operator_paths of profile a
		"shared/prod/vault/X":                       true,  // inferred folder entry of profile b
		"shared/prod/billing/INV":                   true,  // stored list
		"shared/prod/dns/ROOT":                      true,  // stored literal
		"shared/prod/dns/OTHER":                     false, // operator_paths entries are not protected
		"shared/prod/vault/sub/X":                   false, // direct children only
		"shared/prod/example-app/OTHER":             false,
	} {
		if p.Covers(path) != want {
			t.Errorf("Covers(%s) = %v, want %v", path, !want, want)
		}
	}
	var nilp *policy.Protected
	if nilp.Covers("shared/prod/vault/X") || nilp.CoversEntry("shared/prod/vault/*", nil) {
		t.Fatal("nil Protected covers nothing")
	}
	existing := []string{"shared/prod/vault/X", "shared/prod/dns/A", "shared/prod/dns/ROOT"}
	for entry, want := range map[string]bool{
		"shared/prod/vault/*":     true,  // folder with a protected child
		"shared/prod/dns/*":       true,  // contains the stored-literal ROOT
		"shared/prod/dns/A":       false, // literal, not protected
		"shared/prod/billing/*":   true,  // nothing exists yet: same pattern as a protected entry
		"shared/prod/billing/NEW": true,  // granting ahead into a protected folder
		"shared/prod/mail/*":      false,
	} {
		if got := p.CoversEntry(entry, existing); got != want {
			t.Errorf("CoversEntry(%s) = %v, want %v", entry, got, want)
		}
	}
}

func TestProtectedListValidationAndStorage(t *testing.T) {
	for _, bad := range []string{"", "shared", "shared/**", "shared/*", "*/prod/x", "shared/prod/*/x", "restricted/prod/*", "restricted/prod/X", "/shared/prod/x", "shared/prod/x/", "shared//x", "shared/prod/x y", "shared/prod/**"} {
		if err := policy.ValidateProtectedEntry(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
	for _, ok := range []string{"shared/prod/x", "shared/prod/dns/*", "a.b/c_d-e/F"} {
		if err := policy.ValidateProtectedEntry(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	ctx := context.Background()
	st := fakes.NewStore()
	if got, err := policy.LoadProtectedPaths(ctx, st); err != nil || got != nil {
		t.Fatalf("missing key is an empty list: %v %v", got, err)
	}
	saved, err := policy.SaveProtectedPaths(ctx, st, []string{"shared/prod/b/*", "shared/prod/a/X", "shared/prod/b/*"})
	if err != nil || !slices.Equal(saved, []string{"shared/prod/a/X", "shared/prod/b/*"}) {
		t.Fatalf("%v %v", saved, err)
	}
	if got, err := policy.LoadProtectedPaths(ctx, st); err != nil || !slices.Equal(got, saved) {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := policy.SaveProtectedPaths(ctx, st, []string{"restricted/prod/*"}); err == nil {
		t.Fatal("restricted/ must not be storable")
	}
	if got, _ := policy.LoadProtectedPaths(ctx, st); !slices.Equal(got, saved) {
		t.Fatal("a rejected save must not change the stored list")
	}
	// A corrupted stored value fails loudly instead of being read as "nothing protected".
	_ = st.PutSystem(ctx, policy.ProtectedPathsKey, []byte(`{"not":"a list"}`))
	if _, err := policy.LoadProtectedPaths(ctx, st); err == nil {
		t.Fatal("corrupt value must be an error")
	}
	_ = st.PutSystem(ctx, policy.ProtectedPathsKey, []byte(`["restricted/prod/*"]`))
	if _, err := policy.LoadProtectedPaths(ctx, st); err == nil {
		t.Fatal("invalid stored entry must be an error")
	}
	many := make([]string, policy.MaxProtectedPaths+1)
	for i := range many {
		many[i] = fmt.Sprintf("shared/prod/f%d/X", i)
	}
	if _, err := policy.SaveProtectedPaths(ctx, st, many); err == nil {
		t.Fatal("over the cap must be rejected")
	}
}
