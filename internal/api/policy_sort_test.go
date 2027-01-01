// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

func TestSortedPaths(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"empty stays nil", nil, nil},
		{"plain", []string{"b/x", "a/x", "c/x"}, []string{"a/x", "b/x", "c/x"}},
		{"case sensitive, upper first", []string{"a/x", "A/x", "a/X"}, []string{"A/x", "a/X", "a/x"}},
		{"star before literal", []string{"a/b/x", "a/b/*", "a/b/1"}, []string{"a/b/*", "a/b/1", "a/b/x"}},
		{"star before double star before literal", []string{"a/b/z", "a/b/**", "a/b/*"}, []string{"a/b/*", "a/b/**", "a/b/z"}},
		{"dash does not split a folder from its children", []string{"a/b-c/x", "a/b/c", "a/b/a"}, []string{"a/b/a", "a/b/c", "a/b-c/x"}},
		{"prefix first", []string{"a/b/c", "a/b"}, []string{"a/b", "a/b/c"}},
		{"exact repeats removed", []string{"a/x", "b/y", "a/x", "b/y", "a/x"}, []string{"a/x", "b/y"}},
		{"near repeats kept", []string{"a/x", "a/x/", "a/*", "a/**"}, []string{"a/*", "a/**", "a/x", "a/x/"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			orig := slices.Clone(c.in)
			got := sortedPaths(c.in)
			if len(got) != len(c.want) || (len(got) > 0 && !slices.Equal(got, c.want)) {
				t.Fatalf("got %q want %q", got, c.want)
			}
			if !slices.Equal(c.in, orig) {
				t.Fatalf("input was modified: %q", c.in)
			}
		})
	}
}

func sortTestPolicy() contract.Policy {
	rules := func(allow ...string) contract.ServiceRules {
		var rs []contract.Rule
		for _, p := range allow {
			rs = append(rs, contract.Rule{Methods: []string{"GET"}, Paths: []string{p}})
		}
		return contract.ServiceRules{Allow: rs}
	}
	return contract.Policy{
		Version: 1,
		Services: map[string]contract.ServiceSpec{
			"github": {Upstream: "https://api.example.com", Secret: "svc/token", Inject: contract.InjectSpec{Header: "X-Key", Format: "{{secret}}"}},
		},
		SecretSets: map[string]contract.SecretSet{
			"ops": {OperatorPaths: []string{"shared/z/b", "shared/a/*", "shared/z/b"}, ApproveOperatorPaths: []string{"shared/m/x", "shared/c/y"}},
		},
		Profiles: map[string]contract.ProfileSpec{
			"ci": {
				Tailnet:  contract.TailnetMatch{Tags: []string{"tag:ci"}},
				Services: map[string]contract.ServiceRules{"github": rules("/z/**", "/a/**", "/m/**")},
				Secrets: contract.SecretRules{
					Create: contract.SecretWrite{Paths: []string{"agents/ci/z/**", "agents/ci/a/**"}},
					Rotate: contract.SecretWrite{Paths: []string{"agents/ci/z/**", "agents/ci/a/**"}},
					Use: contract.SecretUse{
						Paths:                []string{"agents/ci/z/**", "agents/ci/a/**"},
						OperatorPaths:        []string{"shared/z/b", "shared/a/b"},
						ApproveOperatorPaths: []string{"shared/m/y", "shared/c/y"},
						Sets:                 []string{"ops"},
					},
					Kinds: []string{"password", "api_key"},
				},
			},
		},
	}
}

func TestSortPolicyPathsOnlyTouchesSecretPathLists(t *testing.T) {
	in := sortTestPolicy()
	before := sortTestPolicy()
	out := sortPolicyPaths(in)
	if !reflect.DeepEqual(in, before) {
		t.Fatal("sortPolicyPaths modified its input")
	}
	ci := out.Profiles["ci"]
	for name, got := range map[string][]string{
		"create": ci.Secrets.Create.Paths, "rotate": ci.Secrets.Rotate.Paths, "use.paths": ci.Secrets.Use.Paths,
	} {
		if !slices.Equal(got, []string{"agents/ci/a/**", "agents/ci/z/**"}) {
			t.Errorf("%s not sorted: %q", name, got)
		}
	}
	if !slices.Equal(ci.Secrets.Use.OperatorPaths, []string{"shared/a/b", "shared/z/b"}) ||
		!slices.Equal(ci.Secrets.Use.ApproveOperatorPaths, []string{"shared/c/y", "shared/m/y"}) {
		t.Errorf("operator lists not sorted: %+v", ci.Secrets.Use)
	}
	set := out.SecretSets["ops"]
	if !slices.Equal(set.OperatorPaths, []string{"shared/a/*", "shared/z/b"}) || !slices.Equal(set.ApproveOperatorPaths, []string{"shared/c/y", "shared/m/x"}) {
		t.Errorf("set lists not sorted: %+v", set)
	}
	// Everything else is as it was: service rule order, use.sets, from_profiles, kinds.
	if !reflect.DeepEqual(ci.Services, before.Profiles["ci"].Services) {
		t.Errorf("service rules changed: %+v", ci.Services)
	}
	if !slices.Equal(ci.Secrets.Use.Sets, []string{"ops"}) ||
		!slices.Equal(ci.Secrets.Kinds, []string{"password", "api_key"}) {
		t.Errorf("an unrelated list changed: %+v", ci.Secrets)
	}
	if !reflect.DeepEqual(out.Services, before.Services) {
		t.Errorf("top-level services changed")
	}
}

func TestMarshalPolicyKeepsServiceRuleOrder(t *testing.T) {
	doc, err := marshalPolicy(sortTestPolicy())
	if err != nil {
		t.Fatal(err)
	}
	s := string(doc)
	z, a, m := strings.Index(s, "/z/**"), strings.Index(s, "/a/**"), strings.Index(s, "/m/**")
	if z < 0 || !(z < a && a < m) {
		t.Fatalf("service rules reordered:\n%s", s)
	}
	if c := strings.Count(s, "shared/z/b"); c != 2 {
		t.Fatalf("want one entry in the profile and one in the set, got %d:\n%s", c, s)
	}
	if _, errs := policy.CompileDoc(doc); len(errs) > 0 {
		t.Fatalf("sorted doc does not compile: %v\n%s", errs, s)
	}
	// Sorting twice is the same as sorting once.
	once := sortPolicyPaths(sortTestPolicy())
	if !reflect.DeepEqual(once, sortPolicyPaths(once)) {
		t.Fatal("sort is not idempotent")
	}
}

// Order of an any-match list never changes a decision: for random lists the
// policy as written and the policy after marshalPolicy decide every probe the
// same way, reach the same secrets, and differ by no diff row.
func TestMarshalPolicyDoesNotChangeDecisions(t *testing.T) {
	pool := []string{
		"shared/prod/dns/*", "shared/prod/dns/TOKEN", "shared/prod/mail/*", "shared/prod/mail/SMTP",
		"shared/prod/db/ADMIN", "shared/prod/db-old/ADMIN", "shared/Prod/dns/TOKEN", "shared/prod/ca/KEY",
	}
	agentPool := []string{"agents/a/**", "agents/a/keys/*", "agents/b/**", "agents/a-b/**", "agents/A/**", "team/*/x"}
	probes := append(slices.Clone(pool), "shared/prod/dns/OTHER", "shared/prod/mail/X", "agents/a/keys/k", "agents/a/z", "agents/b/q", "agents/a-b/q", "agents/A/q", "team/t/x", "nothing/here")
	pick := func(r *rand.Rand, src []string) []string {
		var out []string
		for range r.IntN(len(src) + 3) {
			out = append(out, src[r.IntN(len(src))]) // repeats happen
		}
		return out
	}
	r := rand.New(rand.NewPCG(7, 11))
	caller := contract.Caller{Kind: contract.CallerAgent, Profile: "p", Tags: []string{"tag:p"}}
	var metas []secretwrite.SecretMeta
	for _, path := range probes {
		metas = append(metas, secretwrite.SecretMeta{Path: path, Origin: contract.OriginOperator, Kind: contract.SecretGeneric, Usable: true})
	}
	ops := []contract.SecretOp{contract.SecretOpCreate, contract.SecretOpRotate, contract.SecretOpUse, contract.SecretOpUseOperator}
	for i := range 300 {
		p := contract.Policy{
			Version: 1,
			SecretSets: map[string]contract.SecretSet{
				"s": {OperatorPaths: pick(r, pool), ApproveOperatorPaths: pick(r, pool)},
			},
			Profiles: map[string]contract.ProfileSpec{"p": {
				Tailnet:  contract.TailnetMatch{Tags: []string{"tag:p"}},
				Services: map[string]contract.ServiceRules{},
				Secrets: contract.SecretRules{
					Create: contract.SecretWrite{Paths: pick(r, agentPool)},
					Rotate: contract.SecretWrite{Paths: pick(r, agentPool)},
					Use: contract.SecretUse{
						Paths: pick(r, agentPool), OperatorPaths: pick(r, pool), ApproveOperatorPaths: pick(r, pool),
						Sets: []string{"s"},
					},
				},
			}},
		}
		beforeC, errs := policy.Compile(p)
		if len(errs) > 0 {
			t.Fatalf("iteration %d: generated policy invalid: %v", i, errs)
		}
		doc, err := marshalPolicy(p)
		if err != nil {
			t.Fatal(err)
		}
		afterC, errs := policy.CompileDoc(doc)
		if len(errs) > 0 {
			t.Fatalf("iteration %d: sorted doc invalid: %v\n%s", i, errs, doc)
		}
		for _, probe := range probes {
			for _, op := range ops {
				a := contract.SecretAction{Op: op, Path: probe, Kind: contract.SecretGeneric}
				b, c := beforeC.DecideSecret(caller, a), afterC.DecideSecret(caller, a)
				if b.Effect != c.Effect || b.Code != c.Code || b.RuleID != c.RuleID || b.Activate != c.Activate {
					t.Fatalf("iteration %d: %s %s decided differently: %+v vs %+v\n%s", i, op, probe, b, c, doc)
				}
			}
		}
		if d := policy.ReachDiff(beforeC, afterC, caller, metas); !d.Empty() {
			t.Fatalf("iteration %d: reach changed: %+v\n%s", i, d, doc)
		}
		if ch := policy.Diff(beforeC.Policy(), afterC.Policy()); len(ch) != 0 {
			t.Fatalf("iteration %d: diff rows for a reorder: %+v\n%s", i, ch, doc)
		}
	}
}
