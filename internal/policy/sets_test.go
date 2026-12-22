// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy_test

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// setsDoc: agent-b and agent-a share dns-ops; agent-a also has an own
// entry and an approve entry; the set carries an approve entry of its own.
const setsDoc = `version: 1
secret_sets:
  dns-ops:
    operator_paths: ["shared/prod/example-dns/*", "shared/prod/example-ref/TOKEN"]
    approve_operator_paths: ["shared/prod/example-app/EXAMPLE_API_TOKEN"]
profiles:
  agent-b:
    tailnet: { tags: ["tag:agent-b"] }
    secrets:
      use:
        sets: [dns-ops]
        operator_paths: ["agents/prod/example-ref/*"]
  agent-a:
    tailnet: { tags: ["tag:agent-a"] }
    secrets:
      use: { sets: [dns-ops] }
`

// setsInline is setsDoc written out by hand: the two must mean the same.
const setsInline = `version: 1
profiles:
  agent-b:
    tailnet: { tags: ["tag:agent-b"] }
    secrets:
      use:
        operator_paths: ["agents/prod/example-ref/*", "shared/prod/example-dns/*", "shared/prod/example-ref/TOKEN"]
        approve_operator_paths: ["shared/prod/example-app/EXAMPLE_API_TOKEN"]
  agent-a:
    tailnet: { tags: ["tag:agent-a"] }
    secrets:
      use:
        operator_paths: ["shared/prod/example-dns/*", "shared/prod/example-ref/TOKEN"]
        approve_operator_paths: ["shared/prod/example-app/EXAMPLE_API_TOKEN"]
`

func mustCompile(t *testing.T, doc string) *policy.Compiled {
	t.Helper()
	c, errs := policy.CompileDoc([]byte(doc))
	if len(errs) > 0 {
		t.Fatalf("compile: %+v", errs)
	}
	return c
}

func profileCallerOf(name, tag string) contract.Caller {
	return contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_1", Profile: name, Tags: []string{tag}}
}

var setsCallers = map[string]contract.Caller{
	"agent-b": profileCallerOf("agent-b", "tag:agent-b"),
	"agent-a": profileCallerOf("agent-a", "tag:agent-a"),
}

var setsProbePaths = []string{
	"shared/prod/example-dns/A", "shared/prod/example-dns/sub/A", "shared/prod/example-ref/TOKEN", "shared/prod/example-ref/OTHER",
	"shared/prod/example-app/EXAMPLE_API_TOKEN", "shared/prod/example-app/OTHER", "agents/prod/example-ref/X", "restricted/prod/x", "other/prod/x",
}

func TestExpandSemantics(t *testing.T) {
	sets := map[string]contract.SecretSet{
		"a": {OperatorPaths: []string{"p/a/*", "p/shared/*"}, ApproveOperatorPaths: []string{"p/ask/X"}},
		"b": {OperatorPaths: []string{"p/shared/*", "p/b/*"}},
	}
	pol := contract.Policy{Version: 1, SecretSets: sets, Profiles: map[string]contract.ProfileSpec{
		"own":   {Secrets: contract.SecretRules{Use: contract.SecretUse{OperatorPaths: []string{"p/own/*", "p/a/*"}, Sets: []string{"a", "b"}}}},
		"none":  {Secrets: contract.SecretRules{Use: contract.SecretUse{OperatorPaths: []string{"p/own/*"}}}},
		"ghost": {Secrets: contract.SecretRules{Use: contract.SecretUse{Sets: []string{"missing"}}}},
	}}
	before, _ := json.Marshal(pol)
	got := policy.Expand(pol)
	if after, _ := json.Marshal(pol); string(before) != string(after) {
		t.Fatal("Expand modified its input")
	}
	if got.SecretSets != nil {
		t.Errorf("expanded policy still has secret_sets: %+v", got.SecretSets)
	}
	for name, spec := range got.Profiles {
		if len(spec.Secrets.Use.Sets) != 0 {
			t.Errorf("%s: expanded profile still references sets %v", name, spec.Secrets.Use.Sets)
		}
	}
	use := got.Profiles["own"].Secrets.Use
	if want := []string{"p/own/*", "p/a/*", "p/shared/*", "p/b/*"}; !slices.Equal(use.OperatorPaths, want) {
		t.Errorf("own operator = %v, want %v (own first, then sets in order, de-duplicated)", use.OperatorPaths, want)
	}
	if want := []string{"p/ask/X"}; !slices.Equal(use.ApproveOperatorPaths, want) {
		t.Errorf("own approve = %v, want %v", use.ApproveOperatorPaths, want)
	}
	// An undefined set contributes nothing: expansion never invents access.
	if u := got.Profiles["ghost"].Secrets.Use; len(u.OperatorPaths)+len(u.ApproveOperatorPaths) != 0 {
		t.Errorf("undefined set granted %+v", u)
	}
	if !reflect.DeepEqual(got.Profiles["none"], pol.Profiles["none"]) {
		t.Error("a profile with no sets changed")
	}
	if again := policy.Expand(got); !reflect.DeepEqual(again, got) {
		t.Error("Expand is not idempotent")
	}
	// Slices of the result must not alias the input's.
	got.Profiles["own"].Secrets.Use.OperatorPaths[0] = "mutated"
	if pol.Profiles["own"].Secrets.Use.OperatorPaths[0] != "p/own/*" {
		t.Error("expanded lists alias the input")
	}
}

func TestSetsCompileValidation(t *testing.T) {
	base := func(set string) string {
		return "version: 1\nsecret_sets:\n  s: " + set + "\nprofiles:\n  p:\n    tailnet: { tags: [\"tag:p\"] }\n    secrets: { use: { sets: [s] } }\n"
	}
	bad := map[string]string{
		"restricted":          base(`{ operator_paths: ["restricted/prod/x"] }`),
		"restricted approve":  base(`{ approve_operator_paths: ["restricted/prod/*"] }`),
		"double star":         base(`{ operator_paths: ["shared/**"] }`),
		"double star folder":  base(`{ operator_paths: ["shared/prod/**"] }`),
		"wildcard mid":        base(`{ operator_paths: ["shared/*/x"] }`),
		"whole project":       base(`{ operator_paths: ["shared"] }`),
		"star only":           base(`{ approve_operator_paths: ["*"] }`),
		"partial wildcard":    base(`{ operator_paths: ["shared/prod/ab*"] }`),
		"leading slash":       base(`{ operator_paths: ["/shared/prod/x"] }`),
		"space":               base(`{ operator_paths: ["shared/prod/x y"] }`),
		"unknown key paths":   base(`{ paths: ["a/b/*"] }`),
		"unknown key sets":    base(`{ sets: [other] }`),
		"unknown key from":    base(`{ from_profiles: [p] }`),
		"set not a mapping":   base(`[a]`),
		"bad name":            strings.Replace(base(`{ operator_paths: ["shared/prod/x"] }`), "  s: {", "  Bad_Name: {", 1),
		"undefined reference": strings.Replace(base(`{ operator_paths: ["shared/prod/x"] }`), "sets: [s]", "sets: [nope]", 1),
		"duplicate reference": strings.Replace(base(`{ operator_paths: ["shared/prod/x"] }`), "sets: [s]", "sets: [s, s]", 1),
		"bad reference name":  strings.Replace(base(`{ operator_paths: ["shared/prod/x"] }`), "sets: [s]", "sets: [\"A B\"]", 1),
		"alias":               "version: 1\nsecret_sets:\n  s: &a { operator_paths: [\"shared/prod/x\"] }\n  t: *a\nprofiles:\n  p:\n    tailnet: { tags: [\"tag:p\"] }\n",
	}
	for name, doc := range bad {
		if _, errs := policy.CompileDoc([]byte(doc)); len(errs) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	// The error points at the set entry, with the same wording as operator_paths.
	_, errs := policy.CompileDoc([]byte(base(`{ operator_paths: ["shared/prod/ok", "restricted/prod/x"] }`)))
	if len(errs) != 1 || errs[0].Path != "/secret_sets/s/operator_paths/1" || !strings.Contains(errs[0].Message, "restricted/") || errs[0].Line == 0 {
		t.Errorf("restricted set entry error = %+v", errs)
	}
	_, errs = policy.CompileDoc([]byte(strings.Replace(base(`{ operator_paths: ["shared/prod/x"] }`), "sets: [s]", "sets: [nope]", 1)))
	if len(errs) != 1 || errs[0].Path != "/profiles/p/secrets/use/sets/0" {
		t.Errorf("undefined reference error = %+v", errs)
	}
	// A set that no profile uses is valid (a warning, not an error), and so is an empty one.
	mustCompile(t, "version: 1\nsecret_sets:\n  unused: { operator_paths: [\"shared/prod/x\"] }\n  empty: {}\nprofiles:\n  p: { tailnet: { tags: [\"tag:p\"] } }\n")
	// Programmatic documents get the same checks (Compile, not just CompileDoc).
	if _, errs := policy.Compile(contract.Policy{Version: 1,
		SecretSets: map[string]contract.SecretSet{"s": {OperatorPaths: []string{"restricted/x/y"}}},
		Profiles:   map[string]contract.ProfileSpec{"p": {Tailnet: contract.TailnetMatch{Tags: []string{"tag:p"}}}}}); len(errs) == 0 {
		t.Error("Compile accepted a restricted/ set entry")
	}
	// A restricted/ entry never reaches the engine through a set.
	c := mustCompile(t, setsDoc)
	for _, p := range []string{"restricted/prod/x"} {
		if c.DecideSecret(setsCallers["agent-b"], contract.SecretAction{Op: contract.SecretOpUseOperator, Path: p}).Effect != contract.EffectDeny {
			t.Errorf("%s released", p)
		}
	}
}

// A document with sets and its hand-expanded twin decide every probe the same
// way, for every op and caller, and compile to the same expanded policy.
func TestSetsDecideLikeInline(t *testing.T) {
	cs, ci := mustCompile(t, setsDoc), mustCompile(t, setsInline)
	for who, caller := range setsCallers {
		for _, op := range []contract.SecretOp{contract.SecretOpUseOperator, contract.SecretOpUse, contract.SecretOpCreate, contract.SecretOpRotate} {
			for _, p := range setsProbePaths {
				a := cs.DecideSecret(caller, contract.SecretAction{Op: op, Path: p})
				b := ci.DecideSecret(caller, contract.SecretAction{Op: op, Path: p})
				a.InNamespace, b.InNamespace = nil, nil
				if !reflect.DeepEqual(a, b) {
					t.Errorf("%s %s %s: sets %+v != inline %+v", who, op, p, a, b)
				}
			}
		}
	}
	ps, pi := cs.Policy(), ci.Policy()
	ps.SHA256, pi.SHA256 = "", ""
	if !reflect.DeepEqual(ps, pi) {
		t.Errorf("expanded policies differ:\n sets   %+v\n inline %+v", ps.Profiles, pi.Profiles)
	}
	src := cs.Source()
	if len(src.SecretSets) != 1 || !slices.Equal(src.Profiles["agent-b"].Secrets.Use.Sets, []string{"dns-ops"}) {
		t.Errorf("Source lost the sets: %+v", src)
	}
	if prof := cs.Policy().Profiles["agent-b"].Secrets.Use; len(prof.OperatorPaths) != 3 || len(prof.Sets) != 0 {
		t.Errorf("Policy() is not expanded: %+v", prof)
	}
	// A sets-only profile is not "empty": its secrets block exists and decides.
	if got := cs.DecideSecret(setsCallers["agent-a"], contract.SecretAction{Op: contract.SecretOpUseOperator, Path: "shared/prod/example-dns/A"}); got.Effect != contract.EffectAllow {
		t.Errorf("sets-only profile cannot use its set: %+v", got)
	}
}

// Approval wins across the union, in both directions (§6.3).
func TestSetsApprovalWinsAcrossUnion(t *testing.T) {
	const doc = `version: 1
secret_sets:
  imm: { operator_paths: ["shared/prod/a/*"] }
  ask: { approve_operator_paths: ["shared/prod/a/TOKEN"] }
profiles:
  ask-in-set:
    tailnet: { tags: ["tag:x"] }
    secrets: { use: { operator_paths: ["shared/prod/a/*"], sets: [ask] } }
  imm-in-set:
    tailnet: { tags: ["tag:y"] }
    secrets: { use: { approve_operator_paths: ["shared/prod/a/TOKEN"], sets: [imm] } }
  both:
    tailnet: { tags: ["tag:z"] }
    secrets: { use: { sets: [imm, ask] } }
`
	c := mustCompile(t, doc)
	for name, tag := range map[string]string{"ask-in-set": "tag:x", "imm-in-set": "tag:y", "both": "tag:z"} {
		caller := profileCallerOf(name, tag)
		tok := c.DecideSecret(caller, contract.SecretAction{Op: contract.SecretOpUseOperator, Path: "shared/prod/a/TOKEN"}).Effect
		other := c.DecideSecret(caller, contract.SecretAction{Op: contract.SecretOpUseOperator, Path: "shared/prod/a/OTHER"}).Effect
		if tok != contract.EffectNeedsApproval {
			t.Errorf("%s: TOKEN = %v, want needs_approval (approval wins)", name, tok)
		}
		if other != contract.EffectAllow {
			t.Errorf("%s: OTHER = %v, want allow", name, other)
		}
	}
}

func TestDiffViaNamesTheSet(t *testing.T) {
	// Editing a set: one row per affected profile, each with Via.
	edited := strings.Replace(setsDoc, `["shared/prod/example-dns/*", "shared/prod/example-ref/TOKEN"]`,
		`["shared/prod/example-dns/*", "shared/prod/example-ref/TOKEN", "shared/prod/nas/*"]`, 1)
	ch, errs := policy.DiffDocs([]byte(setsDoc), []byte(edited))
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	got := map[string]policy.Change{}
	for _, c := range ch {
		got[c.Profile] = c
	}
	if len(ch) != 2 {
		t.Fatalf("editing a set must give one row per affected profile, got %+v", ch)
	}
	for _, p := range []string{"agent-b", "agent-a"} {
		c := got[p]
		if c.Kind != "secret_use_operator_added" || c.Direction != policy.Widened || c.Via != "set:dns-ops" || !strings.Contains(c.Summary, "shared/prod/nas/*") || !strings.Contains(c.Summary, "(via set:dns-ops)") {
			t.Errorf("%s: %+v", p, c)
		}
	}
	if txt := policy.FormatDiff(ch); !strings.Contains(txt, "via set:dns-ops") {
		t.Errorf("diff text does not name the set: %q", txt)
	}
	b, _ := json.Marshal(ch[0])
	if !strings.Contains(string(b), `"via":"set:dns-ops"`) {
		t.Errorf("json: %s", b)
	}

	// Removing a set entry names the set the removal came from.
	ch, _ = policy.DiffDocs([]byte(edited), []byte(setsDoc))
	for _, c := range ch {
		if c.Kind != "secret_use_operator_removed" || c.Direction != policy.Narrowed || c.Via != "set:dns-ops" {
			t.Errorf("removal: %+v", c)
		}
	}

	// Pointing a profile at the set is a widening of exactly its entries.
	ch, _ = policy.DiffDocs([]byte(strings.Replace(setsDoc, "      use: { sets: [dns-ops] }\n", "      use: { operator_paths: [\"shared/prod/x/y\"] }\n", 1)), []byte(setsDoc))
	var viaSet, own int
	for _, c := range ch {
		if c.Profile != "agent-a" {
			t.Errorf("unrelated profile in diff: %+v", c)
		}
		if c.Via == "set:dns-ops" {
			viaSet++
		} else {
			own++
		}
	}
	if viaSet < 2 || own != 1 {
		t.Errorf("attaching the set: %d rows via the set, %d own; %+v", viaSet, own, ch)
	}

	// Pure refactors are not changes: sets <-> inline, own entry <-> set entry.
	if ch, _ := policy.DiffDocs([]byte(setsDoc), []byte(setsInline)); len(ch) != 0 {
		t.Errorf("inlining a set is not a change: %+v", ch)
	}
	if ch, _ := policy.DiffDocs([]byte(setsInline), []byte(setsDoc)); len(ch) != 0 {
		t.Errorf("extracting a set is not a change: %+v", ch)
	}
	// An entry listed both by the profile and by the set: dropping the set changes nothing.
	own2 := strings.Replace(setsDoc, "      use: { sets: [dns-ops] }\n", "      use: { sets: [dns-ops], operator_paths: [\"shared/prod/example-dns/*\"] }\n", 1)
	noSet := strings.Replace(own2, "sets: [dns-ops], ", "", 1)
	ch, _ = policy.DiffDocs([]byte(own2), []byte(noSet))
	for _, c := range ch {
		if c.Via == "" && c.Kind == "secret_use_operator_removed" {
			t.Errorf("an entry the profile also lists itself was reported removed: %+v", c)
		}
	}
	// Diff over already-expanded input equals Diff over the as-written input (modulo Via).
	a, b2 := mustCompile(t, setsDoc), mustCompile(t, edited)
	strip := func(cs []policy.Change) []policy.Change {
		for i := range cs {
			cs[i].Via = ""
			cs[i].Summary = strings.ReplaceAll(cs[i].Summary, " (via set:dns-ops)", "")
		}
		return cs
	}
	if !reflect.DeepEqual(strip(policy.Diff(a.Source(), b2.Source())), strip(policy.Diff(a.Policy(), b2.Policy()))) {
		t.Error("Diff(source) and Diff(expanded) disagree beyond via")
	}
}

func TestSetsReachAndOverlapAndWarnings(t *testing.T) {
	cs, ci := mustCompile(t, setsDoc), mustCompile(t, setsInline)
	var metas []secretwrite.SecretMeta
	for _, p := range setsProbePaths {
		metas = append(metas, opMeta(p))
	}
	for who, caller := range setsCallers {
		rs, ri := policy.Reach(cs, caller, metas), policy.Reach(ci, caller, metas)
		if len(rs) == 0 || !reflect.DeepEqual(rs, ri) {
			t.Errorf("%s: Reach with sets %+v != inline %+v", who, rs, ri)
		}
		if d := policy.ReachDiff(ci, cs, caller, metas); !d.Empty() {
			t.Errorf("%s: extracting a set changed reach: %+v", who, d)
		}
	}
	// Reach names the entry that decides, whether it was the profile's or a set's.
	via := map[string]string{}
	for _, r := range policy.Reach(cs, setsCallers["agent-b"], metas) {
		via[r.Path] = r.Via
	}
	if via["shared/prod/example-dns/A"] != "shared/prod/example-dns/*" || via["agents/prod/example-ref/X"] != "agents/prod/example-ref/*" {
		t.Errorf("via = %v", via)
	}

	// Unused sets are a warning, never an error.
	unused := strings.Replace(setsDoc, "profiles:", "  spare: { operator_paths: [\"shared/prod/spare/*\"] }\nprofiles:", 1)
	w := policy.UnusedSets(mustCompile(t, unused).Source())
	if len(w) != 1 || w[0].Kind != policy.WarnSetUnused || w[0].Set != "spare" || w[0].Scope != "set" {
		t.Errorf("UnusedSets = %+v", w)
	}
	if w := policy.UnusedSets(mustCompile(t, setsDoc).Source()); len(w) != 0 {
		t.Errorf("used set reported unused: %+v", w)
	}
	// Overlap and missing-secret readers accept sets-bearing policies unchanged.
	if !reflect.DeepEqual(policy.UseOverlaps(cs.Source()), policy.UseOverlaps(ci.Source())) {
		t.Error("UseOverlaps differs between sets and inline")
	}
}

// ---- old documents are unchanged, byte for byte ----

// The goldens were produced by the build before sets existed. A document that
// uses no sets must parse, compile, expand and serialise to exactly the same
// bytes now, and the new keys must never appear in it.
func TestV1DocumentsUnchangedByteForByte(t *testing.T) {
	for _, tc := range []struct{ doc, json, yaml string }{
		{"testdata/policy.yaml", "testdata/v1_baseline_policy.json.golden", "testdata/v1_baseline_policy.yaml.golden"},
		{"testdata/v1_secrets_doc.yaml", "testdata/v1_secrets_doc.json.golden", "testdata/v1_secrets_doc.yaml.golden"},
	} {
		doc, err := os.ReadFile(tc.doc)
		if err != nil {
			t.Fatal(err)
		}
		c := mustCompile(t, string(doc))
		wantJSON, _ := os.ReadFile(tc.json)
		wantYAML, _ := os.ReadFile(tc.yaml)
		for name, p := range map[string]contract.Policy{"Policy()": c.Policy(), "Source()": c.Source(), "Expand(Source())": policy.Expand(c.Source())} {
			j, _ := json.MarshalIndent(p, "", "  ")
			if string(j)+"\n" != string(wantJSON) {
				t.Errorf("%s %s: JSON differs from the pre-sets golden", tc.doc, name)
			}
			y, _ := yaml.Marshal(p)
			if string(y) != string(wantYAML) {
				t.Errorf("%s %s: YAML differs from the pre-sets golden", tc.doc, name)
			}
			if strings.Contains(string(j)+string(y), "secret_sets") || strings.Contains(string(j)+string(y), "sets") {
				t.Errorf("%s %s: sets keys leaked into a set-free document", tc.doc, name)
			}
		}
		parsed, errs := policy.Parse(doc)
		if len(errs) > 0 {
			t.Fatal(errs)
		}
		if parsed.SecretSets != nil {
			t.Errorf("%s: parser invented secret_sets", tc.doc)
		}
	}
}

// The strict loader: sets keys are known now, but everything else stays strict,
// and the keys are only valid where they belong.
func TestStrictLoaderWithSets(t *testing.T) {
	for name, doc := range map[string]string{
		"secret_sets as list":      "version: 1\nsecret_sets: [a]\nprofiles:\n  p: { tailnet: { tags: [\"tag:p\"] } }\n",
		"sets on profile":          "version: 1\nprofiles:\n  p: { tailnet: { tags: [\"tag:p\"] }, sets: [a] }\n",
		"sets beside use":          "version: 1\nprofiles:\n  p:\n    tailnet: { tags: [\"tag:p\"] }\n    secrets: { sets: [a] }\n",
		"sets as string":           "version: 1\nsecret_sets:\n  a: { operator_paths: [\"x/y\"] }\nprofiles:\n  p:\n    tailnet: { tags: [\"tag:p\"] }\n    secrets: { use: { sets: a } }\n",
		"duplicate secret_sets":    "version: 1\nsecret_sets: {}\nsecret_sets: {}\nprofiles:\n  p: { tailnet: { tags: [\"tag:p\"] } }\n",
		"null set name":            "version: 1\nsecret_sets:\n  a: { operator_paths: [\"x/y\"] }\nprofiles:\n  p:\n    tailnet: { tags: [\"tag:p\"] }\n    secrets: { use: { sets: [~] } }\n",
		"secret_sets in a profile": "version: 1\nprofiles:\n  p: { tailnet: { tags: [\"tag:p\"] }, secret_sets: {} }\n",
	} {
		if _, errs := policy.CompileDoc([]byte(doc)); len(errs) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	// A document using sets is a schema-1 document: the version rules are untouched.
	if _, errs := policy.CompileDoc([]byte(strings.Replace(setsDoc, "version: 1", "version: 2", 1))); len(errs) == 0 {
		t.Error("version 2 accepted")
	}
	p, errs := policy.Parse([]byte(setsDoc))
	if len(errs) > 0 || p.Version != 1 || len(p.SecretSets["dns-ops"].OperatorPaths) != 2 {
		t.Errorf("parse: %+v %+v", p, errs)
	}
	// A sets-only profile survives a YAML round trip (omitzero must not drop its secrets block).
	out, err := yaml.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	p2, errs := policy.Parse(out)
	if len(errs) > 0 || !reflect.DeepEqual(p2.Profiles["agent-a"].Secrets.Use.Sets, []string{"dns-ops"}) || len(p2.SecretSets) != 1 {
		t.Errorf("round trip lost the sets: %v\n%s", errs, out)
	}
	if mustCompile(t, string(out)).Source().Profiles["agent-a"].Secrets.IsZero() {
		t.Error("a sets-only secrets block reads as zero")
	}
}

// The protected (T0) set is inferred from approve entries, a set's included:
// those paths default to "ask each time" and a move to immediate raises a flag.
func TestProtectedSeesSetApproveEntries(t *testing.T) {
	cs, ci := mustCompile(t, setsDoc), mustCompile(t, setsInline)
	for name, c := range map[string]*policy.Compiled{"sets": cs, "inline": ci} {
		prot := policy.NewProtected(c.Source(), c.Source(), nil)
		if !prot.Covers("shared/prod/example-app/EXAMPLE_API_TOKEN") || prot.Covers("shared/prod/example-dns/A") {
			t.Errorf("%s: protected set wrong", name)
		}
	}
	// Moving the set's approve entry to immediate is seen from the as-written "before".
	moved := strings.Replace(setsDoc, `approve_operator_paths: ["shared/prod/example-app/EXAMPLE_API_TOKEN"]`, `approve_operator_paths: []`, 1)
	after := mustCompile(t, moved)
	if prot := policy.NewProtected(cs.Source(), after.Source(), nil); !prot.Covers("shared/prod/example-app/EXAMPLE_API_TOKEN") {
		t.Error("a path a set used to gate is no longer protected once the set drops it")
	}
}

// whoami's capabilities list the set entries (and are the same as inline).
func TestCapabilitiesIncludeSetEntries(t *testing.T) {
	cs, ci := mustCompile(t, setsDoc), mustCompile(t, setsInline)
	for who, caller := range setsCallers {
		for name, pol := range map[string]contract.Policy{"source": cs.Source(), "expanded": cs.Policy()} {
			got, want := secretwrite.Capabilities(pol, caller), secretwrite.Capabilities(ci.Policy(), caller)
			if got == nil || !reflect.DeepEqual(got, want) {
				t.Errorf("%s/%s: capabilities %+v, want %+v", who, name, got, want)
			}
		}
	}
	if c := secretwrite.Capabilities(cs.Source(), setsCallers["agent-a"]); c == nil || !slices.Contains(c.UseOperator, "shared/prod/example-dns/*") {
		t.Errorf("a sets-only profile reports no operator paths: %+v", c)
	}
}
