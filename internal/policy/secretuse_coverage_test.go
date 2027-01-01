// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Secret sets are only safe if EVERY reader of a profile's operator lists reads
// the expanded form: a profile whose secrets come only from `use.sets` looks
// empty to a reader of the raw lists, which for an enrollment plan is "grants
// more than displayed" and for a diff is a silent widening. This file is the
// guard (the pattern of M6 in the enrollment ADR):
//
//   - TestSecretUseFieldsAreClassified walks contract.SecretUse by reflection and
//     fails when a field is added without saying whether sets feed it;
//   - TestEverySecretUseReaderIsAccountedFor parses the product source and fails
//     when a function reads OperatorPaths, ApproveOperatorPaths or Sets and is
//     not in the table below with a disposition and a reason;
//   - TestExpandingConsumersCallExpand fails when a function the table says
//     expands no longer calls an Expand function (the "drop Expand in one
//     consumer" mutation, for the readers whose output a behaviour test cannot
//     distinguish, e.g. overlap, which does not read set-fed lists today).
//
// The behaviour of each consumer on a sets-only profile is tested next to it
// (policy: sets_test.go; enrollment: sets_test.go; api: policy_sets_test.go).

// useFieldDisposition says how a SecretUse field relates to sets.
var useFieldDisposition = map[string]string{
	"Paths":                "not fed by sets (agent-written paths)",
	"OperatorPaths":        "fed by sets: read it only from an expanded policy",
	"ApproveOperatorPaths": "fed by sets: read it only from an expanded policy",
	"FromProfiles":         "not fed by sets (agent-written writers)",
	"Sets":                 "the reference itself: present only in a policy as written",
}

func TestSecretUseFieldsAreClassified(t *testing.T) {
	rt := reflect.TypeFor[contract.SecretUse]()
	for i := range rt.NumField() {
		name := rt.Field(i).Name
		if _, ok := useFieldDisposition[name]; !ok {
			t.Errorf("contract.SecretUse.%s is new: say in useFieldDisposition whether secret sets feed it, and make every reader expand accordingly (internal/policy/secretuse_coverage_test.go)", name)
		}
	}
	for name := range useFieldDisposition {
		if _, ok := rt.FieldByName(name); !ok {
			t.Errorf("useFieldDisposition lists %s, which SecretUse no longer has", name)
		}
	}
}

type disposition struct {
	kind   string // expands | expanded-input | as-written | own-entries | clone | definition
	reason string
	// guard, for expanded-input: another function (file:Func) that must call an
	// Expand function and is what feeds this one an expanded policy.
	guard string
}

// Key: path relative to the repository root, ":", function (Recv.Func for methods).
var useReaders = map[string]disposition{
	"internal/contract/policy.go:SecretRules.IsZero":            {kind: "definition", reason: "a sets-only secrets block must not read as zero (omitzero would drop it on marshal)"},
	"internal/contract/policy_sets.go:ExpandProfileSets":        {kind: "definition", reason: "the expansion itself"},
	"internal/policy/sets.go:profileOrigins":                    {kind: "as-written", reason: "provenance for Diff's via: needs the references, reads the policy as written"},
	"internal/policy/sets.go:ProfileSetOrigins":                 {kind: "as-written", reason: "provenance for the access views' via_set: needs the references; row membership comes from Reach on the compiled (expanded) policy"},
	"internal/policy/sets.go:checkUseSets":                      {kind: "as-written", reason: "validates the references of the document being compiled"},
	"internal/policy/sets.go:UnusedSets":                        {kind: "as-written", reason: "asks which sets are referenced, so it must see the references"},
	"internal/policy/compile.go:cloneSecretRules":               {kind: "clone", reason: "copies every field, Sets included"},
	"internal/policy/compile.go:compile":                        {kind: "expands", reason: "builds the engine's lists from ExpandSpec and keeps the as-written source"},
	"internal/policy/secrets.go:checkSecretRules":               {kind: "own-entries", reason: "validates the profile's OWN entries at their own JSON pointers; set entries are validated once under /secret_sets"},
	"internal/policy/secrets.go:Compiled.DecideSecret":          {kind: "expanded-input", reason: "reads cp.spec, the expanded profile the compiler stored", guard: "internal/policy/compile.go:compile"},
	"internal/policy/diff.go:diffSecrets":                       {kind: "expanded-input", reason: "called only by Diff with Expand-ed specs", guard: "internal/policy/diff.go:Diff"},
	"internal/policy/diff.go:Diff":                              {kind: "expands", reason: "expands both sides; via comes from the as-written sets"},
	"internal/policy/guardrails.go:NewProtected":                {kind: "expands", reason: "a set's approve entries protect their paths like a profile's own"},
	"internal/enrollment/summary.go:Summarize":                  {kind: "expanded-input", reason: "plan.resolve passes the expanded spec; a spec that still names sets is summarised as unexpanded, never as less", guard: "internal/enrollment/plan.go:Service.resolve"},
	"internal/enrollment/summary.go:Widens":                     {kind: "expanded-input", reason: "plan.resolve passes the expanded spec; a spec that still names sets still raises secret_write", guard: "internal/enrollment/plan.go:Service.resolve"},
	"internal/enrollment/plan.go:Service.resolve":               {kind: "expands", reason: "a copy inlines the expanded entries and drops sets; the plan reads the expanded spec"},
	"internal/secretwrite/secretwrite.go:Capabilities":          {kind: "expands", reason: "reports what the caller's profile can use, set entries included"},
	"internal/api/access.go:Server.getAccessProtected":          {kind: "compiled-input", reason: "reads snap.pol, which accessSnapshot builds from Compiled.Policy() / Engine.Current(), both expanded (api: TestAccessViewsSeeSets)"},
	"internal/policy/compile.go:clonePolicy":                    {kind: "clone", reason: "copies every field, secret_sets and use.sets included"},
	"internal/policy/diff.go:allOrigins":                        {kind: "as-written", reason: "provenance for Diff's via, read from the policy as written before Diff expands it"},
	"internal/policy/sets.go:checkSecretSets":                   {kind: "as-written", reason: "validates the top-level sets of the document being compiled"},
	"internal/api/access_changes.go:cloneSecretRules":           {kind: "clone", reason: "copies every field, Sets included"},
	"internal/api/secret_trash_restore.go:refList":              {kind: "own-entries", reason: "names the list of the profile or set a removed entry came from, in the stored document, to tell whether the entry can be put back"},
	"internal/api/secret_trash_restore.go:regrantPolicy":        {kind: "own-entries", reason: "a restore puts ticked entries back into the OWN list of the profile or set they were removed from (use.sets references stay); the effect, set entries included, is checked on the compiled old and new policy (ReachDiff for every profile) and gated by the acknowledgements"},
	"internal/api/access_changes.go:Server.resolveAccessChange": {kind: "own-entries", reason: "an access change edits the profile's OWN lists in the stored document; the effect, set entries included, is checked on the compiled plan (reachAfter, ReachDiff)"},
	"internal/api/policy_crud.go:Server.expandedPolicyYAML":     {kind: "expands", reason: "GET /v1/policy?expand=1"},
	"internal/api/policy_sort.go:sortPolicyPaths":               {kind: "own-entries", reason: "sorts each stored list where it is written (a profile's own entries and each set's own entries); sets are not expanded or merged, and a decision never depends on list order"},
	"internal/api/access_sameas.go:effectiveUse":                {kind: "expands", reason: "same_as copy compares and merges against the EXPANDED lists of both profiles, so a set's entries are never missed"},
	"internal/api/access_sameas.go:Server.resolveSameAs":        {kind: "own-entries", reason: "same_as edits the target profile's OWN lists and use.sets in the stored document (copy reads the source through effectiveUse); every other profile's reach is asserted unchanged and the target's is shown, on the compiled plan (setReachDiff)"},
	"internal/api/access_sameas.go:Server.resolveDedupe":        {kind: "own-entries", reason: "dedupe moves entries common to the profiles' OWN lists into a new set; ReachDiff == ∅ is asserted for every profile on the compiled plan (setReachDiff), so a set the profiles already used cannot hide a change"},
	"internal/api/access_sameas.go:sharers":                     {kind: "as-written", reason: "names the profiles that reference a set, so it must see the references"},
	"internal/secretmove/rewrite.go:rewriter.rewritePolicy":     {kind: "own-entries", reason: "a move rewrites each profile's OWN entries and each set's definition in place (use.sets references stay); the effect, set entries included, is proved on the compiled old and new policy by verify (Reach per secret id and tier), or the batch is refused (secretmove: TestServiceLeaseSetProtectedAndStoredReferences, a profile whose secrets come only from a set)"},
	"internal/secretdelete/guard.go:editLists":                  {kind: "own-entries", reason: "a delete or clean-up filters each profile's OWN lists and each set's own lists in place (use.sets references stay); the effect, set entries included, is proved on the compiled old and new policy (Reach per tier) or the edit is refused"},
	"internal/secretdelete/guard.go:newGuard":                   {kind: "expands", reason: "reads the profile's use.operator_paths through ExpandSpec, so a set's wildcard grant still holds back an approval entry"},
	"internal/secretdelete/guard.go:setUsers":                   {kind: "as-written", reason: "names the profiles that reference a set, so it must see the references"},
}

// expandFns are the calls that count as expanding.
var expandFns = map[string]bool{"Expand": true, "ExpandSpec": true, "ExpandSecretSets": true, "ExpandProfileSets": true}

var useSelectors = map[string]bool{"OperatorPaths": true, "ApproveOperatorPaths": true, "Sets": true}

type funcInfo struct {
	reads  []string // selectors read
	expand bool     // calls an Expand function
}

func scanProduct(t *testing.T) map[string]*funcInfo {
	t.Helper()
	out := map[string]*funcInfo{}
	fset := token.NewFileSet()
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				switch d.Name() {
				case "testdata", "node_modules", "dist":
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			rel := strings.TrimPrefix(filepath.ToSlash(path), "../../")
			for _, decl := range f.Decls {
				fd, ok := decl.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				name := fd.Name.Name
				if fd.Recv != nil && len(fd.Recv.List) == 1 {
					rt := fd.Recv.List[0].Type
					if st, ok := rt.(*ast.StarExpr); ok {
						rt = st.X
					}
					if id, ok := rt.(*ast.Ident); ok {
						name = id.Name + "." + name
					}
				}
				fi := &funcInfo{}
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.SelectorExpr:
						if useSelectors[x.Sel.Name] {
							fi.reads = append(fi.reads, x.Sel.Name)
						}
					case *ast.CallExpr:
						switch fn := x.Fun.(type) {
						case *ast.Ident:
							fi.expand = fi.expand || expandFns[fn.Name]
						case *ast.SelectorExpr:
							fi.expand = fi.expand || expandFns[fn.Sel.Name]
						}
					}
					return true
				})
				out[rel+":"+name] = fi
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func TestEverySecretUseReaderIsAccountedFor(t *testing.T) {
	funcs := scanProduct(t)
	var unaccounted []string
	for key, fi := range funcs {
		if len(fi.reads) == 0 {
			continue
		}
		if _, ok := useReaders[key]; !ok {
			set := map[string]bool{}
			for _, r := range fi.reads {
				set[r] = true
			}
			var names []string
			for r := range set {
				names = append(names, r)
			}
			sort.Strings(names)
			unaccounted = append(unaccounted, fmt.Sprintf("%s reads %s", key, strings.Join(names, ", ")))
		}
	}
	sort.Strings(unaccounted)
	for _, u := range unaccounted {
		t.Errorf("%s: a reader of the operator lists or of use.sets with no disposition. Make it read the policy.Expand-ed form (or explain in useReaders why it must not), and add a test that a profile whose secrets come only from sets is handled", u)
	}
	// A stale entry would hide a removed guard.
	for key := range useReaders {
		if fi, ok := funcs[key]; !ok {
			t.Errorf("useReaders lists %s, which does not exist (renamed?)", key)
		} else if len(fi.reads) == 0 && useReaders[key].kind != "expands" {
			t.Errorf("useReaders lists %s, which no longer reads the operator lists; remove the entry", key)
		}
	}
}

func TestExpandingConsumersCallExpand(t *testing.T) {
	funcs := scanProduct(t)
	// Consumers that must call an Expand function even where their own output does not
	// depend on it today (the readers of use.paths / from_profiles / service secrets).
	mustCall := map[string]string{
		"internal/policy/overlap.go:UseOverlaps":                "overlap.go: UseOverlaps",
		"internal/policy/warnings.go:MissingSecrets":            "warnings.go: MissingSecrets",
		"internal/policy/diff.go:Diff":                          "Diff",
		"internal/policy/guardrails.go:NewProtected":            "the protected set",
		"internal/policy/compile.go:compile":                    "the compiler (engine and Reach are built from it)",
		"internal/enrollment/plan.go:Service.resolve":           "the enrollment plan: summary, widens and copy inlining",
		"internal/secretwrite/secretwrite.go:Capabilities":      "whoami capabilities",
		"internal/api/policy_crud.go:Server.expandedPolicyYAML": "GET /v1/policy?expand=1",
	}
	for key, what := range mustCall {
		fi, ok := funcs[key]
		switch {
		case !ok:
			t.Errorf("%s (%s) no longer exists: update the guard", key, what)
		case !fi.expand:
			t.Errorf("%s (%s) does not call an Expand function: it would see unexpanded secret sets", key, what)
		}
	}
	for key, d := range useReaders {
		switch d.kind {
		case "expands":
			if fi, ok := funcs[key]; ok && !fi.expand {
				t.Errorf("%s is marked as expanding but calls no Expand function", key)
			}
		case "expanded-input":
			g, ok := funcs[d.guard]
			switch {
			case !ok:
				t.Errorf("%s: guard %s does not exist", key, d.guard)
			case !g.expand:
				t.Errorf("%s relies on %s to hand it an expanded policy, but that function calls no Expand function", key, d.guard)
			}
		}
	}
}
