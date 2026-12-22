// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Named secret sets (docs/design/policy-ux.md §6, card C7). A set is a named
// pair of operator path lists; a profile pulls sets in with secrets.use.sets.
// Sets are expanded at compile time into the SAME use.operator_paths /
// use.approve_operator_paths lists the engine already reads, so DecideSecret,
// rate limits, approval binding and every runtime path are unchanged.
//
// The invariant that makes this safe: every reader of a profile's operator
// lists reads the expanded form. Expand is the one entry point (contract
// holds the implementation so secretwrite can use it too), and
// secretuse_coverage_test.go fails when a reader is added without a
// disposition.

// Expand returns p with every profile's secrets.use.sets replaced by the
// entries of the named sets and the top-level secret_sets removed. See
// contract.ExpandSecretSets for the exact semantics. Expand of a policy that
// uses no sets equals that policy, and Expand is idempotent.
func Expand(p contract.Policy) contract.Policy { return contract.ExpandSecretSets(p) }

// ExpandSpec is Expand for one profile given the document's sets.
func ExpandSpec(sets map[string]contract.SecretSet, spec contract.ProfileSpec) contract.ProfileSpec {
	return contract.ExpandProfileSets(sets, spec)
}

// WarnSetUnused is the Warning.Kind for a secret set no profile references.
const WarnSetUnused = "set_unused"

// checkSecretSets validates the top-level secret_sets block: names, and for
// every entry exactly the rules operator_paths entries have (compileSecretGlobs
// shape, no restricted/, literal segments with at most a final "*", so no
// "**"). A set holds nothing else (the parser rejects unknown keys), and there
// is no nesting, so there are no cycles to detect.
func checkSecretSets(v *verrs, sets map[string]contract.SecretSet) {
	for _, name := range slices.Sorted(maps.Keys(sets)) {
		sp := "/secret_sets/" + name
		if !nameRe.MatchString(name) {
			v.add(sp, "secret set name %q must match %s", name, nameRe)
		}
		s := sets[name]
		checkOperatorList(v, sp+"/operator_paths", "operator_paths", s.OperatorPaths)
		checkOperatorList(v, sp+"/approve_operator_paths", "approve_operator_paths", s.ApproveOperatorPaths)
	}
}

// checkUseSets validates one profile's use.sets references: well-formed,
// defined, listed once. path is the JSON pointer of the profile's use block.
func checkUseSets(v *verrs, path string, use contract.SecretUse, sets map[string]contract.SecretSet) {
	for i, name := range use.Sets {
		ip := fmt.Sprintf("%s/sets/%d", path, i)
		switch {
		case !nameRe.MatchString(name):
			v.add(ip, "secret set name %q must match %s", name, nameRe)
		case slices.Index(use.Sets, name) != i:
			v.add(ip, "secret set %q is listed more than once", name)
		default:
			if _, ok := sets[name]; !ok {
				v.add(ip, "secrets.use.sets names unknown secret set %q (define it under secret_sets)", name)
			}
		}
	}
}

// UnusedSets returns one warning per secret set that no profile references. A
// set may be unused (a profile can be deleted before its set), so this never
// blocks an apply. It reads the references themselves, so it takes the policy
// as written, not Expand-ed.
func UnusedSets(p contract.Policy) []Warning {
	used := map[string]bool{}
	for _, spec := range p.Profiles {
		for _, n := range spec.Secrets.Use.Sets {
			used[n] = true
		}
	}
	var out []Warning
	for _, name := range slices.Sorted(maps.Keys(p.SecretSets)) {
		if !used[name] {
			out = append(out, Warning{Kind: WarnSetUnused, Scope: "set", Set: name,
				Summary: fmt.Sprintf("secret set %s is not used by any profile", name)})
		}
	}
	return out
}

// ---- provenance (Diff's via) ----

// origins records, per profile, which set an expanded operator entry came
// from. An entry the profile also lists itself is the profile's own (empty
// via): removing the set then changes nothing, and the diff must not blame it.
type origins struct {
	op, ask map[string]string // entry -> "set:a" or "set:a,set:b"
}

func (o origins) of(list string, entry string) string {
	if list == listApprove {
		return o.ask[entry]
	}
	return o.op[entry]
}

const (
	listOperator = "operator_paths"
	listApprove  = "approve_operator_paths"
)

// profileOrigins computes provenance for one profile of the as-written policy.
func profileOrigins(sets map[string]contract.SecretSet, spec contract.ProfileSpec) origins {
	o := origins{op: map[string]string{}, ask: map[string]string{}}
	use := spec.Secrets.Use
	add := func(dst map[string]string, own []string, entries []string, set string) {
		for _, e := range entries {
			if slices.Contains(own, e) {
				continue
			}
			tag := "set:" + set
			switch cur := dst[e]; {
			case cur == "":
				dst[e] = tag
			case !slices.Contains(strings.Split(cur, ","), tag):
				names := append(strings.Split(cur, ","), tag)
				slices.Sort(names)
				dst[e] = strings.Join(names, ",")
			}
		}
	}
	for _, name := range use.Sets {
		s, ok := sets[name]
		if !ok {
			continue
		}
		add(o.op, use.OperatorPaths, s.OperatorPaths, name)
		add(o.ask, use.ApproveOperatorPaths, s.ApproveOperatorPaths, name)
	}
	return o
}

type viaGroup struct {
	via   string
	paths []string
}

// splitByVia partitions sorted entries by origin, own entries (empty via)
// first, then by via. With no sets there is exactly one group and the diff is
// the one it always was.
func splitByVia(entries []string, via func(string) string) []viaGroup {
	by := map[string][]string{}
	for _, e := range entries {
		by[via(e)] = append(by[via(e)], e)
	}
	var out []viaGroup
	for _, k := range slices.Sorted(maps.Keys(by)) {
		out = append(out, viaGroup{via: k, paths: by[k]})
	}
	return out
}

func viaSuffix(via string) string {
	if via == "" {
		return ""
	}
	return " (via " + via + ")"
}

// SetOrigins is the exported provenance of one profile's operator entries.
type SetOrigins struct{ o origins }

// ProfileSetOrigins computes, from the policy as written, which set each of the
// profile's expanded operator entries comes from. An entry the profile also
// lists itself has no set origin. A profile without sets yields empty origins.
func ProfileSetOrigins(src contract.Policy, profile string) *SetOrigins {
	spec, ok := src.Profiles[profile]
	if !ok || len(spec.Secrets.Use.Sets) == 0 {
		return &SetOrigins{}
	}
	return &SetOrigins{o: profileOrigins(src.SecretSets, spec)}
}

// Of returns "set:<name>" (comma-joined, sorted) for an entry that only a set
// grants, or "" when the profile lists it itself.
func (s *SetOrigins) Of(ask bool, entry string) string {
	if s == nil || s.o.op == nil {
		return ""
	}
	if ask {
		return s.o.of(listApprove, entry)
	}
	return s.o.of(listOperator, entry)
}
