// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package secretdelete

import (
	"slices"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

// setUsers returns, per secret set, the sorted profiles that use it.
func setUsers(pol contract.Policy) map[string][]string {
	users := map[string][]string{}
	for pn, spec := range pol.Profiles {
		for _, sn := range spec.Secrets.Use.Sets {
			users[sn] = append(users[sn], pn)
		}
	}
	for _, v := range users {
		slices.Sort(v)
	}
	return users
}

// newGuard returns a test for an approval entry that still holds back a
// wildcard grant: removing it would let a secret later created at that path be
// used without approval. Only the approve_operator_paths lists can guard.
// profiles are the profiles a set entry affects (ignored for a profile's own list).
func newGuard(pol contract.Policy) func(ref Ref, e string, profiles []string) bool {
	wild := map[string][]*policy.Glob{}
	for pn, spec := range pol.Profiles {
		for _, e := range policy.ExpandSpec(pol.SecretSets, spec).Secrets.Use.OperatorPaths {
			if g, err := policy.CompileGlob("/" + e); err == nil && isWild(e) {
				wild[pn] = append(wild[pn], g)
			}
		}
	}
	return func(ref Ref, e string, profiles []string) bool {
		if ref.List != ListUseApproveOperator && ref.List != SetApproveOperator {
			return false
		}
		if ref.Profile != "" {
			profiles = []string{ref.Profile}
		}
		for _, pn := range profiles {
			for _, g := range wild[pn] {
				if g.Match("/" + e) {
					return true
				}
			}
		}
		return false
	}
}

// editLists runs filter over every path list a delete or a clean-up may edit
// (the five lists of each profile, the two lists of each set) and returns the
// edited copy of pol. A create or rotate block that lost its last path also
// loses its activate setting: the policy compiler refuses activate without
// paths. cleared names those blocks. pol is not modified.
func editLists(pol contract.Policy, keepCreate bool, users map[string][]string, filter func(ref Ref, tier string, entries, profiles []string) []string) (contract.Policy, []string) {
	var cleared []string
	next := pol
	next.Profiles = make(map[string]contract.ProfileSpec, len(pol.Profiles))
	for name, spec := range pol.Profiles {
		rules := spec.Secrets
		orig := rules
		for _, ld := range profileLists {
			if ld.name == ListCreate && keepCreate {
				continue
			}
			p := ld.get(&rules)
			*p = filter(Ref{List: ld.name, Profile: name}, ld.tier(orig), *p, nil)
		}
		if len(orig.Create.Paths) > 0 && len(rules.Create.Paths) == 0 && rules.Create.Activate != "" {
			rules.Create.Activate = ""
			cleared = append(cleared, "profile "+name+" create")
		}
		if len(orig.Rotate.Paths) > 0 && len(rules.Rotate.Paths) == 0 && rules.Rotate.Activate != "" {
			rules.Rotate.Activate = ""
			cleared = append(cleared, "profile "+name+" rotate")
		}
		spec.Secrets = rules
		next.Profiles[name] = spec
	}
	if len(pol.SecretSets) > 0 {
		next.SecretSets = make(map[string]contract.SecretSet, len(pol.SecretSets))
		for name, set := range pol.SecretSets {
			set.OperatorPaths = filter(Ref{List: SetOperator, Set: name}, "immediate", set.OperatorPaths, users[name])
			set.ApproveOperatorPaths = filter(Ref{List: SetApproveOperator, Set: name}, "approve", set.ApproveOperatorPaths, users[name])
			next.SecretSets[name] = set
		}
	}
	return next, cleared
}
