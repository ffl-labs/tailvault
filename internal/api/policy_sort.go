// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"slices"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// comparePolicyPaths orders secret path globs for the stored policy. It
// compares segment by segment (split on "/"), each segment byte-wise and
// case-sensitive. A bare "*" segment sorts before "**", and both before any
// literal segment at the same level, so "a/b/*" precedes "a/b/x". A folder is
// never split from its children by a character that sorts between "-" and
// "/". A path that is a prefix of another comes first.
func comparePolicyPaths(a, b string) int {
	as, bs := strings.Split(a, "/"), strings.Split(b, "/")
	for i := 0; i < len(as) && i < len(bs); i++ {
		if c := compareSegment(as[i], bs[i]); c != 0 {
			return c
		}
	}
	return len(as) - len(bs)
}

func segmentRank(s string) int {
	switch s {
	case "*":
		return 0
	case "**":
		return 1
	}
	return 2
}

func compareSegment(a, b string) int {
	if ra, rb := segmentRank(a), segmentRank(b); ra != rb {
		return ra - rb
	}
	return strings.Compare(a, b)
}

// sortedPaths returns a sorted copy of paths without exact repeats. A nil or
// empty list is returned as is, so omitted fields stay omitted.
func sortedPaths(paths []string) []string {
	if len(paths) == 0 {
		return paths
	}
	out := slices.Clone(paths)
	slices.SortStableFunc(out, comparePolicyPaths)
	return slices.Compact(out)
}

// sortPolicyPaths returns p with its secret path lists sorted and
// de-duplicated: use.paths, use.operator_paths, use.approve_operator_paths,
// rotate.paths and create.paths per profile, and both lists of every secret
// set. Those lists are any-match, so order never changes a decision. Service
// rules, leases, kinds, rates and use.sets are returned untouched: service
// rule order is meaningful. p itself is not modified.
func sortPolicyPaths(p contract.Policy) contract.Policy {
	if len(p.Profiles) > 0 {
		profiles := make(map[string]contract.ProfileSpec, len(p.Profiles))
		for name, spec := range p.Profiles {
			s := &spec.Secrets
			s.Create.Paths = sortedPaths(s.Create.Paths)
			s.Rotate.Paths = sortedPaths(s.Rotate.Paths)
			s.Use.Paths = sortedPaths(s.Use.Paths)
			s.Use.OperatorPaths = sortedPaths(s.Use.OperatorPaths)
			s.Use.ApproveOperatorPaths = sortedPaths(s.Use.ApproveOperatorPaths)
			profiles[name] = spec
		}
		p.Profiles = profiles
	}
	if len(p.SecretSets) > 0 {
		sets := make(map[string]contract.SecretSet, len(p.SecretSets))
		for name, set := range p.SecretSets {
			set.OperatorPaths = sortedPaths(set.OperatorPaths)
			set.ApproveOperatorPaths = sortedPaths(set.ApproveOperatorPaths)
			sets[name] = set
		}
		p.SecretSets = sets
	}
	return p
}
