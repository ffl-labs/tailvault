// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract

import "slices"

// ExpandSecretSets returns p with every profile's secrets.use.sets replaced by
// the entries of the named sets, and the top-level secret_sets removed: the
// result is "set-free". It is the one implementation of set expansion;
// policy.Expand is the same function under the name the policy package's
// consumers use, and it lives here so packages that policy imports
// (secretwrite) can expand too.
//
// Semantics (docs/design/policy-ux.md §6.3):
//   - the expanded operator_paths / approve_operator_paths are the profile's own
//     entries followed by each named set's entries, in the order written,
//     de-duplicated; an entry already present is not repeated;
//   - the engine's "approval wins" rule then holds across the union, because
//     both lists are plain lists: an approve entry from a set beats an
//     operator_paths entry of the profile and the reverse;
//   - a set name that is not defined contributes nothing (the compiler rejects
//     such a document; expansion fails closed, never open);
//   - expansion is idempotent and does not touch a policy that uses no sets:
//     the result of expanding it is equal to it.
//
// The input is not modified.
func ExpandSecretSets(p Policy) Policy {
	out := p
	out.SecretSets = nil
	if p.Profiles == nil {
		return out
	}
	out.Profiles = make(map[string]ProfileSpec, len(p.Profiles))
	for name, spec := range p.Profiles {
		out.Profiles[name] = ExpandProfileSets(p.SecretSets, spec)
	}
	return out
}

// ExpandProfileSets is ExpandSecretSets for one profile spec, given the
// document's sets. The spec's maps and slices other than Secrets.Use are
// shared with the input; the use lists are fresh.
func ExpandProfileSets(sets map[string]SecretSet, spec ProfileSpec) ProfileSpec {
	use := &spec.Secrets.Use
	if len(use.Sets) == 0 {
		return spec
	}
	op := slices.Clone(use.OperatorPaths)
	ask := slices.Clone(use.ApproveOperatorPaths)
	for _, name := range use.Sets {
		s, ok := sets[name]
		if !ok {
			continue
		}
		for _, e := range s.OperatorPaths {
			if !slices.Contains(op, e) {
				op = append(op, e)
			}
		}
		for _, e := range s.ApproveOperatorPaths {
			if !slices.Contains(ask, e) {
				ask = append(ask, e)
			}
		}
	}
	use.OperatorPaths, use.ApproveOperatorPaths, use.Sets = op, ask, nil
	return spec
}
