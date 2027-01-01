// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy

import (
	"slices"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// RotatableBy lists, sorted, the profiles whose secrets.rotate.paths match
// secretPath. A rotate rule puts a new version on an existing secret whatever
// its origin, so a secret that an operator wrote and that sits under such a
// rule can be replaced by every agent of that profile.
func RotatableBy(pol contract.Policy, secretPath string) []string {
	var out []string
	for name, spec := range pol.Profiles {
		for _, pat := range spec.Secrets.Rotate.Paths {
			g, err := CompileGlob("/" + pat)
			// A pattern that does not compile is treated as matching: fail closed.
			if err != nil || g.Match("/"+secretPath) {
				out = append(out, name)
				break
			}
		}
	}
	slices.Sort(out)
	return out
}

// OperatorLanding is the one check behind every place an operator-owned secret
// can arrive at a path: create, import, encrypted folder transfer and restore.
// It returns "" when no profile can rotate path, and otherwise one plain-words
// sentence naming the profiles. It only reports: each caller chooses whether
// to show the sentence as a warning or to refuse the write. Create, import and
// transfer warn; move has its own access check, which refuses.
func OperatorLanding(pol contract.Policy, secretPath string) string {
	return OperatorLandingDetail(secretPath, RotatableBy(pol, secretPath))
}

// OperatorLandingDetail words the sentence for an already computed profile list.
func OperatorLandingDetail(secretPath string, profiles []string) string {
	if len(profiles) == 0 {
		return ""
	}
	return secretPath + " is in a folder where agents of profile " + strings.Join(profiles, ", ") +
		" can write new versions, so an agent could replace this secret. " +
		"Keep it there only if that is intended; otherwise choose a folder no agent can write to"
}
