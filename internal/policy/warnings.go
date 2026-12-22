// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy

import (
	"fmt"
	"maps"
	"slices"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// WarnSecretMissing is the Warning.Kind for a secret reference with no secret
// at that path in the store.
const WarnSecretMissing = "secret_missing"

// Warning is a non-fatal finding about a policy document. Warnings never block
// an apply: policy may be staged before the secrets it references exist.
type Warning struct {
	Kind    string `json:"kind"`              // stable machine id, e.g. secret_missing
	Scope   string `json:"scope"`             // "service", "lease", "profile" or "set"
	Service string `json:"service,omitempty"` // service name (scope=service)
	Profile string `json:"profile,omitempty"` // profile owning the lease (scope=lease)
	Lease   string `json:"lease,omitempty"`   // lease name (scope=lease)
	Set     string `json:"set,omitempty"`     // secret set name (scope=set)
	Secret  string `json:"secret"`            // the referenced secret path (not a secret value)
	Summary string `json:"summary"`           // human sentence
}

// MissingSecrets returns one warning per services.*.secret and lease secret
// reference in p whose path is absent from the store, in a stable order.
// exists reports whether a secret exists at path; an error from it is returned
// so a store outage is not mistaken for "everything is missing".
func MissingSecrets(p contract.Policy, exists func(path string) (bool, error)) ([]Warning, error) {
	// Reads service and lease references today, none of which a set feeds; the
	// expansion is applied anyway so a profile whose secrets come only from
	// sets is never judged on an incomplete picture (secretuse_coverage_test).
	p = Expand(p)
	var out []Warning
	cache := map[string]bool{}
	missing := func(path string) (bool, error) {
		if v, ok := cache[path]; ok {
			return v, nil
		}
		ok, err := exists(path)
		if err != nil {
			return false, err
		}
		cache[path] = !ok
		return !ok, nil
	}
	for _, name := range slices.Sorted(maps.Keys(p.Services)) {
		path := p.Services[name].Secret
		if path == "" {
			continue
		}
		m, err := missing(path)
		if err != nil {
			return nil, err
		}
		if m {
			out = append(out, Warning{Kind: WarnSecretMissing, Scope: "service", Service: name, Secret: path,
				Summary: fmt.Sprintf("service %s: no secret exists at %q; calls will fail until it is created", name, path)})
		}
	}
	for _, pn := range slices.Sorted(maps.Keys(p.Profiles)) {
		leases := p.Profiles[pn].Leases
		for _, ln := range slices.Sorted(maps.Keys(leases)) {
			path := leases[ln].Secret
			if path == "" {
				continue
			}
			m, err := missing(path)
			if err != nil {
				return nil, err
			}
			if m {
				out = append(out, Warning{Kind: WarnSecretMissing, Scope: "lease", Profile: pn, Lease: ln, Secret: path,
					Summary: fmt.Sprintf("lease %s of profile %s: no secret exists at %q; issuing it will fail until it is created", ln, pn, path)})
			}
		}
	}
	return out, nil
}
