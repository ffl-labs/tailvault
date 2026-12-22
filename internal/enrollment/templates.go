// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package enrollment implements one-request agent enrollment
// (docs/design/agent-enrollment-one-request.md): the request lifecycle, the
// built-in templates, the server-computed plan (summary, widening flags and
// diff) and approval, which applies a profile and the agent identity binding
// atomically under the policy-apply discipline.
//
// Nothing here trusts the agent: it can only point at a profile or a built-in
// template, and every byte of policy is produced on the server.
package enrollment

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Template is a built-in, versioned expansion to an ordinary ProfileSpec. It
// cannot emit enrollment: auto, allow_reveal, static or ssh_cert leases.
type Template struct {
	Name    string
	Version int
	// Doc is the one-line description shown to operators.
	Doc string
	// Build expands the template. pol is the active policy (the services and
	// leases it may reference); agent is the request's name; tag is the
	// enrollment tag every profile is pinned to.
	Build func(p contract.EnrollmentParams, agent, tag string, pol contract.Policy) (contract.ProfileSpec, error)
	// AgentTTL bounds the life of every agent approved through the template: approval sets
	// agents.expires_at to approval + AgentTTL (ADR §4.2 key_ttl). Zero means no bound. It lives on
	// the agent row, not in the profile, because key_ttl is an enrollment: auto setting.
	AgentTTL time.Duration
}

// Ref is "name@version", recorded in the plan binding.
func (t Template) Ref() string { return fmt.Sprintf("%s@%d", t.Name, t.Version) }

// Templates are the built-ins, by name (ADR §4.2).
var Templates = map[string]Template{
	"builder-namespace-only": {Name: "builder-namespace-only", Version: 1,
		Doc:   "Create, rotate and use secrets under one namespace only. No services, no leases.",
		Build: buildBuilder},
	"hermes-like": {Name: "hermes-like", Version: 1,
		Doc:   "Builder namespace plus every (or the listed) service: read all, write 600/h, DELETE needs approval.",
		Build: buildHermesLike},
	"ci": {Name: "ci", Version: 1,
		Doc:   "Listed services (GET/POST, 300/h), listed dynamic leases (30 min), 24 h key lifetime.",
		Build: buildCI, AgentTTL: ciKeyTTL},
}

// TemplateNames lists the built-in template names, sorted.
func TemplateNames() []string { return slices.Sorted(maps.Keys(Templates)) }

var (

	// namespaceRe: literal path segments only; no wildcards, no leading slash.
	namespaceRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*$`)
	// svcNameRe matches the policy name rule so a bad list entry is refused early.
	svcNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
)

func profileUnknown() error {
	return contract.EnrollProblem(contract.CodeProfileUnknown, contract.EnrollSitAny, contract.EnrollVars{})
}

func invalid(format string, a ...any) error {
	return contract.NewProblem(contract.CodeInvalidRequest, fmt.Sprintf(format, a...))
}

// namespaceOf validates the namespace parameter (default agents/<agent>).
func namespaceOf(p contract.EnrollmentParams, agent string) (string, error) {
	ns := p.Namespace
	if ns == "" {
		ns = "agents/" + agent
	}
	if len(ns) > 128 || !namespaceRe.MatchString(ns) || strings.Contains(ns, "..") {
		return "", invalid("namespace must be literal path segments of [a-z0-9._-] (no wildcards)")
	}
	return ns, nil
}

// Namespace is the folder an agent owns by default (agents/<agent>), validated
// by the same rule as an enrollment namespace.
func Namespace(agent string) (string, error) { return namespaceOf(contract.EnrollmentParams{}, agent) }

// NamespaceRules is the secrets rule template for a namespace. The own-folder
// access change (docs/design/policy-ux.md §3.3) reuses it rather than copy it.
func NamespaceRules(ns string) contract.SecretRules { return namespaceRules(ns) }

func namespaceRules(ns string) contract.SecretRules {
	g := []string{ns + "/**"}
	return contract.SecretRules{
		Create:     contract.SecretWrite{Paths: slices.Clone(g), Activate: contract.ActivateApprove},
		Rotate:     contract.SecretWrite{Paths: slices.Clone(g), Activate: contract.ActivateApprove},
		Use:        contract.SecretUse{Paths: slices.Clone(g)},
		Kinds:      []string{string(contract.SecretAPIKey), string(contract.SecretPassword), string(contract.SecretGeneric)},
		Rate:       contract.Rate{N: 60, Per: time.Hour},
		MaxSecrets: 100,
	}
}

func baseSpec(tag string) contract.ProfileSpec {
	return contract.ProfileSpec{
		Tailnet:    contract.TailnetMatch{Tags: []string{tag}},
		Enrollment: contract.EnrollApprove,
		Services:   map[string]contract.ServiceRules{},
	}
}

// services resolves the service list: the given names (each must exist) or,
// when none are given and def is true, every defined service.
func services(p contract.EnrollmentParams, pol contract.Policy, def bool) ([]string, error) {
	names := slices.Clone(p.Services)
	if len(names) == 0 && def {
		names = slices.Collect(maps.Keys(pol.Services))
	}
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) > 32 {
		return nil, invalid("at most 32 services")
	}
	for _, n := range names {
		if !svcNameRe.MatchString(n) {
			return nil, invalid("service names must match %s", svcNameRe)
		}
		if _, ok := pol.Services[n]; !ok {
			return nil, profileUnknown() // a missing service fails the whole plan, nothing is applied
		}
	}
	return names, nil
}

func buildBuilder(p contract.EnrollmentParams, agent, tag string, _ contract.Policy) (contract.ProfileSpec, error) {
	if len(p.Services) > 0 || len(p.Leases) > 0 {
		return contract.ProfileSpec{}, invalid("builder-namespace-only takes only the namespace parameter")
	}
	ns, err := namespaceOf(p, agent)
	if err != nil {
		return contract.ProfileSpec{}, err
	}
	s := baseSpec(tag)
	s.Secrets = namespaceRules(ns)
	return s, nil
}

func buildHermesLike(p contract.EnrollmentParams, agent, tag string, pol contract.Policy) (contract.ProfileSpec, error) {
	if len(p.Leases) > 0 {
		return contract.ProfileSpec{}, invalid("hermes-like grants no leases")
	}
	ns, err := namespaceOf(p, agent)
	if err != nil {
		return contract.ProfileSpec{}, err
	}
	svcs, err := services(p, pol, true)
	if err != nil {
		return contract.ProfileSpec{}, err
	}
	s := baseSpec(tag)
	s.Secrets = namespaceRules(ns)
	for _, n := range svcs {
		s.Services[n] = contract.ServiceRules{
			Allow: []contract.Rule{
				{Methods: []string{"GET"}, Paths: []string{"/**"}},
				{Methods: []string{"POST", "PUT", "PATCH"}, Paths: []string{"/**"}},
			},
			Approve: []contract.Rule{{Methods: []string{"DELETE"}, Paths: []string{"/**"}}},
			Rate:    contract.Rate{N: 600, Per: time.Hour},
		}
	}
	return s, nil
}

const (
	ciLeaseTTL    = 30 * time.Minute
	ciLeaseMaxTTL = 4 * time.Hour
	ciKeyTTL      = 24 * time.Hour
)

func buildCI(p contract.EnrollmentParams, agent, tag string, pol contract.Policy) (contract.ProfileSpec, error) {
	svcs, err := services(p, pol, false)
	if err != nil {
		return contract.ProfileSpec{}, err
	}
	if len(svcs) == 0 {
		return contract.ProfileSpec{}, invalid("ci requires params.services")
	}
	s := baseSpec(tag)
	for _, n := range svcs {
		s.Services[n] = contract.ServiceRules{
			Allow: []contract.Rule{{Methods: []string{"GET", "POST"}, Paths: []string{"/**"}}},
			Rate:  contract.Rate{N: 300, Per: time.Hour},
		}
	}
	if p.Namespace != "" {
		ns, err := namespaceOf(p, agent)
		if err != nil {
			return contract.ProfileSpec{}, err
		}
		s.Secrets = namespaceRules(ns)
	}
	if len(p.Leases) > 0 {
		s.Leases = map[string]contract.LeaseSpec{}
		for _, name := range slices.Compact(slices.Sorted(slices.Values(p.Leases))) {
			l, ok := dynamicLease(pol, name)
			if !ok {
				return contract.ProfileSpec{}, profileUnknown()
			}
			s.Leases[name] = l
		}
	}
	s.KeyTTL = 0 // key_ttl only applies to enrollment: auto, which a template never emits
	return s, nil
}

// dynamicLease copies the definition of a named dynamic lease that an existing
// profile already defines (admin DSN and role come from the operator's
// policy, never from the agent), with the TTLs capped. Only dynamic leases
// qualify; static and ssh_cert never come from a template. When profiles
// disagree on the definition, none is chosen.
func dynamicLease(pol contract.Policy, name string) (contract.LeaseSpec, bool) {
	var found *contract.LeaseSpec
	for _, pn := range slices.Sorted(maps.Keys(pol.Profiles)) {
		l, ok := pol.Profiles[pn].Leases[name]
		if !ok || l.Mode != contract.LeaseDynamic || l.Secret == "" || l.Role == "" {
			continue
		}
		if found != nil && (found.Secret != l.Secret || found.Role != l.Role) {
			return contract.LeaseSpec{}, false
		}
		c := l
		found = &c
	}
	if found == nil {
		return contract.LeaseSpec{}, false
	}
	out := *found
	out.Name = ""
	out.TTL = contract.Duration(min(found.TTL.D(), ciLeaseTTL))
	if out.TTL <= 0 {
		out.TTL = contract.Duration(ciLeaseTTL)
	}
	out.MaxTTL = contract.Duration(min(max(found.MaxTTL.D(), out.TTL.D()), ciLeaseMaxTTL))
	out.PublicKey, out.Reason, out.Principals = "", "", nil
	return out, true
}
