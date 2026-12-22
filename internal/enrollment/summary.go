// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package enrollment

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Widening flags (ADR §4.3). A first approval always needs step-up, so a flag
// only changes what the card highlights; the set is closed and rendered by the
// console from the same strings.
const (
	FlagNewProfile      = "new_profile"
	FlagServiceAccess   = "service_access"
	FlagManyServices    = "many_services"
	FlagWriteMethods    = "write_methods"
	FlagDeleteMethod    = "delete_method"
	FlagWildcardPath    = "wildcard_path"
	FlagNoApproval      = "no_approval"
	FlagSecretWrite     = "secret_write"
	FlagLeasePrefix     = "lease_" // + mode
	FlagAllowReveal     = "allow_reveal"
	FlagEnrollmentAuto  = "enrollment_auto"
	FlagPinBypass       = "pin_bypass"
	FlagSharedProfile   = "shared_profile"
	FlagOperatorOverrid = "operator_override"
)

func join(v []string) string { return strings.Join(v, ", ") }

func rulesText(rs []contract.Rule) string {
	parts := make([]string, 0, len(rs))
	for _, r := range rs {
		parts = append(parts, join(r.Methods)+" "+join(r.Paths))
	}
	return strings.Join(parts, "; ")
}

// SummarizeAgent is Summarize plus what approval adds on the agent row: today only the template's
// bound on the agent's lifetime, so the operator sees "expires after 24h" before approving.
func SummarizeAgent(p contract.ProfileSpec, agentTTL time.Duration) []string {
	out := Summarize(p)
	if agentTTL > 0 {
		out = append(out, "Agent access expires "+ttlText(agentTTL)+" after approval")
	}
	return out
}

func ttlText(d time.Duration) string {
	if d%time.Hour == 0 {
		return strconv.Itoa(int(d/time.Hour)) + "h"
	}
	return d.String()
}

// Summarize renders a profile's effective access as human-readable lines: one
// per capability class. It is a pure function shared with the policy screen so
// the wording is the same everywhere. TestSummarizeCoversProfileSpec fails when
// a ProfileSpec field is added without a rendering here (or a flag in Widens),
// so a capability can never be granted by a screen that does not show it.
//
// Summarize describes the spec it is given. A profile that takes operator
// secrets from named sets must be passed through policy.ExpandSpec first (the
// plan builder does), so the set entries are listed like the profile's own. A
// spec that still carries use.sets is summarised as unexpanded rather than
// silently showing less: the line below says so.
func Summarize(p contract.ProfileSpec) []string {
	var out []string
	if len(p.Tailnet.Tags) > 0 {
		out = append(out, "Nodes tagged "+join(p.Tailnet.Tags)+" only")
	}
	if p.Enrollment != "" && p.Enrollment != contract.EnrollApprove {
		out = append(out, "Enrollment: "+string(p.Enrollment)+" (new keys are admitted without a console approval)")
	}
	if p.KeyTTL != 0 {
		out = append(out, "Agent keys expire after "+p.KeyTTL.D().String())
	}
	if p.AllowReveal {
		out = append(out, "May print lease values (reveal)")
	}
	for _, n := range slices.Sorted(maps.Keys(p.Services)) {
		r := p.Services[n]
		line := n + ":"
		line += " allowed: " + orNone(rulesText(r.Allow))
		if len(r.Approve) > 0 {
			line += "; needs approval: " + rulesText(r.Approve)
		}
		if !r.Rate.IsZero() {
			line += "; rate " + r.Rate.String()
		}
		out = append(out, line)
	}
	for _, n := range slices.Sorted(maps.Keys(p.Leases)) {
		l := p.Leases[n]
		line := fmt.Sprintf("Lease %s: %s, ttl %s", n, l.Mode, l.TTL.D())
		if l.MaxTTL != 0 {
			line += ", max " + l.MaxTTL.D().String()
		}
		if l.Approve {
			line += ", each issue needs approval"
		}
		if l.Role != "" {
			line += ", role " + l.Role
		}
		if l.Secret != "" {
			line += ", secret " + l.Secret
		}
		if len(l.Principals) > 0 {
			line += ", principals " + join(l.Principals)
		}
		out = append(out, line)
	}
	s := p.Secrets
	if len(s.Create.Paths) > 0 || s.Create.Activate != "" {
		out = append(out, "Create secrets under "+orNone(join(s.Create.Paths))+activation(s.Create.Activate))
	}
	if len(s.Rotate.Paths) > 0 || s.Rotate.Activate != "" {
		out = append(out, "Rotate secrets under "+orNone(join(s.Rotate.Paths))+activation(s.Rotate.Activate))
	}
	if len(s.Use.Paths) > 0 {
		out = append(out, "Inject agent-written secrets under "+join(s.Use.Paths)+" into a child process")
	}
	if len(s.Use.OperatorPaths) > 0 {
		out = append(out, "Inject operator secrets under "+join(s.Use.OperatorPaths)+" into a child process")
	}
	if len(s.Use.ApproveOperatorPaths) > 0 {
		out = append(out, "Inject operator secrets under "+join(s.Use.ApproveOperatorPaths)+" after approval each time")
	}
	if len(s.Use.FromProfiles) > 0 {
		out = append(out, "Inject secrets written by other profiles ("+join(s.Use.FromProfiles)+") into a child process")
	}
	if len(s.Use.Sets) > 0 {
		out = append(out, "Inject operator secrets from named sets ("+join(s.Use.Sets)+"): their entries are not expanded in this summary")
	}
	if len(s.Kinds) > 0 {
		out = append(out, "Secret kinds: "+join(s.Kinds))
	}
	if !s.Rate.IsZero() {
		out = append(out, "Secret writes limited to "+s.Rate.String())
	}
	if s.MaxSecrets != 0 {
		out = append(out, fmt.Sprintf("At most %d secrets under its create paths", s.MaxSecrets))
	}
	return out
}

func orNone(s string) string {
	if s == "" {
		return "(nothing)"
	}
	return s
}

func activation(a string) string {
	if a == "" {
		return ""
	}
	return " (" + a + ")"
}

var readMethods = []string{"GET", "HEAD", "OPTIONS"}

// Widens returns the flags describing what a profile can do, in stable order.
// It looks only at the spec (expanded by the caller: a spec that still names
// sets raises secret_write, never fewer flags); context flags (new_profile, pin_bypass,
// shared_profile, operator_override) are added by the plan builder.
func Widens(p contract.ProfileSpec) []string {
	var f []string
	add := func(s string) {
		if !slices.Contains(f, s) {
			f = append(f, s)
		}
	}
	if len(p.Services) > 0 {
		add(FlagServiceAccess)
	}
	if len(p.Services) > 5 {
		add(FlagManyServices)
	}
	for _, r := range p.Services {
		if len(r.Allow) > 0 {
			add(FlagNoApproval)
		}
		for _, rule := range append(slices.Clone(r.Allow), r.Approve...) {
			for _, m := range rule.Methods {
				if !slices.Contains(readMethods, m) {
					add(FlagWriteMethods)
				}
				if m == "DELETE" {
					add(FlagDeleteMethod)
				}
			}
			for _, pt := range rule.Paths {
				if strings.Contains(pt, "**") {
					add(FlagWildcardPath)
				}
			}
		}
	}
	s := p.Secrets
	if len(s.Create.Paths) > 0 || len(s.Rotate.Paths) > 0 || len(s.Use.Paths) > 0 || len(s.Use.OperatorPaths) > 0 || len(s.Use.ApproveOperatorPaths) > 0 || len(s.Use.FromProfiles) > 0 || len(s.Use.Sets) > 0 {
		add(FlagSecretWrite)
	}
	for _, l := range p.Leases {
		add(FlagLeasePrefix + string(l.Mode))
	}
	if p.AllowReveal {
		add(FlagAllowReveal)
	}
	if p.Enrollment == contract.EnrollAuto {
		add(FlagEnrollmentAuto)
	}
	slices.Sort(f)
	return f
}
