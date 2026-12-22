// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Direction says whether a change grants more, less, or neither.
type Direction string

const (
	Widened  Direction = "widened"  // grants more access / weakens a control
	Narrowed Direction = "narrowed" // grants less access / tightens a control
	Changed  Direction = "changed"  // neither clearly more nor less
)

// Change is one semantic difference between two policies.
type Change struct {
	Scope     string    `json:"scope"` // "profile" or "service"
	Kind      string    `json:"kind"`  // stable machine id, e.g. grant_added
	Direction Direction `json:"direction"`
	Profile   string    `json:"profile,omitempty"`
	Service   string    `json:"service,omitempty"`
	Subject   string    `json:"subject,omitempty"` // lease name, field name
	Summary   string    `json:"summary"`           // human sentence
	// Via is "set:<name>" (comma-joined when several sets carry the entry) when
	// the operator-path entries this row is about came from a secret set rather
	// than from the profile's own lists. Empty otherwise.
	Via string `json:"via,omitempty"`
}

// DiffDocs parses both documents and diffs them.
func DiffDocs(oldDoc, newDoc []byte) ([]Change, []contract.ValidationError) {
	o, errs := CompileDoc(oldDoc)
	if len(errs) > 0 {
		return nil, prefixErrs("old", errs)
	}
	n, errs := CompileDoc(newDoc)
	if len(errs) > 0 {
		return nil, prefixErrs("new", errs)
	}
	return Diff(o.source, n.source), nil
}

func prefixErrs(which string, in []contract.ValidationError) []contract.ValidationError {
	out := slices.Clone(in)
	for i := range out {
		out[i].Message = which + " policy: " + out[i].Message
	}
	return out
}

// Diff returns the semantic changes from a to b in a stable order. It compares
// effective grants (tier, method, path pattern), so reordering or regrouping
// rules is not a change, while "claude-code-builder gains DELETE on github" is.
// Overlap between different glob patterns is not resolved: patterns are
// compared as written.
//
// Diff compares the EXPANDED policies: a and b may carry secret sets or not,
// and a profile whose operator paths come from sets is compared on what it can
// release. Editing a set therefore yields one row per affected profile, with
// Via naming the set.
func Diff(a, b contract.Policy) []Change {
	oa, ob := allOrigins(a), allOrigins(b)
	a, b = Expand(a), Expand(b)
	var out []Change
	names := union(slices.Collect(maps.Keys(a.Profiles)), slices.Collect(maps.Keys(b.Profiles)))
	for _, name := range names {
		pa, okA := a.Profiles[name]
		pb, okB := b.Profiles[name]
		switch {
		case !okA:
			out = append(out, diffProfileAdded(name, pb, ob[name])...)
		case !okB:
			out = append(out, Change{Scope: "profile", Kind: "profile_removed", Direction: Narrowed, Profile: name,
				Summary: fmt.Sprintf("profile %s removed", name)})
		default:
			out = append(out, diffProfile(name, pa, pb, oa[name], ob[name])...)
		}
	}
	for _, name := range union(slices.Collect(maps.Keys(a.Services)), slices.Collect(maps.Keys(b.Services))) {
		sa, okA := a.Services[name]
		sb, okB := b.Services[name]
		switch {
		case !okA:
			out = append(out, Change{Scope: "service", Kind: "service_added", Direction: Changed, Service: name,
				Summary: fmt.Sprintf("service %s added (%s)", name, sb.Upstream)})
		case !okB:
			out = append(out, Change{Scope: "service", Kind: "service_removed", Direction: Changed, Service: name,
				Summary: fmt.Sprintf("service %s removed", name)})
		default:
			out = append(out, diffService(name, sa, sb)...)
		}
	}
	slices.SortStableFunc(out, func(x, y Change) int {
		return cmp.Or(
			cmp.Compare(x.Scope, y.Scope), cmp.Compare(x.Profile, y.Profile), cmp.Compare(x.Service, y.Service),
			cmp.Compare(x.Subject, y.Subject), cmp.Compare(x.Kind, y.Kind), cmp.Compare(x.Via, y.Via), cmp.Compare(x.Summary, y.Summary))
	})
	return out
}

func union(a, b []string) []string {
	s := append(slices.Clone(a), b...)
	slices.Sort(s)
	return slices.Compact(s)
}

func allOrigins(p contract.Policy) map[string]origins {
	out := make(map[string]origins, len(p.Profiles))
	for name, spec := range p.Profiles {
		if len(spec.Secrets.Use.Sets) > 0 {
			out[name] = profileOrigins(p.SecretSets, spec)
		}
	}
	return out
}

func diffProfileAdded(name string, p contract.ProfileSpec, vb origins) []Change {
	out := []Change{{Scope: "profile", Kind: "profile_added", Direction: Widened, Profile: name,
		Summary: fmt.Sprintf("profile %s added (tags %s, enrollment %s)", name, strings.Join(p.Tailnet.Tags, ","), enrollment(p))}}
	return append(out, diffProfile(name, contract.ProfileSpec{Tailnet: p.Tailnet, Enrollment: enrollment(p), KeyTTL: p.KeyTTL}, p, origins{}, vb)...)
}

func enrollment(p contract.ProfileSpec) contract.EnrollmentMode {
	if p.Enrollment == "" {
		return contract.EnrollApprove
	}
	return p.Enrollment
}

type grant struct{ method, path string }

const (
	tierAllow   = "allow"
	tierApprove = "approve"
)

// effective maps each (method, path) to its strictest tier: approve beats allow.
func effective(r contract.ServiceRules) map[grant]string {
	m := map[grant]string{}
	add := func(rules []contract.Rule, tier string) {
		for _, rule := range rules {
			for _, me := range rule.Methods {
				for _, p := range rule.Paths {
					g := grant{me, p}
					if m[g] != tierApprove {
						m[g] = tier
					}
				}
			}
		}
	}
	add(r.Allow, tierAllow)
	add(r.Approve, tierApprove)
	return m
}

func diffProfile(name string, a, b contract.ProfileSpec, va, vb origins) []Change {
	var out []Change
	add := func(kind string, d Direction, service, subject, format string, args ...any) {
		out = append(out, Change{Scope: "profile", Kind: kind, Direction: d, Profile: name, Service: service, Subject: subject,
			Summary: fmt.Sprintf(format, args...)})
	}
	for _, t := range subtract(b.Tailnet.Tags, a.Tailnet.Tags) {
		add("tag_added", Widened, "", t, "%s now accepts nodes tagged %s", name, t)
	}
	for _, t := range subtract(a.Tailnet.Tags, b.Tailnet.Tags) {
		add("tag_removed", Narrowed, "", t, "%s no longer accepts nodes tagged %s", name, t)
	}
	if ea, eb := enrollment(a), enrollment(b); ea != eb {
		d := Narrowed
		if eb == contract.EnrollAuto {
			d = Widened
		}
		add("enrollment_changed", d, "", "enrollment", "%s enrollment %s → %s", name, ea, eb)
	}
	if a.KeyTTL != b.KeyTTL && enrollment(b) == contract.EnrollAuto {
		d := Narrowed
		if b.KeyTTL > a.KeyTTL {
			d = Widened
		}
		add("key_ttl_changed", d, "", "key_ttl", "%s auto-enrolled key lifetime %s → %s", name, dur(a.KeyTTL), dur(b.KeyTTL))
	}
	if a.AllowReveal != b.AllowReveal {
		if b.AllowReveal {
			add("reveal_enabled", Widened, "", "allow_reveal", "%s gains --reveal (raw lease values may be printed)", name)
		} else {
			add("reveal_disabled", Narrowed, "", "allow_reveal", "%s loses --reveal", name)
		}
	}

	for _, svc := range union(slices.Collect(maps.Keys(a.Services)), slices.Collect(maps.Keys(b.Services))) {
		ra, okA := a.Services[svc]
		rb, okB := b.Services[svc]
		out = append(out, diffGrants(name, svc, effective(ra), effective(rb))...)
		switch {
		case ra.Rate == rb.Rate || !okA || !okB:
			// unchanged, or the whole service is new to this profile (the grant lines say so)
		case rb.Rate.IsZero():
			add("rate_removed", Widened, svc, "rate", "%s on %s: rate limit %s removed (now unlimited)", name, svc, ra.Rate)
		case ra.Rate.IsZero():
			add("rate_added", Narrowed, svc, "rate", "%s on %s: rate limit %s added", name, svc, rb.Rate)
		default:
			d := Narrowed
			if perSecond(rb.Rate) > perSecond(ra.Rate) {
				d = Widened
			}
			add("rate_changed", d, svc, "rate", "%s on %s: rate limit %s → %s", name, svc, ra.Rate, rb.Rate)
		}
	}

	out = append(out, diffSecrets(name, a.Secrets, b.Secrets, va, vb)...)

	for _, ln := range union(slices.Collect(maps.Keys(a.Leases)), slices.Collect(maps.Keys(b.Leases))) {
		la, okA := a.Leases[ln]
		lb, okB := b.Leases[ln]
		switch {
		case !okA:
			ap := ""
			if lb.Approve {
				ap = ", needs approval"
			}
			add("lease_added", Widened, "", ln, "%s gains lease %s (%s, ttl %s%s)", name, ln, lb.Mode, dur(lb.TTL), ap)
		case !okB:
			add("lease_removed", Narrowed, "", ln, "%s loses lease %s", name, ln)
		default:
			out = append(out, diffLease(name, ln, la, lb)...)
		}
	}
	return out
}

func diffGrants(profile, svc string, a, b map[grant]string) []Change {
	type key struct{ kind, method, tier string }
	groups := map[key][]string{}
	for g, tier := range b {
		old, had := a[g]
		switch {
		case !had:
			groups[key{"grant_added", g.method, tier}] = append(groups[key{"grant_added", g.method, tier}], g.path)
		case old != tier && tier == tierApprove:
			groups[key{"now_requires_approval", g.method, tier}] = append(groups[key{"now_requires_approval", g.method, tier}], g.path)
		case old != tier:
			groups[key{"no_longer_requires_approval", g.method, tier}] = append(groups[key{"no_longer_requires_approval", g.method, tier}], g.path)
		}
	}
	for g, tier := range a {
		if _, has := b[g]; !has {
			groups[key{"grant_removed", g.method, tier}] = append(groups[key{"grant_removed", g.method, tier}], g.path)
		}
	}
	var out []Change
	for k, paths := range groups {
		slices.Sort(paths)
		list := strings.Join(paths, ", ")
		c := Change{Scope: "profile", Kind: k.kind, Profile: profile, Service: svc, Subject: k.method}
		with := ""
		if k.tier == tierApprove {
			with = " with approval"
		}
		switch k.kind {
		case "grant_added":
			c.Direction = Widened
			c.Summary = fmt.Sprintf("%s gains %s on %s%s: %s", profile, k.method, svc, with, list)
		case "grant_removed":
			c.Direction = Narrowed
			c.Summary = fmt.Sprintf("%s loses %s on %s%s: %s", profile, k.method, svc, with, list)
		case "now_requires_approval":
			c.Direction = Narrowed
			c.Summary = fmt.Sprintf("%s: %s on %s now requires approval: %s", profile, k.method, svc, list)
		default:
			c.Direction = Widened
			c.Summary = fmt.Sprintf("%s: %s on %s no longer requires approval: %s", profile, k.method, svc, list)
		}
		out = append(out, c)
	}
	return out
}

func diffLease(profile, name string, a, b contract.LeaseSpec) []Change {
	var out []Change
	add := func(kind string, d Direction, format string, args ...any) {
		out = append(out, Change{Scope: "profile", Kind: kind, Direction: d, Profile: profile, Subject: name,
			Summary: fmt.Sprintf("%s lease %s: %s", profile, name, fmt.Sprintf(format, args...))})
	}
	if a.Mode != b.Mode {
		add("lease_mode_changed", Changed, "mode %s → %s", a.Mode, b.Mode)
	}
	if a.Secret != b.Secret {
		add("lease_secret_changed", Changed, "secret %q → %q", a.Secret, b.Secret)
	}
	if a.Role != b.Role {
		add("lease_role_changed", Changed, "role %q → %q", a.Role, b.Role)
	}
	for _, p := range subtract(b.Principals, a.Principals) {
		add("lease_principal_added", Widened, "gains principal %s", p)
	}
	for _, p := range subtract(a.Principals, b.Principals) {
		add("lease_principal_removed", Narrowed, "loses principal %s", p)
	}
	if a.TTL != b.TTL {
		add("lease_ttl_changed", dirUp(b.TTL > a.TTL), "ttl %s → %s", dur(a.TTL), dur(b.TTL))
	}
	if a.MaxTTL != b.MaxTTL {
		add("lease_max_ttl_changed", dirUp(b.MaxTTL > a.MaxTTL), "max_ttl %s → %s", dur(a.MaxTTL), dur(b.MaxTTL))
	}
	if a.Approve != b.Approve {
		if b.Approve {
			add("lease_approval_required", Narrowed, "now requires approval")
		} else {
			add("lease_approval_dropped", Widened, "no longer requires approval")
		}
	}
	return out
}

func diffService(name string, a, b contract.ServiceSpec) []Change {
	var out []Change
	add := func(kind string, d Direction, field, format string, args ...any) {
		out = append(out, Change{Scope: "service", Kind: kind, Direction: d, Service: name, Subject: field,
			Summary: fmt.Sprintf("service %s: %s", name, fmt.Sprintf(format, args...))})
	}
	if a.Upstream != b.Upstream {
		add("service_upstream_changed", Changed, "upstream", "upstream %s → %s", a.Upstream, b.Upstream)
	}
	if !slices.Equal(sorted(a.Hosts), sorted(b.Hosts)) {
		add("service_hosts_changed", Changed, "hosts", "hosts [%s] → [%s]", strings.Join(sorted(a.Hosts), ","), strings.Join(sorted(b.Hosts), ","))
	}
	if a.Inject != b.Inject {
		add("service_inject_changed", Changed, "inject", "credential injection changed")
	}
	if a.Secret != b.Secret {
		add("service_secret_changed", Changed, "secret", "secret %s → %s", a.Secret, b.Secret)
	}
	if a.Internal != b.Internal {
		add("service_internal_changed", dirUp(b.Internal), "internal", "internal %t → %t", a.Internal, b.Internal)
	}
	if !slices.Equal(sorted(a.DenyQuery), sorted(b.DenyQuery)) {
		add("service_deny_query_changed", Changed, "deny_query", "deny_query [%s] → [%s]", strings.Join(sorted(a.DenyQuery), ","), strings.Join(sorted(b.DenyQuery), ","))
	}
	if a.LogBodies != b.LogBodies {
		add("service_log_bodies_changed", Changed, "log_bodies", "log_bodies %t → %t", a.LogBodies, b.LogBodies)
	}
	return out
}

func dirUp(up bool) Direction {
	if up {
		return Widened
	}
	return Narrowed
}

func perSecond(r contract.Rate) float64 { return float64(r.N) / r.Per.Seconds() }

func sorted(s []string) []string { s = slices.Clone(s); slices.Sort(s); return s }

// subtract returns the elements of a not in b, sorted.
func subtract(a, b []string) []string {
	var out []string
	for _, x := range sorted(a) {
		if !slices.Contains(b, x) && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func dur(d contract.Duration) string {
	if d == 0 {
		return "none"
	}
	s := time.Duration(d).String()
	s = strings.TrimSuffix(s, "m0s")
	if strings.HasSuffix(s, "h0") { // "1h0m0s" lost its "m0s" above
		return strings.TrimSuffix(s, "0")
	}
	if s != time.Duration(d).String() {
		return s + "m"
	}
	return strings.TrimSuffix(s, "h0m")
}

// FormatDiff renders changes one per line: "+" widened, "-" narrowed, "~"
// other. It returns "" for an empty diff.
func FormatDiff(changes []Change) string {
	var sb strings.Builder
	for _, c := range changes {
		sym := "~"
		switch c.Direction {
		case Widened:
			sym = "+"
		case Narrowed:
			sym = "-"
		}
		sb.WriteString(sym + " " + c.Summary + "\n")
	}
	return sb.String()
}

// diffSecrets reports changes to a profile's agent secret-write rules (S26).
//
// a and b are Expand-ed; va and vb say which set each expanded operator entry
// came from (zero origins for a profile with no sets).
func diffSecrets(name string, a, b contract.SecretRules, va, vb origins) []Change {
	var out []Change
	add := func(kind string, d Direction, subject, format string, args ...any) {
		out = append(out, Change{Scope: "profile", Kind: kind, Direction: d, Profile: name, Subject: subject,
			Summary: fmt.Sprintf(format, args...)})
	}
	// addVia is add for operator-path rows: the row is about entries that all
	// came from the same set (or are all the profile's own), and says so.
	addVia := func(kind string, d Direction, subject, via, format string, args ...any) {
		out = append(out, Change{Scope: "profile", Kind: kind, Direction: d, Profile: name, Subject: subject, Via: via,
			Summary: fmt.Sprintf(format, args...) + viaSuffix(via)})
	}
	for _, op := range []struct {
		name string
		a, b contract.SecretWrite
	}{{"create", a.Create, b.Create}, {"rotate", a.Rotate, b.Rotate}} {
		if added := subtract(op.b.Paths, op.a.Paths); len(added) > 0 {
			add("secret_"+op.name+"_added", Widened, op.name, "%s may now %s secrets at: %s (activation: %s)", name, op.name, strings.Join(added, ", "), orDefault(op.b.Activate))
		}
		if gone := subtract(op.a.Paths, op.b.Paths); len(gone) > 0 {
			add("secret_"+op.name+"_removed", Narrowed, op.name, "%s may no longer %s secrets at: %s", name, op.name, strings.Join(gone, ", "))
		}
		if len(op.a.Paths) > 0 && len(op.b.Paths) > 0 && orDefault(op.a.Activate) != orDefault(op.b.Activate) {
			d := Narrowed
			if op.b.Activate == contract.ActivateAuto {
				d = Widened
			}
			add("secret_"+op.name+"_activation", d, op.name, "%s secret %s activation %s → %s", name, op.name, orDefault(op.a.Activate), orDefault(op.b.Activate))
		}
	}
	if added := subtract(b.Use.Paths, a.Use.Paths); len(added) > 0 {
		add("secret_use_added", Widened, "use", "%s may now inject agent-written secrets into child processes at: %s", name, strings.Join(added, ", "))
	}
	if gone := subtract(a.Use.Paths, b.Use.Paths); len(gone) > 0 {
		add("secret_use_removed", Narrowed, "use", "%s may no longer inject secrets at: %s", name, strings.Join(gone, ", "))
	}
	if added := subtract(b.Use.FromProfiles, a.Use.FromProfiles); len(added) > 0 {
		add("secret_use_from_added", Widened, "use", "%s may now inject agent-written secrets written by profile(s): %s", name, strings.Join(added, ", "))
	}
	if gone := subtract(a.Use.FromProfiles, b.Use.FromProfiles); len(gone) > 0 {
		add("secret_use_from_removed", Narrowed, "use", "%s may no longer inject agent-written secrets written by profile(s): %s", name, strings.Join(gone, ", "))
	}
	viaB := func(list string) func(string) string { return func(e string) string { return vb.of(list, e) } }
	viaA := func(list string) func(string) string { return func(e string) string { return va.of(list, e) } }
	for _, g := range splitByVia(subtract(b.Use.OperatorPaths, a.Use.OperatorPaths), viaB(listOperator)) {
		addVia("secret_use_operator_added", Widened, "use_operator", g.via, "%s may now inject operator-imported secrets into child processes at: %s", name, strings.Join(g.paths, ", "))
	}
	for _, g := range splitByVia(subtract(a.Use.OperatorPaths, b.Use.OperatorPaths), viaA(listOperator)) {
		addVia("secret_use_operator_removed", Narrowed, "use_operator", g.via, "%s may no longer inject operator-imported secrets at: %s", name, strings.Join(g.paths, ", "))
	}
	// approve_operator_paths wins over operator_paths, so the direction of an
	// approve change depends on whether operator_paths also covers the path:
	// lifting approval from a covered path releases it with no human in the
	// loop (widened), and gating a path operator_paths already released is a
	// narrowing.
	for _, g := range splitByVia(subtract(b.Use.ApproveOperatorPaths, a.Use.ApproveOperatorPaths), viaB(listApprove)) {
		gated, fresh := splitCovered(a.Use.OperatorPaths, g.paths)
		if len(fresh) > 0 {
			addVia("secret_use_approve_added", Widened, "use_approve", g.via, "%s may now request approved injection of operator-imported secrets at: %s", name, strings.Join(fresh, ", "))
		}
		if len(gated) > 0 {
			addVia("secret_use_approve_required", Narrowed, "use_approve", g.via, "%s now needs an operator approval to inject: %s", name, strings.Join(gated, ", "))
		}
	}
	for _, g := range splitByVia(subtract(a.Use.ApproveOperatorPaths, b.Use.ApproveOperatorPaths), viaA(listApprove)) {
		freed, dropped := splitCovered(b.Use.OperatorPaths, g.paths)
		if len(dropped) > 0 {
			addVia("secret_use_approve_removed", Narrowed, "use_approve", g.via, "%s may no longer request approved injection at: %s", name, strings.Join(dropped, ", "))
		}
		if len(freed) > 0 {
			addVia("secret_use_approve_lifted", Widened, "use_approve", g.via, "%s may now inject WITHOUT operator approval (still under operator_paths): %s", name, strings.Join(freed, ", "))
		}
	}
	for _, k := range subtract(b.Kinds, a.Kinds) {
		add("secret_kind_added", Widened, k, "%s may now write %s secrets", name, k)
	}
	for _, k := range subtract(a.Kinds, b.Kinds) {
		add("secret_kind_removed", Narrowed, k, "%s may no longer write %s secrets", name, k)
	}
	return out
}

func orDefault(activate string) string {
	if activate == "" {
		return contract.ActivateApprove
	}
	return activate
}

// splitCovered partitions approve_operator_paths entries into those an
// operator_paths glob also matches (treating the entry itself as a path, so
// "a/b/*" is covered by "a/b/*") and the rest.
func splitCovered(operatorGlobs, paths []string) (covered, rest []string) {
	var gs []*Glob
	for _, p := range operatorGlobs {
		if g, err := CompileGlob("/" + p); err == nil {
			gs = append(gs, g)
		}
	}
	for _, p := range paths {
		if globsMatch(gs, p) {
			covered = append(covered, p)
		} else {
			rest = append(rest, p)
		}
	}
	return covered, rest
}
