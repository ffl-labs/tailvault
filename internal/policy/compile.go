// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy

import (
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

var (
	nameRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	tagRe       = regexp.MustCompile(`^tag:[A-Za-z][A-Za-z0-9-]{0,62}$`)
	roleRe      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,62}$`)
	principalRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	secretRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)
	hostRe      = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	headerRe    = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_` + "`" + `|~-]+$`)

	validMethods = []string{"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"}
	// Headers the broker owns; injecting a secret into them is never valid.
	reservedHeaders = []string{"host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer"}
)

// MaxSSHCertTTL is the longest ssh_cert lease the policy may declare (SPEC §6).
const MaxSSHCertTTL = contract.Duration(10 * time.Minute)

// Compiled is an immutable, validated policy with matchers built. Obtain one
// with Compile or CompileDoc; evaluate with Decide (no rate limiting) or via
// an Engine.
type Compiled struct {
	// policy is the set-free (Expand-ed) policy: what every reader of the
	// compiled policy sees, and what the engine was built from.
	policy contract.Policy
	// source is the same policy as written, secret_sets and use.sets intact
	// (normalised: rule IDs, defaults). Only what must round-trip or explain
	// provenance (export, structured edits, Diff's via) reads it.
	source   contract.Policy
	profiles map[string]*cProfile
}

type cProfile struct {
	spec     contract.ProfileSpec
	services map[string]*cService
	secrets  *cSecrets // nil when the profile declares no secrets rules
}

type cService struct {
	allow, approve []cRule
	rate           contract.Rate
	allowed        []string // "METHOD path" for allow rules, for problem bodies
}

type cRule struct {
	rule    contract.Rule
	methods map[string]bool
	globs   []*Glob
	loose   []*Glob // case-folded patterns, used for approve rules only
}

// matchesLoose reports whether the case-folded, ;param-stripped path matches.
func (r *cRule) matchesLoose(method, loosePath string) bool {
	if !r.methods[method] {
		return false
	}
	for _, g := range r.loose {
		if g.Match(loosePath) {
			return true
		}
	}
	return false
}

func (r *cRule) matches(method, path string) bool {
	if !r.methods[method] {
		return false
	}
	for _, g := range r.globs {
		if g.Match(path) {
			return true
		}
	}
	return false
}

// Policy returns a deep copy of the normalised policy (rule IDs, names and
// defaults filled in) with secret sets EXPANDED: no profile carries use.sets
// and there is no top-level secret_sets. This is the form every runtime and
// display reader consumes; a profile whose secrets come only from sets is not
// empty in it. Use Source for the document as written.
func (c *Compiled) Policy() contract.Policy { return clonePolicy(c.policy) }

// Source returns a deep copy of the normalised policy as written, with
// secret_sets and use.sets still in place. It is for round-tripping a
// document and for naming where an entry came from; anything that decides or
// displays what a profile may do must use Policy (or policy.Expand).
func (c *Compiled) Source() contract.Policy { return clonePolicy(c.source) }

// CompileDoc parses and compiles a YAML document, returning every problem
// found (syntax and semantics) when it is invalid.
func CompileDoc(doc []byte) (*Compiled, []contract.ValidationError) {
	p, lines, errs := parse(doc)
	if len(errs) > 0 {
		return nil, errs
	}
	return compile(p, lines)
}

// Compile validates and compiles an already-built Policy (no source lines).
func Compile(p contract.Policy) (*Compiled, []contract.ValidationError) {
	return compile(clonePolicy(p), nil)
}

type verrs struct {
	list  []contract.ValidationError
	lines lineMap
}

func (v *verrs) add(path, format string, a ...any) {
	line := 0
	for p := path; ; {
		if l, ok := v.lines[p]; ok {
			line = l
			break
		}
		i := strings.LastIndex(p, "/")
		if i < 0 {
			break
		}
		p = p[:i]
	}
	v.list = append(v.list, contract.ValidationError{Path: path, Line: line, Message: fmt.Sprintf(format, a...)})
}

// SchemaVersion is the newest (and only) policy YAML schema version this build
// understands. See docs/policy-schema.md for the versioning rules.
const SchemaVersion = 1

// versionProblem returns "" when v is a supported schema version.
func versionProblem(v int) string {
	switch {
	case v == 0:
		return fmt.Sprintf("version is required: add `version: %d` (the policy schema version) at the top of the document", SchemaVersion)
	case v < 0:
		return "version must be a positive integer"
	case v > SchemaVersion:
		return fmt.Sprintf("unsupported policy schema version %d: this Tailvault supports up to version %d; upgrade Tailvault, or, if you used this number as a revision counter, set `version: %d` (see docs/policy-schema.md)", v, SchemaVersion, SchemaVersion)
	}
	return ""
}

func compile(p contract.Policy, lines lineMap) (*Compiled, []contract.ValidationError) {
	v := &verrs{lines: lines}
	if msg := versionProblem(p.Version); msg != "" {
		v.add("/version", "%s", msg)
	}
	if len(p.Services) == 0 && len(p.Profiles) == 0 {
		v.add("", "policy defines no profiles and no services")
	}
	out := &Compiled{profiles: map[string]*cProfile{}}
	checkSecretSets(v, p.SecretSets)

	for _, name := range slices.Sorted(maps.Keys(p.Services)) {
		s := p.Services[name]
		s.Name = name
		checkService(v, "/services/"+name, name, &s)
		p.Services[name] = s
	}

	for _, pname := range slices.Sorted(maps.Keys(p.Profiles)) {
		pp := "/profiles/" + pname
		spec := p.Profiles[pname]
		spec.Name = pname
		cp := &cProfile{services: map[string]*cService{}}
		if !nameRe.MatchString(pname) {
			v.add(pp, "profile name %q must match %s", pname, nameRe)
		}
		if len(spec.Tailnet.Tags) == 0 {
			v.add(pp+"/tailnet/tags", "at least one tailnet tag is required")
		}
		for i, t := range spec.Tailnet.Tags {
			if !tagRe.MatchString(t) {
				v.add(fmt.Sprintf("%s/tailnet/tags/%d", pp, i), "tag %q must look like tag:name", t)
			}
		}
		switch spec.Enrollment {
		case "":
			spec.Enrollment = contract.EnrollApprove
		case contract.EnrollApprove:
		case contract.EnrollAuto:
			if spec.KeyTTL <= 0 {
				v.add(pp+"/key_ttl", "enrollment: auto requires a positive key_ttl")
			}
		default:
			v.add(pp+"/enrollment", "enrollment must be %q or %q", contract.EnrollApprove, contract.EnrollAuto)
		}
		if spec.KeyTTL < 0 {
			v.add(pp+"/key_ttl", "key_ttl must not be negative")
		}
		if spec.KeyTTL > 0 && spec.Enrollment != contract.EnrollAuto {
			v.add(pp+"/key_ttl", "key_ttl only applies to enrollment: auto")
		}

		for _, sname := range slices.Sorted(maps.Keys(spec.Services)) {
			sp := pp + "/services/" + sname
			rules := spec.Services[sname]
			if _, ok := p.Services[sname]; !ok {
				v.add(sp, "service %q is not defined under services", sname)
			}
			cs := &cService{rate: rules.Rate}
			rules.Allow = compileRules(v, sp+"/allow", pname, sname, "allow", rules.Allow, &cs.allow)
			rules.Approve = compileRules(v, sp+"/approve", pname, sname, "approve", rules.Approve, &cs.approve)
			for _, r := range rules.Allow {
				cs.allowed = append(cs.allowed, r.Strings()...)
			}
			spec.Services[sname] = rules
			cp.services[sname] = cs
		}
		for _, lname := range slices.Sorted(maps.Keys(spec.Leases)) {
			l := spec.Leases[lname]
			l.Name = lname
			checkLease(v, pp+"/leases/"+lname, lname, &l)
			spec.Leases[lname] = l
		}
		// spec keeps the profile as written (use.sets intact, for Source); eff is
		// what the engine is built from: the same profile with its sets inlined.
		eff := spec
		if !spec.Secrets.IsZero() {
			// Validates the profile's OWN entries at their own pointers. Set
			// entries were validated once, under /secret_sets (checkSecretSets).
			cp.secrets = checkSecretRules(v, pp+"/secrets", &spec.Secrets)
			checkUseSets(v, pp+"/secrets/use", spec.Secrets.Use, p.SecretSets)
			eff = ExpandSpec(p.SecretSets, spec)
			if len(spec.Secrets.Use.Sets) > 0 {
				// Rebuild the operator globs from the expanded lists. Entries are
				// already validated, so the errors collector is discarded.
				quiet := &verrs{}
				cp.secrets.useOp = compileSecretGlobs(quiet, "", eff.Secrets.Use.OperatorPaths)
				cp.secrets.useApprove = compileSecretGlobs(quiet, "", eff.Secrets.Use.ApproveOperatorPaths)
			}
		}
		cp.spec = eff
		p.Profiles[pname] = spec
		out.profiles[pname] = cp
	}
	if len(v.list) == 0 {
		checkFromProfiles(v, p.Profiles)
	}
	if len(v.list) > 0 {
		return nil, v.list
	}
	out.source = p
	out.policy = Expand(p)
	return out, nil
}

// checkFromProfiles validates use.from_profiles: every entry must name a
// different, existing profile (AUTH-6).
func checkFromProfiles(v *verrs, profiles map[string]contract.ProfileSpec) {
	for _, pname := range slices.Sorted(maps.Keys(profiles)) {
		for i, from := range profiles[pname].Secrets.Use.FromProfiles {
			ip := fmt.Sprintf("/profiles/%s/secrets/use/from_profiles/%d", pname, i)
			switch {
			case from == pname:
				v.add(ip, "from_profiles must not list the profile itself: a profile always receives its own values")
			case !nameRe.MatchString(from):
				v.add(ip, "profile name %q must match %s", from, nameRe)
			default:
				if _, ok := profiles[from]; !ok {
					v.add(ip, "from_profiles names unknown profile %q", from)
				}
			}
		}
	}
}

func compileRules(v *verrs, path, profile, service, tier string, in []contract.Rule, dst *[]cRule) []contract.Rule {
	out := make([]contract.Rule, len(in))
	for i, r := range in {
		rp := fmt.Sprintf("%s/%d", path, i)
		r.ID = fmt.Sprintf("%s/%s/%s/%d", profile, service, tier, i)
		cr := cRule{rule: r, methods: map[string]bool{}}
		if len(r.Methods) == 0 {
			v.add(rp+"/methods", "at least one method is required")
		}
		for j, m := range r.Methods {
			if !slices.Contains(validMethods, m) {
				v.add(fmt.Sprintf("%s/methods/%d", rp, j), "method %q must be one of %s (upper case)", m, strings.Join(validMethods, ", "))
			}
			cr.methods[m] = true
		}
		if len(r.Paths) == 0 {
			v.add(rp+"/paths", "at least one path pattern is required")
		}
		for j, pat := range r.Paths {
			g, err := CompileGlob(pat)
			if err != nil {
				v.add(fmt.Sprintf("%s/paths/%d", rp, j), "%v", err)
				continue
			}
			cr.globs = append(cr.globs, g)
			if lg, lerr := CompileGlob(strings.ToLower(pat)); lerr == nil {
				cr.loose = append(cr.loose, lg)
			}
		}
		*dst = append(*dst, cr)
		out[i] = r
	}
	return out
}

func checkService(v *verrs, path, name string, s *contract.ServiceSpec) {
	if !nameRe.MatchString(name) {
		v.add(path, "service name %q must match %s", name, nameRe)
	}
	var host string
	u, err := url.Parse(s.Upstream)
	switch {
	case s.Upstream == "":
		v.add(path+"/upstream", "upstream is required")
	case err != nil || u.Host == "" || u.Hostname() == "":
		v.add(path+"/upstream", "upstream %q is not a valid absolute URL", s.Upstream)
	case u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "":
		v.add(path+"/upstream", "upstream must not contain credentials, a query or a fragment")
	case u.Scheme != "https" && !(u.Scheme == "http" && s.Internal):
		v.add(path+"/upstream", "upstream scheme must be https (http requires internal: true)")
	default:
		host = strings.ToLower(u.Hostname())
	}
	for i, q := range s.DenyQuery {
		if q == "" {
			v.add(fmt.Sprintf("%s/deny_query/%d", path, i), "deny_query entries must be non-empty parameter names")
		}
	}
	for i, h := range s.Hosts {
		if !hostRe.MatchString(h) {
			v.add(fmt.Sprintf("%s/hosts/%d", path, i), "host %q must be a lower-case hostname", h)
		}
	}
	if host != "" && len(s.Hosts) > 0 && !slices.Contains(s.Hosts, host) {
		v.add(path+"/hosts", "hosts must include the upstream host %q", host)
	}
	in := s.Inject
	switch {
	case in.Header != "" && in.Query != "":
		v.add(path+"/inject", "set exactly one of header or query, not both")
	case in.Header == "" && in.Query == "":
		v.add(path+"/inject", "set exactly one of header or query")
	case in.Header != "":
		if !headerRe.MatchString(in.Header) {
			v.add(path+"/inject/header", "invalid header name %q", in.Header)
		} else if slices.Contains(reservedHeaders, strings.ToLower(in.Header)) {
			v.add(path+"/inject/header", "header %q is managed by the broker and cannot carry a secret", in.Header)
		}
	default:
		if strings.ContainsAny(in.Query, "&=#? \t\r\n") || len(in.Query) > 128 {
			v.add(path+"/inject/query", "invalid query parameter name %q", in.Query)
		}
	}
	if strings.Count(in.Format, contract.SecretPlaceholder) != 1 {
		v.add(path+"/inject/format", "format must contain %s exactly once", contract.SecretPlaceholder)
	}
	for _, r := range in.Format {
		if r < 0x20 || r == 0x7f {
			v.add(path+"/inject/format", "format must not contain control characters")
			break
		}
	}
	if s.Secret == "" {
		v.add(path+"/secret", "secret path is required")
	} else if !secretRe.MatchString(s.Secret) || slices.Contains(strings.Split(s.Secret, "/"), "..") {
		v.add(path+"/secret", "secret path %q is not valid", s.Secret)
	}
}

func checkLease(v *verrs, path, name string, l *contract.LeaseSpec) {
	if !nameRe.MatchString(name) {
		v.add(path, "lease name %q must match %s", name, nameRe)
	}
	if l.TTL <= 0 {
		v.add(path+"/ttl", "ttl must be positive")
	}
	if l.MaxTTL < 0 || (l.MaxTTL > 0 && l.MaxTTL < l.TTL) {
		v.add(path+"/max_ttl", "max_ttl must be at least ttl")
	}
	if l.Secret != "" && !secretRe.MatchString(l.Secret) {
		v.add(path+"/secret", "secret path %q is not valid", l.Secret)
	}
	if l.Mode != contract.LeaseDynamic && l.Role != "" {
		v.add(path+"/role", "role only applies to mode: dynamic")
	}
	if l.Mode != contract.LeaseSSHCert && len(l.Principals) > 0 {
		v.add(path+"/principals", "principals only apply to mode: ssh_cert")
	}
	switch l.Mode {
	case contract.LeaseDynamic:
		// role is spliced into IN ROLE <role> by S10: keep it a plain identifier.
		if !roleRe.MatchString(l.Role) {
			v.add(path+"/role", "dynamic leases need a role that is a plain SQL identifier ([A-Za-z_][A-Za-z0-9_]*)")
		}
	case contract.LeaseSSHCert:
		if len(l.Principals) == 0 {
			v.add(path+"/principals", "ssh_cert leases need at least one principal")
		}
		for i, pr := range l.Principals {
			if !principalRe.MatchString(pr) {
				v.add(fmt.Sprintf("%s/principals/%d", path, i), "principal %q must match %s", pr, principalRe)
			}
		}
		if l.TTL > MaxSSHCertTTL || l.MaxTTL > MaxSSHCertTTL {
			v.add(path+"/ttl", "ssh_cert ttl and max_ttl must be %s or less", MaxSSHCertTTL.D())
		}
	case contract.LeaseStatic:
		if !l.Approve {
			v.add(path+"/approve", "static leases are released only with an approval: set approve: true")
		}
	default:
		v.add(path+"/mode", "mode must be dynamic, ssh_cert or static")
	}
}

// EffectiveTTL resolves a requested lease TTL against the spec: zero means the
// spec default; anything above max_ttl (or ttl when no max_ttl) is an error.
func EffectiveTTL(l contract.LeaseSpec, requested time.Duration) (time.Duration, error) {
	if requested < 0 {
		return 0, fmt.Errorf("ttl must not be negative")
	}
	if requested == 0 {
		return l.TTL.D(), nil
	}
	limit := l.MaxTTL.D()
	if limit == 0 {
		limit = l.TTL.D()
	}
	if requested > limit {
		return 0, fmt.Errorf("requested ttl %s exceeds the maximum %s", requested, limit)
	}
	return requested, nil
}

func clonePolicy(p contract.Policy) contract.Policy {
	out := p
	if p.SecretSets != nil {
		out.SecretSets = make(map[string]contract.SecretSet, len(p.SecretSets))
		for k, s := range p.SecretSets {
			s.OperatorPaths = slices.Clone(s.OperatorPaths)
			s.ApproveOperatorPaths = slices.Clone(s.ApproveOperatorPaths)
			out.SecretSets[k] = s
		}
	}
	out.Profiles = make(map[string]contract.ProfileSpec, len(p.Profiles))
	for k, ps := range p.Profiles {
		ps.Tailnet.Tags = slices.Clone(ps.Tailnet.Tags)
		svc := make(map[string]contract.ServiceRules, len(ps.Services))
		for sk, sr := range ps.Services {
			sr.Allow = cloneRules(sr.Allow)
			sr.Approve = cloneRules(sr.Approve)
			svc[sk] = sr
		}
		ps.Services = svc
		if ps.Leases != nil {
			ls := make(map[string]contract.LeaseSpec, len(ps.Leases))
			for lk, l := range ps.Leases {
				l.Principals = slices.Clone(l.Principals)
				ls[lk] = l
			}
			ps.Leases = ls
		}
		ps.Secrets = cloneSecretRules(ps.Secrets)
		out.Profiles[k] = ps
	}
	out.Services = make(map[string]contract.ServiceSpec, len(p.Services))
	for k, s := range p.Services {
		s.Hosts = slices.Clone(s.Hosts)
		out.Services[k] = s
	}
	return out
}

func cloneRules(in []contract.Rule) []contract.Rule {
	if in == nil {
		return nil
	}
	out := make([]contract.Rule, len(in))
	for i, r := range in {
		r.Methods = slices.Clone(r.Methods)
		r.Paths = slices.Clone(r.Paths)
		out[i] = r
	}
	return out
}

func cloneSecretRules(r contract.SecretRules) contract.SecretRules {
	r.Create.Paths = slices.Clone(r.Create.Paths)
	r.Rotate.Paths = slices.Clone(r.Rotate.Paths)
	r.Use.Paths = slices.Clone(r.Use.Paths)
	r.Use.OperatorPaths = slices.Clone(r.Use.OperatorPaths)
	r.Use.ApproveOperatorPaths = slices.Clone(r.Use.ApproveOperatorPaths)
	r.Use.FromProfiles = slices.Clone(r.Use.FromProfiles)
	r.Use.Sets = slices.Clone(r.Use.Sets)
	r.Kinds = slices.Clone(r.Kinds)
	return r
}
