// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Secret-write rules (S26). Globs are the service-path matcher (CompileGlob)
// applied to "/"+secretPath, so "*", "**", case-sensitivity and the rejection
// of "." / ".." / empty segments are identical to service paths.

// DefaultSecretKinds are the kinds an agent may write without listing them.
// db_admin and ssh_ca hold credentials with a large blast radius and must be
// listed under secrets.kinds explicitly.
var DefaultSecretKinds = contract.DefaultSecretKinds

const (
	// DefaultSecretRate is the per-profile write rate when secrets.rate is unset.
	DefaultSecretRateN = 60
	// DefaultMaxSecrets caps secrets under a profile's create paths when unset.
	DefaultMaxSecrets = 100
	maxSecretsLimit   = 10000
)

var allSecretKinds = []contract.SecretKind{contract.SecretAPIKey, contract.SecretPassword, contract.SecretDBAdmin, contract.SecretSSHCA, contract.SecretGeneric}

type cSecrets struct {
	create, rotate, use, useOp, useApprove []*Glob
	createMode                             string
	rotateMode                             string
	limits                                 contract.SecretLimits
}

func compileSecretGlobs(v *verrs, path string, patterns []string) []*Glob {
	var out []*Glob
	for i, p := range patterns {
		ip := fmt.Sprintf("%s/%d", path, i)
		if strings.HasPrefix(p, "/") {
			v.add(ip, "secret path pattern %q must not start with \"/\"", p)
			continue
		}
		if len(p) > 200 {
			v.add(ip, "secret path pattern is too long (max 200 bytes)")
			continue
		}
		bad := false
		for _, r := range p {
			ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' || r == '/' || r == '*'
			if !ok {
				v.add(ip, "secret path pattern %q may only contain [A-Za-z0-9._-], \"/\" and the wildcards * and **", p)
				bad = true
				break
			}
		}
		if bad {
			continue
		}
		g, err := CompileGlob("/" + p)
		if err != nil {
			v.add(ip, "secret path pattern %q is not valid: %v", p, err)
			continue
		}
		out = append(out, g)
	}
	return out
}

// checkOperatorList validates one operator_paths / approve_operator_paths list
// (a profile's own, or a secret set's: the rules are the same, so a set can
// never carry an entry a profile could not) and returns the compiled globs.
// path is the JSON pointer of the list, field its key name for messages.
func checkOperatorList(v *verrs, path, field string, entries []string) []*Glob {
	gs := compileSecretGlobs(v, path, entries)
	for i, p := range entries {
		if operatorPathRestricted(p) {
			v.add(fmt.Sprintf("%s/%d", path, i), "%s entry %q is under restricted/, which on-demand release never covers; remove it", field, p)
			continue
		}
		if !explicitOperatorPath(p) {
			v.add(fmt.Sprintf("%s/%d", path, i), "%s entry %q must name its project and folder literally (at least two segments); only a final \"*\" segment may be a wildcard, e.g. \"project/prod/folder/*\"", field, p)
		}
	}
	return gs
}

// checkSecretRules validates and normalises (defaults filled in) a profile's
// secrets block and returns the compiled form.
func checkSecretRules(v *verrs, path string, r *contract.SecretRules) *cSecrets {
	c := &cSecrets{}
	mode := func(p string, w *contract.SecretWrite) string {
		if len(w.Paths) == 0 {
			if w.Activate != "" {
				v.add(p+"/activate", "activate has no effect without paths")
			}
			return ""
		}
		switch w.Activate {
		case "":
			w.Activate = contract.ActivateApprove // safest default
		case contract.ActivateAuto, contract.ActivateApprove:
		default:
			v.add(p+"/activate", "activate must be %q or %q", contract.ActivateAuto, contract.ActivateApprove)
		}
		return w.Activate
	}
	c.create = compileSecretGlobs(v, path+"/create/paths", r.Create.Paths)
	c.rotate = compileSecretGlobs(v, path+"/rotate/paths", r.Rotate.Paths)
	c.use = compileSecretGlobs(v, path+"/use/paths", r.Use.Paths)
	c.useOp = checkOperatorList(v, path+"/use/operator_paths", "operator_paths", r.Use.OperatorPaths)
	c.useApprove = checkOperatorList(v, path+"/use/approve_operator_paths", "approve_operator_paths", r.Use.ApproveOperatorPaths)
	c.createMode = mode(path+"/create", &r.Create)
	c.rotateMode = mode(path+"/rotate", &r.Rotate)

	kinds := DefaultSecretKinds
	if len(r.Kinds) > 0 {
		kinds = nil
		for i, k := range r.Kinds {
			sk := contract.SecretKind(k)
			if !slices.Contains(allSecretKinds, sk) {
				v.add(fmt.Sprintf("%s/kinds/%d", path, i), "kind %q must be one of api_key, password, db_admin, ssh_ca, generic", k)
				continue
			}
			if !slices.Contains(kinds, sk) {
				kinds = append(kinds, sk)
			}
		}
	}
	rate := r.Rate
	if rate.IsZero() {
		rate = contract.Rate{N: DefaultSecretRateN, Per: 3600 * 1e9}
	}
	max := r.MaxSecrets
	switch {
	case max < 0 || max > maxSecretsLimit:
		v.add(path+"/max_secrets", "max_secrets must be between 1 and %d", maxSecretsLimit)
	case max == 0:
		max = DefaultMaxSecrets
	}
	c.limits = contract.SecretLimits{Kinds: kinds, Rate: rate, MaxSecrets: max}
	return c
}

func globsMatch(gs []*Glob, secretPath string) bool {
	for _, g := range gs {
		if g.Match("/" + secretPath) {
			return true
		}
	}
	return false
}

// DecideSecret implements contract.SecretPolicy. Deny by default: the caller
// must hold a profile that exists and one of its tailnet tags, and the path
// must match the op's globs. A create never matches an existing secret (the
// caller checks existence atomically at insert); a rotate is allowed only
// under a rotate rule, so operator-owned secrets stay protected.
func (e *Engine) DecideSecret(c contract.Caller, a contract.SecretAction) contract.SecretDecision {
	cp := e.cur.Load()
	if cp == nil {
		return contract.SecretDecision{Effect: contract.EffectDeny, Code: contract.CodeNotGranted, Detail: "no policy is loaded"}
	}
	return cp.DecideSecret(c, a)
}

// DecideSecret evaluates a purely (no rate limiting; see secretwrite).
func (c *Compiled) DecideSecret(caller contract.Caller, a contract.SecretAction) contract.SecretDecision {
	denied := func(code contract.ErrorCode, rule, detail string, allowed []string) contract.SecretDecision {
		return contract.SecretDecision{Effect: contract.EffectDeny, Code: code, RuleID: rule, Detail: detail, Allowed: allowed}
	}
	cp := c.profiles[caller.Profile]
	if caller.Profile == "" || cp == nil {
		return denied(contract.CodeNotGranted, "", "profile is not granted any secret access", nil)
	}
	if !caller.EnrollmentOrigin && !slices.ContainsFunc(caller.Tags, func(t string) bool { return slices.Contains(cp.spec.Tailnet.Tags, t) }) {
		return denied(contract.CodeNotGranted, caller.Profile+"/tailnet", "node does not hold the profile's tailnet tags", nil)
	}
	sec, rules := cp.secrets, cp.spec.Secrets
	if sec == nil {
		return denied(contract.CodeNotGranted, "", "profile has no secrets rules", nil)
	}
	rule := caller.Profile + "/secrets/" + string(a.Op)
	var globs []*Glob
	var allowed []string
	var activate string
	var fromProfiles []string
	switch a.Op {
	case contract.SecretOpCreate:
		globs, allowed, activate = sec.create, rules.Create.Paths, sec.createMode
		if len(globs) > 0 && !slices.Contains(sec.limits.Kinds, a.Kind) {
			return denied(contract.CodeNotGranted, rule, fmt.Sprintf("kind %q may not be written by this profile (allowed: %s)", a.Kind, kindList(sec.limits.Kinds)), nil)
		}
	case contract.SecretOpRotate:
		globs, allowed, activate = sec.rotate, rules.Rotate.Paths, sec.rotateMode
		// a.Kind is the existing secret's kind (empty = not yet known).
		if len(globs) > 0 && a.Kind != "" && !slices.Contains(sec.limits.Kinds, a.Kind) {
			return denied(contract.CodeNotGranted, rule, fmt.Sprintf("kind %q may not be written by this profile (allowed: %s)", a.Kind, kindList(sec.limits.Kinds)), nil)
		}
	case contract.SecretOpUse:
		globs, allowed = sec.use, rules.Use.Paths
		fromProfiles = rules.Use.FromProfiles
	case contract.SecretOpUseOperator:
		globs, allowed = sec.useOp, rules.Use.OperatorPaths
		// approve_operator_paths wins over operator_paths: the release waits for an operator.
		if globsMatch(sec.useApprove, a.Path) {
			return contract.SecretDecision{
				Effect: contract.EffectNeedsApproval, RuleID: rule + "_approve", Limits: sec.limits,
				InNamespace: func(p string) bool { return globsMatch(sec.create, p) },
			}
		}
		if len(sec.useApprove) > 0 {
			allowed = slices.Concat(rules.Use.OperatorPaths, rules.Use.ApproveOperatorPaths)
			if len(globs) == 0 {
				return denied(contract.CodePathNotAllowed, rule, "secret path is outside the namespaces this profile may use (operator_paths)", allowed)
			}
		}
	default:
		return denied(contract.CodeInvalidRequest, "", "unknown secret operation", nil)
	}
	if len(globs) == 0 {
		return denied(contract.CodeNotGranted, rule, "profile may not "+opLabel(a.Op)+" secrets", nil)
	}
	if !globsMatch(globs, a.Path) {
		return denied(contract.CodePathNotAllowed, rule, "secret path is outside the namespaces this profile may "+opLabel(a.Op), slices.Clone(allowed))
	}
	return contract.SecretDecision{
		Effect: contract.EffectAllow, RuleID: rule, Activate: activate, Limits: sec.limits, FromProfiles: slices.Clone(fromProfiles),
		InNamespace: func(p string) bool { return globsMatch(sec.create, p) },
	}
}

func kindList(ks []contract.SecretKind) string {
	s := make([]string, len(ks))
	for i, k := range ks {
		s[i] = string(k)
	}
	return strings.Join(s, ", ")
}

var _ contract.SecretPolicy = (*Engine)(nil)

func opLabel(op contract.SecretOp) string {
	if op == contract.SecretOpUseOperator {
		return "use (operator_paths)"
	}
	return string(op)
}

// explicitOperatorPath reports whether an operator_paths entry names what it
// releases: every segment is literal, except that the last may be exactly "*".
// At least a project and a folder/name (two literal segments) are required, so
// no entry can cover a whole project or the whole vault. Nothing under the
// reserved "restricted/" project may be named at all (operatorPathRestricted).
func explicitOperatorPath(p string) bool {
	segs := strings.Split(p, "/")
	if last := len(segs) - 1; segs[last] == "*" {
		segs = segs[:last]
	}
	if len(segs) < 2 {
		return false
	}
	for _, s := range segs {
		if s == "" || strings.Contains(s, "*") {
			return false
		}
	}
	return true
}

// operatorPathRestricted reports whether an operator_paths /
// approve_operator_paths entry lies under the reserved "restricted/" project,
// which on-demand release must never reach (SPEC-addendum-on-demand-use).
func operatorPathRestricted(p string) bool {
	return strings.Split(p, "/")[0] == "restricted"
}
