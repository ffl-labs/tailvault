// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Engine implements contract.PolicyEngine. The active policy is swapped
// atomically by Load; Decide is safe for concurrent use.
type Engine struct {
	cur   atomic.Pointer[Compiled]
	lim   *limiter
	clock func() time.Time
}

var _ contract.PolicyEngine = (*Engine)(nil)

// Option configures an Engine.
type Option func(*Engine)

// WithClock overrides the time source (tests).
func WithClock(f func() time.Time) Option { return func(e *Engine) { e.clock = f } }

// NewEngine returns an Engine with no policy loaded: it denies everything
// until Load succeeds.
func NewEngine(opts ...Option) *Engine {
	e := &Engine{lim: newLimiter(), clock: time.Now}
	for _, o := range opts {
		o(e)
	}
	return e
}

// Validate reports every syntax and semantic problem in doc.
func (e *Engine) Validate(doc []byte) []contract.ValidationError {
	_, errs := CompileDoc(doc)
	return errs
}

// Load validates, compiles and atomically activates doc. An invalid document
// leaves the active policy untouched and returns a *contract.Problem
// (invalid_request) carrying every field error.
func (e *Engine) Load(_ context.Context, doc []byte) (contract.Policy, error) {
	c, errs := CompileDoc(doc)
	if len(errs) > 0 {
		p := contract.NewProblem(contract.CodeInvalidRequest, "policy is invalid")
		p.Errors = errs
		return contract.Policy{}, p
	}
	e.cur.Store(c)
	return c.Policy(), nil
}

// Activate makes an already compiled policy active (used by callers that
// diffed or dry-ran it first).
func (e *Engine) Activate(c *Compiled) { e.cur.Store(c) }

// Current returns a copy of the active policy (zero Policy before Load).
func (e *Engine) Current() contract.Policy {
	if c := e.cur.Load(); c != nil {
		return c.Policy()
	}
	return contract.Policy{}
}

// Source returns a copy of the active policy as written (secret_sets and
// use.sets intact), or the zero Policy before Load. Current is the expanded
// form; Source is for round-tripping and for naming where an entry came from.
func (e *Engine) Source() contract.Policy {
	if c := e.cur.Load(); c != nil {
		return c.Source()
	}
	return contract.Policy{}
}

// Compiled returns the active compiled policy, or nil before Load.
func (e *Engine) Compiled() *Compiled { return e.cur.Load() }

// Decide evaluates a against the active policy, deny by default, and enforces
// the profile's per-service rate limit on allowed HTTP actions.
func (e *Engine) Decide(_ context.Context, c contract.Caller, a contract.Action) contract.Decision {
	cp := e.cur.Load()
	if cp == nil {
		return contract.Decision{Effect: contract.EffectDeny, Code: contract.CodeNotGranted}
	}
	d := cp.Decide(c, a)
	if d.Effect != contract.EffectAllow || a.Kind != contract.ActionHTTP {
		return d
	}
	cs := cp.profiles[c.Profile].services[a.Service]
	if cs.rate.IsZero() {
		return d
	}
	if ok, retry := e.lim.take(c.Profile+"/"+a.Service, cs.rate, e.clock()); !ok {
		return contract.Decision{
			Effect: contract.EffectDeny, Code: contract.CodeRateLimited,
			RuleID: c.Profile + "/" + a.Service + "/rate", RetryAfterS: retry,
		}
	}
	return d
}

func deny(code contract.ErrorCode, rule string) contract.Decision {
	return contract.Decision{Effect: contract.EffectDeny, Code: code, RuleID: rule}
}

// Decide evaluates a purely (no rate limiting, no state). Deny by default:
// the effect is allow or needs_approval only when a rule says so.
//
//   - The caller must name a profile that exists and, if the caller's node
//     carries tags, hold one of the profile's tailnet tags.
//   - HTTP: approve rules win over allow rules when both match, so a broad
//     allow can never silently bypass a narrower approval requirement.
//     method_not_allowed means no rule for the service lists the method;
//     path_not_allowed means the method is listed but no path pattern matched
//     (or the path failed PathSafe).
//   - The path is canonicalised (CanonicalPath) before matching; paths with
//     an encoded "/" or "\" are denied. The caller (S8 broker) MUST forward
//     exactly the Action.Path it decided on, not a re-encoded variant.
//     Matching is case-sensitive; policy authors must account for upstreams
//     (e.g. GitHub owner/repo names) that are not.
//   - Lease: the profile must define the lease; approve: true yields
//     needs_approval. Reveal additionally needs allow_reveal on the profile.
func (c *Compiled) Decide(caller contract.Caller, a contract.Action) contract.Decision {
	cp := c.profiles[caller.Profile]
	if caller.Profile == "" || cp == nil {
		return deny(contract.CodeNotGranted, "")
	}
	if !caller.EnrollmentOrigin && !slices.ContainsFunc(caller.Tags, func(t string) bool { return slices.Contains(cp.spec.Tailnet.Tags, t) }) {
		return deny(contract.CodeNotGranted, caller.Profile+"/tailnet")
	}
	switch a.Kind {
	case contract.ActionHTTP:
		return cp.decideHTTP(caller.Profile, a)
	case contract.ActionLease, contract.ActionReveal:
		return cp.decideLease(caller.Profile, a)
	default:
		return deny(contract.CodeInvalidRequest, "")
	}
}

func (cp *cProfile) decideHTTP(profile string, a contract.Action) contract.Decision {
	cs := cp.services[a.Service]
	if cs == nil {
		return deny(contract.CodeServiceUnknown, "")
	}
	method := strings.ToUpper(a.Method)
	listed := false
	for _, set := range [][]cRule{cs.approve, cs.allow} {
		for i := range set {
			if set[i].methods[method] {
				listed = true
			}
		}
	}
	d := contract.Decision{Effect: contract.EffectDeny, Code: contract.CodeMethodNotAllowed, Allowed: slices.Clone(cs.allowed)}
	if !listed {
		return d
	}
	d.Code = contract.CodePathNotAllowed
	if !PathSafe(a.Path) {
		return d
	}
	path, ok := CanonicalPath(a.Path)
	if !ok {
		return d
	}
	loose := LoosePath(path)
	for i := range cs.approve {
		// Approve is looser than allow: an upstream may fold case, strip
		// ";params" or decode again, so a variant must not skip the gate.
		if cs.approve[i].matches(method, path) || cs.approve[i].matchesLoose(method, loose) {
			return contract.Decision{Effect: contract.EffectNeedsApproval, RuleID: cs.approve[i].rule.ID}
		}
	}
	for i := range cs.allow {
		if cs.allow[i].matches(method, path) {
			return contract.Decision{Effect: contract.EffectAllow, RuleID: cs.allow[i].rule.ID}
		}
	}
	return d
}

func (cp *cProfile) decideLease(profile string, a contract.Action) contract.Decision {
	if a.Kind == contract.ActionReveal && !cp.spec.AllowReveal {
		return deny(contract.CodeNotGranted, profile+"/reveal")
	}
	l, ok := cp.spec.Leases[a.Lease]
	if !ok {
		return deny(contract.CodeNotGranted, "")
	}
	l.Principals = slices.Clone(l.Principals) // l is already a copy; don't alias the slice
	d := contract.Decision{Effect: contract.EffectAllow, RuleID: profile + "/lease/" + a.Lease, Lease: &l}
	if l.Approve {
		d.Effect = contract.EffectNeedsApproval
	}
	return d
}
