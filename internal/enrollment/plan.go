// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package enrollment

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

// PolicyState is the active stored policy as the plan builder sees it.
type PolicyState struct {
	Exists  bool
	Version int    // latest stored version (0 when none)
	SHA256  string // hex digest of the stored document: the policy ETag
	Policy  contract.Policy
}

// PolicyHost is the policy-apply machinery the API layer owns. Approval must
// follow the same discipline as `PUT /v1/policy` (ADR §3.5, B4): hold the lock
// across version read, audit, store transaction and engine load, so the engine
// can never end up on an older version than the store.
type PolicyHost interface {
	// Lock takes the policy-apply mutex and returns its unlock.
	Lock() (unlock func())
	State(ctx context.Context) (PolicyState, error)
	Marshal(p contract.Policy) ([]byte, error)
	// SyncProfiles materialises the document's profiles inside tx.
	SyncProfiles(ctx context.Context, tx contract.Store, doc []byte, version int) error
	// Load makes doc the active policy.
	Load(ctx context.Context, doc []byte) error
}

// resolved is what an access choice means against the current policy.
type resolved struct {
	eff        contract.EnrollmentAccess
	action     string
	profile    string
	spec       contract.ProfileSpec // effective spec of the target profile
	tmplRef    string
	next       contract.Policy // policy after approval (== current for attach)
	nextDoc    []byte          // marshalled next (create only)
	profYAML   string
	mode       string
	exclude    []string
	override   *contract.EnrollmentAccess
	pinBypass  bool
	sharedWith []string
	agentTTL   time.Duration // template bound on agents.expires_at (0 = none)
}

func cloneSpec(s contract.ProfileSpec) (contract.ProfileSpec, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return s, err
	}
	var out contract.ProfileSpec
	if err := json.Unmarshal(b, &out); err != nil {
		return s, err
	}
	if out.Services == nil {
		out.Services = map[string]contract.ServiceRules{}
	}
	return out, nil
}

// resolve computes what approving rec with opts does to st.Policy. It is pure
// (no writes). Errors are *contract.Problem: profile_unknown, conflict,
// invalid_request.
func (s *Service) resolve(ctx context.Context, rec contract.EnrollmentRecord, st PolicyState, opts contract.EnrollmentPreviewOptions) (*resolved, error) {
	acc := rec.Access
	r := &resolved{override: opts.AccessOverride, exclude: slices.Sorted(slices.Values(opts.ExcludeServices))}
	if opts.AccessOverride != nil {
		acc = *opts.AccessOverride
		r.override = opts.AccessOverride
	}
	r.eff = acc
	mode := opts.Mode
	if mode != "" && mode != contract.ModeAttach && mode != contract.ModeCopy {
		return nil, invalid("mode must be attach or copy")
	}
	if mode != "" && acc.Kind != contract.AccessSameAs {
		return nil, invalid("mode only applies to same_as")
	}
	if acc.Kind == contract.AccessSameAs && mode == "" {
		mode = contract.ModeAttach
	}
	r.mode = mode
	pol := st.Policy

	var spec contract.ProfileSpec
	create := false
	switch acc.Kind {
	case contract.AccessProfile, contract.AccessSameAs:
		if !validAccessName(acc.Name) {
			return nil, invalid("access.name is not a valid profile name")
		}
		if acc.Params != nil {
			return nil, invalid("params apply only to templates")
		}
		src, ok := pol.Profiles[acc.Name]
		if !ok {
			return nil, profileUnknown()
		}
		if acc.Kind == contract.AccessSameAs && mode == contract.ModeCopy {
			c, err := cloneSpec(src)
			if err != nil {
				return nil, contract.NewProblem(contract.CodeInternal, "")
			}
			// A copy must not become a share: inline the expanded set entries and
			// drop the reference. Only attach shares a profile (and its sets).
			c = policy.ExpandSpec(pol.SecretSets, c)
			// The copy is verbatim except what is always forced (M1).
			c.Enrollment, c.KeyTTL = contract.EnrollApprove, 0
			c.Tailnet.Tags = []string{s.cfg.EnrollTag}
			spec, create = c, true
			r.profile = acc.Name + "--" + rec.Name
		} else {
			spec, r.profile = src, acc.Name
		}
	case contract.AccessTemplate:
		t, ok := Templates[acc.Name]
		if !ok {
			return nil, profileUnknown()
		}
		var params contract.EnrollmentParams
		if acc.Params != nil {
			params = *acc.Params
		}
		sp, err := t.Build(params, rec.Name, s.cfg.EnrollTag, pol)
		if err != nil {
			return nil, err
		}
		spec, create, r.tmplRef = sp, true, t.Ref()
		r.agentTTL = t.AgentTTL
		r.profile = t.Name + "-" + rec.Name
	default:
		return nil, invalid("access.kind must be profile, same_as or template")
	}

	if create {
		if len(r.profile) > 63 {
			return nil, invalid("the agent name is too long for the requested access")
		}
		if _, exists := pol.Profiles[r.profile]; exists {
			return nil, contract.NewProblem(contract.CodeConflict, "a profile for this request already exists; file the request again with another --name")
		}
		for _, svc := range r.exclude {
			if _, ok := spec.Services[svc]; !ok {
				return nil, invalid("exclude_services names a service the profile does not have")
			}
			delete(spec.Services, svc)
		}
		r.action = contract.ActionCreateProfile
	} else {
		if len(r.exclude) > 0 {
			// Narrowing a shared profile would silently change every other agent on it (B2).
			return nil, invalid("exclude_services applies only where approval creates a profile")
		}
		r.action = contract.ActionAttachProfile
		// An attach never edits the profile; a pin that excludes the enrollment tag is flagged instead (M1).
		if len(spec.Tailnet.Tags) > 0 && !slices.Contains(spec.Tailnet.Tags, s.cfg.EnrollTag) {
			r.pinBypass = true
		}
		agents, err := s.cfg.Store.ListAgents(ctx, contract.AgentFilter{})
		if err != nil {
			return nil, err
		}
		for _, a := range agents {
			if a.Status != contract.AgentRevoked && a.Profile == r.profile {
				r.sharedWith = append(r.sharedWith, a.Name)
			}
		}
		slices.Sort(r.sharedWith)
	}
	// The plan shows and flags what the profile can do, so it reads the expanded
	// spec: an attach onto a profile whose secrets come only from sets must show
	// them (and their widening), not an empty line. For a copy or a template
	// spec is already set-free and this changes nothing; spec itself, which a
	// create writes into the next document, is never replaced by the expansion.
	r.spec = policy.ExpandSpec(pol.SecretSets, spec)

	next := pol
	next.Profiles = maps.Clone(pol.Profiles)
	if next.Profiles == nil {
		next.Profiles = map[string]contract.ProfileSpec{}
	}
	next.Services = maps.Clone(pol.Services)
	if next.Services == nil {
		next.Services = map[string]contract.ServiceSpec{}
	}
	if next.Version == 0 {
		next.Version = 1
	}
	if create {
		next.Profiles[r.profile] = spec
		doc, err := s.cfg.Policy.Marshal(next)
		if err != nil {
			return nil, contract.NewProblem(contract.CodeInternal, "")
		}
		if _, errs := policy.CompileDoc(doc); len(errs) > 0 {
			// Never echo compiler text: it can name policy content the agent must not learn.
			s.cfg.Log.Warn("enrollment: expanded profile does not compile", "profile", r.profile, "errors", len(errs))
			return nil, invalid("the requested access does not produce a valid profile")
		}
		r.nextDoc = doc
		one := contract.Policy{Version: 1, Profiles: map[string]contract.ProfileSpec{r.profile: spec}, Services: map[string]contract.ServiceSpec{}}
		y, err := s.cfg.Policy.Marshal(one)
		if err != nil {
			return nil, contract.NewProblem(contract.CodeInternal, "")
		}
		r.profYAML = string(y)
	}
	r.next = next
	return r, nil
}

func validAccessName(n string) bool {
	return n != "" && len(n) <= 64 && !strings.ContainsAny(n, " \t\r\n")
}

// plan builds the plan for rec against st. It never writes.
func (s *Service) plan(ctx context.Context, rec contract.EnrollmentRecord, st PolicyState, opts contract.EnrollmentPreviewOptions) (contract.EnrollmentPlan, *resolved, error) {
	r, err := s.resolve(ctx, rec, st, opts)
	if err != nil {
		return contract.EnrollmentPlan{}, nil, err
	}
	b := contract.PlanBinding{
		RequestID: rec.ID, RequesterNodeID: rec.Requester.NodeID, KeyFP: rec.Fingerprint,
		Access: rec.Access, Effective: r.eff, TemplateVersion: r.tmplRef, Mode: r.mode, ExcludeServices: r.exclude,
		AccessOverride: r.override, Action: r.action, ProfileName: r.profile, ProfileYAML: r.profYAML,
		PolicyVersion: st.Version, PolicySHA256: st.SHA256, JoinRequired: rec.JoinRequired, AgentTTLS: int64(r.agentTTL / time.Second),
	}
	flags := Widens(r.spec)
	ctxFlag := func(on bool, f string) {
		if on && !slices.Contains(flags, f) {
			flags = append(flags, f)
		}
	}
	ctxFlag(r.action == contract.ActionCreateProfile, FlagNewProfile)
	ctxFlag(r.pinBypass, FlagPinBypass)
	ctxFlag(len(r.sharedWith) > 0, FlagSharedProfile)
	ctxFlag(r.override != nil, FlagOperatorOverrid)
	slices.Sort(flags)

	p := contract.EnrollmentPlan{
		PlanDigest: b.Digest(), PolicyVersion: st.Version, PolicySHA256: st.SHA256, Mode: r.mode,
		ExcludeServices: r.exclude, AccessOverride: r.override, Effective: r.eff, Profile: r.profile, Action: r.action,
		TemplateVersion: r.tmplRef, Summary: SummarizeAgent(r.spec, r.agentTTL), Widens: flags, Diff: []contract.PlanDiffRow{}, SharedWith: r.sharedWith,
	}
	if p.ExcludeServices == nil {
		p.ExcludeServices = []string{}
	}
	if r.pinBypass {
		p.Summary = append(p.Summary, "Profile is pinned to "+strings.Join(r.spec.Tailnet.Tags, ", ")+"; this agent will use it from "+s.cfg.EnrollTag)
	}
	if r.action == contract.ActionCreateProfile {
		p.ProfileYAML = r.profYAML
		for _, c := range policy.Diff(st.Policy, r.next) {
			p.Diff = append(p.Diff, contract.PlanDiffRow{Scope: c.Scope, Kind: c.Kind, Direction: string(c.Direction),
				Profile: c.Profile, Service: c.Service, Subject: c.Subject, Summary: c.Summary, Via: c.Via})
		}
	}
	return p, r, nil
}

// asProblem keeps *contract.Problem values and masks everything else.
func asProblem(err error) error {
	if err == nil {
		return nil
	}
	var p *contract.Problem
	if errors.As(err, &p) {
		return p
	}
	return contract.NewProblem(contract.CodeInternal, "")
}
