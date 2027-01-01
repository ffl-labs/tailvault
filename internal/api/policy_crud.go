// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"bytes"
	"context"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

// Structured policy API.
//
// The policy is still ONE YAML document (versioned as a whole, the source of
// truth for the CLI, diff, audit and boot). These endpoints expose its two
// kinds of named entries, profiles and services, as JSON resources. Every
// write reads the latest stored document, edits one entry, re-serialises the
// document, and sends it through the same validate/diff/audit/store/activate
// path as PUT /v1/policy, so there is exactly one validator (policy.CompileDoc)
// and one apply path. A user never has to type YAML.
//
// An entry's id is its name (the map key in the document); links between
// entries are those names, and secrets are linked by path, exactly as the YAML
// stores them (secret paths are unique). GET /v1/policy/link-targets lists the
// valid values with display names so a UI can offer pickers.
//
// Comments and formatting in the stored YAML are not preserved by a structured
// write (the document is re-serialised); the meaning is.

// ProfileResource is a profile as JSON: the YAML schema field for field
// (contract.ProfileSpec), plus read-only links and dependents.
type ProfileResource struct {
	ID string `json:"id,omitempty"` // prf_… once the profile has been applied
	contract.ProfileSpec
	// Expanded is true when the response came from ?expand=1: secrets.use lists
	// carry the entries of the profile's sets inline and no sets reference.
	// Without it, secrets.use.sets names the sets and the entries live in the
	// list's secret_sets (they are NOT in the profile's own operator lists).
	Expanded   bool                 `json:"expanded,omitempty"`
	Links      []PolicyLink         `json:"links"`
	Dependents []contract.Dependent `json:"dependents"`
}

// ServiceResource is a policy service as JSON (contract.ServiceSpec, 1:1 with
// the YAML schema) plus read-only links and dependents.
type ServiceResource struct {
	contract.ServiceSpec
	Links      []PolicyLink         `json:"links"`
	Dependents []contract.Dependent `json:"dependents"`
}

// PolicyLink is one outgoing reference, resolved to something displayable.
type PolicyLink struct {
	Field  string `json:"field"`           // where it is written, e.g. "services.github", "leases.db.secret"
	Kind   string `json:"kind"`            // service | secret | tag
	ID     string `json:"id,omitempty"`    // target id (secret id, service name)
	Name   string `json:"name"`            // human-readable (secret path, service name, tag)
	Exists bool   `json:"exists"`          // false: dangling (secrets only warn; services are errors)
	Label  string `json:"label,omitempty"` // extra display text (e.g. upstream)
}

// ProfileList / ServiceList are the list responses.
type ProfileList struct {
	Version  int               `json:"version"` // stored document version; 0 when no policy exists yet
	SHA256   string            `json:"sha256,omitempty"`
	Profiles []ProfileResource `json:"profiles"`
	// SecretSets are the document's named sets (empty with ?expand=1, whose
	// profiles already carry the entries). Read-only here: sets are edited in
	// the policy document.
	SecretSets map[string]contract.SecretSet `json:"secret_sets,omitempty"`
	Expanded   bool                          `json:"expanded,omitempty"`
}

type ServiceList struct {
	Version  int               `json:"version"`
	SHA256   string            `json:"sha256,omitempty"`
	Services []ServiceResource `json:"services"`
}

// PolicyMutationResult is the response of create/update/delete.
type PolicyMutationResult struct {
	Profile *ProfileResource  `json:"profile,omitempty"`
	Service *ServiceResource  `json:"service,omitempty"`
	Deleted string            `json:"deleted,omitempty"`
	Apply   PolicyApplyResult `json:"apply"`
}

// LinkNetwork is the effective tailnet naming and ports (OSS-5), so the console
// can render a grant the vault accepts. No secrets; operator-only like the rest.
type LinkNetwork struct {
	VaultTag   string `json:"vault_tag"`
	CapAgent   string `json:"cap_agent"`
	Port       int    `json:"port"`
	BrokerPort int    `json:"broker_port"` // 0 = plain-HTTP broker disabled
}

// LinkTargets feeds pickers.
type LinkTargets struct {
	Profiles []LinkTargetProfile `json:"profiles"`
	Services []LinkTargetService `json:"services"`
	Secrets  []LinkTargetSecret  `json:"secrets"`
	Tags     []LinkTargetTag     `json:"tags"`
	Enums    LinkEnums           `json:"enums"`
	Network  LinkNetwork         `json:"network"`
}

type LinkTargetProfile struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
}

type LinkTargetService struct {
	ID       string `json:"id"` // = name; the value for profiles.<p>.services keys
	Name     string `json:"name"`
	Upstream string `json:"upstream"`
	Label    string `json:"label"`
}

type LinkTargetSecret struct {
	ID     string `json:"id"`
	Path   string `json:"path"` // the value for `secret:` fields
	Kind   string `json:"kind"`
	Active bool   `json:"active"` // has a current version
	Label  string `json:"label"`
}

type LinkTargetTag struct {
	Tag    string `json:"tag"`
	Source string `json:"source"` // policy | agent
}

type LinkEnums struct {
	Methods     []string `json:"methods"`
	Enrollment  []string `json:"enrollment"`
	LeaseModes  []string `json:"lease_modes"`
	Activate    []string `json:"activate"`
	SecretKinds []string `json:"secret_kinds"`
}

// ---- reading ----

// parseExpand reads ?expand=: 1/true inlines secret sets into the profiles that
// use them, 0/false/absent leaves the document as written.
func parseExpand(r *http.Request) (bool, error) {
	switch r.URL.Query().Get("expand") {
	case "", "0", "false":
		return false, nil
	case "1", "true":
		return true, nil
	}
	return false, contract.NewProblem(contract.CodeInvalidRequest, "expand must be 1 or 0")
}

// expandedPolicyYAML renders the stored document with its secret sets inlined.
// A document that uses no sets is returned exactly as stored.
func (s *Server) expandedPolicyYAML(_ context.Context, d contract.PolicyDoc) ([]byte, error) {
	p, _, errs := policy.ParseStored(d.YAML)
	if len(errs) > 0 {
		s.log.Error("api: stored policy does not parse", "version", d.Version, "errors", errs)
		return nil, contract.NewProblem(contract.CodeInternal, "stored policy could not be read")
	}
	if len(p.SecretSets) == 0 {
		return d.YAML, nil
	}
	out, err := encodePolicy(policy.Expand(p))
	if err != nil {
		s.log.Error("api: marshal expanded policy", "err", err)
		return nil, contract.NewProblem(contract.CodeInternal, "could not serialise policy")
	}
	return out, nil
}

// hasPrecondition reports whether the request carries a write precondition.
func hasPrecondition(r *http.Request) bool {
	return strings.TrimSpace(r.Header.Get("If-Match")) != "" || strings.TrimSpace(r.Header.Get("If-None-Match")) != ""
}

// checkWritePrecondition enforces the policy-write precondition rule (policy-ux
// §7.3). Exactly one of: If-Match "<sha256>" (the ETag of GET /v1/policy),
// If-None-Match: * (first policy; fails once any policy exists) or, only when
// allowStar (PUT /v1/policy), If-Match: * (overwrite the existing document on
// purpose; fails when there is none, per RFC 9110). None of them is 428
// precondition_required; a stale or failed one is 409 conflict. The returned
// bool is true for the If-Match: * case (audited as unconditional).
func checkWritePrecondition(r *http.Request, st policyState, allowStar bool) (bool, error) {
	im := strings.TrimSpace(r.Header.Get("If-Match"))
	inm := strings.TrimSpace(r.Header.Get("If-None-Match"))
	if inm != "" {
		if inm != "*" {
			return false, contract.NewProblem(contract.CodeInvalidRequest, "If-None-Match must be *")
		}
		if im != "" {
			return false, contract.NewProblem(contract.CodeInvalidRequest, "If-Match and If-None-Match cannot be combined")
		}
		if st.exists {
			return false, contract.NewProblem(contract.CodeConflict, "a policy already exists; reload and retry")
		}
		return false, nil
	}
	if im == "" {
		return false, contract.NewProblem(contract.CodePreconditionRequired, "policy writes need a precondition: send the ETag of GET /v1/policy as If-Match (If-None-Match: * for the first policy)")
	}
	if im == "*" {
		if !allowStar {
			return false, contract.NewProblem(contract.CodePreconditionRequired, "If-Match: * is only accepted on PUT /v1/policy; send the ETag of GET /v1/policy as If-Match")
		}
		if !st.exists {
			return false, contract.NewProblem(contract.CodeConflict, "no policy exists to overwrite; use If-None-Match: * for the first policy")
		}
		return true, nil
	}
	if !st.exists || strings.Trim(strings.TrimPrefix(im, "W/"), `"`) != st.doc.SHA256 {
		return false, contract.NewProblem(contract.CodeConflict, "policy changed since it was read; reload and retry")
	}
	return false, nil
}

type policyState struct {
	doc    contract.PolicyDoc
	exists bool
	pol    contract.Policy
}

func (s *Server) loadPolicyState(ctx context.Context) (policyState, error) {
	d, err := s.cfg.Store.LatestPolicyDoc(ctx)
	if errors.Is(err, contract.ErrNotFound) {
		return policyState{pol: emptyPolicy()}, nil
	}
	if err != nil {
		return policyState{}, storeErr(err, "policy")
	}
	p, legacy, errs := policy.ParseStored(d.YAML)
	if len(errs) > 0 {
		s.log.Error("api: stored policy does not parse", "version", d.Version, "errors", errs)
		return policyState{}, contract.NewProblem(contract.CodeInternal, fmt.Sprintf("stored policy version %d could not be read", d.Version))
	}
	if legacy != 0 {
		s.log.Warn("api: stored policy uses a pre-schema revision number as `version`; treated as schema version 1", "stored_version_key", legacy, "revision", d.Version)
	}
	return policyState{doc: d, exists: true, pol: p}, nil
}

func emptyPolicy() contract.Policy {
	return contract.Policy{Version: 1, Profiles: map[string]contract.ProfileSpec{}, Services: map[string]contract.ServiceSpec{}}
}

func (s *Server) setPolicyHeaders(w http.ResponseWriter, st policyState) {
	if st.exists {
		w.Header().Set("X-Tailvault-Policy-Version", strconv.Itoa(st.doc.Version))
		w.Header().Set("ETag", `"`+st.doc.SHA256+`"`)
	}
}

func (s *Server) profileResource(ctx context.Context, pol contract.Policy, name string) ProfileResource {
	spec := pol.Profiles[name]
	spec.Name = name
	if spec.Services == nil {
		spec.Services = map[string]contract.ServiceRules{}
	}
	if spec.Tailnet.Tags == nil {
		spec.Tailnet.Tags = []string{}
	}
	if spec.Enrollment == "" {
		// The compiler's default, shown explicitly so a form always has a value.
		spec.Enrollment = contract.EnrollApprove
	}
	if len(spec.Leases) > 0 {
		leases := make(map[string]contract.LeaseSpec, len(spec.Leases))
		for ln, l := range spec.Leases {
			l.Name = ln
			leases[ln] = l
		}
		spec.Leases = leases
	}
	res := ProfileResource{ProfileSpec: spec, Links: []PolicyLink{}, Dependents: []contract.Dependent{}}
	for _, tag := range spec.Tailnet.Tags {
		res.Links = append(res.Links, PolicyLink{Field: "tailnet.tags", Kind: "tag", Name: tag, Exists: true})
	}
	for _, svc := range slices.Sorted(mapKeys(spec.Services)) {
		l := PolicyLink{Field: "services." + svc, Kind: "service", ID: svc, Name: svc}
		if t, ok := pol.Services[svc]; ok {
			l.Exists, l.Label = true, t.Upstream
		}
		res.Links = append(res.Links, l)
	}
	for _, ln := range slices.Sorted(mapKeys(spec.Leases)) {
		if sp := spec.Leases[ln].Secret; sp != "" {
			l := s.secretLink(ctx, "leases."+ln+".secret", sp)
			res.Links = append(res.Links, l)
		}
	}
	if prf, err := s.cfg.Store.GetProfileByName(ctx, name); err == nil {
		res.ID = prf.ID
		res.Dependents = s.profileDependents(ctx, prf)
	}
	return res
}

func (s *Server) serviceResource(ctx context.Context, pol contract.Policy, name string) ServiceResource {
	spec := pol.Services[name]
	spec.Name = name
	res := ServiceResource{ServiceSpec: spec, Links: []PolicyLink{}, Dependents: []contract.Dependent{}}
	if spec.Secret != "" {
		res.Links = append(res.Links, s.secretLink(ctx, "secret", spec.Secret))
	}
	for _, pn := range slices.Sorted(mapKeys(pol.Profiles)) {
		if _, ok := pol.Profiles[pn].Services[name]; ok {
			d := contract.Dependent{Kind: "profile", ID: pn, Name: pn}
			if prf, err := s.cfg.Store.GetProfileByName(ctx, pn); err == nil {
				d.ID = prf.ID
			}
			res.Dependents = append(res.Dependents, d)
		}
	}
	return res
}

func (s *Server) secretLink(ctx context.Context, field, path string) PolicyLink {
	l := PolicyLink{Field: field, Kind: "secret", Name: path}
	if sec, err := s.cfg.Store.GetSecretByPath(ctx, path); err == nil {
		l.ID, l.Exists = sec.ID, true
	}
	return l
}

// profileDependents are the live (non-revoked) agents enrolled under the profile.
func (s *Server) profileDependents(ctx context.Context, prf contract.Profile) []contract.Dependent {
	out := []contract.Dependent{}
	agents, err := s.cfg.Store.ListAgents(ctx, contract.AgentFilter{ProfileID: prf.ID})
	if err != nil {
		s.log.Warn("api: profile dependents unavailable", "err", err)
		return out
	}
	for _, a := range agents {
		if a.Status == contract.AgentRevoked {
			continue
		}
		name := a.Name
		if name == "" {
			name = a.NodeName
		}
		out = append(out, contract.Dependent{Kind: "agent", ID: a.ID, Name: name})
	}
	return out
}

func mapKeys[M ~map[string]V, V any](m M) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func (s *Server) listPolicyProfiles(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	expand, err := parseExpand(r)
	if err != nil {
		fail(w, err)
		return
	}
	st, err := s.loadPolicyState(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	s.setPolicyHeaders(w, st)
	out := ProfileList{Version: st.doc.Version, SHA256: st.doc.SHA256, Profiles: []ProfileResource{}, SecretSets: st.pol.SecretSets, Expanded: expand}
	pol := st.pol
	if expand {
		pol, out.SecretSets = policy.Expand(pol), nil
	}
	for _, n := range slices.Sorted(mapKeys(pol.Profiles)) {
		pr := s.profileResource(r.Context(), pol, n)
		pr.Expanded = expand
		out.Profiles = append(out.Profiles, pr)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getPolicyProfile(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	expand, err := parseExpand(r)
	if err != nil {
		fail(w, err)
		return
	}
	st, err := s.loadPolicyState(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	name := r.PathValue("name")
	if _, ok := st.pol.Profiles[name]; !ok {
		fail(w, contract.NewProblem(contract.CodeNotFound, "profile not found"))
		return
	}
	pol := st.pol
	if expand {
		pol = policy.Expand(pol)
	}
	s.setPolicyHeaders(w, st)
	pr := s.profileResource(r.Context(), pol, name)
	pr.Expanded = expand
	writeJSON(w, http.StatusOK, pr)
}

func (s *Server) listPolicyServices(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	st, err := s.loadPolicyState(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	s.setPolicyHeaders(w, st)
	out := ServiceList{Version: st.doc.Version, SHA256: st.doc.SHA256, Services: []ServiceResource{}}
	for _, n := range slices.Sorted(mapKeys(st.pol.Services)) {
		out.Services = append(out.Services, s.serviceResource(r.Context(), st.pol, n))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getPolicyService(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	st, err := s.loadPolicyState(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	name := r.PathValue("name")
	if _, ok := st.pol.Services[name]; !ok {
		fail(w, contract.NewProblem(contract.CodeNotFound, "service not found"))
		return
	}
	s.setPolicyHeaders(w, st)
	writeJSON(w, http.StatusOK, s.serviceResource(r.Context(), st.pol, name))
}

// getLinkTargets lists everything a policy form can link to, with display names.
func (s *Server) getLinkTargets(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	ctx := r.Context()
	st, err := s.loadPolicyState(ctx)
	if err != nil {
		fail(w, err)
		return
	}
	out := LinkTargets{
		Network:  s.network(),
		Profiles: []LinkTargetProfile{}, Services: []LinkTargetService{}, Secrets: []LinkTargetSecret{}, Tags: []LinkTargetTag{},
		Enums: LinkEnums{
			Methods:     []string{"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"},
			Enrollment:  []string{string(contract.EnrollApprove), string(contract.EnrollAuto)},
			LeaseModes:  []string{string(contract.LeaseDynamic), string(contract.LeaseSSHCert), string(contract.LeaseStatic)},
			Activate:    []string{contract.ActivateAuto, contract.ActivateApprove},
			SecretKinds: []string{"api_key", "password", "db_admin", "ssh_ca", "generic"},
		},
	}
	tags := map[string]string{}
	for _, n := range slices.Sorted(mapKeys(st.pol.Profiles)) {
		t := LinkTargetProfile{Name: n}
		if prf, err := s.cfg.Store.GetProfileByName(ctx, n); err == nil {
			t.ID = prf.ID
		}
		out.Profiles = append(out.Profiles, t)
		for _, tag := range st.pol.Profiles[n].Tailnet.Tags {
			tags[tag] = "policy"
		}
	}
	for _, n := range slices.Sorted(mapKeys(st.pol.Services)) {
		sv := st.pol.Services[n]
		out.Services = append(out.Services, LinkTargetService{ID: n, Name: n, Upstream: sv.Upstream, Label: n + " (" + sv.Upstream + ")"})
	}
	secs, err := s.cfg.Store.ListSecrets(ctx, "")
	if err != nil {
		fail(w, storeErr(err, "secrets"))
		return
	}
	sort.Slice(secs, func(i, j int) bool { return secs[i].Path < secs[j].Path })
	for _, sec := range secs {
		out.Secrets = append(out.Secrets, LinkTargetSecret{ID: sec.ID, Path: sec.Path, Kind: string(sec.Kind), Active: sec.CurrentVersion > 0, Label: sec.Path + " (" + string(sec.Kind) + ")"})
	}
	if agents, err := s.cfg.Store.ListAgents(ctx, contract.AgentFilter{}); err == nil {
		for _, a := range agents {
			for _, tag := range a.Tags {
				if _, ok := tags[tag]; !ok {
					tags[tag] = "agent"
				}
			}
		}
	}
	for _, t := range slices.Sorted(mapKeys(tags)) {
		out.Tags = append(out.Tags, LinkTargetTag{Tag: t, Source: tags[t]})
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- writing ----

// entity names the document entry a mutation touches ("/profiles/x"); compile
// errors under it are reported relative to the submitted object.
type mutation struct {
	prefix string
	audit  string // audit action
	target string
	edit   func(p *contract.Policy) error
	// result builds the response resource from the candidate policy.
	result func(ctx context.Context, p contract.Policy, out *PolicyMutationResult)
}

func (s *Server) runMutation(w http.ResponseWriter, r *http.Request, m mutation) {
	dryRun, err := parseDryRun(r)
	if err != nil {
		fail(w, err)
		return
	}
	var op contract.Caller
	if dryRun {
		op, err = s.operator(r)
	} else {
		op, err = s.stepUp(r)
	}
	if err != nil {
		fail(w, err)
		return
	}
	if !dryRun {
		s.policyMu.Lock()
		defer s.policyMu.Unlock()
	}
	st, err := s.loadPolicyState(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	if !dryRun || hasPrecondition(r) {
		if _, err := checkWritePrecondition(r, st, false); err != nil {
			fail(w, err)
			return
		}
	}
	next := st.pol
	next.Profiles = maps0(st.pol.Profiles)
	next.Services = maps0(st.pol.Services)
	if err := m.edit(&next); err != nil {
		fail(w, err)
		return
	}
	doc, err := marshalPolicy(next)
	if err != nil {
		s.log.Error("api: marshal policy", "err", err)
		fail(w, contract.NewProblem(contract.CodeInternal, "could not serialise policy"))
		return
	}
	res, err := s.applyPolicyDoc(r, op, doc, dryRun, false)
	if err != nil {
		var p *contract.Problem
		if errors.As(err, &p) && len(p.Errors) > 0 && p.Code == contract.CodeInvalidRequest {
			// The stored document is sorted, so its error indexes would not
			// match the lists the client sent. Report against the unsorted
			// encoding instead.
			errs := p.Errors
			if raw, rerr := encodePolicy(next); rerr == nil {
				_, verr := s.applyPolicyDoc(r, op, raw, true, false)
				var vp *contract.Problem
				if errors.As(verr, &vp) && vp.Code == contract.CodeInvalidRequest && len(vp.Errors) > 0 {
					errs = vp.Errors
				}
			}
			err = fieldProblem(m.prefix, errs)
		}
		fail(w, err)
		return
	}
	var out PolicyMutationResult
	out.Apply = res
	m.result(r.Context(), next, &out)
	if !dryRun {
		s.auditOp(r, op, m.audit, m.target, map[string]any{"policy_version": res.Version, "sha256": res.SHA256})
	}
	s.setMutationHeaders(w, res)
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) setMutationHeaders(w http.ResponseWriter, res PolicyApplyResult) {
	if !res.DryRun {
		w.Header().Set("X-Tailvault-Policy-Version", strconv.Itoa(res.Version))
		w.Header().Set("ETag", `"`+res.SHA256+`"`)
	}
}

func parseDryRun(r *http.Request) (bool, error) {
	switch r.URL.Query().Get("dry_run") {
	case "", "false", "0":
		return false, nil
	case "true", "1":
		return true, nil
	}
	return false, contract.NewProblem(contract.CodeInvalidRequest, "dry_run must be true or false")
}

func maps0[V any](m map[string]V) map[string]V {
	out := make(map[string]V, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}

// marshalPolicy renders the structured policy as the YAML schema documents. It
// differs from yaml.Marshal in omitting an unset enrollment (the Go field has
// no omitempty because the compiler fills the default) and in writing the
// secret path lists sorted and de-duplicated (see sortPolicyPaths). Only
// structured writes come through here; an Advanced apply stores its YAML as
// typed.
func marshalPolicy(p contract.Policy) ([]byte, error) {
	return encodePolicy(sortPolicyPaths(p))
}

// encodePolicy is marshalPolicy without the sort, for read-only renderings
// (the expanded export) that must keep the stored order.
func encodePolicy(p contract.Policy) ([]byte, error) {
	var n yaml.Node
	if err := n.Encode(p); err != nil {
		return nil, err
	}
	stripEmptyEnrollment(&n)
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&n); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func mapValue(n *yaml.Node, key string) *yaml.Node {
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func stripEmptyEnrollment(root *yaml.Node) {
	profiles := mapValue(root, "profiles")
	if profiles == nil {
		return
	}
	for i := 0; i+1 < len(profiles.Content); i += 2 {
		prof := profiles.Content[i+1]
		for j := 0; j+1 < len(prof.Content); j += 2 {
			if prof.Content[j].Value == "enrollment" && prof.Content[j+1].Value == "" {
				prof.Content = append(prof.Content[:j], prof.Content[j+2:]...)
				break
			}
		}
	}
}

// fieldProblem turns compile errors into the per-field shape. Errors under
// prefix become relative dotted names; the rest (document-level) land on "_".
func fieldProblem(prefix string, errs []contract.ValidationError) *contract.Problem {
	p := contract.NewProblem(contract.CodeInvalidRequest, "validation failed")
	p.Fields = map[string]string{}
	for _, e := range errs {
		field, ok := relField(prefix, e.Path)
		path := strings.TrimPrefix(e.Path, prefix)
		if !ok {
			field, path = "_", e.Path
			if e.Path != "" {
				e.Message = e.Path + ": " + e.Message
			}
		}
		p.Errors = append(p.Errors, contract.ValidationError{Path: path, Message: e.Message})
		if old, dup := p.Fields[field]; dup {
			p.Fields[field] = old + "; " + e.Message
		} else {
			p.Fields[field] = e.Message
		}
	}
	return p
}

// relField maps "/profiles/x/tailnet/tags/0" under prefix "/profiles/x" to
// "tailnet.tags[0]". An error on the entry itself (its name) is field "name".
func relField(prefix, path string) (string, bool) {
	if prefix == "" {
		return pointerToField(path), true
	}
	if path != prefix && !strings.HasPrefix(path, prefix+"/") {
		return "", false
	}
	rest := strings.TrimPrefix(path, prefix)
	if rest == "" {
		return "name", true
	}
	return pointerToField(rest), true
}

func pointerToField(ptr string) string {
	var b strings.Builder
	for _, seg := range strings.Split(strings.TrimPrefix(ptr, "/"), "/") {
		if seg == "" {
			continue
		}
		seg = strings.ReplaceAll(strings.ReplaceAll(seg, "~1", "/"), "~0", "~")
		if _, err := strconv.Atoi(seg); err == nil {
			b.WriteString("[" + seg + "]")
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.WriteString(seg)
	}
	if b.Len() == 0 {
		return "_"
	}
	return b.String()
}

// decodeEntity reads a strict JSON body into v, reporting decode problems per field.
func decodeEntity(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return contract.NewProblem(contract.CodeInvalidRequest, "request body too large or unreadable")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		p := contract.NewProblem(contract.CodeInvalidRequest, "validation failed")
		// Walk the raw JSON against the target type to attribute errors to
		// their full dotted path (encoding/json reports unknown fields and
		// text-unmarshal failures without one).
		var generic any
		if json.Unmarshal(b, &generic) == nil {
			var fields map[string]string
			var verrs []contract.ValidationError
			walkJSONFields(reflect.TypeOf(v), generic, "", func(field, msg string) {
				if fields == nil {
					fields = map[string]string{}
				}
				if _, dup := fields[field]; dup {
					return
				}
				fields[field] = msg
				verrs = append(verrs, contract.ValidationError{Path: "/" + strings.NewReplacer(".", "/", "[", "/", "]", "").Replace(field), Message: msg})
			})
			if len(fields) > 0 {
				p.Fields, p.Errors = fields, verrs
				return p
			}
		}
		field, msg := "_", "malformed JSON body: "+jsonErrText(err)
		var ute *json.UnmarshalTypeError
		var se *json.SyntaxError
		switch {
		case errors.As(err, &ute) && ute.Field != "":
			field, msg = ute.Field, "must be "+ute.Type.String()+", got "+ute.Value
		case !errors.As(err, &se):
			msg = err.Error()
		}
		p.Fields = map[string]string{field: msg}
		p.Errors = []contract.ValidationError{{Path: "/" + strings.ReplaceAll(field, ".", "/"), Message: msg}}
		return p
	}
	if dec.More() {
		return contract.NewProblem(contract.CodeInvalidRequest, "trailing data after JSON body")
	}
	return nil
}

func nameMismatch(field, want, got string) error {
	if got == "" || got == want {
		return nil
	}
	p := contract.NewProblem(contract.CodeInvalidRequest, "validation failed")
	msg := fmt.Sprintf("name %q does not match the URL (%q); renaming is delete + create", got, want)
	p.Fields = map[string]string{field: msg}
	p.Errors = []contract.ValidationError{{Path: "/" + field, Message: msg}}
	return p
}

func alreadyExists(kind, name string) error {
	p := contract.NewProblem(contract.CodeConflict, kind+" "+strconv.Quote(name)+" already exists")
	p.Fields = map[string]string{"name": "already exists"}
	return p
}

func (s *Server) createPolicyProfile(w http.ResponseWriter, r *http.Request) {
	var in profileInput
	if err := decodeEntity(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	name := in.Name
	in.Name = ""
	s.runMutation(w, r, mutation{
		prefix: "/profiles/" + name, audit: "policy.profile.create", target: "profile " + name,
		edit: func(p *contract.Policy) error {
			if name == "" {
				return fieldProblem("", []contract.ValidationError{{Path: "/name", Message: "name is required"}})
			}
			if _, ok := p.Profiles[name]; ok {
				return alreadyExists("profile", name)
			}
			p.Profiles[name] = in.ProfileSpec
			return nil
		},
		result: func(ctx context.Context, p contract.Policy, out *PolicyMutationResult) {
			pr := s.profileResource(ctx, p, name)
			out.Profile = &pr
		},
	})
}

func (s *Server) updatePolicyProfile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var in profileInput
	if err := decodeEntity(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	if err := nameMismatch("name", name, in.Name); err != nil {
		fail(w, err)
		return
	}
	in.Name = ""
	s.runMutation(w, r, mutation{
		prefix: "/profiles/" + name, audit: "policy.profile.update", target: "profile " + name,
		edit: func(p *contract.Policy) error {
			if _, ok := p.Profiles[name]; !ok {
				return contract.NewProblem(contract.CodeNotFound, "profile not found")
			}
			p.Profiles[name] = in.ProfileSpec
			return nil
		},
		result: func(ctx context.Context, p contract.Policy, out *PolicyMutationResult) {
			pr := s.profileResource(ctx, p, name)
			out.Profile = &pr
		},
	})
}

// deletePolicyProfile removes a profile. Live agents enrolled under it would be
// denied (not_granted) from then on, so the delete is refused with the list of
// agents unless ?force=true.
func (s *Server) deletePolicyProfile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	force := r.URL.Query().Get("force") == "true"
	s.runMutation(w, r, mutation{
		prefix: "", audit: "policy.profile.delete", target: "profile " + name,
		edit: func(p *contract.Policy) error {
			if _, ok := p.Profiles[name]; !ok {
				return contract.NewProblem(contract.CodeNotFound, "profile not found")
			}
			if prf, err := s.cfg.Store.GetProfileByName(r.Context(), name); err == nil && !force {
				if deps := s.profileDependents(r.Context(), prf); len(deps) > 0 {
					return blocked("profile "+strconv.Quote(name)+" still has "+strconv.Itoa(len(deps))+" enrolled agent(s); revoke them or retry with force=true", deps)
				}
			}
			delete(p.Profiles, name)
			return nil
		},
		result: func(_ context.Context, _ contract.Policy, out *PolicyMutationResult) { out.Deleted = name },
	})
}

func blocked(detail string, deps []contract.Dependent) error {
	p := contract.NewProblem(contract.CodeConflict, detail)
	p.Dependents = deps
	p.Fields = map[string]string{"_": detail}
	return p
}

func (s *Server) createPolicyService(w http.ResponseWriter, r *http.Request) {
	var in serviceInput
	if err := decodeEntity(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	name := in.Name
	in.Name = ""
	s.runMutation(w, r, mutation{
		prefix: "/services/" + name, audit: "policy.service.create", target: "service " + name,
		edit: func(p *contract.Policy) error {
			if name == "" {
				return fieldProblem("", []contract.ValidationError{{Path: "/name", Message: "name is required"}})
			}
			if _, ok := p.Services[name]; ok {
				return alreadyExists("service", name)
			}
			p.Services[name] = in.ServiceSpec
			return nil
		},
		result: func(ctx context.Context, p contract.Policy, out *PolicyMutationResult) {
			sr := s.serviceResource(ctx, p, name)
			out.Service = &sr
		},
	})
}

func (s *Server) updatePolicyService(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var in serviceInput
	if err := decodeEntity(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	if err := nameMismatch("name", name, in.Name); err != nil {
		fail(w, err)
		return
	}
	in.Name = ""
	s.runMutation(w, r, mutation{
		prefix: "/services/" + name, audit: "policy.service.update", target: "service " + name,
		edit: func(p *contract.Policy) error {
			if _, ok := p.Services[name]; !ok {
				return contract.NewProblem(contract.CodeNotFound, "service not found")
			}
			p.Services[name] = in.ServiceSpec
			return nil
		},
		result: func(ctx context.Context, p contract.Policy, out *PolicyMutationResult) {
			sr := s.serviceResource(ctx, p, name)
			out.Service = &sr
		},
	})
}

// deletePolicyService refuses while any profile still grants the service.
func (s *Server) deletePolicyService(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.runMutation(w, r, mutation{
		prefix: "", audit: "policy.service.delete", target: "service " + name,
		edit: func(p *contract.Policy) error {
			if _, ok := p.Services[name]; !ok {
				return contract.NewProblem(contract.CodeNotFound, "service not found")
			}
			var deps []contract.Dependent
			for _, pn := range slices.Sorted(mapKeys(p.Profiles)) {
				if _, ok := p.Profiles[pn].Services[name]; ok {
					deps = append(deps, contract.Dependent{Kind: "profile", ID: pn, Name: pn})
				}
			}
			if len(deps) > 0 {
				return blocked("service "+strconv.Quote(name)+" is granted by "+strconv.Itoa(len(deps))+" profile(s); remove it from them first", deps)
			}
			delete(p.Services, name)
			return nil
		},
		result: func(_ context.Context, _ contract.Policy, out *PolicyMutationResult) { out.Deleted = name },
	})
}

// Request bodies accept what a GET returns, so a form can edit and send back a
// resource unchanged: the read-only id, links and dependents are ignored.
type profileInput struct {
	contract.ProfileSpec
	ID         string          `json:"id"`
	Links      json.RawMessage `json:"links"`
	Dependents json.RawMessage `json:"dependents"`
}

type serviceInput struct {
	contract.ServiceSpec
	Links      json.RawMessage `json:"links"`
	Dependents json.RawMessage `json:"dependents"`
}

var textUnmarshalerType = reflect.TypeFor[encoding.TextUnmarshaler]()

// walkJSONFields checks generic decoded JSON against Go type t and reports,
// with full dotted paths, unknown object keys and string values their
// TextUnmarshaler (Duration, Rate) rejects.
func walkJSONFields(t reflect.Type, val any, path string, report func(field, msg string)) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	join := func(k string) string {
		if path == "" {
			return k
		}
		return path + "." + k
	}
	if reflect.PointerTo(t).Implements(textUnmarshalerType) {
		if str, ok := val.(string); ok {
			if err := reflect.New(t).Interface().(encoding.TextUnmarshaler).UnmarshalText([]byte(str)); err != nil {
				if path == "" {
					path = "_"
				}
				report(path, err.Error())
			}
		}
		return
	}
	sortedKeys := func(obj map[string]any) []string {
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return keys
	}
	switch t.Kind() {
	case reflect.Struct:
		obj, ok := val.(map[string]any)
		if !ok {
			return
		}
		fields := map[string]reflect.Type{}
		collectJSONFields(t, fields)
		for _, k := range sortedKeys(obj) {
			ft, known := fields[k]
			if !known {
				for name, cand := range fields { // encoding/json matches case-insensitively
					if strings.EqualFold(name, k) {
						ft, known = cand, true
						break
					}
				}
			}
			if !known {
				report(join(k), "unknown field")
				continue
			}
			walkJSONFields(ft, obj[k], join(k), report)
		}
	case reflect.Map:
		obj, ok := val.(map[string]any)
		if !ok {
			return
		}
		for _, k := range sortedKeys(obj) {
			walkJSONFields(t.Elem(), obj[k], join(k), report)
		}
	case reflect.Slice, reflect.Array:
		arr, ok := val.([]any)
		if !ok {
			return
		}
		for i, e := range arr {
			walkJSONFields(t.Elem(), e, path+"["+strconv.Itoa(i)+"]", report)
		}
	}
}

func collectJSONFields(t reflect.Type, out map[string]reflect.Type) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if f.Anonymous && name == "" {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				collectJSONFields(ft, out)
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out[name] = f.Type
	}
}

// network reports the effective vault tag, agent capability and ports.
func (s *Server) network() LinkNetwork {
	n := LinkNetwork{VaultTag: contract.ServerTag(), CapAgent: contract.CapAgentName(),
		Port: s.cfg.Port, BrokerPort: s.cfg.BrokerPort}
	if n.Port == 0 {
		n.Port, _ = strconv.Atoi(portOf(contract.DefaultListen))
	}
	if !s.cfg.BrokerOff && n.BrokerPort == 0 {
		n.BrokerPort, _ = strconv.Atoi(portOf(contract.DefaultBrokerHTTP))
	}
	return n
}
