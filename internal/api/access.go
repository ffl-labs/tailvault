// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// Read-only access views (docs/design/policy-ux.md §4, §5, §7.1, §9; card C2).
//
//	GET /v1/access/secret?path=&scope=   who can use this secret or folder, and at which tier
//	GET /v1/access/agent/{id}            everything this agent can reach, grouped by tier
//	GET /v1/access/protected             the protected list (system table) and the inferred part
//
// All three are operator-session only (s.operator: an agent credential is
// refused), change nothing and audit nothing, like the other operator GETs.
// They answer from policy.Reach, the same release resolution `tailvault run
// --secret` runs, so a row here is a secret the engine would release (or park
// behind an approval). Responses carry paths, kinds, origins, integer versions
// and counts. No value, envelope or fingerprint ever crosses them.
//
// Reach is evaluated at the PROFILE level: the caller is an agent of the
// profile whose node holds the profile's tailnet tags. Node tag gating is
// enforced at authentication, not by secret policy, and is deliberately not
// modelled here, so a view can over-report (never under-report) for an agent
// whose node tags drifted.

// maxAccessRows bounds the per-response row lists; counts stay exact.
const maxAccessRows = 2000

// AccessSecretInfo is one secret named by an access view (metadata only).
type AccessSecretInfo struct {
	Path      string `json:"path"`
	Kind      string `json:"kind"`
	Origin    string `json:"origin"` // operator | agent | import
	Usable    bool   `json:"usable"` // has an active current version
	Protected bool   `json:"protected"`
	// NeverReleased: an operator-imported ssh_ca or db_admin secret. No policy
	// releases it to an agent raw; it is only reachable through leases.
	NeverReleased bool `json:"never_released"`
}

// AccessRow is one secret a profile or agent can obtain.
type AccessRow struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Origin string `json:"origin"`
	Class  string `json:"class"`          // operator | agent_written
	Tier   string `json:"tier,omitempty"` // immediate | ask (operator class only)
	Via    string `json:"via,omitempty"`  // the policy entry that decides, e.g. shared/prod/dns/*
	// ViaSet names the secret set(s) the deciding entry comes from, e.g.
	// "set:dns-ops"; empty when the profile lists the entry itself.
	ViaSet    string `json:"via_set,omitempty"`
	Protected bool   `json:"protected"`
}

// AccessAgentRef names an agent of a profile.
type AccessAgentRef struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Origin string `json:"origin"` // enrollment | legacy
	Status string `json:"status"` // pending | active
}

// AccessCounts summarises rows by tier. Of is the number of secrets considered.
type AccessCounts struct {
	Immediate    int `json:"immediate"`
	Ask          int `json:"ask"`
	AgentWritten int `json:"agent_written"`
	Of           int `json:"of"`
}

// AccessProfileReach is what one profile can do with the secrets in a secret view.
type AccessProfileReach struct {
	Profile string           `json:"profile"`
	Agents  []AccessAgentRef `json:"agents"` // agents bound to the profile (shared when more than one)
	Counts  AccessCounts     `json:"counts"`
	Rows    []AccessRow      `json:"rows"`
}

// AccessSecretView is the response of GET /v1/access/secret.
type AccessSecretView struct {
	Scope         string               `json:"scope"` // secret | folder
	Path          string               `json:"path"`
	PolicyVersion int                  `json:"policy_version"` // 0 when no policy is loaded
	PolicySHA256  string               `json:"policy_sha256,omitempty"`
	Protected     bool                 `json:"protected"`
	Secrets       []AccessSecretInfo   `json:"secrets"`    // the secret, or a folder's direct children
	Subfolders    []string             `json:"subfolders"` // folder scope: not covered by a folder/* entry
	Profiles      []AccessProfileReach `json:"profiles"`
	NoAccess      []string             `json:"no_access_profiles"`
	Truncated     bool                 `json:"truncated"`
}

// AccessTiers groups an agent's rows by how they are released.
type AccessTiers struct {
	Ask          []AccessRow `json:"ask"`
	Immediate    []AccessRow `json:"immediate"`
	AgentWritten []AccessRow `json:"agent_written"`
}

// AccessWrite is the agent's secret-write and agent-written-use rules (read-only summary).
type AccessWrite struct {
	CreatePaths    []string `json:"create_paths"`
	CreateActivate string   `json:"create_activate,omitempty"`
	RotatePaths    []string `json:"rotate_paths"`
	RotateActivate string   `json:"rotate_activate,omitempty"`
	UsePaths       []string `json:"use_paths"`
	FromProfiles   []string `json:"from_profiles"`
}

// AccessBinding says how the agent is bound to its profile (§3.1, §5).
type AccessBinding struct {
	Origin   string `json:"origin"` // enrollment | legacy
	Profile  string `json:"profile"`
	NodeID   string `json:"node_id,omitempty"`
	NodeName string `json:"node_name,omitempty"`
	// ViaACL: the binding is a cap/agent grant in the tailnet ACL, which the vault cannot edit.
	ViaACL bool `json:"via_acl"`
	// CanChangeProfile: the binding is a database row (enrollment origin), so the vault can re-point it.
	CanChangeProfile bool `json:"can_change_profile"`
}

// AccessAgentView is the response of GET /v1/access/agent/{id}.
type AccessAgentView struct {
	Agent         AccessAgentRef `json:"agent"`
	Binding       AccessBinding  `json:"binding"`
	PolicyVersion int            `json:"policy_version"`
	PolicySHA256  string         `json:"policy_sha256,omitempty"`
	// ProfileInPolicy is false when the agent's profile is not in the active policy (it reaches nothing).
	ProfileInPolicy bool `json:"profile_in_policy"`
	// SharedWith lists the other non-revoked agents of the same profile: an edit to the profile affects them too.
	SharedWith []AccessAgentRef `json:"shared_with"`
	Tiers      AccessTiers      `json:"tiers"`
	Counts     AccessCounts     `json:"counts"`
	Write      AccessWrite      `json:"write"`
	Services   int              `json:"services"` // number of services the profile has rules for
	Leases     int              `json:"leases"`
	Truncated  bool             `json:"truncated"`
}

// AccessProtectedEntry is a protected entry inferred from a profile's approve_operator_paths.
type AccessProtectedEntry struct {
	Entry    string   `json:"entry"`
	Profiles []string `json:"profiles"`
}

// AccessProtected is the response of GET /v1/access/protected.
type AccessProtected struct {
	// Entries is the operator-maintained list stored in the system table.
	Entries []string `json:"entries"`
	// Inferred is every entry of any profile's approve_operator_paths (the T0 convention).
	Inferred      []AccessProtectedEntry `json:"inferred"`
	PolicyVersion int                    `json:"policy_version"`
	PolicySHA256  string                 `json:"policy_sha256,omitempty"`
}

// accessSnapshot is one consistent read of policy, secrets and the protected set.
type accessSnapshot struct {
	pol       contract.Policy
	src       contract.Policy // the document as written (sets intact), for provenance
	origins   map[string]*policy.SetOrigins
	sp        contract.SecretPolicy
	secs      []contract.Secret
	metas     map[string]secretwrite.SecretMeta
	stored    []string
	protected *policy.Protected
	agents    []contract.Agent
	services  []contract.ServiceRecord
}

func (s *Server) accessSnapshot(ctx context.Context, withSecrets bool) (*accessSnapshot, error) {
	snap := &accessSnapshot{}
	// One snapshot of the engine so the policy document and the decisions agree
	// even while an apply swaps the active policy.
	if e, ok := s.cfg.Policy.(*policy.Engine); ok {
		if cp := e.Compiled(); cp != nil {
			snap.sp, snap.pol, snap.src = cp, cp.Policy(), cp.Source()
		}
	}
	if snap.sp == nil {
		sp, ok := s.cfg.Policy.(contract.SecretPolicy)
		if !ok {
			return nil, contract.NewProblem(contract.CodeInternal, "")
		}
		snap.sp, snap.pol = sp, s.cfg.Policy.Current()
		snap.src = snap.pol
	}
	stored, err := policy.LoadProtectedPaths(ctx, s.cfg.Store)
	if err != nil {
		// A corrupt stored list must not silently shrink the protected set.
		s.log.Error("protected_paths unreadable", "err", err)
		return nil, contract.NewProblem(contract.CodeInternal, "")
	}
	snap.stored = stored
	snap.protected = policy.NewProtected(snap.pol, snap.pol, stored)
	if withSecrets {
		secs, err := s.cfg.Store.ListSecrets(ctx, "")
		if err != nil {
			return nil, storeErr(err, "secret")
		}
		snap.secs = secs
		snap.metas = make(map[string]secretwrite.SecretMeta, len(secs))
		for _, sec := range secs {
			var cur contract.SecretVersion
			if sec.Usable() {
				cur, err = s.cfg.Store.GetSecretVersion(ctx, sec.ID, sec.CurrentVersion)
				if err != nil {
					return nil, storeErr(err, "secret version")
				}
			}
			snap.metas[sec.Path] = secretwrite.MetaOf(sec, cur)
		}
	}
	agents, err := s.cfg.Store.ListAgents(ctx, contract.AgentFilter{})
	if err != nil {
		return nil, storeErr(err, "agent")
	}
	snap.agents = agents
	if snap.services, err = s.cfg.Store.ListServices(ctx); err != nil {
		return nil, storeErr(err, "service")
	}
	return snap, nil
}

// secretUsersUnder names, sorted, each policy service, stored service and lease whose secret
// path is under folder/, whether or not a secret exists there yet. An agent that may write the
// folder can create or replace the value such a service or lease sends.
func (snap *accessSnapshot) secretUsersUnder(folder string) []string {
	under := func(p string) bool { return strings.HasPrefix(p, folder+"/") }
	set := map[string]bool{}
	for n, svc := range snap.pol.Services {
		if under(svc.Secret) {
			set["policy service "+n+" ("+svc.Secret+")"] = true
		}
	}
	for _, rec := range snap.services {
		if under(rec.Spec.Secret) {
			set["stored service "+rec.Name+" ("+rec.Spec.Secret+")"] = true
		}
	}
	for pn, prof := range snap.pol.Profiles {
		for ln, l := range prof.Leases {
			if under(l.Secret) {
				set["lease "+ln+" of profile "+pn+" ("+l.Secret+")"] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func (snap *accessSnapshot) agentsOf(profile string) []AccessAgentRef {
	out := []AccessAgentRef{}
	for _, a := range snap.agents {
		if a.Profile == profile && a.Status != contract.AgentRevoked {
			out = append(out, agentRef(a))
		}
	}
	slices.SortFunc(out, func(x, y AccessAgentRef) int { return strings.Compare(x.Name+"\x00"+x.ID, y.Name+"\x00"+y.ID) })
	return out
}

func agentRef(a contract.Agent) AccessAgentRef {
	return AccessAgentRef{ID: a.ID, Name: a.Name, Origin: string(agentOrigin(a)), Status: string(a.Status)}
}

func agentOrigin(a contract.Agent) contract.AgentOrigin {
	if a.Origin == "" {
		return contract.AgentOriginLegacy
	}
	return a.Origin
}

// profileCaller is the caller Reach evaluates for a profile (see the file comment).
func profileCaller(profile string, agentID string) contract.Caller {
	if agentID == "" {
		agentID = "agt_profile_view"
	}
	return contract.Caller{Kind: contract.CallerAgent, AgentID: agentID, Profile: profile, EnrollmentOrigin: true}
}

func (snap *accessSnapshot) info(m secretwrite.SecretMeta) AccessSecretInfo {
	return AccessSecretInfo{
		Path: m.Path, Kind: string(m.Kind), Origin: originName(m.Origin), Usable: m.Usable,
		Protected:     snap.protected.Covers(m.Path),
		NeverReleased: m.Origin != contract.OriginAgent && (m.Kind == contract.SecretSSHCA || m.Kind == contract.SecretDBAdmin),
	}
}

func originName(o contract.SecretOrigin) string {
	if o == "" {
		return string(contract.OriginOperator)
	}
	return string(o)
}

func (snap *accessSnapshot) row(profile string, r policy.Reachable) AccessRow {
	m := snap.metas[r.Path]
	viaSet := ""
	if r.Via != "" && r.Class != secretwrite.ClassAgentWritten {
		o, ok := snap.origins[profile]
		if !ok {
			o = policy.ProfileSetOrigins(snap.src, profile)
			if snap.origins == nil {
				snap.origins = map[string]*policy.SetOrigins{}
			}
			snap.origins[profile] = o
		}
		viaSet = o.Of(r.Tier == secretwrite.TierAsk, r.Via)
	}
	return AccessRow{Path: r.Path, Kind: string(m.Kind), Origin: originName(m.Origin), Class: string(r.Class), Tier: string(r.Tier), Via: r.Via, ViaSet: viaSet,
		Protected: snap.protected.Covers(r.Path)}
}

func (c *AccessCounts) add(r policy.Reachable) {
	switch {
	case r.Class == secretwrite.ClassAgentWritten:
		c.AgentWritten++
	case r.Tier == secretwrite.TierAsk:
		c.Ask++
	case r.Tier == secretwrite.TierImmediate:
		c.Immediate++
	}
}

// validAccessPath is the lexical check for a secret or folder path in a query.
func validAccessPath(p string) bool {
	if p == "" || len(p) > 200 || strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") || strings.Contains(p, "//") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	for _, r := range p {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' || r == '/') {
			return false
		}
	}
	return true
}

func (s *Server) getAccessSecret(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	q := r.URL.Query()
	p := q.Get("path")
	if !validAccessPath(p) {
		pr := contract.NewProblem(contract.CodeInvalidRequest, "path must be a secret path or folder like shared/dns (no wildcards, no leading or trailing slash)")
		pr.Errors = []contract.ValidationError{{Path: "/path", Message: "invalid path"}}
		fail(w, pr)
		return
	}
	scope := q.Get("scope")
	switch scope {
	case "":
		scope = "secret"
	case "secret", "folder":
	default:
		pr := contract.NewProblem(contract.CodeInvalidRequest, "scope must be secret or folder")
		pr.Errors = []contract.ValidationError{{Path: "/scope", Message: "must be secret or folder"}}
		fail(w, pr)
		return
	}
	snap, err := s.accessSnapshot(r.Context(), true)
	if err != nil {
		fail(w, err)
		return
	}
	all := make([]string, 0, len(snap.secs))
	for _, sec := range snap.secs {
		all = append(all, sec.Path)
	}
	slices.Sort(all)
	var paths []string
	view := AccessSecretView{Scope: scope, Path: p, PolicyVersion: snap.pol.Version, PolicySHA256: snap.pol.SHA256, Subfolders: []string{}}
	if scope == "secret" {
		if _, ok := snap.metas[p]; !ok {
			fail(w, contract.NewProblem(contract.CodeNotFound, "secret not found"))
			return
		}
		paths = []string{p}
		view.Protected = snap.protected.Covers(p)
	} else {
		paths = policy.DirectChildren(p, all)
		view.Subfolders = policy.Subfolders(p, all)
		if len(paths) == 0 && len(view.Subfolders) == 0 {
			fail(w, contract.NewProblem(contract.CodeNotFound, "folder not found"))
			return
		}
		view.Protected = snap.protected.CoversEntry(p+"/*", all)
	}
	view.Secrets = make([]AccessSecretInfo, 0, len(paths))
	metas := make([]secretwrite.SecretMeta, 0, len(paths))
	for _, sp := range paths {
		m := snap.metas[sp]
		metas = append(metas, m)
		view.Secrets = append(view.Secrets, snap.info(m))
	}
	view.Profiles, view.NoAccess = []AccessProfileReach{}, []string{}
	budget := maxAccessRows
	for _, name := range slices.Sorted(mapKeysOf(snap.pol.Profiles)) {
		reach := policy.Reach(snap.sp, profileCaller(name, ""), metas)
		if len(reach) == 0 {
			view.NoAccess = append(view.NoAccess, name)
			continue
		}
		pr := AccessProfileReach{Profile: name, Agents: snap.agentsOf(name), Counts: AccessCounts{Of: len(metas)}, Rows: []AccessRow{}}
		for _, rc := range reach {
			pr.Counts.add(rc)
			if budget > 0 {
				pr.Rows = append(pr.Rows, snap.row(name, rc))
				budget--
			} else {
				view.Truncated = true
			}
		}
		view.Profiles = append(view.Profiles, pr)
	}
	writeJSON(w, http.StatusOK, view)
}

func mapKeysOf[V any](m map[string]V) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func (s *Server) getAccessAgent(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	ag, err := s.cfg.Store.GetAgent(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, storeErr(err, "agent"))
		return
	}
	snap, err := s.accessSnapshot(r.Context(), true)
	if err != nil {
		fail(w, err)
		return
	}
	spec, inPolicy := snap.pol.Profiles[ag.Profile]
	origin := agentOrigin(ag)
	view := AccessAgentView{
		Agent: agentRef(ag),
		Binding: AccessBinding{Origin: string(origin), Profile: ag.Profile, NodeID: ag.NodeID, NodeName: ag.NodeName,
			ViaACL: origin != contract.AgentOriginEnrollment, CanChangeProfile: origin == contract.AgentOriginEnrollment},
		PolicyVersion: snap.pol.Version, PolicySHA256: snap.pol.SHA256, ProfileInPolicy: inPolicy,
		SharedWith: []AccessAgentRef{},
		Tiers:      AccessTiers{Ask: []AccessRow{}, Immediate: []AccessRow{}, AgentWritten: []AccessRow{}},
		Counts:     AccessCounts{Of: len(snap.secs)},
		Write: AccessWrite{CreatePaths: nonNil(spec.Secrets.Create.Paths), CreateActivate: spec.Secrets.Create.Activate,
			RotatePaths: nonNil(spec.Secrets.Rotate.Paths), RotateActivate: spec.Secrets.Rotate.Activate,
			UsePaths: nonNil(spec.Secrets.Use.Paths), FromProfiles: nonNil(spec.Secrets.Use.FromProfiles)},
		Services: len(spec.Services), Leases: len(spec.Leases),
	}
	for _, o := range snap.agentsOf(ag.Profile) {
		if o.ID != ag.ID {
			view.SharedWith = append(view.SharedWith, o)
		}
	}
	// A revoked agent reaches nothing; so does one whose profile left the policy.
	if inPolicy && ag.Status != contract.AgentRevoked {
		metas := make([]secretwrite.SecretMeta, 0, len(snap.secs))
		for _, sec := range snap.secs {
			metas = append(metas, snap.metas[sec.Path])
		}
		caller := profileCaller(ag.Profile, ag.ID)
		caller.EnrollmentOrigin = true
		budget := maxAccessRows
		for _, rc := range policy.Reach(snap.sp, caller, metas) {
			view.Counts.add(rc)
			if budget <= 0 {
				view.Truncated = true
				continue
			}
			budget--
			row := snap.row(ag.Profile, rc)
			switch {
			case rc.Class == secretwrite.ClassAgentWritten:
				view.Tiers.AgentWritten = append(view.Tiers.AgentWritten, row)
			case rc.Tier == secretwrite.TierAsk:
				view.Tiers.Ask = append(view.Tiers.Ask, row)
			default:
				view.Tiers.Immediate = append(view.Tiers.Immediate, row)
			}
		}
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) getAccessProtected(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	snap, err := s.accessSnapshot(r.Context(), false)
	if err != nil {
		fail(w, err)
		return
	}
	out := AccessProtected{Entries: nonNil(snap.stored), Inferred: []AccessProtectedEntry{}, PolicyVersion: snap.pol.Version, PolicySHA256: snap.pol.SHA256}
	by := map[string][]string{}
	for _, name := range slices.Sorted(mapKeysOf(snap.pol.Profiles)) {
		for _, e := range snap.pol.Profiles[name].Secrets.Use.ApproveOperatorPaths {
			if !slices.Contains(by[e], name) {
				by[e] = append(by[e], name)
			}
		}
	}
	for _, e := range slices.Sorted(mapKeysOf(by)) {
		out.Inferred = append(out.Inferred, AccessProtectedEntry{Entry: e, Profiles: by[e]})
	}
	writeJSON(w, http.StatusOK, out)
}
