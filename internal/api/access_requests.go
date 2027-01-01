// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// Agent access requests (docs/design/policy-ux.md §8; card C10).
//
//	POST /v1/agent/access-requests          agent files exact paths + a reason
//	GET  /v1/agent/access-requests/{id}     agent polls ITS OWN request
//	GET  /v1/access/requests[/{id}]         operator inbox / one request, with plans
//	GET  /v1/access/requests/{id}/plan      plan for the tier the operator picked
//	POST /v1/access/requests/{id}/approve   operator, step-up, digest-bound
//	POST /v1/access/requests/{id}/reject    operator
//
// Two properties are load-bearing:
//
//   - No existence oracle (§8.2). The filing endpoint is LEXICAL ONLY: it never
//     reads the secret table, the policy, the protected list or the agent's
//     current reach, so a valid path gets the same 202, headers and body shape
//     whether the secret exists, is absent, is un-grantable (restricted/, ssh_ca,
//     db_admin), or is already granted. Everything that depends on the vault is
//     resolved in the operator's plan, which agents cannot read.
//   - The apply is the C4 one. Approval builds a `grant` intent from the
//     requested paths (folders expanded to the literal children that exist at
//     that moment), resolves it with resolveAccessChange and writes it with
//     applyPolicyDoc, all under policyMu, audit first. Every transition of a
//     request's status (approve, reject, expiry sweep) also runs under policyMu,
//     so an approval cannot race a rejection or an expiry.

// Request flags the operator's plan puts on a path. The agent never sees them.
const (
	reqFlagMissing    = "missing_path"
	reqFlagUngrantKnd = "ungrantable_kind"
	reqFlagRestricted = "restricted"
	reqFlagGranted    = "already_granted"
	// Flags of a requested write folder.
	reqFlagOperatorSecrets = "operator_secrets"    // operator-written or protected secrets already sit under it
	reqFlagOverlap         = "overlaps_profile"    // another profile creates, rotates or uses there
	reqFlagActivation      = "activation_conflict" // the profile already writes elsewhere with the other activation
)

const (
	accessReqListMax = 100 // rows of the operator inbox
	accessReqPlanMax = 20  // pending rows of the inbox that carry a plan (each plan is a full resolve)
)

// accessReqState is the filing-side state of the Server.
type accessReqState struct {
	mu       sync.Mutex // one global lock: serialises check-then-insert of the per-agent limits (and so every agent's filing)
	denyMu   sync.Mutex
	lastDeny map[string]time.Time
}

// AccessRequestAgent is who filed a request, as the operator sees it.
type AccessRequestAgent struct {
	ID      string `json:"id"`
	Name    string `json:"name"` // self-declared; untrusted text
	Profile string `json:"profile"`
	Origin  string `json:"origin,omitempty"`
}

// AccessRequestResolved is one concrete secret path of an entry and what the
// vault says about it. An empty Flags list means grantable.
type AccessRequestResolved struct {
	Path      string   `json:"path"`
	Flags     []string `json:"flags"`
	Protected bool     `json:"protected"`
}

// AccessRequestItem is one entry of the request, resolved. A folder entry lists
// the literal direct children that exist now.
type AccessRequestItem struct {
	Path     string                  `json:"path,omitempty"`
	Folder   string                  `json:"folder,omitempty"`
	Flags    []string                `json:"flags"` // entry-level: restricted, or missing_path for an empty or absent folder
	Resolved []AccessRequestResolved `json:"resolved"`
}

// AccessRequestWriteFolder is the "wants to write here" block of a plan: the
// requested folder and what the vault says about it. An empty Flags list means it
// can be given. Operators only; the agent never sees it.
type AccessRequestWriteFolder struct {
	Folder   string   `json:"folder"`
	Activate string   `json:"activate"`
	Flags    []string `json:"flags"`
	// OperatorSecrets counts the operator-written or protected secrets under the folder.
	OperatorSecrets int    `json:"operator_secrets"`
	Detail          string `json:"detail,omitempty"`
	// Agents are every agent that shares the profile: the rules belong to the profile.
	Agents []AccessAgentRef `json:"agents"`
	// SecretUsers names each policy service, stored service and lease whose secret path is
	// under the folder, whether or not the secret exists yet. A note, not a block: an agent
	// that writes the folder can create or replace the value they send.
	SecretUsers []string `json:"secret_users"`
}

// AccessRequestPlan is what approval would do at one tier. Computed by the
// server; the console renders it and computes nothing.
type AccessRequestPlan struct {
	PlanDigest    string              `json:"plan_digest"`
	RequestID     string              `json:"request_id"`
	Tier          string              `json:"tier"`
	PolicyVersion int                 `json:"policy_version"`
	PolicySHA256  string              `json:"policy_sha256"`
	Items         []AccessRequestItem `json:"items"`
	// WriteFolder is present when the request asked for a write folder.
	WriteFolder *AccessRequestWriteFolder `json:"write_folder,omitempty"`
	// GrantPaths are the literal secret paths approval would grant.
	GrantPaths []string `json:"grant_paths"`
	Approvable bool     `json:"approvable"`
	// Blocked says why nothing can be approved (Approvable false).
	Blocked string `json:"blocked,omitempty"`
	// Change is the C4 plan of the grant: diff, reach, flags, affected agents. Absent when blocked.
	Change *AccessChangePlan `json:"change,omitempty"`
}

// AccessRequestAdminView is one request in the operator inbox.
type AccessRequestAdminView struct {
	ID     string                       `json:"id"`
	Status contract.AccessRequestStatus `json:"status"`
	Agent  AccessRequestAgent           `json:"agent"`
	Paths  []contract.AccessRequestPath `json:"paths"`
	// WriteFolder is the folder the agent asked to write to; WriteGranted is set once approval gave it.
	WriteFolder  string     `json:"write_folder,omitempty"`
	WriteGranted bool       `json:"write_granted,omitempty"`
	Reason       string     `json:"reason"` // untrusted: render as text
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	DecidedBy    string     `json:"decided_by,omitempty"`
	DecidedAt    *time.Time `json:"decided_at,omitempty"`
	Tier         string     `json:"tier,omitempty"`
	Granted      []string   `json:"granted,omitempty"`
	// RejectReason is the operator's note; AppliedVersion the policy version approval wrote.
	RejectReason   string             `json:"reject_reason,omitempty"`
	AppliedVersion int                `json:"applied_policy_version,omitempty"`
	Plan           *AccessRequestPlan `json:"plan,omitempty"`
	PlanError      string             `json:"plan_error,omitempty"`
}

// AccessRequestApproval is the body of POST /v1/access/requests/{id}/approve.
type AccessRequestApproval struct {
	Tier string `json:"tier"`
	// Activate (write folder): approve (default) | auto. The operator's choice, never the agent's.
	Activate      string   `json:"activate,omitempty"`
	PlanDigest    string   `json:"plan_digest"`
	PolicyVersion int      `json:"policy_version"`
	PolicySHA256  string   `json:"policy_sha256"`
	Acknowledge   []string `json:"acknowledge,omitempty"`
	ConfirmCount  *int     `json:"confirm_count,omitempty"`
}

// effectiveStatus is the status a reader sees: a pending request past its
// expiry is expired even before the sweep has persisted it.
func (s *Server) effectiveStatus(rec contract.AccessRequestRecord) contract.AccessRequestStatus {
	if rec.Status == contract.EnrollPending && !s.clock.Now().Before(rec.ExpiresAt) {
		return contract.EnrollExpired
	}
	return rec.Status
}

func (s *Server) agentAccessView(rec contract.AccessRequestRecord) contract.AccessRequest {
	st := s.effectiveStatus(rec)
	out := contract.AccessRequest{ID: rec.ID, Status: st, ExpiresAt: rec.ExpiresAt.UTC()}
	if st == contract.EnrollPending {
		out.PollAfterS = contract.AccessRequestPollAfter
	}
	return out
}

func accessReqNotFound() error {
	return contract.NewProblem(contract.CodeNotFound, "access request not found")
}

// plainText reports whether v is valid UTF-8 of at most max runes with no
// control or format (bidi, zero-width, BOM) characters other than newline; the
// same rule as enrollment's plainText, since the text reaches the operator.
func plainText(v string, max int) bool {
	if !utf8.ValidString(v) || utf8.RuneCountInString(v) > max {
		return false
	}
	return !strings.ContainsFunc(v, func(r rune) bool {
		return r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029')
	})
}

// validateAccessPaths is the whole of the filing endpoint's path check, and it
// is lexical: grammar, two literal segments, no glob. It must stay free of any
// lookup (§8.2).
func validateAccessPaths(in []contract.AccessRequestPath, writeFolder string) error {
	entries := len(in)
	if writeFolder != "" {
		entries++
	}
	if entries == 0 || entries > contract.AccessRequestMaxPaths {
		return badField("paths", "name between 1 and "+strconv.Itoa(contract.AccessRequestMaxPaths)+" paths (a write folder counts as one)")
	}
	if writeFolder != "" {
		if !validAccessPath(writeFolder) {
			return badField("write_folder", "must be an exact folder (letters, digits, - _ . and /; no wildcards, no leading or trailing slash)")
		}
		if len(strings.Split(writeFolder, "/")) < 2 {
			return badField("write_folder", "name a folder inside a project")
		}
	}
	for i, e := range in {
		f := "paths[" + strconv.Itoa(i) + "]"
		if (e.Path == "") == (e.Folder == "") {
			return badField(f, "give exactly one of path or folder")
		}
		v, field := e.Path, f+".path"
		if e.Folder != "" {
			v, field = e.Folder, f+".folder"
		}
		if !validAccessPath(v) {
			return badField(field, "must be an exact path (letters, digits, - _ . and /; no wildcards, no leading or trailing slash)")
		}
		if len(strings.Split(v, "/")) < 2 {
			return badField(field, "name a folder and a secret, or a folder inside a project")
		}
	}
	return nil
}

// auditAccessDeny records a refused filing, coalesced to one event per
// (agent, code) per minute so a flood cannot flood the audit chain.
func (s *Server) auditAccessDeny(ctx context.Context, c contract.Caller, code contract.ErrorCode) {
	k := c.AgentID + "|" + string(code)
	now := s.clock.Now()
	s.acc.denyMu.Lock()
	if last, ok := s.acc.lastDeny[k]; ok && now.Sub(last) < time.Minute {
		s.acc.denyMu.Unlock()
		return
	}
	if s.acc.lastDeny == nil || len(s.acc.lastDeny) > 4096 {
		s.acc.lastDeny = map[string]time.Time{}
	}
	s.acc.lastDeny[k] = now
	s.acc.denyMu.Unlock()
	if _, err := s.cfg.Audit.Append(ctx, contract.Event{TS: now.UTC(), ActorType: contract.ActorAgent, ActorID: c.AgentID, NodeID: c.NodeID,
		Action: "access.request.create", Decision: "deny", Meta: map[string]any{"code": string(code)}}); err != nil {
		s.log.Error("api: audit append failed", "action", "access.request.create", "err", err)
	}
}

func secondsUntil(now, t time.Time) int {
	d := int(t.Sub(now).Round(time.Second) / time.Second)
	if d < 1 {
		return 1
	}
	return d
}

// createAccessRequest files a request. Order: authenticate, decode, lexical
// validation, then the agent's own limits and the insert. No step reads the
// vault's secrets or policy.
func (s *Server) createAccessRequest(w http.ResponseWriter, r *http.Request) {
	c, err := s.agent(r)
	if err != nil {
		fail(w, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, contract.AccessRequestMaxBody)
	var req contract.AccessRequestCreate
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	req.Reason = reasonOf(r, req.Reason)
	if n := utf8.RuneCountInString(req.Reason); n < contract.AccessRequestMinReason || !plainText(req.Reason, contract.AccessRequestMaxReason) {
		fail(w, badField("reason", "reason is required: plain text of "+strconv.Itoa(contract.AccessRequestMinReason)+" to "+strconv.Itoa(contract.AccessRequestMaxReason)+" characters"))
		return
	}
	if err := validateAccessPaths(req.Paths, req.WriteFolder); err != nil {
		fail(w, err)
		return
	}
	paths, key := contract.CanonicalAccessPaths(req.Paths)
	key = contract.AccessRequestKey(key, req.WriteFolder)
	ctx := r.Context()

	s.acc.mu.Lock()
	defer s.acc.mu.Unlock()
	now := s.clock.Now().UTC()
	pend, err := s.cfg.Store.ListAccessRequests(ctx, contract.AccessRequestFilter{Status: contract.EnrollPending, AgentID: c.AgentID})
	if err != nil {
		fail(w, storeErr(err, "access request"))
		return
	}
	var live []contract.AccessRequestRecord
	for _, p := range pend {
		if now.Before(p.ExpiresAt) {
			live = append(live, p)
		}
	}
	for _, p := range live {
		if p.PathsKey == key { // identical re-request: the pending one, same shape
			writeAccessRequestAccepted(w, s.agentAccessView(p))
			return
		}
	}
	if len(live) >= contract.AccessRequestMaxPending {
		soonest := live[0].ExpiresAt
		for _, p := range live {
			if p.ExpiresAt.Before(soonest) {
				soonest = p.ExpiresAt
			}
		}
		s.auditAccessDeny(ctx, c, contract.CodeRateLimited)
		fail(w, rateLimited("too many pending access requests; wait for a decision on one of them", secondsUntil(now, soonest)))
		return
	}
	hour, err := s.cfg.Store.ListAccessRequests(ctx, contract.AccessRequestFilter{AgentID: c.AgentID, CreatedFrom: now.Add(-time.Hour)})
	if err != nil {
		fail(w, storeErr(err, "access request"))
		return
	}
	if len(hour) >= contract.AccessRequestMaxPerHour {
		s.auditAccessDeny(ctx, c, contract.CodeRateLimited)
		fail(w, rateLimited("too many access requests in the last hour", secondsUntil(now, hour[len(hour)-1].CreatedAt.Add(time.Hour))))
		return
	}
	name := ""
	if ag, gerr := s.cfg.Store.GetAgent(ctx, c.AgentID); gerr == nil {
		name = ag.Name
	}
	rec := contract.AccessRequestRecord{ID: newID("acr"), Status: contract.EnrollPending, AgentID: c.AgentID, AgentName: name, Profile: c.Profile,
		Paths: paths, PathsKey: key, WriteFolder: req.WriteFolder, Reason: req.Reason, CreatedAt: now, ExpiresAt: now.Add(contract.AccessRequestTTL), UpdatedAt: now}
	entries := len(paths)
	if req.WriteFolder != "" {
		entries++
	}
	// Audit first, fail closed: no log, no request.
	if _, err := s.cfg.Audit.Append(ctx, contract.Event{TS: now, ActorType: contract.ActorAgent, ActorID: c.AgentID, NodeID: c.NodeID,
		Action: "access.request.create", Target: rec.ID, Decision: "pending",
		Meta: map[string]any{"request_id": rec.ID, "entries": entries, "profile": c.Profile}}); err != nil {
		fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable; nothing was changed"))
		return
	}
	if err := s.cfg.Store.CreateAccessRequest(ctx, rec); err != nil {
		fail(w, storeErr(err, "access request"))
		return
	}
	if s.cfg.OnAccessRequest != nil { // after the record is stored; delivery is asynchronous
		s.cfg.OnAccessRequest(rec.AgentID, rec.AgentName, c.NodeID, entries, rec.ExpiresAt, rec.Reason)
	}
	writeAccessRequestAccepted(w, s.agentAccessView(rec))
}

func rateLimited(msg string, retryAfter int) error {
	p := contract.NewProblem(contract.CodeRateLimited, msg)
	p.RetryAfterS = retryAfter
	return p
}

func writeAccessRequestAccepted(w http.ResponseWriter, v contract.AccessRequest) {
	w.Header().Set("Retry-After", strconv.Itoa(contract.AccessRequestPollAfter))
	writeJSON(w, http.StatusAccepted, v)
}

// getAgentAccessRequest is the agent's poll. An id that does not exist and an
// id that belongs to another agent are the same not_found (M3).
func (s *Server) getAgentAccessRequest(w http.ResponseWriter, r *http.Request) {
	c, err := s.agent(r)
	if err != nil {
		fail(w, err)
		return
	}
	rec, err := s.cfg.Store.GetAccessRequest(r.Context(), r.PathValue("id"))
	if err != nil || rec.AgentID != c.AgentID {
		fail(w, accessReqNotFound())
		return
	}
	writeJSON(w, http.StatusOK, s.agentAccessView(rec))
}

// ---- operator side ----

func (s *Server) adminAccessView(ctx context.Context, rec contract.AccessRequestRecord) AccessRequestAdminView {
	v := AccessRequestAdminView{ID: rec.ID, Status: s.effectiveStatus(rec), Paths: rec.Paths, WriteFolder: rec.WriteFolder, WriteGranted: rec.WriteGranted,
		Reason: rec.Reason, CreatedAt: rec.CreatedAt.UTC(),
		ExpiresAt: rec.ExpiresAt.UTC(), DecidedBy: rec.DecidedBy, DecidedAt: rec.DecidedAt, Tier: rec.Tier, Granted: rec.Granted,
		RejectReason: rec.RejectReason, AppliedVersion: rec.AppliedVersion,
		Agent: AccessRequestAgent{ID: rec.AgentID, Name: rec.AgentName, Profile: rec.Profile}}
	if ag, err := s.cfg.Store.GetAgent(ctx, rec.AgentID); err == nil {
		v.Agent.Profile, v.Agent.Origin = ag.Profile, string(agentOrigin(ag))
	}
	return v
}

func (s *Server) listAccessRequests(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	want := contract.AccessRequestStatus(r.URL.Query().Get("status"))
	if want != "" && !want.Valid() {
		fail(w, badField("status", "status must be pending, approved, rejected or expired"))
		return
	}
	// Expiry is derived on read, so the filter is applied after it.
	recs, err := s.cfg.Store.ListAccessRequests(r.Context(), contract.AccessRequestFilter{Limit: 500})
	if err != nil {
		fail(w, storeErr(err, "access request"))
		return
	}
	st, serr := s.loadPolicyState(r.Context())
	out := []AccessRequestAdminView{}
	planned := 0
	for _, rec := range recs {
		if len(out) >= accessReqListMax {
			break
		}
		if eff := s.effectiveStatus(rec); want != "" && eff != want {
			continue
		}
		v := s.adminAccessView(r.Context(), rec)
		if v.Status == contract.EnrollPending && planned < accessReqPlanMax {
			planned++
			if serr != nil {
				v.PlanError = problemDetail(serr)
			} else if pl, err := s.planAccessRequest(r, rec, tierAsk, "", st); err != nil {
				v.PlanError = problemDetail(err)
			} else {
				v.Plan = &pl.plan
			}
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

func problemDetail(err error) string {
	if p := contract.AsProblem(err); p != nil && p.Code != contract.CodeInternal {
		return p.Detail
	}
	return "the plan could not be computed"
}

func (s *Server) loadAccessRequest(r *http.Request) (contract.AccessRequestRecord, error) {
	rec, err := s.cfg.Store.GetAccessRequest(r.Context(), r.PathValue("id"))
	if err != nil {
		return rec, storeErr(err, "access request")
	}
	return rec, nil
}

func (s *Server) getAccessRequest(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	rec, err := s.loadAccessRequest(r)
	if err != nil {
		fail(w, err)
		return
	}
	v := s.adminAccessView(r.Context(), rec)
	if v.Status == contract.EnrollPending {
		if st, err := s.loadPolicyState(r.Context()); err != nil {
			v.PlanError = problemDetail(err)
		} else if pl, err := s.planAccessRequest(r, rec, tierAsk, "", st); err != nil {
			v.PlanError = problemDetail(err)
		} else {
			v.Plan = &pl.plan
		}
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) previewAccessRequest(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	rec, err := s.loadAccessRequest(r)
	if err != nil {
		fail(w, err)
		return
	}
	if eff := s.effectiveStatus(rec); eff != contract.EnrollPending {
		fail(w, contract.Problemf(contract.CodeConflict, "request is %s, not pending; reload", eff))
		return
	}
	tier := r.URL.Query().Get("tier")
	if tier == "" {
		tier = tierAsk
	}
	st, err := s.loadPolicyState(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	pl, err := s.planAccessRequest(r, rec, tier, r.URL.Query().Get("activate"), st)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pl.plan)
}

// accessReqPlanned is a request resolved against the active policy at one tier.
type accessReqPlanned struct {
	plan   AccessRequestPlan
	intent AccessIntent
	res    *resolved // nil when blocked
}

// planAccessRequest resolves the request against the active policy: each
// entry is looked up, flagged and, when nothing flags it, turned into one
// target of a `grant` intent that the C4 resolver plans. Pure: nothing is written.
func (s *Server) planAccessRequest(r *http.Request, rec contract.AccessRequestRecord, tier, activate string, st policyState) (*accessReqPlanned, error) {
	if tier != tierAsk && tier != tierImmediate {
		return nil, badField("tier", "tier must be ask or immediate")
	}
	switch activate {
	case "":
		activate = contract.ActivateApprove
	case contract.ActivateApprove, contract.ActivateAuto:
	default:
		return nil, badField("activate", "activate must be approve or auto")
	}
	if !st.exists {
		return nil, contract.NewProblem(contract.CodeNotFound, "no policy is loaded; apply a policy first")
	}
	ctx := r.Context()
	ag, err := s.cfg.Store.GetAgent(ctx, rec.AgentID)
	if err != nil {
		return nil, storeErr(err, "agent")
	}
	if ag.Status == contract.AgentRevoked {
		return nil, contract.NewProblem(contract.CodeConflict, "the requesting agent is revoked; reject this request")
	}
	snap, err := s.accessSnapshot(ctx, true)
	if err != nil {
		return nil, err
	}
	before, errs := policy.CompileDoc(st.doc.YAML)
	if len(errs) > 0 {
		s.log.Error("api: stored policy does not compile", "version", st.doc.Version)
		return nil, contract.NewProblem(contract.CodeInternal, "stored policy could not be read")
	}
	profile := ag.Profile
	allPaths := make([]string, 0, len(snap.secs))
	metas := make([]secretwrite.SecretMeta, 0, len(snap.secs))
	for _, sec := range snap.secs {
		allPaths = append(allPaths, sec.Path)
	}
	slices.Sort(allPaths)
	for _, p := range allPaths {
		m := snap.metas[p]
		m.Usable = true // already_granted is about the rule, not about a version being active
		metas = append(metas, m)
	}
	current := map[string]string{} // path -> tier the profile already has
	for _, rc := range policy.Reach(before, profileCaller(profile, ""), metas) {
		current[rc.Path] = string(rc.Tier)
	}
	flagsOf := func(p string) []string {
		m, ok := snap.metas[p]
		switch {
		case strings.Split(p, "/")[0] == "restricted":
			return []string{reqFlagRestricted}
		case !ok:
			return []string{reqFlagMissing}
		case m.Origin != contract.OriginAgent && (m.Kind == contract.SecretSSHCA || m.Kind == contract.SecretDBAdmin):
			return []string{reqFlagUngrantKnd}
		}
		if cur, ok := current[p]; ok && (tier == tierAsk || cur == tierImmediate) {
			return []string{reqFlagGranted}
		}
		return []string{}
	}
	resolved1 := func(p string) AccessRequestResolved {
		return AccessRequestResolved{Path: p, Flags: flagsOf(p), Protected: snap.protected.Covers(p)}
	}

	var items []AccessRequestItem
	var grant []string
	for _, e := range rec.Paths {
		it := AccessRequestItem{Path: e.Path, Folder: e.Folder, Flags: []string{}, Resolved: []AccessRequestResolved{}}
		switch {
		case e.Path != "":
			it.Resolved = append(it.Resolved, resolved1(e.Path))
		case strings.Split(e.Folder, "/")[0] == "restricted":
			it.Flags = []string{reqFlagRestricted}
		default:
			kids := policy.DirectChildren(e.Folder, allPaths)
			if len(kids) == 0 {
				it.Flags = []string{reqFlagMissing}
			}
			for _, k := range kids {
				it.Resolved = append(it.Resolved, resolved1(k))
			}
		}
		for _, rp := range it.Resolved {
			if len(rp.Flags) == 0 {
				grant = append(grant, rp.Path)
			}
		}
		items = append(items, it)
	}
	slices.Sort(grant)
	grant = slices.Compact(grant)
	if items == nil {
		items = []AccessRequestItem{}
	}
	if grant == nil {
		grant = []string{}
	}
	pl := &accessReqPlanned{plan: AccessRequestPlan{RequestID: rec.ID, Tier: tier, PolicyVersion: st.doc.Version, PolicySHA256: st.doc.SHA256,
		Items: items, GrantPaths: grant}}
	var fw *folderWrite
	if rec.WriteFolder != "" {
		pl.plan.WriteFolder, fw = s.planWriteFolder(st.pol, snap, profile, rec.WriteFolder, activate)
	}
	switch {
	case len(grant) == 0 && fw == nil:
		pl.plan.Blocked = "nothing requested can be granted: every path is missing, restricted, an ssh_ca or db_admin secret, or already granted at this tier, and the write folder (if any) is refused or already in place; reject the request"
	case len(grant) > maxIntentTargets:
		pl.plan.Blocked = "the request expands to " + strconv.Itoa(len(grant)) + " secrets (the limit is " + strconv.Itoa(maxIntentTargets) + "); reject it and ask the agent for fewer, or grant a folder in the access editor"
	}
	if pl.plan.Blocked != "" {
		pl.plan.PlanDigest = requestPlanDigest(rec, tier, "")
		return pl, nil
	}
	if len(grant) > 0 {
		targets := make([]AccessTarget, 0, len(grant))
		for _, p := range grant {
			targets = append(targets, AccessTarget{Path: p, Kind: "secret"})
		}
		pl.intent, err = normalizeIntent(AccessIntent{Action: ActionGrant, Profile: profile, Tier: tier, Targets: targets})
		if err == nil {
			pl.intent.alsoWrite = fw // the write folder rides in the same policy version
		}
	} else {
		pl.intent, err = normalizeIntent(AccessIntent{Action: ActionWriteFolder, AgentID: rec.AgentID, Folder: fw.folder, Activate: fw.activate})
	}
	if err != nil {
		return nil, err
	}
	if pl.res, err = s.resolveAccessChange(r, pl.intent, st); err != nil {
		return nil, err
	}
	change := pl.res.plan
	pl.plan.Change = &change
	pl.plan.Approvable = true
	pl.plan.PlanDigest = requestPlanDigest(rec, tier, change.PlanDigest)
	return pl, nil
}

// planWriteFolder looks the requested write folder up against the vault and the
// active policy. It returns the block the operator sees and, when nothing flags the
// folder, the rule change approval would make (nil otherwise).
func (s *Server) planWriteFolder(pol contract.Policy, snap *accessSnapshot, profile, folder, activate string) (*AccessRequestWriteFolder, *folderWrite) {
	wf := &AccessRequestWriteFolder{Folder: folder, Activate: activate, Flags: []string{}, Agents: snap.agentsOf(profile), SecretUsers: snap.secretUsersUnder(folder)}
	if strings.Split(folder, "/")[0] == "restricted" {
		wf.Flags = append(wf.Flags, reqFlagRestricted)
		return wf, nil
	}
	if wf.OperatorSecrets = operatorSecretsUnder(snap, folder); wf.OperatorSecrets > 0 {
		wf.Flags = append(wf.Flags, reqFlagOperatorSecrets)
		wf.Detail = strconv.Itoa(wf.OperatorSecrets) + " secret(s) under the folder were written by an operator or are protected; a rotate rule would let an agent replace them"
	}
	if err := folderConflict(pol, profile, folder, "folder", "(it is in use there)"); err != nil {
		wf.Flags = append(wf.Flags, reqFlagOverlap)
		wf.Detail = problemDetail(err)
	}
	cur := pol.Profiles[profile].Secrets
	next := cloneSecretRules(cur)
	if err := applyWriteFolder(&next, folder, activate); err != nil {
		wf.Flags = append(wf.Flags, reqFlagActivation)
		wf.Detail = problemDetail(err)
	} else if !secretRulesChanged(cur, next) {
		wf.Flags = append(wf.Flags, reqFlagGranted)
	}
	if len(wf.Flags) > 0 {
		return wf, nil
	}
	return wf, &folderWrite{folder: folder, activate: activate}
}

// requestPlanDigest binds the approval to the request (id and exact path set),
// the tier, and the C4 plan digest, which in turn binds the policy version,
// its sha and the exact bytes of the document approval would write.
func requestPlanDigest(rec contract.AccessRequestRecord, tier, change string) string {
	sum := sha256.Sum256([]byte("tailvault.access.request.v1\x00" + rec.ID + "\x00" + rec.PathsKey + "\x00" + rec.AgentID + "\x00" + tier + "\x00" + change))
	return hex.EncodeToString(sum[:])
}

func (s *Server) approveAccessRequest(w http.ResponseWriter, r *http.Request) {
	op, err := s.stepUp(r)
	if err != nil {
		fail(w, err)
		return
	}
	var body AccessRequestApproval
	if err := decodeJSON(w, r, &body); err != nil {
		fail(w, err)
		return
	}
	if body.Tier != tierAsk && body.Tier != tierImmediate {
		fail(w, badField("tier", "choose a tier: ask or immediate"))
		return
	}
	if len(body.PlanDigest) != sha256.Size*2 {
		fail(w, badField("plan_digest", "plan_digest is required: load the plan first"))
		return
	}
	if body.PolicyVersion <= 0 || body.PolicySHA256 == "" {
		fail(w, badField("policy_version", "policy_version and policy_sha256 are required: they are the ones the plan carries"))
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	deny := func(err error) {
		code := contract.CodeOf(err)
		s.auditBestOp(ctx, op, "access.request.approve", id, "deny", map[string]any{"request_id": id, "code": string(code)})
		fail(w, err)
	}

	// version read -> resolve -> audit -> Tx -> Load must not interleave with another apply,
	// and no other transition of this request may interleave either.
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	rec, err := s.cfg.Store.GetAccessRequest(ctx, id)
	if err != nil {
		fail(w, storeErr(err, "access request"))
		return
	}
	if eff := s.effectiveStatus(rec); eff != contract.EnrollPending {
		deny(contract.Problemf(contract.CodeConflict, "request is %s, not pending; reload", eff))
		return
	}
	st, err := s.loadPolicyState(ctx)
	if err != nil {
		deny(err)
		return
	}
	pl, err := s.planAccessRequest(r, rec, body.Tier, body.Activate, st)
	if err != nil {
		deny(err)
		return
	}
	if body.PolicyVersion != st.doc.Version || body.PolicySHA256 != st.doc.SHA256 {
		deny(contract.NewProblem(contract.CodeConflict, "the policy moved from version "+strconv.Itoa(body.PolicyVersion)+" (when you reviewed this request) to version "+
			strconv.Itoa(st.doc.Version)+"; nothing was applied. The plan was recomputed against the new policy: reload it, check the diff and approve again"))
		return
	}
	if subtle.ConstantTimeCompare([]byte(pl.plan.PlanDigest), []byte(body.PlanDigest)) != 1 {
		deny(contract.NewProblem(contract.CodeConflict, "the plan changed since it was shown (the request, its paths or the secrets under them changed); nothing was applied. Reload it and review it again"))
		return
	}
	if !pl.plan.Approvable {
		deny(contract.NewProblem(contract.CodeConflict, pl.plan.Blocked))
		return
	}
	in := pl.intent
	in.Acknowledge, in.ConfirmCount = body.Acknowledge, body.ConfirmCount
	if err := enforceAcknowledge(in, pl.res); err != nil {
		deny(err)
		return
	}
	ack := slices.Clone(in.Acknowledge)
	slices.Sort(ack)
	// Audit first, fail closed: no log, no change. (applyPolicyDoc audits policy.apply itself.)
	auditMeta := map[string]any{"request_id": rec.ID, "agent_id": rec.AgentID, "profile": in.Profile, "tier": body.Tier, "granted": len(pl.plan.GrantPaths),
		"plan_digest": pl.plan.PlanDigest[:16], "policy_version_before": st.doc.Version, "flags": pl.res.plan.Flags, "acknowledged": ack,
		"newly_usable": pl.res.reachCount}
	if wf := pl.plan.WriteFolder; wf != nil && len(wf.Flags) == 0 {
		auditMeta["write_folder"], auditMeta["activate"] = wf.Folder, wf.Activate
	}
	if _, err := s.cfg.Audit.Append(ctx, contract.Event{TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
		Action: "access.request.approve", Target: rec.ID, Decision: "allow", Meta: auditMeta}); err != nil {
		fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable; policy not changed"))
		return
	}
	applied, err := s.applyPolicyDoc(r, op, pl.res.doc, false, false)
	if err != nil {
		s.auditBestOp(ctx, op, "access.request.approve", rec.ID, "deny", map[string]any{"request_id": rec.ID, "code": string(contract.CodeOf(err)), "after_audit": true})
		fail(w, err)
		return
	}
	now := s.clock.Now().UTC()
	done := rec
	done.Status, done.DecidedBy, done.DecidedAt, done.UpdatedAt = contract.EnrollApproved, op.OperatorID, &now, now
	done.Tier, done.Granted = body.Tier, pl.plan.GrantPaths
	done.WriteGranted = pl.plan.WriteFolder != nil && len(pl.plan.WriteFolder.Flags) == 0
	done.AppliedDigest, done.AppliedVersion, done.AppliedSHA256 = pl.plan.PlanDigest, applied.Version, applied.SHA256
	// The policy is committed: a client disconnect must not leave the request pending.
	if err := s.cfg.Store.UpdateAccessRequest(context.WithoutCancel(ctx), done, contract.EnrollPending); err != nil {
		// Every transition holds policyMu, so this is a store failure, not a race. The policy IS applied.
		s.log.Error("api: access request not marked approved after the policy was applied", "request", rec.ID, "version", applied.Version, "err", err)
		fail(w, contract.NewProblem(contract.CodeInternal, "the policy was applied but the request could not be marked approved; reload"))
		return
	}
	s.setMutationHeaders(w, applied)
	writeJSON(w, http.StatusOK, s.adminAccessView(ctx, done))
}

func (s *Server) rejectAccessRequest(w http.ResponseWriter, r *http.Request) {
	op, err := s.operator(r) // narrowing only: no step-up, as for enrollment reject
	if err != nil {
		fail(w, err)
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil && !errors.Is(err, io.EOF) { // an empty body is a rejection without a reason
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "malformed JSON body"))
		return
	}
	if dec.More() {
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "trailing data after JSON body"))
		return
	}
	if !plainText(body.Reason, contract.AccessRequestMaxReason) {
		fail(w, badField("reason", "reason must be plain text of at most "+strconv.Itoa(contract.AccessRequestMaxReason)+" characters"))
		return
	}
	ctx := r.Context()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	rec, err := s.cfg.Store.GetAccessRequest(ctx, r.PathValue("id"))
	if err != nil {
		fail(w, storeErr(err, "access request"))
		return
	}
	if eff := s.effectiveStatus(rec); eff != contract.EnrollPending {
		fail(w, contract.Problemf(contract.CodeConflict, "request is %s, not pending; reload", eff))
		return
	}
	now := s.clock.Now().UTC()
	rec.Status, rec.DecidedBy, rec.DecidedAt, rec.RejectReason, rec.UpdatedAt = contract.EnrollRejected, op.OperatorID, &now, body.Reason, now
	if err := s.cfg.Store.UpdateAccessRequest(ctx, rec, contract.EnrollPending); err != nil {
		fail(w, storeErr(err, "access request"))
		return
	}
	s.auditBestOp(ctx, op, "access.request.reject", rec.ID, "deny", map[string]any{"request_id": rec.ID, "agent_id": rec.AgentID, "reason_present": body.Reason != ""})
	writeJSON(w, http.StatusOK, s.adminAccessView(ctx, rec))
}

func (s *Server) auditBestOp(ctx context.Context, op contract.Caller, action, target, decision string, meta map[string]any) {
	if _, err := s.cfg.Audit.Append(ctx, contract.Event{TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
		Action: action, Target: target, Decision: decision, Meta: meta}); err != nil {
		s.log.Error("api: audit append failed", "action", action, "err", err)
	}
}

// ---- expiry sweep ----

// SweepAccessRequests persists the expiry of pending requests past their TTL
// (audited) and deletes decided and expired rows after the retention period.
// It runs under policyMu like every other transition of a request.
func (s *Server) SweepAccessRequests(ctx context.Context) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	now := s.clock.Now().UTC()
	pend, err := s.cfg.Store.ListAccessRequests(ctx, contract.AccessRequestFilter{Status: contract.EnrollPending})
	if err != nil {
		s.log.Warn("api: access request sweep failed", "err", err)
		return
	}
	for _, rec := range pend {
		if now.Before(rec.ExpiresAt) {
			continue
		}
		rec.Status, rec.UpdatedAt = contract.EnrollExpired, now
		if err := s.cfg.Store.UpdateAccessRequest(ctx, rec, contract.EnrollPending); err != nil {
			continue
		}
		if _, err := s.cfg.Audit.Append(ctx, contract.Event{TS: now, ActorType: contract.ActorSystem, Action: "access.request.expire", Target: rec.ID,
			Decision: "expire", Meta: map[string]any{"request_id": rec.ID, "agent_id": rec.AgentID}}); err != nil {
			s.log.Error("api: audit append failed", "action", "access.request.expire", "err", err)
		}
	}
	if _, err := s.cfg.Store.DeleteAccessRequestsBefore(ctx, now.Add(-contract.AccessRequestRetention)); err != nil {
		s.log.Warn("api: access request retention sweep failed", "err", err)
	}
}

// RunAccessRequestSweep sweeps every tick until ctx ends.
func (s *Server) RunAccessRequestSweep(ctx context.Context, tick time.Duration) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.SweepAccessRequests(ctx)
		}
	}
}
