// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/enrollment"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// The intent engine and plan/apply API (docs/design/policy-ux.md §3, §7, §9; card C4).
//
//	POST /v1/access/changes/preview   intent -> plan (pure: no writes, no step-up)
//	POST /v1/access/changes/apply     intent + plan_digest -> applied (fresh step-up)
//
// The console sends a small typed intent; the SERVER computes the next policy
// document, the diff, the reach delta and a plan_digest. Apply re-resolves the
// intent under policyMu, requires the digest to match what the operator was
// shown (which binds the active policy version and sha, so a stale preview is a
// 409, never a different apply), enforces the acknowledgements the plan demands,
// and writes through applyPolicyDoc. Every apply needs a fresh passkey
// assertion, narrowing included (design Q7). Nothing here reads or returns a value:
// paths, tiers, counts and flags only.

// Actions of an AccessIntent.
const (
	ActionGrant        = "grant"
	ActionRevoke       = "revoke"
	ActionOwnFolder    = "own_folder"
	ActionWriteFolder  = "write_folder"  // the agent's profile may create, rotate and use secrets under one chosen folder
	ActionSplitProfile = "split_profile" // plan shape only; the store side is C4b
	ActionSameAs       = "same_as"       // C8: an existing agent gets the access of profile Z (share or copy)
	ActionDedupe       = "dedupe"        // C8: common lists of two or more profiles move into one secret set
)

// Tier words of an intent (design §2).
const (
	tierImmediate = "immediate"
	tierAsk       = "ask"
	tierNone      = "none"
)

const (
	// maxCarveOut caps the literal entries a folder entry is replaced with when
	// one secret is carved out of it (design §2 item 4). Above it the change is
	// refused and the operator narrows the folder entry by hand.
	maxCarveOut = 25
	// maxIntentTargets and maxIntentEntries bound one intent.
	maxIntentTargets = 25
	maxIntentEntries = 100
	// maxPlanReachRows caps the named secrets per reach list (design §3.5).
	maxPlanReachRows = 200
)

// AccessTarget is one secret or folder an intent names, picked from the tree.
type AccessTarget struct {
	Path string `json:"path"`
	Kind string `json:"kind"` // secret | folder
	// IncludeSubfolders (folder only) also covers every existing subfolder, as one entry per folder.
	IncludeSubfolders bool `json:"include_subfolders,omitempty"`
}

// AccessIntent is what the operator asked for. It carries no YAML and no glob
// the operator did not pick from the tree.
type AccessIntent struct {
	Action  string `json:"action"`
	Profile string `json:"profile,omitempty"`
	// AgentID (own_folder): the agent whose name derives the folder; its profile is the one edited.
	AgentID string         `json:"agent_id,omitempty"`
	Targets []AccessTarget `json:"targets,omitempty"`
	Tier    string         `json:"tier,omitempty"`
	// Activate (own_folder, write_folder): when a new secret goes live, approve (default) | auto.
	Activate string `json:"activate,omitempty"`
	// Folder (write_folder): the folder the agent's profile may write to, with no wildcard.
	Folder string `json:"folder,omitempty"`
	// alsoWrite is set only by the access-request plan: the grant it builds also carries a
	// write folder, so both land in one policy version. Never decoded from a request.
	alsoWrite *folderWrite
	// NewProfile (split_profile): the name of the profile the agent would move to.
	NewProfile string `json:"new_profile,omitempty"`
	// SourceProfile (same_as): the profile Z whose access the agent gets.
	SourceProfile string `json:"source_profile,omitempty"`
	// Mode (same_as): share (follow Z's secret set) or copy (a snapshot of Z's effective entries).
	Mode string `json:"mode,omitempty"`
	// Include (same_as copy): the extra rule kinds to copy besides secret lists: services, leases, writes.
	Include []string `json:"include,omitempty"`
	// SetName (same_as share, dedupe): the name of the secret set that is created.
	SetName string `json:"set_name,omitempty"`
	// Profiles (dedupe): the two or more profiles whose common lists move into the set.
	Profiles []string `json:"profiles,omitempty"`
	// Acknowledge lists the flags the operator ticked on the preview. The server
	// requires the ones the plan demands and refuses any the plan did not raise.
	Acknowledge []string `json:"acknowledge,omitempty"`
	// ConfirmCount is the typed confirmation of the number of newly usable
	// secrets, required when the plan carries wide_reach.
	ConfirmCount *int `json:"confirm_count,omitempty"`
}

// AccessChangeApplyRequest is the body of POST /v1/access/changes/apply.
type AccessChangeApplyRequest struct {
	Intent     AccessIntent `json:"intent"`
	PlanDigest string       `json:"plan_digest"`
}

// AccessReachItem names a secret whose usability changes. Never a value.
type AccessReachItem struct {
	Path  string `json:"path"`
	Class string `json:"class,omitempty"`
	Tier  string `json:"tier,omitempty"`
}

// AccessTierChange is a secret that stays usable at a different tier.
type AccessTierChange struct {
	Path string `json:"path"`
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
}

// AccessPlanReach is the effect of a plan on what the profile can obtain.
type AccessPlanReach struct {
	NewlyUsable      []AccessReachItem  `json:"newly_usable"`
	NoLongerUsable   []AccessReachItem  `json:"no_longer_usable"`
	TierChanged      []AccessTierChange `json:"tier_changed"`
	TotalNewlyUsable int                `json:"total_newly_usable"`
	Truncated        bool               `json:"truncated"`
	// Warn: show the amber banner (10 or more newly usable secrets, or a new folder grant of 10 or more).
	Warn bool `json:"warn"`
}

// AccessPlanAffects lists who else the edit reaches (a profile can serve several agents).
type AccessPlanAffects struct {
	Profiles []string         `json:"profiles"`
	Agents   []AccessAgentRef `json:"agents"`
	// CanSplit: more than one agent shares the profile and at least one is enrollment-origin.
	CanSplit bool `json:"can_split"`
}

// AccessChangePlan is the preview response: everything the operator confirms.
type AccessChangePlan struct {
	PlanDigest    string            `json:"plan_digest"`
	PolicyVersion int               `json:"policy_version"`
	PolicySHA256  string            `json:"policy_sha256"`
	Action        string            `json:"action"`
	Profile       string            `json:"profile"`
	Diff          []policy.Change   `json:"diff"`
	DiffText      string            `json:"diff_text"`
	Reach         AccessPlanReach   `json:"reach"`
	Affects       AccessPlanAffects `json:"affects"`
	Flags         []string          `json:"flags"`
	// ConfirmRequired: apply needs the acknowledgements in Flags (protected_immediate, wide_reach) and,
	// for wide_reach, confirm_count equal to reach.total_newly_usable.
	ConfirmRequired bool     `json:"confirm_required"`
	Notes           []string `json:"notes"`
	// NoAccessChange is true when ReachDiff is empty for every profile the plan
	// touches: same_as and dedupe set it so the console can say "no agent's
	// access changes". Always false for the other actions.
	NoAccessChange bool `json:"no_access_change"`
}

// AccessChangeApplied is the apply response.
type AccessChangeApplied struct {
	PolicyVersion int             `json:"policy_version"`
	PolicySHA256  string          `json:"policy_sha256"`
	PlanDigest    string          `json:"plan_digest"`
	Diff          []policy.Change `json:"diff"`
	DiffText      string          `json:"diff_text"`
}

// reachAfter is policy.Reach; the pre-commit revoke assertion calls it through
// this variable so a test can prove the assertion is wired in front of the audit
// write and the transaction (export_test.go).
var reachAfter = policy.Reach

// resolved is an intent turned into a plan: pure data, nothing written.
type resolved struct {
	plan AccessChangePlan
	doc  []byte
	// reachCount is the number of newly usable secrets (the typed confirmation).
	reachCount int
	// move is set for split_profile: the agent row to re-point in the same Tx as the document.
	move *profileMove
}

// profileMove is the agent half of a split: what was read at plan time (the cached
// profile state that the audit records) and where the agent goes.
type profileMove struct {
	agent contract.Agent
	to    string
}

func accessFieldProblem(code contract.ErrorCode, field, msg string) *contract.Problem {
	p := contract.NewProblem(code, msg)
	p.Fields = map[string]string{field: msg}
	p.Errors = []contract.ValidationError{{Path: "/" + strings.NewReplacer(".", "/", "[", "/", "]", "").Replace(field), Message: msg}}
	return p
}

func badField(field, msg string) error {
	return accessFieldProblem(contract.CodeInvalidRequest, field, msg)
}

// normalizeIntent validates an intent's shape (no policy or store involved).
func normalizeIntent(in AccessIntent) (AccessIntent, error) {
	switch in.Action {
	case ActionGrant, ActionRevoke, ActionOwnFolder, ActionWriteFolder, ActionSplitProfile, ActionSameAs, ActionDedupe:
	default:
		return in, badField("action", "action must be grant, revoke, own_folder, write_folder, split_profile, same_as or dedupe")
	}
	if in.Folder != "" && in.Action != ActionWriteFolder {
		return in, badField("folder", "folder belongs to write_folder")
	}
	if in.Action == ActionWriteFolder {
		return normalizeWriteFolder(in)
	}
	if in.Action == ActionSameAs || in.Action == ActionDedupe {
		return normalizeSecretSetIntent(in)
	}
	if in.SourceProfile != "" || in.Mode != "" || len(in.Include) > 0 || in.SetName != "" || len(in.Profiles) > 0 {
		return in, badField("action", "source_profile, mode, include, set_name and profiles belong to same_as and dedupe")
	}
	if in.Action != ActionSplitProfile && in.NewProfile != "" {
		return in, badField("new_profile", "new_profile belongs to split_profile")
	}
	if in.Action == ActionSplitProfile {
		if in.AgentID == "" {
			return in, badField("agent_id", "split_profile needs the agent that moves to the new profile")
		}
		if !profileNameRe.MatchString(in.NewProfile) {
			return in, badField("new_profile", "new_profile must be a profile name (lowercase letters, digits, - and _)")
		}
		if len(in.Targets) > 0 || in.Tier != "" || in.Activate != "" || in.Profile != "" || len(in.Acknowledge) > 0 || in.ConfirmCount != nil {
			return in, badField("targets", "split_profile takes only agent_id and new_profile")
		}
		return in, nil
	}
	if in.Action == ActionOwnFolder {
		if in.AgentID == "" {
			return in, badField("agent_id", "own_folder needs the agent whose folder it is")
		}
		if len(in.Targets) > 0 || in.Tier != "" {
			return in, badField("targets", "own_folder takes no targets or tier")
		}
		switch in.Activate {
		case "":
			in.Activate = contract.ActivateApprove
		case contract.ActivateApprove, contract.ActivateAuto:
		default:
			return in, badField("activate", "activate must be approve or auto")
		}
		return in, nil
	}
	if in.AgentID != "" || in.Activate != "" {
		return in, badField("agent_id", "agent_id and activate belong to own_folder")
	}
	if in.Profile == "" {
		return in, badField("profile", "profile is required")
	}
	switch {
	case in.Action == ActionRevoke && (in.Tier == "" || in.Tier == tierNone):
		in.Tier = tierNone
	case in.Action == ActionRevoke:
		return in, badField("tier", "revoke removes access; leave tier out")
	case in.Tier == "":
		// No tier is preselected for an unprotected path; the server does not pick one either.
		return in, badField("tier", "choose a tier: immediate, ask or none")
	case in.Tier != tierImmediate && in.Tier != tierAsk && in.Tier != tierNone:
		return in, badField("tier", "tier must be immediate, ask or none")
	}
	if n := len(in.Targets); n == 0 || n > maxIntentTargets {
		return in, badField("targets", "name between 1 and "+strconv.Itoa(maxIntentTargets)+" targets")
	}
	seen := map[string]bool{}
	for i, t := range in.Targets {
		f := "targets[" + strconv.Itoa(i) + "]"
		if t.Kind != "secret" && t.Kind != "folder" {
			return in, badField(f+".kind", "kind must be secret or folder")
		}
		if !validAccessPath(t.Path) {
			return in, badField(f+".path", "path must be a secret path or folder (no wildcards, no leading or trailing slash)")
		}
		if strings.Split(t.Path, "/")[0] == "restricted" {
			return in, badField(f+".path", "restricted/ is never released to an agent and cannot be granted")
		}
		if len(strings.Split(t.Path, "/")) < 2 {
			return in, badField(f+".path", "name a folder and a secret, or a folder inside a project; a whole project cannot be granted")
		}
		if t.IncludeSubfolders && t.Kind != "folder" {
			return in, badField(f+".include_subfolders", "only a folder has subfolders")
		}
		if seen[t.Kind+":"+t.Path] {
			return in, badField(f+".path", "duplicate target")
		}
		seen[t.Kind+":"+t.Path] = true
	}
	return in, nil
}

// normalizeWriteFolder validates the shape of a write_folder intent. The tier is
// not an input: a folder is written by create, rotate and use together.
func normalizeWriteFolder(in AccessIntent) (AccessIntent, error) {
	if in.AgentID == "" {
		return in, badField("agent_id", "write_folder needs the agent that gets the folder")
	}
	if in.Tier != "" {
		return in, badField("tier", "write_folder takes no tier")
	}
	if len(in.Targets) > 0 || in.SourceProfile != "" || in.Mode != "" || len(in.Include) > 0 || in.SetName != "" || len(in.Profiles) > 0 || in.NewProfile != "" {
		return in, badField("targets", "write_folder takes an agent, a folder and an activation only")
	}
	if err := checkWriteFolder(in.Folder, "folder"); err != nil {
		return in, err
	}
	switch in.Activate {
	case "":
		in.Activate = contract.ActivateApprove
	case contract.ActivateApprove, contract.ActivateAuto:
	default:
		return in, badField("activate", "activate must be approve or auto")
	}
	return in, nil
}

// checkWriteFolder is the lexical rule for a folder that an agent may write to.
func checkWriteFolder(folder, field string) error {
	if !validAccessPath(folder) {
		return badField(field, "the folder must be a plain path (no wildcards, no leading or trailing slash)")
	}
	if strings.Split(folder, "/")[0] == "restricted" {
		return badField(field, "restricted/ is never written by an agent")
	}
	if len(strings.Split(folder, "/")) < 2 {
		return badField(field, "name a folder inside a project; a whole project cannot be given")
	}
	return nil
}

var profileNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// unit is one grant entry's worth of target: a literal secret or "folder/*".
type unit struct {
	path   string // the secret path, or the folder
	folder bool
}

func (u unit) entry() string {
	if u.folder {
		return u.path + "/*"
	}
	return u.path
}

// entryCovers reports whether a policy entry (a literal or "folder/*") matches a secret path.
func entryCovers(entry, secret string) bool {
	if f, ok := strings.CutSuffix(entry, "/*"); ok {
		return path.Dir(secret) == f
	}
	return entry == secret
}

func listCovers(list []string, secret string) bool {
	return slices.ContainsFunc(list, func(e string) bool { return entryCovers(e, secret) })
}

func (u unit) coveredBy(list []string) bool {
	if u.folder {
		return slices.Contains(list, u.entry())
	}
	return listCovers(list, u.path)
}

// useLists is the editable pair of operator lists of one profile.
type useLists struct {
	imm, ask []string
	notes    []string
}

// carveSiblings are the secrets a folder entry would be replaced with: existing,
// operator-origin, releasable secrets directly inside the folder.
func carveSiblings(folder string, metas map[string]secretwrite.SecretMeta, except string) []string {
	var all []string
	for p, m := range metas {
		if m.Origin == contract.OriginAgent || m.Kind == contract.SecretSSHCA || m.Kind == contract.SecretDBAdmin {
			continue
		}
		all = append(all, p)
	}
	var out []string
	for _, p := range policy.DirectChildren(folder, all) {
		if p != except {
			out = append(out, p)
		}
	}
	return out
}

// removeCover drops every way list lets the profile obtain u. A literal covered
// by a folder entry replaces that entry with the other children as literals
// (there is no deny rule); above maxCarveOut it refuses.
func (l *useLists) removeCover(list []string, u unit, metas map[string]secretwrite.SecretMeta, which string) ([]string, error) {
	var out []string
	for _, e := range list {
		switch {
		case !u.folder && e == u.path, u.folder && (e == u.entry() || (!strings.HasSuffix(e, "/*") && path.Dir(e) == u.path)):
			// dropped
		case !u.folder && entryCovers(e, u.path):
			f := strings.TrimSuffix(e, "/*")
			sib := carveSiblings(f, metas, u.path)
			if len(sib) > maxCarveOut {
				return nil, badField("targets", "removing "+u.path+" from "+e+" would need "+strconv.Itoa(len(sib))+" literal entries (the limit is "+strconv.Itoa(maxCarveOut)+"); narrow "+e+" by hand in the policy editor")
			}
			for _, p := range sib {
				if !slices.Contains(list, p) && !slices.Contains(out, p) {
					out = append(out, p)
				}
			}
			l.notes = append(l.notes, "Replaced "+e+" ("+which+") with "+strconv.Itoa(len(sib))+" literal entries: secrets added to "+f+" later will not be covered.")
		default:
			out = append(out, e)
		}
	}
	return out, nil
}

func (l *useLists) grant(u unit, tier string, metas map[string]secretwrite.SecretMeta) error {
	var err error
	switch tier {
	case tierNone:
		if l.imm, err = l.removeCover(l.imm, u, metas, "immediately"); err != nil {
			return err
		}
		l.ask, err = l.removeCover(l.ask, u, metas, "ask each time")
	case tierImmediate:
		// Approval wins, so nothing may still ask for it.
		if l.ask, err = l.removeCover(l.ask, u, metas, "ask each time"); err != nil {
			return err
		}
		if !u.coveredBy(l.imm) {
			l.imm = append(l.imm, u.entry())
		}
	case tierAsk:
		// An exact entry in the immediate list is moved, not left shadowed; a broader one stays (approval wins).
		l.imm = slices.DeleteFunc(slices.Clone(l.imm), func(e string) bool { return e == u.entry() })
		if !u.coveredBy(l.ask) {
			l.ask = append(l.ask, u.entry())
		}
	}
	return err
}

// expandUnits turns targets into entries. A folder with include_subfolders adds
// one entry per existing descendant folder; folders created later are not covered.
func expandUnits(targets []AccessTarget, allPaths []string) ([]unit, error) {
	var out []unit
	add := func(u unit) {
		if !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	for _, t := range targets {
		if t.Kind == "secret" {
			add(unit{path: t.Path})
			continue
		}
		add(unit{path: t.Path, folder: true})
		if !t.IncludeSubfolders {
			continue
		}
		var dirs []string
		for _, p := range allPaths {
			if strings.HasPrefix(p, t.Path+"/") {
				if d := path.Dir(p); d != t.Path && !slices.Contains(dirs, d) {
					dirs = append(dirs, d)
				}
			}
		}
		slices.Sort(dirs)
		for _, d := range dirs {
			add(unit{path: d, folder: true})
		}
	}
	if len(out) > maxIntentEntries {
		return nil, badField("targets", "the targets expand to "+strconv.Itoa(len(out))+" entries (the limit is "+strconv.Itoa(maxIntentEntries)+"); pick fewer folders")
	}
	return out, nil
}

// affectedPaths are the existing secrets a unit names (what a revoke must make unreachable).
func affectedPaths(units []unit, all []string) []string {
	var out []string
	for _, u := range units {
		if u.folder {
			out = append(out, policy.DirectChildren(u.path, all)...)
		} else if slices.Contains(all, u.path) {
			out = append(out, u.path)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func sortedIfChanged(old, next []string) []string {
	a, b := slices.Clone(old), slices.Clone(next)
	slices.Sort(a)
	slices.Sort(b)
	if slices.Equal(a, b) {
		return old
	}
	return slices.Compact(b)
}

// resolveAccessChange computes the plan for an intent against the stored active
// policy. Pure: it writes nothing. Apply calls it again under policyMu, so the
// pre-commit revoke assertion sits before the audit write and the transaction.
func (s *Server) resolveAccessChange(r *http.Request, in AccessIntent, st policyState) (*resolved, error) {
	if !st.exists {
		return nil, contract.NewProblem(contract.CodeNotFound, "no policy is loaded; apply a policy first")
	}
	ctx := r.Context()
	snap, err := s.accessSnapshot(ctx, true)
	if err != nil {
		return nil, err
	}
	allPaths := make([]string, 0, len(snap.secs))
	for _, sec := range snap.secs {
		allPaths = append(allPaths, sec.Path)
	}
	slices.Sort(allPaths)

	switch in.Action {
	case ActionSplitProfile:
		return s.resolveSplit(r, in, st, snap, allPaths)
	case ActionSameAs:
		return s.resolveSameAs(r, in, st, snap, allPaths)
	case ActionDedupe:
		return s.resolveDedupe(r, in, st, snap, allPaths)
	}

	profile := in.Profile
	var agentName string
	if in.Action == ActionOwnFolder || in.Action == ActionWriteFolder {
		ag, err := s.cfg.Store.GetAgent(ctx, in.AgentID)
		if err != nil {
			return nil, storeErr(err, "agent")
		}
		if ag.Status == contract.AgentRevoked {
			return nil, badField("agent_id", "the agent is revoked")
		}
		if in.Profile != "" && in.Profile != ag.Profile {
			return nil, badField("profile", "the agent is bound to a different profile")
		}
		profile, agentName = ag.Profile, ag.Name
	}
	spec, ok := st.pol.Profiles[profile]
	if !ok {
		return nil, contract.NewProblem(contract.CodeNotFound, "profile not found in the active policy")
	}

	next := st.pol
	next.Profiles = maps0(st.pol.Profiles)
	nspec := spec
	nspec.Secrets = cloneSecretRules(spec.Secrets)
	notes := []string{}
	var units []unit
	var grantEntries []string
	autoActivate := false

	switch in.Action {
	case ActionWriteFolder:
		fw := folderWrite{folder: in.Folder, activate: in.Activate}
		if err := editWriteFolder(st.pol, snap, profile, fw, &nspec.Secrets); err != nil {
			return nil, err
		}
		autoActivate = in.Activate == contract.ActivateAuto
		notes = append(notes, writeFolderNotes(snap, profile, in.Folder)...)
	case ActionOwnFolder:
		ns, err := enrollment.Namespace(agentName)
		if err != nil {
			return nil, badField("agent_id", "the agent's name cannot name a folder: "+err.Error())
		}
		if err := applyOwnFolder(&nspec.Secrets, ns, in.Activate); err != nil {
			return nil, err
		}
		if err := ownFolderConflict(st.pol, profile, ns); err != nil {
			return nil, err
		}
		autoActivate = in.Activate == contract.ActivateAuto
		notes = append(notes, "The folder "+ns+"/ is writable and usable by every agent of profile "+profile+".")
		if users := snap.secretUsersUnder(ns); len(users) > 0 {
			notes = append(notes, "Secrets under "+ns+"/ are sent by "+strings.Join(users, "; ")+
				". An agent that writes this folder can create or replace the value they send.")
		}
	default:
		if fw := in.alsoWrite; fw != nil {
			if err := editWriteFolder(st.pol, snap, profile, *fw, &nspec.Secrets); err != nil {
				return nil, err
			}
			autoActivate = fw.activate == contract.ActivateAuto
			notes = append(notes, writeFolderNotes(snap, profile, fw.folder)...)
		}
		for i, t := range in.Targets {
			if t.Kind != "secret" {
				continue
			}
			m, exists := snap.metas[t.Path]
			if exists && in.Tier != tierNone && m.Origin != contract.OriginAgent && (m.Kind == contract.SecretSSHCA || m.Kind == contract.SecretDBAdmin) {
				return nil, badField("targets["+strconv.Itoa(i)+"].path", t.Path+" is an "+string(m.Kind)+" secret; no policy releases it to an agent")
			}
		}
		if units, err = expandUnits(in.Targets, allPaths); err != nil {
			return nil, err
		}
		l := &useLists{imm: slices.Clone(spec.Secrets.Use.OperatorPaths), ask: slices.Clone(spec.Secrets.Use.ApproveOperatorPaths)}
		for _, u := range units {
			if err := l.grant(u, in.Tier, snap.metas); err != nil {
				return nil, err
			}
			if in.Tier != tierNone {
				grantEntries = append(grantEntries, u.entry())
			}
		}
		nspec.Secrets.Use.OperatorPaths = sortedIfChanged(spec.Secrets.Use.OperatorPaths, l.imm)
		nspec.Secrets.Use.ApproveOperatorPaths = sortedIfChanged(spec.Secrets.Use.ApproveOperatorPaths, l.ask)
		notes = append(notes, l.notes...)
	}
	next.Profiles[profile] = nspec

	doc, err := marshalPolicy(next)
	if err != nil {
		s.log.Error("api: marshal policy", "err", err)
		return nil, contract.NewProblem(contract.CodeInternal, "could not serialise policy")
	}
	after, errs := policy.CompileDoc(doc)
	if len(errs) > 0 {
		return nil, invalidPolicy(errs)
	}
	before, errs := policy.CompileDoc(st.doc.YAML)
	if len(errs) > 0 {
		s.log.Error("api: stored policy does not compile", "version", st.doc.Version)
		return nil, contract.NewProblem(contract.CodeInternal, "stored policy could not be read")
	}
	// Revoke: assert on the planned document that nothing named is still reachable, in ANY
	// class (an agent-written secret stays reachable through use.paths or from_profiles,
	// rules this intent does not edit). A check after the commit could not fail the apply,
	// so it runs here, which apply reaches inside policyMu and before the audit write and
	// the transaction. It also runs when the lists are already clean ("no change"), so a
	// revoke never reports "nothing to do" while the policy still lets the profile in.
	caller := profileCaller(profile, "")
	if in.Action != ActionOwnFolder && in.Tier == tierNone {
		var check []secretwrite.SecretMeta
		for _, p := range affectedPaths(units, allPaths) {
			m := snap.metas[p]
			m.Usable = true // the entry must not reach it, whatever its current version
			check = append(check, m)
		}
		if still := reachAfter(after, caller, check); len(still) > 0 {
			var shown []string
			for i, rc := range still {
				if i == 3 {
					shown = append(shown, "...")
					break
				}
				via := rc.Via
				if via == "" {
					via = "a " + string(rc.Class) + " rule"
				}
				shown = append(shown, rc.Path+" via "+via)
			}
			return nil, contract.NewProblem(contract.CodeConflict, "the planned policy would still let "+profile+" obtain "+strconv.Itoa(len(still))+" of the secrets to remove ("+strings.Join(shown, ", ")+"); that rule is not one this change edits, so narrow it in the policy editor; nothing was changed")
		}
	}
	if !secretRulesChanged(spec.Secrets, nspec.Secrets) {
		return nil, contract.NewProblem(contract.CodeConflict, "no change: the policy already says this")
	}

	changes, _, err := s.diffAgainst(ctx, doc, st.pol)
	if err != nil {
		return nil, err
	}

	// The plan's reach: what the profile can obtain before and after, over every secret.
	metas := make([]secretwrite.SecretMeta, 0, len(snap.secs))
	for _, p := range allPaths {
		metas = append(metas, snap.metas[p])
	}
	delta := policy.ReachDiff(before, after, caller, metas)

	prot := policy.NewProtected(st.pol, after.Policy(), snap.stored)
	as := policy.Assess(delta, prot)
	raised := map[policy.Flag]bool{}
	for _, f := range as.Flags {
		raised[f] = true
	}
	agents := snap.agentsOf(profile)
	if len(agents) > 1 {
		raised[policy.FlagSharedProfile] = true
	}
	if len(grantEntries) > 0 && len(policy.MissingEntries(grantEntries, allPaths)) > 0 {
		raised[policy.FlagGrantsMissingPath] = true
	}
	if autoActivate {
		raised[policy.FlagAutoActivate] = true
	}
	flags := []string{}
	for _, f := range policy.Flags {
		if raised[f] {
			flags = append(flags, string(f))
		}
	}
	warn := as.Warn
	for _, u := range units {
		if u.folder && in.Tier != tierNone && policy.WideFolderGrant(u.path, allPaths) {
			warn = true
		}
	}

	plan := AccessChangePlan{
		PolicyVersion: st.doc.Version, PolicySHA256: st.doc.SHA256, Action: in.Action, Profile: profile,
		Diff: nonNilChanges(changes), DiffText: policy.FormatDiff(changes), Flags: flags,
		ConfirmRequired: as.ConfirmRequired, Notes: notes,
		Reach: planReach(delta, warn),
		Affects: AccessPlanAffects{Profiles: []string{profile}, Agents: agents,
			CanSplit: len(agents) > 1 && slices.ContainsFunc(agents, func(a AccessAgentRef) bool { return a.Origin == string(contract.AgentOriginEnrollment) })},
	}
	plan.PlanDigest = planDigest(in, st, doc)
	return &resolved{plan: plan, doc: doc, reachCount: as.NewlyUsable}, nil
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

func secretRulesChanged(a, b contract.SecretRules) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) != string(y)
}

// applyOwnFolder merges the enrollment namespace template for ns into r without
// disturbing the profile's other rules. Activation is one setting per rule, so a
// profile that already writes elsewhere under a different activation is refused.
func applyOwnFolder(r *contract.SecretRules, ns, activate string) error {
	return applyWriteFolder(r, ns, activate)
}

// folderWrite is a folder an agent's profile gets create, rotate and use on, with
// the activation the operator chose.
type folderWrite struct {
	folder, activate string
}

// applyWriteFolder merges the folder rules for folder into r without disturbing
// the profile's other rules. Activation is one setting per rule, so a profile
// that already writes elsewhere under a different activation is refused.
func applyWriteFolder(r *contract.SecretRules, ns, activate string) error {
	tpl := enrollment.NamespaceRules(ns)
	g := ns + "/**"
	for _, w := range []struct {
		name string
		dst  *contract.SecretWrite
	}{{"create", &r.Create}, {"rotate", &r.Rotate}} {
		others := slices.DeleteFunc(slices.Clone(w.dst.Paths), func(p string) bool { return p == g })
		cur := w.dst.Activate
		if cur == "" {
			cur = contract.ActivateApprove
		}
		if len(others) > 0 && cur != activate {
			return badField("activate", "the profile already writes under other paths with activate="+cur+"; edit it in the policy editor")
		}
		if !slices.Contains(w.dst.Paths, g) {
			w.dst.Paths = append(w.dst.Paths, g)
		}
		w.dst.Activate = activate
	}
	if !slices.Contains(r.Use.Paths, g) {
		r.Use.Paths = append(r.Use.Paths, g)
	}
	// Kinds, rate and cap are left unset when the template equals what an unset value
	// already means: writing the default would show the operator a widening that is not one.
	if len(r.Kinds) == 0 && !sameKinds(tpl.Kinds, contract.DefaultSecretKinds) {
		r.Kinds = slices.Clone(tpl.Kinds)
	}
	if r.Rate.IsZero() && !(tpl.Rate.N == policy.DefaultSecretRateN && tpl.Rate.Per == time.Hour) && !tpl.Rate.IsZero() {
		r.Rate = tpl.Rate
	}
	if r.MaxSecrets == 0 && tpl.MaxSecrets != policy.DefaultMaxSecrets {
		r.MaxSecrets = tpl.MaxSecrets
	}
	return nil
}

func sameKinds(a []string, b []contract.SecretKind) bool {
	if len(a) != len(b) {
		return false
	}
	for _, k := range b {
		if !slices.Contains(a, string(k)) {
			return false
		}
	}
	return true
}

func planReach(d policy.ReachDelta, warn bool) AccessPlanReach {
	out := AccessPlanReach{NewlyUsable: []AccessReachItem{}, NoLongerUsable: []AccessReachItem{}, TierChanged: []AccessTierChange{},
		TotalNewlyUsable: len(d.NewlyUsable), Warn: warn}
	for _, r := range d.NewlyUsable {
		if len(out.NewlyUsable) >= maxPlanReachRows {
			out.Truncated = true
			break
		}
		out.NewlyUsable = append(out.NewlyUsable, AccessReachItem{Path: r.Path, Class: string(r.Class), Tier: string(r.Tier)})
	}
	for _, r := range d.NoLongerUsable {
		if len(out.NoLongerUsable) >= maxPlanReachRows {
			out.Truncated = true
			break
		}
		out.NoLongerUsable = append(out.NoLongerUsable, AccessReachItem{Path: r.Path, Class: string(r.Class), Tier: string(r.Tier)})
	}
	for _, t := range d.TierChanged {
		if len(out.TierChanged) >= maxPlanReachRows {
			out.Truncated = true
			break
		}
		out.TierChanged = append(out.TierChanged, AccessTierChange{Path: t.Path, From: string(t.From), To: string(t.To)})
	}
	return out
}

// planDigest binds the intent (without the acknowledgements, which the server
// checks separately), the active policy version and sha, and the exact bytes of
// the document the plan would write.
func planDigest(in AccessIntent, st policyState, doc []byte) string {
	in.Acknowledge, in.ConfirmCount = nil, nil
	b, _ := json.Marshal(struct {
		Intent  AccessIntent `json:"intent"`
		Version int          `json:"version"`
		SHA256  string       `json:"sha256"`
		Doc     []byte       `json:"doc"`
	}{in, st.doc.Version, st.doc.SHA256, doc})
	sum := sha256.Sum256(append([]byte("tailvault.access.change.v1\x00"), b...))
	return hex.EncodeToString(sum[:])
}

// enforceAcknowledge is the server side of the guardrails (§7.1, §7.2). The
// console cannot lower them: the plan, recomputed here, says what is required.
func enforceAcknowledge(in AccessIntent, res *resolved) error {
	raised := res.plan.Flags
	for _, a := range in.Acknowledge {
		if !policy.Flag(a).Valid() {
			return badField("acknowledge", "unknown flag "+strconv.Quote(a))
		}
		if !slices.Contains(raised, a) {
			return badField("acknowledge", "flag "+a+" is not raised by this plan")
		}
	}
	for _, f := range []policy.Flag{policy.FlagProtectedImmediate, policy.FlagWideReach} {
		if slices.Contains(raised, string(f)) && !slices.Contains(in.Acknowledge, string(f)) {
			return badField("acknowledge", "this change needs your acknowledgement of "+string(f))
		}
	}
	if slices.Contains(raised, string(policy.FlagWideReach)) && (in.ConfirmCount == nil || *in.ConfirmCount != res.reachCount) {
		return badField("confirm_count", "type the number of secrets that become usable ("+strconv.Itoa(res.reachCount)+") to confirm")
	}
	return nil
}

func (s *Server) previewAccessChange(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil { // read-only: no step-up
		fail(w, err)
		return
	}
	var in AccessIntent
	if err := decodeEntity(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	in, err := normalizeIntent(in)
	if err != nil {
		fail(w, err)
		return
	}
	st, err := s.loadPolicyState(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	res, err := s.resolveAccessChange(r, in, st)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res.plan)
}

func (s *Server) applyAccessChange(w http.ResponseWriter, r *http.Request) {
	// Every apply needs a fresh passkey assertion, narrowing included (Q7).
	op, err := s.stepUp(r)
	if err != nil {
		fail(w, err)
		return
	}
	var req AccessChangeApplyRequest
	if err := decodeEntity(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	if len(req.PlanDigest) != sha256.Size*2 {
		fail(w, badField("plan_digest", "plan_digest is required: preview the change first"))
		return
	}
	in, err := normalizeIntent(req.Intent)
	if err != nil {
		fail(w, err)
		return
	}
	// version read -> resolve -> audit -> Tx -> Load must not interleave with another apply.
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	st, err := s.loadPolicyState(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	res, err := s.resolveAccessChange(r, in, st)
	if err != nil {
		fail(w, err)
		return
	}
	if subtle.ConstantTimeCompare([]byte(res.plan.PlanDigest), []byte(req.PlanDigest)) != 1 {
		fail(w, contract.NewProblem(contract.CodeConflict, "the plan is stale: the policy or the request changed since the preview; preview again"))
		return
	}
	if err := enforceAcknowledge(in, res); err != nil {
		fail(w, err)
		return
	}
	// Audit first, fail closed: no log, no change. (applyPolicyDoc audits policy.apply itself.)
	ack := slices.Clone(in.Acknowledge)
	slices.Sort(ack)
	auditMeta := map[string]any{
		"action": in.Action, "profile": res.plan.Profile, "tier": in.Tier, "targets": len(in.Targets),
		"plan_digest": res.plan.PlanDigest[:16], "policy_version": st.doc.Version,
		"flags": res.plan.Flags, "acknowledged": ack, "newly_usable": res.reachCount,
		"profiles": res.plan.Affects.Profiles, "mode": in.Mode, "source_profile": in.SourceProfile, "set_name": in.SetName,
	}
	if in.Action == ActionWriteFolder {
		auditMeta["folder"], auditMeta["agent_id"], auditMeta["activate"] = in.Folder, in.AgentID, in.Activate
	}
	if _, err := s.cfg.Audit.Append(r.Context(), contract.Event{
		TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
		Action: "access.change", Target: "profile " + res.plan.Profile, Decision: "allow",
		Meta: auditMeta,
	}); err != nil {
		fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable; policy not changed"))
		return
	}
	var steps []func(tx contract.Store) error
	if res.move != nil {
		// split_profile: agent.profile.change is audited before anything is written,
		// like access.change and policy.apply; the agent row moves in the document's Tx.
		if err := s.auditProfileChange(r, op, res); err != nil {
			fail(w, err)
			return
		}
		steps = append(steps, res.move.step(r))
	}
	applied, err := s.applyPolicyDoc(r, op, res.doc, false, false, steps...)
	if err != nil {
		fail(w, err)
		return
	}
	s.setMutationHeaders(w, applied)
	writeJSON(w, http.StatusOK, AccessChangeApplied{PolicyVersion: applied.Version, PolicySHA256: applied.SHA256,
		PlanDigest: res.plan.PlanDigest, Diff: res.plan.Diff, DiffText: res.plan.DiffText})
}

// ownFolderConflict refuses a folder that already belongs to another profile.
// Agent names are chosen by the agent and are not unique, so the derived folder
// can overlap another profile's rules. Handing one profile another's folder
// (create, rotate, use) is never a side effect of an intent: refuse, name the rule.
func ownFolderConflict(pol contract.Policy, profile, ns string) error {
	return folderConflict(pol, profile, ns, "agent_id", "(another agent chose the same name); rename the agent or edit the profile paths in the policy editor")
}

// folderConflict is ownFolderConflict for any folder; field names the input the message is about
// and tail finishes the sentence.
func folderConflict(pol contract.Policy, profile, ns, field, tail string) error {
	for _, other := range slices.Sorted(maps.Keys(pol.Profiles)) {
		if other == profile {
			continue
		}
		osr := pol.Profiles[other].Secrets
		for _, g := range slices.Concat(osr.Create.Paths, osr.Rotate.Paths, osr.Use.Paths) {
			if policy.PathsOverlap(g, ns+"/**") {
				return badField(field, "the folder "+ns+"/ overlaps "+g+" in profile "+other+" "+tail)
			}
		}
	}
	return nil
}

// operatorSecretsUnder counts the secrets at or below folder that an agent must not be able to
// overwrite: written by an operator (or imported) or protected. A rotate rule puts a new
// version on any existing secret, whoever wrote it.
func operatorSecretsUnder(snap *accessSnapshot, folder string) int {
	n := 0
	for p, m := range snap.metas {
		if strings.HasPrefix(p, folder+"/") && (m.Origin != contract.OriginAgent || snap.protected.Covers(p)) {
			n++
		}
	}
	return n
}

// editWriteFolder adds the folder rules to rules (the profile's copy) after the guards that a
// chosen folder needs and a fresh agent namespace does not: it may already hold secrets.
func editWriteFolder(pol contract.Policy, snap *accessSnapshot, profile string, fw folderWrite, rules *contract.SecretRules) error {
	if err := checkWriteFolder(fw.folder, "folder"); err != nil {
		return err
	}
	if n := operatorSecretsUnder(snap, fw.folder); n > 0 {
		return badField("folder", strconv.Itoa(n)+" secret(s) under "+fw.folder+"/ were written by an operator or are protected; "+
			"a rotate rule would let an agent replace them. Move them out of this folder first, or pick another folder")
	}
	if err := applyWriteFolder(rules, fw.folder, fw.activate); err != nil {
		return err
	}
	return folderConflict(pol, profile, fw.folder, "folder", "(it is in use there); edit the profile paths in the policy editor")
}

// writeFolderNotes is the note shown with a write folder: who gets it, and which services and
// leases send a secret from under it.
func writeFolderNotes(snap *accessSnapshot, profile, folder string) []string {
	out := []string{writeFolderNote(snap, profile, folder)}
	if users := snap.secretUsersUnder(folder); len(users) > 0 {
		out = append(out, "Secrets under "+folder+"/ are sent by "+strings.Join(users, "; ")+
			". An agent that writes this folder can create or replace the value they send.")
	}
	return out
}

// writeFolderNote says in plain words who gets the folder: rules belong to the profile, so
// every agent that shares it.
func writeFolderNote(snap *accessSnapshot, profile, folder string) string {
	names := []string{}
	for _, a := range snap.agentsOf(profile) {
		names = append(names, a.Name)
	}
	who := "every agent of profile " + profile
	if len(names) > 0 {
		who += " (" + strings.Join(names, ", ") + ")"
	}
	return "The folder " + folder + "/ is writable and usable by " + who + "."
}
