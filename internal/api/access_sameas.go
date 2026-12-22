// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/enrollment"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// "Same access as…" and "Tidy up: share a list" (docs/design/policy-ux.md §3.2, §6;
// card C8). Both are intents on the C4 plan/apply API: the server computes the
// next document, the diff and the reach, and one passkey applies exactly that plan.
//
//	same_as  an existing agent X gets the access of profile Z.
//	  share  X's profile follows Z's secret set (extracted from Z when Z holds
//	         literal lists; Z's own reach is asserted unchanged).
//	  copy   X's profile gets a snapshot of Z's effective secret entries; the
//	         narrower tier wins; with include=writes the namespace is re-derived
//	         as agents/<agent>/**, never copied from Z.
//	dedupe   the entries two or more profiles all list move into a named secret
//	         set that each of them references. A pure refactor: ReachDiff == ∅ is
//	         asserted for EVERY profile on the planned document, before the audit
//	         write and the transaction, and the plan is refused otherwise.

const (
	modeShare = "share"
	modeCopy  = "copy"

	includeServices = "services"
	includeLeases   = "leases"
	includeWrites   = "writes"

	maxDedupeProfiles = 10
)

// setReachDiff is policy.ReachDiff; the ReachDiff == ∅ assertion calls it
// through this variable so a test can force a non-empty diff and prove the
// assertion refuses the plan (export_test.go).
var setReachDiff = policy.ReachDiff

func normalizeSecretSetIntent(in AccessIntent) (AccessIntent, error) {
	if len(in.Targets) > 0 || in.Tier != "" || in.Activate != "" || in.NewProfile != "" || in.Profile != "" {
		return in, badField("targets", in.Action+" takes no targets, tier, activate, new_profile or profile")
	}
	if in.SetName != "" && !profileNameRe.MatchString(in.SetName) {
		return in, badField("set_name", "set_name must be a name (lowercase letters, digits, - and _)")
	}
	if in.Action == ActionDedupe {
		if in.AgentID != "" || in.SourceProfile != "" || in.Mode != "" || len(in.Include) > 0 {
			return in, badField("profiles", "dedupe takes only profiles and set_name")
		}
		if in.SetName == "" {
			return in, badField("set_name", "name the shared list")
		}
		if n := len(in.Profiles); n < 2 || n > maxDedupeProfiles {
			return in, badField("profiles", "name between 2 and "+strconv.Itoa(maxDedupeProfiles)+" profiles")
		}
		seen := map[string]bool{}
		for i, p := range in.Profiles {
			if !profileNameRe.MatchString(p) {
				return in, badField("profiles["+strconv.Itoa(i)+"]", "not a profile name")
			}
			if seen[p] {
				return in, badField("profiles["+strconv.Itoa(i)+"]", "duplicate profile")
			}
			seen[p] = true
		}
		return in, nil
	}
	// same_as
	if len(in.Profiles) > 0 {
		return in, badField("profiles", "profiles belongs to dedupe")
	}
	if in.AgentID == "" {
		return in, badField("agent_id", "same_as needs the agent that gets the access")
	}
	if !profileNameRe.MatchString(in.SourceProfile) {
		return in, badField("source_profile", "source_profile must be a profile name")
	}
	switch in.Mode {
	case modeShare:
		if len(in.Include) > 0 {
			return in, badField("include", "include applies to copy only; a share follows the secret list and nothing else")
		}
	case modeCopy:
		if in.SetName != "" {
			return in, badField("set_name", "a copy creates no set")
		}
		inc := slices.Clone(in.Include)
		slices.Sort(inc)
		inc = slices.Compact(inc)
		for _, i := range inc {
			if i != includeServices && i != includeLeases && i != includeWrites {
				return in, badField("include", "include may list services, leases and writes")
			}
		}
		in.Include = inc
	default:
		return in, badField("mode", "mode must be share or copy")
	}
	return in, nil
}

// setPlan is what a C8 resolver hands the shared tail.
type setPlan struct {
	in       AccessIntent
	st       policyState
	snap     *accessSnapshot
	allPaths []string
	next     contract.Policy
	// profile is the plan's headline profile; deltaProfile is the one profile
	// whose reach may change ("" for dedupe: none may).
	profile, deltaProfile string
	touched               []string // profiles whose document entry changes
	notes                 []string
	raise                 []policy.Flag
}

// finishSetPlan compiles the planned document and enforces the invariant of
// these intents: every profile other than deltaProfile keeps exactly its
// reach (ReachDiff == ∅), or the plan is refused and nothing is written.
func (s *Server) finishSetPlan(r *http.Request, p setPlan) (*resolved, error) {
	ctx := r.Context()
	doc, err := marshalPolicy(p.next)
	if err != nil {
		s.log.Error("api: marshal policy", "err", err)
		return nil, contract.NewProblem(contract.CodeInternal, "could not serialise policy")
	}
	after, errs := policy.CompileDoc(doc)
	if len(errs) > 0 {
		return nil, invalidPolicy(errs)
	}
	before, errs := policy.CompileDoc(p.st.doc.YAML)
	if len(errs) > 0 {
		s.log.Error("api: stored policy does not compile", "version", p.st.doc.Version)
		return nil, contract.NewProblem(contract.CodeInternal, "stored policy could not be read")
	}
	metas := make([]secretwrite.SecretMeta, 0, len(p.allPaths))
	for _, path := range p.allPaths {
		metas = append(metas, p.snap.metas[path])
	}
	// ReachDiff == ∅ on the planned document, for every profile that is not the
	// one being widened on purpose. This sits before the audit write and the
	// transaction, which apply reaches only after the plan resolved.
	for _, name := range slices.Sorted(maps.Keys(p.st.pol.Profiles)) {
		if name == p.deltaProfile {
			continue
		}
		if d := setReachDiff(before, after, profileCaller(name, ""), metas); !d.Empty() {
			return nil, contract.NewProblem(contract.CodeConflict, "this change would alter what profile "+name+" can obtain ("+
				strconv.Itoa(len(d.NewlyUsable))+" newly usable, "+strconv.Itoa(len(d.NoLongerUsable))+" no longer usable, "+
				strconv.Itoa(len(d.TierChanged))+" at another tier); it was refused and nothing was changed")
		}
	}
	var delta policy.ReachDelta
	if p.deltaProfile != "" {
		delta = setReachDiff(before, after, profileCaller(p.deltaProfile, ""), metas)
	}
	changes, _, err := s.diffAgainst(ctx, doc, p.st.pol)
	if err != nil {
		return nil, err
	}
	as := policy.Assess(delta, policy.NewProtected(p.st.pol, after.Policy(), p.snap.stored))
	raised := map[policy.Flag]bool{}
	for _, f := range as.Flags {
		raised[f] = true
	}
	for _, f := range p.raise {
		raised[f] = true
	}
	var agents []AccessAgentRef
	for _, name := range p.touched {
		agents = append(agents, p.snap.agentsOf(name)...)
	}
	slices.SortFunc(agents, func(x, y AccessAgentRef) int { return strings.Compare(x.Name+"\x00"+x.ID, y.Name+"\x00"+y.ID) })
	agents = slices.CompactFunc(agents, func(x, y AccessAgentRef) bool { return x.ID == y.ID })
	if agents == nil {
		agents = []AccessAgentRef{}
	}
	if p.deltaProfile != "" && len(p.snap.agentsOf(p.deltaProfile)) > 1 {
		raised[policy.FlagSharedProfile] = true
	}
	flags := []string{}
	for _, f := range policy.Flags {
		if raised[f] {
			flags = append(flags, string(f))
		}
	}
	plan := AccessChangePlan{
		PolicyVersion: p.st.doc.Version, PolicySHA256: p.st.doc.SHA256, Action: p.in.Action, Profile: p.profile,
		Diff: nonNilChanges(changes), DiffText: policy.FormatDiff(changes), Flags: flags,
		ConfirmRequired: as.ConfirmRequired, Notes: p.notes,
		Reach:          planReach(delta, as.Warn),
		Affects:        AccessPlanAffects{Profiles: p.touched, Agents: agents},
		NoAccessChange: delta.Empty() && len(changes) == 0,
	}
	plan.PlanDigest = planDigest(p.in, p.st, doc)
	return &resolved{plan: plan, doc: doc, reachCount: as.NewlyUsable}, nil
}

// effectiveUse returns the operator and approve entries a profile reaches once its
// sets are expanded.
func effectiveUse(sets map[string]contract.SecretSet, spec contract.ProfileSpec) (imm, ask []string) {
	e := policy.ExpandSpec(sets, spec)
	return e.Secrets.Use.OperatorPaths, e.Secrets.Use.ApproveOperatorPaths
}

func (s *Server) resolveSameAs(r *http.Request, in AccessIntent, st policyState, snap *accessSnapshot, allPaths []string) (*resolved, error) {
	ctx := r.Context()
	ag, err := s.cfg.Store.GetAgent(ctx, in.AgentID)
	if err != nil {
		return nil, storeErr(err, "agent")
	}
	if ag.Status == contract.AgentRevoked {
		return nil, badField("agent_id", "the agent is revoked")
	}
	x, z := ag.Profile, in.SourceProfile
	xspec, ok := st.pol.Profiles[x]
	if !ok {
		return nil, contract.NewProblem(contract.CodeNotFound, "profile not found in the active policy")
	}
	zspec, ok := st.pol.Profiles[z]
	if !ok {
		return nil, badField("source_profile", "profile "+z+" is not in the active policy")
	}
	if x == z {
		return nil, badField("source_profile", "the agent already uses profile "+z)
	}
	next := st.pol
	next.Profiles = maps0(st.pol.Profiles)
	nx := xspec
	nx.Secrets = cloneSecretRules(xspec.Secrets)
	p := setPlan{in: in, st: st, snap: snap, allPaths: allPaths, profile: x, deltaProfile: x, touched: []string{x}}

	switch in.Mode {
	case modeShare:
		zUse := zspec.Secrets.Use
		sets := slices.Clone(zUse.Sets)
		if len(zUse.OperatorPaths)+len(zUse.ApproveOperatorPaths) > 0 {
			// Z holds literal lists: move them into a set Z then references. A pure refactor
			// of Z, asserted by the ReachDiff == ∅ check on every other profile.
			name := in.SetName
			if name == "" {
				name = z + "-secrets"
			}
			if _, exists := st.pol.SecretSets[name]; exists {
				return nil, badField("set_name", "a secret set named "+name+" already exists; choose another name")
			}
			next.SecretSets = maps0(st.pol.SecretSets)
			next.SecretSets[name] = contract.SecretSet{
				OperatorPaths:        slices.Clone(zUse.OperatorPaths),
				ApproveOperatorPaths: slices.Clone(zUse.ApproveOperatorPaths),
			}
			nz := zspec
			nz.Secrets = cloneSecretRules(zspec.Secrets)
			nz.Secrets.Use.OperatorPaths, nz.Secrets.Use.ApproveOperatorPaths = nil, nil
			nz.Secrets.Use.Sets = append(nz.Secrets.Use.Sets, name)
			next.Profiles[z] = nz
			sets = append(sets, name)
			p.touched = append(p.touched, z)
			p.notes = append(p.notes, "Profile "+z+" keeps its list in the new secret set "+name+"; no agent of "+z+" gains or loses anything.")
		}
		if len(sets) == 0 {
			return nil, badField("source_profile", "profile "+z+" has no secret list to share")
		}
		added := 0
		for _, name := range sets {
			if !slices.Contains(nx.Secrets.Use.Sets, name) {
				nx.Secrets.Use.Sets = append(nx.Secrets.Use.Sets, name)
				added++
			}
		}
		if added == 0 {
			return nil, contract.NewProblem(contract.CodeConflict, "no change: profile "+x+" already uses the same secret list as "+z)
		}
		next.Profiles[x] = nx
		p.notes = append(p.notes, "Profile "+x+" follows "+strings.Join(sets, ", ")+": later edits to the list change every profile that uses it ("+strings.Join(sharers(next, sets), ", ")+").")
	case modeCopy:
		zi, za := effectiveUse(st.pol.SecretSets, zspec)
		xi, xa := effectiveUse(st.pol.SecretSets, xspec)
		imm := slices.Clone(nx.Secrets.Use.OperatorPaths)
		ask := slices.Clone(nx.Secrets.Use.ApproveOperatorPaths)
		for _, e := range za {
			if slices.Contains(xa, e) {
				continue // X already asks first for it
			}
			if slices.Contains(xi, e) {
				p.notes = append(p.notes, e+": both profiles list it; the narrower tier (ask first) wins.")
			}
			imm = slices.DeleteFunc(imm, func(v string) bool { return v == e })
			ask = append(ask, e)
		}
		for _, e := range zi {
			switch {
			case slices.Contains(za, e), slices.Contains(xi, e), slices.Contains(imm, e):
			case slices.Contains(xa, e):
				p.notes = append(p.notes, e+": both profiles list it; the narrower tier (ask first) wins.")
			default:
				imm = append(imm, e)
			}
		}
		nx.Secrets.Use.OperatorPaths = sortedIfChanged(xspec.Secrets.Use.OperatorPaths, imm)
		nx.Secrets.Use.ApproveOperatorPaths = sortedIfChanged(xspec.Secrets.Use.ApproveOperatorPaths, ask)
		if err := s.copyExtras(&nx, x, xspec, zspec, in, ag.Name, st, &p); err != nil {
			return nil, err
		}
	}
	if !secretRulesChanged(xspec.Secrets, nx.Secrets) && len(nx.Services) == len(xspec.Services) && len(nx.Leases) == len(xspec.Leases) && len(p.touched) == 1 {
		return nil, contract.NewProblem(contract.CodeConflict, "no change: profile "+x+" already has everything "+z+" has")
	}
	next.Profiles[x] = nx
	p.next = next
	return s.finishSetPlan(r, p)
}

// copyExtras applies the unchecked-by-default rows of a copy: services, leases
// and write rules. Entries the target already has are kept as they are (a copy
// never loosens or replaces what X already has); the write namespace is
// re-derived from the AGENT's name, never taken from Z.
func (s *Server) copyExtras(nx *contract.ProfileSpec, x string, xspec, zspec contract.ProfileSpec, in AccessIntent, agentName string, st policyState, p *setPlan) error {
	inc := func(k string) bool { return slices.Contains(in.Include, k) }
	var addSvc, addLease []string
	for _, name := range slices.Sorted(maps.Keys(zspec.Services)) {
		if _, has := xspec.Services[name]; !has {
			addSvc = append(addSvc, name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(zspec.Leases)) {
		if _, has := xspec.Leases[name]; !has {
			addLease = append(addLease, name)
		}
	}
	zWrites := len(zspec.Secrets.Create.Paths)+len(zspec.Secrets.Rotate.Paths) > 0
	if inc(includeServices) && len(addSvc) > 0 {
		nx.Services = maps0(xspec.Services)
		for _, n := range addSvc {
			nx.Services[n] = zspec.Services[n]
		}
		p.notes = append(p.notes, "Services copied: "+strings.Join(addSvc, ", ")+".")
	} else if len(addSvc) > 0 {
		p.notes = append(p.notes, strconv.Itoa(len(addSvc))+" service(s) of the source are not included: "+strings.Join(addSvc, ", ")+".")
	}
	if inc(includeLeases) && len(addLease) > 0 {
		nx.Leases = maps0(xspec.Leases)
		for _, n := range addLease {
			nx.Leases[n] = zspec.Leases[n]
		}
		p.notes = append(p.notes, "Leases copied: "+strings.Join(addLease, ", ")+".")
	} else if len(addLease) > 0 {
		p.notes = append(p.notes, strconv.Itoa(len(addLease))+" lease(s) of the source are not included: "+strings.Join(addLease, ", ")+".")
	}
	if inc(includeWrites) {
		if !zWrites {
			return badField("include", "the source profile has no write rules to copy")
		}
		ns, err := enrollment.Namespace(agentName)
		if err != nil {
			return badField("agent_id", "the agent's name cannot name a folder: "+err.Error())
		}
		if err := ownFolderConflict(st.pol, x, ns); err != nil {
			return err
		}
		activate := zspec.Secrets.Create.Activate
		if activate == "" {
			activate = contract.ActivateApprove
		}
		if err := applyOwnFolder(&nx.Secrets, ns, activate); err != nil {
			return err
		}
		if activate == contract.ActivateAuto {
			p.raise = append(p.raise, policy.FlagAutoActivate)
		}
		p.notes = append(p.notes, "Write rules are re-derived for this agent: "+ns+"/**, not the source's folder; the folder is writable by every agent of profile "+p.profile+".")
	} else if zWrites {
		p.notes = append(p.notes, "The source also has write rules; they are not included.")
	}
	return nil
}

// sharers lists the profiles of next that use any of the sets, sorted.
func sharers(next contract.Policy, sets []string) []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(next.Profiles)) {
		for _, s := range sets {
			if slices.Contains(next.Profiles[name].Secrets.Use.Sets, s) {
				out = append(out, name)
				break
			}
		}
	}
	return out
}

// intersect returns the entries of a that every list in rest also has, in a's order.
func intersect(a []string, rest ...[]string) []string {
	var out []string
	for _, e := range a {
		all := true
		for _, l := range rest {
			if !slices.Contains(l, e) {
				all = false
				break
			}
		}
		if all && !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

func (s *Server) resolveDedupe(r *http.Request, in AccessIntent, st policyState, snap *accessSnapshot, allPaths []string) (*resolved, error) {
	if _, exists := st.pol.SecretSets[in.SetName]; exists {
		return nil, badField("set_name", "a secret set named "+in.SetName+" already exists; choose another name")
	}
	var imms, asks [][]string
	for i, name := range in.Profiles {
		spec, ok := st.pol.Profiles[name]
		if !ok {
			return nil, badField("profiles["+strconv.Itoa(i)+"]", "profile "+name+" is not in the active policy")
		}
		imms = append(imms, spec.Secrets.Use.OperatorPaths)
		asks = append(asks, spec.Secrets.Use.ApproveOperatorPaths)
	}
	commonImm := intersect(imms[0], imms[1:]...)
	commonAsk := intersect(asks[0], asks[1:]...)
	if len(commonImm)+len(commonAsk) == 0 {
		return nil, badField("profiles", "these profiles share no secret entries, so there is nothing to put in a shared list")
	}
	next := st.pol
	next.Profiles = maps0(st.pol.Profiles)
	next.SecretSets = maps0(st.pol.SecretSets)
	next.SecretSets[in.SetName] = contract.SecretSet{OperatorPaths: commonImm, ApproveOperatorPaths: commonAsk}
	drop := func(list, gone []string) []string {
		return slices.DeleteFunc(slices.Clone(list), func(e string) bool { return slices.Contains(gone, e) })
	}
	for _, name := range in.Profiles {
		n := st.pol.Profiles[name]
		n.Secrets = cloneSecretRules(n.Secrets)
		n.Secrets.Use.OperatorPaths = drop(n.Secrets.Use.OperatorPaths, commonImm)
		n.Secrets.Use.ApproveOperatorPaths = drop(n.Secrets.Use.ApproveOperatorPaths, commonAsk)
		n.Secrets.Use.Sets = append(n.Secrets.Use.Sets, in.SetName)
		next.Profiles[name] = n
	}
	notes := []string{strconv.Itoa(len(commonImm)+len(commonAsk)) + " entries move into the shared list " + in.SetName +
		" (" + strconv.Itoa(len(commonImm)) + " immediate, " + strconv.Itoa(len(commonAsk)) + " ask first); each profile keeps its own other entries.",
		"Immediately: " + listOrNone(commonImm) + ". Ask first: " + listOrNone(commonAsk) + ".",
		"Later edits to " + in.SetName + " change every profile that uses it (" + strings.Join(in.Profiles, ", ") + ")."}
	return s.finishSetPlan(r, setPlan{in: in, st: st, snap: snap, allPaths: allPaths, next: next,
		profile: in.Profiles[0], touched: slices.Clone(in.Profiles), notes: notes})
}

func listOrNone(l []string) string {
	switch {
	case len(l) == 0:
		return "none"
	case len(l) > 8:
		return strings.Join(l[:8], ", ") + ", and " + strconv.Itoa(len(l)-8) + " more"
	}
	return strings.Join(l, ", ")
}
