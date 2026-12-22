// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// split_profile (docs/design/policy-ux.md §3.1). Preview returns the plan; apply
// writes the document with the new profile and re-points the agent row in ONE
// transaction (Store.SetAgentProfile as a txStep of applyPolicyDoc), inside
// policyMu, audit first (access.change, agent.profile.change, policy.apply).
//
// Where an agent's profile name is held across requests, and what a split does to it:
//   - sessions hold only agent id, node and key fingerprint (contract.Session); the
//     profile is re-read from the agent row on every request (authn
//     authenticateSession -> GetAgent -> Caller.Profile), so a moved agent's live
//     sessions pick up the new profile on their next call. Nothing is revoked, and
//     the new profile reaches exactly what the old one did (ReachDiff == ∅);
//   - Approval.RuleID is "<profile>/secrets/<op>", "<profile>/lease/<name>" or
//     "<profile>/<svc>/rate", and approval.Consume matches on it: a window approval
//     granted before the split stops matching, so the moved agent must ask again
//     (fail closed, never a wider grant);
//   - the secret-write rate window and the engine's service rate window are keyed by
//     profile name, so the moved agent starts a fresh window under the new name;
//   - static lease RuleIDs (lease/static) carry the profile name: leases already
//     issued run to their expiry, new ones are minted under the new name;
//   - secret_versions.writer_profile on a version the agent wrote is history, and a
//     secret is released only to the profile that wrote it. The plan refuses a split
//     that would change reach because of a committed version (see resolveSplit) and
//     refuses while the agent has a pending version or approval (see pendingWork):
//     approving it after the move would release the value to the old profile's
//     agents and not to its writer;
//   - access requests record the profile at filing for display only, and approval
//     resolves the agent's live profile.

// pendingWork refuses a split while the agent has work awaiting an operator
// decision. A pending write keeps writer_profile = the old name and its approval
// keeps the old RuleID, so deciding it after the move would give the writer a 404
// and the agents left behind the value: the opposite of "no access changes".
func (s *Server) pendingWork(ctx context.Context, snap *accessSnapshot, agentID string) error {
	aps, err := s.cfg.Store.ListApprovals(ctx, contract.ApprovalFilter{Status: contract.ApprovalPending, AgentID: agentID})
	if err != nil {
		return storeErr(err, "approval")
	}
	n := len(aps)
	for _, sec := range snap.secs {
		vs, err := s.cfg.Store.ListSecretVersions(ctx, sec.ID)
		if err != nil {
			return storeErr(err, "secret version")
		}
		for _, v := range vs {
			if v.Status == contract.VersionPending && v.CreatedBy == agentID {
				n++
			}
		}
	}
	if n > 0 {
		return contract.NewProblem(contract.CodeConflict, "this agent has writes or requests waiting for approval; decide them or let them expire, then split. Nothing was changed")
	}
	return nil
}

// auditProfileChange writes agent.profile.change before anything is changed. It
// records the agent row's cached profile state as read at plan time: the profile id
// and name the row held, with its origin and status.
func (s *Server) auditProfileChange(r *http.Request, op contract.Caller, res *resolved) error {
	m := res.move
	_, err := s.cfg.Audit.Append(r.Context(), contract.Event{
		TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
		Action: "agent.profile.change", Target: "agent " + m.agent.ID, Decision: "allow",
		Meta: map[string]any{
			"agent_id": m.agent.ID, "from": m.agent.Profile, "to": m.to,
			"cached_profile_id": m.agent.ProfileID, "cached_profile": m.agent.Profile,
			"origin": string(agentOrigin(m.agent)), "status": string(m.agent.Status),
			"plan_digest": res.plan.PlanDigest[:16], "policy_version": res.plan.PolicyVersion,
		},
	})
	if err != nil {
		return contract.NewProblem(contract.CodeInternal, "audit log unavailable; policy not changed")
	}
	return nil
}

// step is the agent half of the split, run inside the document's transaction. A
// compare-and-set miss (the agent left the profile since it was read) is a 409 and
// rolls the document back with it.
func (m *profileMove) step(r *http.Request) func(tx contract.Store) error {
	return func(tx contract.Store) error {
		err := tx.SetAgentProfile(r.Context(), m.agent.ID, m.agent.Profile, m.to)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, contract.ErrConflict):
			return contract.NewProblem(contract.CodeConflict, "the agent's profile changed since the preview; nothing was changed, preview again")
		default:
			return storeErr(err, "agent")
		}
	}
}

// sameReach reports whether two reach lists name the same secrets at the same class and tier.
func sameReach(a, b []policy.Reachable) bool {
	return slices.EqualFunc(a, b, func(x, y policy.Reachable) bool {
		return x.Path == y.Path && x.Class == y.Class && x.Tier == y.Tier
	})
}

// resolveSplit plans "give agent X its own copy of its profile". The new profile is
// a copy of the old one, so no effective access changes for any agent: the plan
// asserts that (ReachDiff == ∅) instead of trusting the copy. Only an
// enrollment-origin agent can move, because its binding is a database row; a legacy
// agent's binding is a tailnet ACL grant the vault cannot edit.
func (s *Server) resolveSplit(r *http.Request, in AccessIntent, st policyState, snap *accessSnapshot, allPaths []string) (*resolved, error) {
	ctx := r.Context()
	ag, err := s.cfg.Store.GetAgent(ctx, in.AgentID)
	if err != nil {
		return nil, storeErr(err, "agent")
	}
	if ag.Status == contract.AgentRevoked {
		return nil, badField("agent_id", "the agent is revoked")
	}
	if agentOrigin(ag) != contract.AgentOriginEnrollment {
		return nil, badField("agent_id", "this agent is bound by a cap/agent grant in the tailnet ACL, which the vault cannot change; use the ACL grant snippet to give it its own profile")
	}
	if err := s.pendingWork(ctx, snap, ag.ID); err != nil {
		return nil, err
	}
	old := ag.Profile
	spec, ok := st.pol.Profiles[old]
	if !ok {
		return nil, contract.NewProblem(contract.CodeNotFound, "profile not found in the active policy")
	}
	if _, exists := st.pol.Profiles[in.NewProfile]; exists {
		return nil, badField("new_profile", "a profile named "+in.NewProfile+" already exists")
	}
	agents := snap.agentsOf(old)
	if len(agents) < 2 {
		return nil, badField("agent_id", "profile "+old+" serves only this agent; there is nothing to split")
	}

	next := st.pol
	next.Profiles = maps0(st.pol.Profiles)
	// The new profile is a copy, so it carries the expanded entries and no set
	// reference: a copy is never a share (docs/design/policy-ux.md §6.3).
	cp := policy.ExpandSpec(st.pol.SecretSets, spec)
	cp.Secrets = cloneSecretRules(cp.Secrets)
	next.Profiles[in.NewProfile] = cp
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
	changes, _, err := s.diffAgainst(ctx, doc, st.pol)
	if err != nil {
		return nil, err
	}

	// ReachDiff == ∅ for every affected agent: the agents that stay keep the old profile
	// (unchanged document), the one that moves must reach exactly what it reached.
	metas := make([]secretwrite.SecretMeta, 0, len(snap.secs))
	for _, p := range allPaths {
		metas = append(metas, snap.metas[p])
	}
	was := policy.Reach(before, profileCaller(old, ""), metas)
	if stay := policy.ReachDiff(before, after, profileCaller(old, ""), metas); !stay.Empty() {
		return nil, contract.NewProblem(contract.CodeConflict, "the split would change what profile "+old+" can obtain; nothing was changed")
	}
	if !sameReach(was, policy.Reach(after, profileCaller(in.NewProfile, ""), metas)) {
		return nil, contract.NewProblem(contract.CodeConflict, "the new profile would not reach exactly what "+old+" reaches (for example secrets its agents wrote are released only to the profile that wrote them); a split changes no access, so it was not planned")
	}

	plan := AccessChangePlan{
		PolicyVersion: st.doc.Version, PolicySHA256: st.doc.SHA256, Action: in.Action, Profile: old,
		Diff: nonNilChanges(changes), DiffText: policy.FormatDiff(changes), Flags: []string{},
		Notes: []string{"Profile " + in.NewProfile + " is a copy of " + old + "; agent " + ag.Name + " would move to it. No agent's effective access changes. Applying it moves only this agent, with one passkey."},
		Reach: planReach(policy.ReachDelta{}, false),
		Affects: AccessPlanAffects{Profiles: []string{old, in.NewProfile}, Agents: agents,
			CanSplit: true},
	}
	plan.PlanDigest = planDigest(in, st, doc)
	return &resolved{plan: plan, doc: doc, move: &profileMove{agent: ag, to: in.NewProfile}}, nil
}
