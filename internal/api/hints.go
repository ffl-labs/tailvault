// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"net/http"
	"net/netip"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// hintAuth turns a bare "no token" refusal into the more useful answer for a
// node that has never enrolled: not_enrolled (whose next_action carries the
// exact `tailvault enroll` command), or enrollment_pending while a human has
// yet to approve the node's key. Anything other than a missing Authorization
// header is passed through unchanged, so it can never mask a real failure of
// a presented credential.
type hintAuth struct {
	inner contract.Authenticator
	store contract.Store
	id    contract.IdentityResolver
}

// WithEnrollmentHints wraps an agent authenticator (see hintAuth). Both the
// API and the broker use it so every agent-facing route says the same thing.
func WithEnrollmentHints(inner contract.Authenticator, st contract.Store, id contract.IdentityResolver) contract.Authenticator {
	if id == nil || st == nil {
		return inner
	}
	return &hintAuth{inner: inner, store: st, id: id}
}

func (h *hintAuth) Authenticate(r *http.Request) (contract.Caller, error) {
	c, err := h.inner.Authenticate(r)
	if err == nil || r.Header.Get("Authorization") != "" || contract.CodeOf(err) != contract.CodeSessionExpired {
		return c, err
	}
	remote, perr := netip.ParseAddrPort(r.RemoteAddr)
	if perr != nil {
		return c, err
	}
	caller, rerr := h.id.Resolve(r.Context(), remote)
	if rerr != nil {
		return c, err
	}
	if !caller.Tagged() && len(caller.GrantedProfiles()) == 0 {
		// A user-owned device is an operator identity, never an agent node.
		return contract.Caller{}, contract.NewProblem(contract.CodeNotAgentNode, contract.NotAgentNodeDetail)
	}
	if len(caller.GrantedProfiles()) == 0 {
		return c, err
	}
	agents, lerr := h.store.ListAgents(r.Context(), contract.AgentFilter{NodeID: caller.NodeID})
	if lerr != nil {
		return c, err
	}
	pending := false
	for _, a := range agents {
		switch a.Status {
		case contract.AgentActive:
			return c, err // enrolled: the caller just has no session
		case contract.AgentPending:
			pending = true
		}
	}
	if pending {
		return contract.Caller{}, contract.NewProblem(contract.CodeEnrollmentPending, "this node's agent key is waiting for operator approval")
	}
	return contract.Caller{}, contract.NewProblem(contract.CodeNotEnrolled, "this node has no enrolled agent key")
}
