// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
)

// CallerKind says what kind of principal made a request.
type CallerKind string

const (
	CallerAnonymous CallerKind = "anonymous" // tailnet node, nothing more known
	CallerAgent     CallerKind = "agent"     // enrolled agent with a session
	CallerOperator  CallerKind = "operator"  // human with a passkey session
	CallerServer    CallerKind = "server"    // the vault server (keyd's view)
	CallerSystem    CallerKind = "system"    // internal jobs (reaper, checkpoints)
)

// Caller is the resolved identity of a request. IdentityResolver fills the
// network part (NodeID, NodeName, Login, Tags, Caps); authn adds AgentID or
// OperatorID and KeyFP.
type Caller struct {
	Kind       CallerKind                   `json:"kind"`
	AgentID    string                       `json:"agent_id,omitempty"`
	OperatorID string                       `json:"operator_id,omitempty"`
	Profile    string                       `json:"profile,omitempty"` // agent's policy profile
	NodeID     string                       `json:"node_id"`           // Tailscale stable node ID
	NodeName   string                       `json:"node_name"`
	Login      string                       `json:"login,omitempty"` // owner login; empty for tagged nodes
	Tags       []string                     `json:"tags,omitempty"`
	Caps       map[string][]json.RawMessage `json:"caps,omitempty"` // CapMap, filtered to tailvault.local/*
	KeyFP      string                       `json:"key_fp,omitempty"`
	Addr       netip.Addr                   `json:"addr"`                 // tailnet source address
	StepUpAt   int64                        `json:"step_up_at,omitempty"` // operators: unix time of last passkey assertion
	// EnrollmentOrigin marks an agent created by one-request enrollment. Its access is the profile the
	// operator approved with a passkey, bound to its node by the enrollment tag rule in authn; the
	// profile's own tailnet.tags pin (a legacy-enrollment gate) is not consulted for it.
	EnrollmentOrigin bool `json:"-"`
}

// HasTag reports whether the caller's node carries tag t.
func (c Caller) HasTag(t string) bool { return slices.Contains(c.Tags, t) }

// Tagged reports whether the node is a tagged (non user-owned) node.
func (c Caller) Tagged() bool { return len(c.Tags) > 0 }

// CapValues unmarshals every value of capability name into a slice of T.
// A missing capability returns (nil, nil).
func CapValues[T any](c Caller, name string) ([]T, error) {
	raw := c.Caps[name]
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]T, 0, len(raw))
	for _, r := range raw {
		var v T
		if err := json.Unmarshal(r, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// MayEnroll reports whether any cap/agent grant of the caller carries
// {"enroll": true}. It is never sufficient for a legacy agent session.
func (c Caller) MayEnroll() bool {
	grants, err := CapValues[CapAgentGrant](c, CapAgentName())
	if err != nil {
		return false
	}
	return slices.ContainsFunc(grants, func(g CapAgentGrant) bool { return g.Enroll })
}

// GrantedProfiles returns the union of profiles granted via CapAgent.
func (c Caller) GrantedProfiles() []string {
	grants, err := CapValues[CapAgentGrant](c, CapAgentName())
	if err != nil {
		return nil
	}
	var out []string
	for _, g := range grants {
		for _, p := range g.Profiles {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// IdentityResolver maps a tailnet source address to a Caller using
// Tailscale LocalAPI WhoIs (S4). It returns a *Problem with CodeNotGranted
// only for TAGGED nodes holding no tailvault.local/* capability, and an error
// otherwise for unknown or non-tailnet peers. A nil error is NOT a grant:
// user-owned (untagged) nodes resolve with Login set and no caps, and a tagged
// node with only unrelated tailvault.local/* caps resolves with no profiles.
// Consumers MUST check GrantedProfiles(), Tagged()+CapKeyd, or IsOperatorNode
// themselves.
type IdentityResolver interface {
	Resolve(ctx context.Context, remote netip.AddrPort) (Caller, error)
}

// Authenticator turns an inbound request into a fully authenticated Caller
// (network identity + session/signature for agents, passkey cookie for
// operators). Failures are *Problem values (not_granted, not_enrolled,
// session_expired, bad_signature, ...). Implemented by S5 and S6 and composed
// by the API layer.
type Authenticator interface {
	Authenticate(r *http.Request) (Caller, error)
}

type callerKey struct{}

// WithCaller stores c in ctx.
func WithCaller(ctx context.Context, c Caller) context.Context {
	return context.WithValue(ctx, callerKey{}, c)
}

// CallerFrom returns the Caller stored by WithCaller.
func CallerFrom(ctx context.Context) (Caller, bool) {
	c, ok := ctx.Value(callerKey{}).(Caller)
	return c, ok
}
