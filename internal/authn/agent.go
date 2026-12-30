// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package authn authenticates callers of the Tailvault API.
//
// This file set (agent*.go) is slice S5: agent enrollment, challenge sessions
// and per-request signature verification. Human (passkey) authentication is
// S6 and lives in other files of this package.
//
// Trust model for an agent request (SPEC §1 "stolen session token", §4):
//
//  1. network identity: the TCP source address goes to the IdentityResolver;
//     the node must hold a tailvault.local/cap/agent grant naming the agent's
//     profile;
//  2. a 10-minute opaque token that is bound to (agent, key fingerprint, node)
//     and stored only as SHA-256;
//  3. an Ed25519 Tailvault-Signature over method, request-target, body hash,
//     token hash, timestamp and nonce (contract.RequestSigningString), with
//     ±60 s skew and a nonce cache.
//
// A stolen token is therefore useless without the private key and the same
// node. Revocation deletes the agent's sessions AND every request re-reads the
// agent row, so a revoked agent's live session dies on its next request even
// if the delete were lost.
package authn

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

const (
	// DefaultMaxBody bounds the request body buffered for hashing.
	DefaultMaxBody = 10 << 20
	// MaxPendingPerNode bounds un-approved enrollments from one node so a
	// compromised node cannot flood the approval queue.
	MaxPendingPerNode = 10
	// MinNonceLen is the minimum accepted nonce length (16 bytes, base64url = 22 chars).
	MinNonceLen = 22
	// MaxNonceLen bounds nonce size to keep cache keys small.
	MaxNonceLen = 128
	// MaxNonces is the per-agent quota of live replay-cache entries: an agent
	// that exceeds it is refused (rate_limited) while every other agent is
	// unaffected. 20k live entries over the 121 s TTL is ~165 signed requests
	// per second sustained per agent.
	MaxNonces = 20_000
	// MaxNoncesTotal is the global memory backstop across all agents. It is
	// sized well above agents x MaxNonces and is only reached by a very large
	// fleet; when it is, new entries are refused (never evicting live ones).
	MaxNoncesTotal = 1_000_000

	touchEvery = time.Minute
)

// PolicySource gives access to the active policy (satisfied by contract.PolicyEngine).
type PolicySource interface {
	Current() contract.Policy
}

// AgentConfig configures AgentAuth. Store, Identity and Policy are required.
type AgentConfig struct {
	Store    contract.Store
	Identity contract.IdentityResolver
	Policy   PolicySource
	Clock    contract.Clock // default: system clock
	Audit    contract.AuditLog
	MaxBody  int64 // default DefaultMaxBody
	// EnrollTag is the tag enrollment-origin agents must carry (default contract.DefaultTagEnroll).
	EnrollTag string
	// VaultURL fills <vault-url> in the fixed enrollment messages.
	VaultURL string
}

// AgentAuth implements agent enrollment, sessions and request authentication.
// It satisfies contract.Authenticator for agent callers.
type AgentAuth struct {
	cfg    AgentConfig
	nonces *nonceCache
}

var _ contract.Authenticator = (*AgentAuth)(nil)

// NewAgentAuth validates cfg and returns an AgentAuth.
func NewAgentAuth(cfg AgentConfig) (*AgentAuth, error) {
	if cfg.Store == nil || cfg.Identity == nil || cfg.Policy == nil {
		return nil, errors.New("authn: Store, Identity and Policy are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = contract.SystemClock{}
	}
	if cfg.EnrollTag == "" {
		cfg.EnrollTag = contract.DefaultTagEnroll
	}
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = DefaultMaxBody
	}
	return &AgentAuth{cfg: cfg, nonces: newNonceCache(MaxNonces, MaxNoncesTotal)}, nil
}

func problem(code contract.ErrorCode, format string, args ...any) error {
	return contract.Problemf(code, format, args...)
}

func newID(prefix string) string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("authn: entropy unavailable: " + err.Error())
	}
	return prefix + "_" + hex.EncodeToString(b[:])
}

func hashToken(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}

// skewOK reports whether ts is within ±SignatureMaxSkew of now.
func skewOK(now time.Time, ts int64) bool {
	// Integer seconds: time.Duration arithmetic overflows for extreme ts.
	n := now.Unix()
	m := int64(contract.SignatureMaxSkew / time.Second)
	return ts >= n-m && ts <= n+m
}

func (a *AgentAuth) audit(ctx context.Context, e contract.Event) {
	if a.cfg.Audit == nil {
		return
	}
	e.TS = a.cfg.Clock.Now().UTC()
	_, _ = a.cfg.Audit.Append(ctx, e) // best effort: authn outcome never depends on audit availability
}

// resolveGranted resolves the node behind remote and requires a
// tailvault.local/cap/agent grant naming profile.
func (a *AgentAuth) resolveGranted(ctx context.Context, remote netip.AddrPort, profile string) (contract.Caller, error) {
	c, err := a.cfg.Identity.Resolve(ctx, remote)
	if err != nil {
		if contract.AsProblem(err) != nil {
			return contract.Caller{}, err
		}
		return contract.Caller{}, problem(contract.CodeNotGranted, "peer is not an identifiable tailnet node")
	}
	if !slices.Contains(c.GrantedProfiles(), profile) {
		if !c.Tagged() {
			return contract.Caller{}, problem(contract.CodeNotAgentNode, "%s", contract.NotAgentNodeDetail)
		}
		return contract.Caller{}, problem(contract.CodeNotGranted, "node %s has no %s grant for profile %q", c.NodeName, contract.CapAgentName(), profile)
	}
	return c, nil
}

// resolveAgent resolves the node behind remote for an existing agent row. The
// rule is keyed on the ROW, never on the caller's grants (ADR §3.6, B3):
//
//   - legacy rows: the node's cap/agent grant must name the agent's profile
//     (unchanged; resolveGranted);
//   - enrollment rows: the node must carry exactly the enrollment tag AND an
//     {"enroll": true} grant, and its node ID must equal the row's. The ACL
//     profile list is not consulted. Neither grant satisfies the other rule.
func (a *AgentAuth) resolveAgent(ctx context.Context, remote netip.AddrPort, ag contract.Agent) (contract.Caller, error) {
	if ag.Origin != contract.AgentOriginEnrollment {
		return a.resolveGranted(ctx, remote, ag.Profile)
	}
	c, err := a.cfg.Identity.Resolve(ctx, remote)
	if err != nil {
		if contract.AsProblem(err) != nil {
			return contract.Caller{}, err
		}
		return contract.Caller{}, problem(contract.CodeNotGranted, "peer is not an identifiable tailnet node")
	}
	if !c.Tagged() {
		return contract.Caller{}, problem(contract.CodeNotAgentNode, "%s", contract.NotAgentNodeDetail)
	}
	if !c.HasTag(a.cfg.EnrollTag) || !c.MayEnroll() {
		return contract.Caller{}, problem(contract.CodeNotGranted, "node %s has no enrollment grant", c.NodeName)
	}
	// A node-less row has not bound yet; nothing may authenticate as it.
	if ag.NodeID == "" || c.NodeID != ag.NodeID {
		return contract.Caller{}, problem(contract.CodeNotGranted, "key is enrolled on a different node")
	}
	c.EnrollmentOrigin = true
	return c, nil
}

// Enroll records a (pending or, for auto profiles, active) agent key for the
// calling node. The node must be granted the profile; the body proves
// possession of the private key.
func (a *AgentAuth) Enroll(ctx context.Context, remote netip.AddrPort, req contract.EnrollRequest) (contract.EnrollResponse, error) {
	now := a.cfg.Clock.Now().UTC()
	if req.Profile == "" {
		return contract.EnrollResponse{}, problem(contract.CodeInvalidRequest, "profile is required")
	}
	if len(req.PublicKey) != ed25519.PublicKeySize {
		return contract.EnrollResponse{}, problem(contract.CodeInvalidRequest, "public_key must be a raw 32-byte Ed25519 key")
	}
	if len(req.Name) > 128 {
		return contract.EnrollResponse{}, problem(contract.CodeInvalidRequest, "name too long")
	}
	pub := ed25519.PublicKey(slices.Clone(req.PublicKey))
	fp := contract.KeyFingerprint(pub)
	if !skewOK(now, req.TS) {
		return contract.EnrollResponse{}, problem(contract.CodeBadSignature, "enrollment timestamp outside ±%s", contract.SignatureMaxSkew)
	}
	if len(req.Signature) != ed25519.SignatureSize || !ed25519.Verify(pub, contract.EnrollSigningString(req.Profile, fp, req.TS), req.Signature) {
		return contract.EnrollResponse{}, problem(contract.CodeBadSignature, "enrollment signature invalid")
	}
	caller, err := a.resolveGranted(ctx, remote, req.Profile)
	if err != nil {
		return contract.EnrollResponse{}, err
	}
	spec, ok := a.cfg.Policy.Current().Profiles[req.Profile]
	if !ok {
		return contract.EnrollResponse{}, problem(contract.CodeInvalidRequest, "profile %q is not defined in the active policy; to request access run `tailvault enroll <vault-url> --template builder-namespace-only --reason \"...\"`", req.Profile)
	}
	// A profile may pin the tags a node must carry.
	tagMatch := len(spec.Tailnet.Tags) == 0
	for _, t := range spec.Tailnet.Tags {
		if caller.HasTag(t) {
			tagMatch = true
		}
	}
	if !tagMatch {
		return contract.EnrollResponse{}, problem(contract.CodeNotGranted, "node tags do not match profile %q", req.Profile)
	}

	// Idempotent re-enrollment of the same key from the same node.
	if ex, err := a.cfg.Store.GetAgentByFingerprint(ctx, fp); err == nil {
		if ex.NodeID != caller.NodeID || ex.Profile != req.Profile {
			return contract.EnrollResponse{}, problem(contract.CodeInvalidRequest, "this key is already enrolled elsewhere")
		}
		if ex.Status == contract.AgentRevoked {
			return contract.EnrollResponse{}, problem(contract.CodeNotGranted, "this key has been revoked")
		}
		return contract.EnrollResponse{AgentID: ex.ID, Fingerprint: fp, Status: ex.Status}, nil
	} else if !errors.Is(err, contract.ErrNotFound) {
		return contract.EnrollResponse{}, err
	}

	profileID, err := a.profileID(ctx, req.Profile, a.cfg.Policy.Current().Version)
	if err != nil {
		return contract.EnrollResponse{}, err
	}

	// Auto enrollment requires an explicit tag pin the node satisfies; without
	// one it degrades to operator approval rather than admitting any node.
	auto := spec.Enrollment == contract.EnrollAuto && len(spec.Tailnet.Tags) > 0 && tagMatch
	ag := contract.Agent{
		ID: newID("agt"), ProfileID: profileID, Profile: req.Profile, Name: req.Name,
		NodeID: caller.NodeID, NodeName: caller.NodeName, Tags: slices.Clone(caller.Tags),
		PubKeyEd25519: slices.Clone(req.PublicKey), Fingerprint: fp,
		Status: contract.AgentPending, CreatedAt: now,
	}
	if ag.Name == "" {
		ag.Name = caller.NodeName
	}
	if auto {
		ag.Status, ag.EnrolledBy = contract.AgentActive, "auto"
		if ttl := spec.KeyTTL.D(); ttl > 0 {
			exp := now.Add(ttl)
			ag.ExpiresAt = &exp
		}
	} else {
		pending, err := a.cfg.Store.ListAgents(ctx, contract.AgentFilter{Status: contract.AgentPending, NodeID: caller.NodeID})
		if err != nil {
			return contract.EnrollResponse{}, err
		}
		if len(pending) >= MaxPendingPerNode {
			return contract.EnrollResponse{}, problem(contract.CodeRateLimited, "too many pending enrollments from this node")
		}
	}
	if err := a.cfg.Store.CreateAgent(ctx, ag); err != nil {
		if errors.Is(err, contract.ErrConflict) { // racing duplicate enrollment
			return contract.EnrollResponse{}, problem(contract.CodeInvalidRequest, "this key is already enrolled")
		}
		return contract.EnrollResponse{}, err
	}
	a.audit(ctx, contract.Event{ActorType: contract.ActorNode, NodeID: caller.NodeID, Action: "agent.enroll", Target: ag.ID + " " + fp, Decision: string(ag.Status), Meta: map[string]any{"profile": req.Profile}})
	return contract.EnrollResponse{AgentID: ag.ID, Fingerprint: fp, Status: ag.Status}, nil
}

func (a *AgentAuth) profileID(ctx context.Context, name string, version int) (string, error) {
	p, err := a.cfg.Store.GetProfileByName(ctx, name)
	if err == nil {
		return p.ID, nil
	}
	if !errors.Is(err, contract.ErrNotFound) {
		return "", err
	}
	p = contract.Profile{ID: newID("prf"), Name: name, PolicyVersion: version}
	if err := a.cfg.Store.UpsertProfile(ctx, p); err != nil {
		return "", err
	}
	// Re-read: a concurrent materialiser may have won with another ID.
	p, err = a.cfg.Store.GetProfileByName(ctx, name)
	if err != nil {
		return "", err
	}
	return p.ID, nil
}

func requireOperator(op contract.Caller, now time.Time, stepUp bool) error {
	if op.Kind != contract.CallerOperator || op.OperatorID == "" {
		return problem(contract.CodeNotGranted, "operator required")
	}
	if stepUp {
		if op.StepUpAt == 0 || now.Sub(time.Unix(op.StepUpAt, 0)) > contract.StepUpTTL || time.Unix(op.StepUpAt, 0).After(now.Add(contract.SignatureMaxSkew)) {
			return problem(contract.CodeStepUpRequired, "a fresh passkey assertion is required")
		}
	}
	return nil
}

// Approve activates a pending agent. The operator must have a fresh step-up
// (enforced here, not only in the API layer).
func (a *AgentAuth) Approve(ctx context.Context, op contract.Caller, agentID string) error {
	now := a.cfg.Clock.Now()
	if err := requireOperator(op, now, true); err != nil {
		return err
	}
	err := a.cfg.Store.Tx(ctx, func(tx contract.Store) error {
		ag, err := tx.GetAgent(ctx, agentID)
		if err != nil {
			return notFound(err)
		}
		if ag.Status != contract.AgentPending {
			return problem(contract.CodeInvalidRequest, "agent is %s, not pending", ag.Status)
		}
		return tx.UpdateAgentStatus(ctx, agentID, contract.AgentActive, op.OperatorID)
	})
	if err != nil {
		return err
	}
	// Audit after commit: the store's single writer would deadlock inside Tx.
	a.audit(ctx, contract.Event{ActorType: contract.ActorOperator, ActorID: op.OperatorID, Action: "agent.approve", Target: agentID, Decision: "allow"})
	return nil
}

// Revoke marks the agent revoked and deletes all of its sessions. Revocation
// is also enforced on every request (see Authenticate), so it takes effect on
// the agent's very next call.
func (a *AgentAuth) Revoke(ctx context.Context, op contract.Caller, agentID string) error {
	if err := requireOperator(op, a.cfg.Clock.Now(), false); err != nil {
		return err
	}
	err := a.cfg.Store.Tx(ctx, func(tx contract.Store) error {
		if _, err := tx.GetAgent(ctx, agentID); err != nil {
			return notFound(err)
		}
		if err := tx.UpdateAgentStatus(ctx, agentID, contract.AgentRevoked, op.OperatorID); err != nil {
			return err
		}
		if _, err := tx.DeleteSessionsForPrincipal(ctx, agentID); err != nil {
			return err
		}
		// Expire the agent's pending and approved approvals so none can be
		// consumed or decided after revocation.
		for _, st := range []contract.ApprovalStatus{contract.ApprovalPending, contract.ApprovalApproved} {
			aps, err := tx.ListApprovals(ctx, contract.ApprovalFilter{AgentID: agentID, Status: st})
			if err != nil {
				return err
			}
			for _, ap := range aps {
				ap.Status = contract.ApprovalExpired
				if err := tx.UpdateApproval(ctx, ap); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	a.audit(ctx, contract.Event{ActorType: contract.ActorOperator, ActorID: op.OperatorID, Action: "agent.revoke", Target: agentID, Decision: "allow"})
	return nil
}

func notFound(err error) error {
	if errors.Is(err, contract.ErrNotFound) {
		return problem(contract.CodeNotFound, "agent not found")
	}
	return err
}

// agentUsable checks lifecycle state of an agent for session/request use.
func (a *AgentAuth) agentUsable(ag contract.Agent, now time.Time) error {
	switch ag.Status {
	case contract.AgentActive:
	case contract.AgentPending:
		return problem(contract.CodeEnrollmentPending, "enrollment awaits operator approval")
	default:
		return problem(contract.CodeNotGranted, "agent is %s", ag.Status)
	}
	if ag.ExpiresAt != nil && !now.Before(*ag.ExpiresAt) {
		return problem(contract.CodeNotEnrolled, "agent key expired; enroll again")
	}
	return nil
}

// unknownKey answers a session for a fingerprint with no agent row. Only a
// caller that proves it IS the requester of an enrollment request (valid
// signature under the request's stored key, from the requester's node) learns
// the request's state (m1); everyone else gets the plain not_enrolled, so a
// public fingerprint is not a status oracle.
func (a *AgentAuth) unknownKey(ctx context.Context, remote netip.AddrPort, req contract.SessionRequest, now time.Time) error {
	plain := problem(contract.CodeNotEnrolled, "no enrolled key with that fingerprint")
	recs, err := a.cfg.Store.ListEnrollments(ctx, contract.EnrollmentFilter{Fingerprint: req.KeyFP})
	if err != nil || len(recs) == 0 {
		return plain
	}
	rec := recs[len(recs)-1] // newest
	pub := ed25519.PublicKey(rec.PublicKey)
	if len(pub) != ed25519.PublicKeySize || contract.KeyFingerprint(pub) != req.KeyFP || len(req.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(pub, contract.SessionSigningString(req.KeyFP, req.TS, req.Nonce), req.Signature) {
		return plain
	}
	c, err := a.cfg.Identity.Resolve(ctx, remote)
	if err != nil || c.NodeID != rec.Requester.NodeID {
		return plain
	}
	vars := contract.EnrollVars{ID: rec.ID, VaultURL: a.cfg.VaultURL, Expires: rec.ExpiresAt}
	switch {
	case rec.Status == contract.EnrollRejected:
		return contract.EnrollProblem(contract.CodeApprovalDenied, contract.EnrollSitRejected, vars)
	case rec.Status == contract.EnrollExpired || (rec.Status == contract.EnrollPending && !now.Before(rec.ExpiresAt)):
		return contract.EnrollProblem(contract.CodeNotEnrolled, contract.EnrollSitExpired, vars)
	case rec.Status == contract.EnrollPending:
		return contract.EnrollProblem(contract.CodeEnrollmentPending, contract.EnrollSitPending, vars)
	}
	return plain
}

// bindFirstSession implements ADR §3.6 "First session = bind" (M8) for an
// enrollment-origin agent that has no node yet (path B). Every condition must
// hold; the node is then written once by compare-and-set on an empty node_id.
// Every outcome is audited (agent.bind allow, or deny with the problem code).
// It returns the agent as bound.
func (a *AgentAuth) bindFirstSession(ctx context.Context, remote netip.AddrPort, req contract.SessionRequest, ag contract.Agent, now time.Time) (contract.Agent, error) {
	var node contract.Caller
	deny := func(err error) (contract.Agent, error) {
		a.audit(ctx, contract.Event{ActorType: contract.ActorAgent, ActorID: ag.ID, NodeID: node.NodeID, Action: "agent.bind", Target: ag.ID,
			Decision: "deny", Meta: map[string]any{"agent_id": ag.ID, "node_id": node.NodeID, "code": string(contract.CodeOf(err))}})
		return ag, err
	}
	node, err := a.cfg.Identity.Resolve(ctx, remote)
	if err != nil {
		if contract.AsProblem(err) != nil {
			return deny(err)
		}
		return deny(problem(contract.CodeNotGranted, "peer is not an identifiable tailnet node"))
	}
	// (a) the enrollment tag and the enroll grant.
	if !node.Tagged() {
		return deny(problem(contract.CodeNotAgentNode, "%s", contract.NotAgentNodeDetail))
	}
	if !node.HasTag(a.cfg.EnrollTag) || !node.MayEnroll() {
		return deny(problem(contract.CodeNotGranted, "node %s has no enrollment grant", node.NodeName))
	}
	// (c) the challenge is signed by the enrolled key.
	pub := ed25519.PublicKey(ag.PubKeyEd25519)
	if len(pub) != ed25519.PublicKeySize || contract.KeyFingerprint(pub) != req.KeyFP || len(req.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(pub, contract.SessionSigningString(req.KeyFP, req.TS, req.Nonce), req.Signature) {
		return deny(problem(contract.CodeBadSignature, "challenge signature invalid"))
	}
	if err := a.agentUsable(ag, now); err != nil {
		return deny(err)
	}
	rec, ok := a.enrollmentOf(ctx, ag)
	if !ok {
		return deny(problem(contract.CodeNotGranted, "key is not bound to a node"))
	}
	// The join key must have been claimed, and the window must still be open.
	if rec.JoinClaimedAt == nil {
		return deny(problem(contract.CodeNotGranted, "the join key has not been claimed"))
	}
	if ag.BindUntil == nil || !now.Before(*ag.BindUntil) {
		return deny(contract.EnrollProblem(contract.CodeNotEnrolled, contract.EnrollSitExpired,
			contract.EnrollVars{ID: rec.ID, VaultURL: a.cfg.VaultURL, Expires: rec.ExpiresAt}))
	}
	// (b) not the requester node, and no other agent row and no pending request on this node.
	if node.NodeID == "" || node.NodeID == rec.Requester.NodeID {
		return deny(problem(contract.CodeNotGranted, "key cannot bind to the requesting node"))
	}
	if ags, err := a.cfg.Store.ListAgents(ctx, contract.AgentFilter{NodeID: node.NodeID}); err != nil || len(ags) > 0 {
		return deny(problem(contract.CodeNotGranted, "node already has an agent"))
	}
	if pend, err := a.cfg.Store.ListEnrollments(ctx, contract.EnrollmentFilter{Status: contract.EnrollPending, NodeID: node.NodeID}); err != nil || len(pend) > 0 {
		return deny(problem(contract.CodeNotGranted, "node has a pending enrollment request"))
	}
	err = a.cfg.Store.Tx(ctx, func(tx contract.Store) error {
		if err := tx.BindAgentNode(ctx, ag.ID, node.NodeID, node.NodeName); err != nil {
			return err
		}
		cur, err := tx.GetEnrollment(ctx, rec.ID)
		if err != nil {
			return err
		}
		cur.BoundAt, cur.UpdatedAt = &now, now
		return tx.UpdateEnrollment(ctx, cur, cur.Status)
	})
	if err != nil {
		if errors.Is(err, contract.ErrConflict) || errors.Is(err, contract.ErrNotFound) {
			// A concurrent bind won (or the agent or request vanished).
			return deny(problem(contract.CodeNotGranted, "key is already bound to a node"))
		}
		return deny(err)
	}
	ag.NodeID, ag.NodeName = node.NodeID, node.NodeName
	a.audit(ctx, contract.Event{ActorType: contract.ActorAgent, ActorID: ag.ID, NodeID: node.NodeID, Action: "agent.bind", Target: ag.ID,
		Decision: "allow", Meta: map[string]any{"agent_id": ag.ID, "node_id": node.NodeID}})
	return ag, nil
}

// enrollmentOf returns the approved enrollment request that created ag.
func (a *AgentAuth) enrollmentOf(ctx context.Context, ag contract.Agent) (contract.EnrollmentRecord, bool) {
	recs, err := a.cfg.Store.ListEnrollments(ctx, contract.EnrollmentFilter{Fingerprint: ag.Fingerprint})
	if err != nil {
		return contract.EnrollmentRecord{}, false
	}
	for i := len(recs) - 1; i >= 0; i-- {
		if recs[i].AgentID == ag.ID && recs[i].Status == contract.EnrollApproved {
			return recs[i], true
		}
	}
	return contract.EnrollmentRecord{}, false
}

// CreateSession implements POST /v1/auth/session: the agent proves possession
// of its enrolled key by signing a fresh challenge, and receives a token bound
// to (agent, key fingerprint, node).
func (a *AgentAuth) CreateSession(ctx context.Context, remote netip.AddrPort, req contract.SessionRequest) (contract.SessionResponse, error) {
	now := a.cfg.Clock.Now().UTC()
	if len(req.Nonce) < MinNonceLen || len(req.Nonce) > MaxNonceLen {
		return contract.SessionResponse{}, problem(contract.CodeInvalidRequest, "nonce must be %d-%d characters", MinNonceLen, MaxNonceLen)
	}
	if !skewOK(now, req.TS) {
		return contract.SessionResponse{}, problem(contract.CodeBadSignature, "timestamp outside ±%s", contract.SignatureMaxSkew)
	}
	ag, err := a.cfg.Store.GetAgentByFingerprint(ctx, req.KeyFP)
	if err != nil {
		if errors.Is(err, contract.ErrNotFound) {
			return contract.SessionResponse{}, a.unknownKey(ctx, remote, req, now)
		}
		return contract.SessionResponse{}, err
	}
	if ag.Origin == contract.AgentOriginEnrollment && ag.NodeID == "" {
		// M8: the first signed session of a node-less enrollment agent binds it.
		if ag, err = a.bindFirstSession(ctx, remote, req, ag, now); err != nil {
			return contract.SessionResponse{}, err
		}
	}
	caller, err := a.resolveAgent(ctx, remote, ag)
	if err != nil {
		return contract.SessionResponse{}, err
	}
	if caller.NodeID != ag.NodeID {
		return contract.SessionResponse{}, problem(contract.CodeNotGranted, "key is enrolled on a different node")
	}
	pub := ed25519.PublicKey(ag.PubKeyEd25519)
	if len(pub) != ed25519.PublicKeySize || contract.KeyFingerprint(pub) != req.KeyFP ||
		len(req.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(pub, contract.SessionSigningString(req.KeyFP, req.TS, req.Nonce), req.Signature) {
		return contract.SessionResponse{}, problem(contract.CodeBadSignature, "challenge signature invalid")
	}
	if err := a.agentUsable(ag, now); err != nil {
		return contract.SessionResponse{}, err
	}
	// Replay protection for the challenge itself (only after the signature
	// verified, so unauthenticated callers cannot fill the cache).
	if err := a.nonces.add("s|"+ag.ID+"|"+req.Nonce, now, 2*contract.SignatureMaxSkew+time.Second); err != nil {
		return contract.SessionResponse{}, err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return contract.SessionResponse{}, fmt.Errorf("authn: entropy: %w", err)
	}
	tok := base64.RawURLEncoding.EncodeToString(raw[:])
	exp := now.Add(contract.SessionTTL)
	if ag.ExpiresAt != nil && ag.ExpiresAt.Before(exp) {
		exp = *ag.ExpiresAt
	}
	err = a.cfg.Store.CreateSession(ctx, contract.Session{
		IDHash: hashToken(tok), Kind: contract.CallerAgent, PrincipalID: ag.ID,
		NodeID: ag.NodeID, KeyFP: ag.Fingerprint, ExpiresAt: exp, CreatedAt: now,
	})
	if err != nil {
		return contract.SessionResponse{}, err
	}
	_ = a.cfg.Store.TouchAgent(ctx, ag.ID, now)
	a.audit(ctx, contract.Event{ActorType: contract.ActorAgent, ActorID: ag.ID, NodeID: ag.NodeID, Action: "session.create", Decision: "allow"})
	return contract.SessionResponse{Token: tok, ExpiresAt: exp}, nil
}

// Authenticate verifies an inbound agent request: tailnet identity + grant,
// session token (bound to the same node and key), live agent status, and the
// Tailvault-Signature over the exact request. Failures are *contract.Problem.
// On success r.Body is replaced with a re-readable copy.
func (a *AgentAuth) Authenticate(r *http.Request) (contract.Caller, error) {
	ctx := r.Context()
	now := a.cfg.Clock.Now().UTC()

	tok, ok := contract.ParseAuthorization(r.Header.Get("Authorization"))
	if !ok {
		return contract.Caller{}, problem(contract.CodeSessionExpired, "missing Tailvault token")
	}
	sigv := r.Header.Get(contract.HeaderSignature)
	if sigv == "" {
		return contract.Caller{}, problem(contract.CodeBadSignature, "missing %s header", contract.HeaderSignature)
	}
	sh, err := contract.ParseSignatureHeader(sigv)
	if err != nil {
		return contract.Caller{}, problem(contract.CodeBadSignature, "%v", err)
	}
	if len(sh.Nonce) < MinNonceLen || len(sh.Nonce) > MaxNonceLen {
		return contract.Caller{}, problem(contract.CodeBadSignature, "nonce must be %d-%d characters", MinNonceLen, MaxNonceLen)
	}
	if !skewOK(now, sh.TS) {
		return contract.Caller{}, problem(contract.CodeBadSignature, "timestamp outside ±%s", contract.SignatureMaxSkew)
	}
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return contract.Caller{}, problem(contract.CodeNotGranted, "unusable remote address")
	}

	caller, ag, err := a.authenticateSession(ctx, now, tok, remote)
	if err != nil {
		return contract.Caller{}, err
	}

	// Body hash. Read at most MaxBody+1 to detect oversize, then restore.
	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		body, err = io.ReadAll(io.LimitReader(r.Body, a.cfg.MaxBody+1))
		_ = r.Body.Close()
		if err != nil {
			return contract.Caller{}, problem(contract.CodeInvalidRequest, "could not read request body")
		}
		if int64(len(body)) > a.cfg.MaxBody {
			return contract.Caller{}, problem(contract.CodeInvalidRequest, "request body exceeds %d bytes", a.cfg.MaxBody)
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	pub := ed25519.PublicKey(ag.PubKeyEd25519)
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, contract.RequestSigningString(r.Method, r.URL.RequestURI(), body, tok, sh.TS, sh.Nonce), sh.Sig) {
		return contract.Caller{}, problem(contract.CodeBadSignature, "request signature invalid")
	}
	// Replay check only after the signature verified.
	if err := a.nonces.add("r|"+ag.ID+"|"+sh.Nonce, now, 2*contract.SignatureMaxSkew+time.Second); err != nil {
		return contract.Caller{}, err
	}

	if ag.LastSeenAt == nil || now.Sub(*ag.LastSeenAt) > touchEvery {
		_ = a.cfg.Store.TouchAgent(ctx, ag.ID, now)
	}
	caller.Kind = contract.CallerAgent
	caller.AgentID = ag.ID
	caller.Profile = ag.Profile
	caller.KeyFP = ag.Fingerprint
	return caller, nil
}

// AuthenticateProxy authenticates a forward-proxy (HTTPS_PROXY) request. A
// proxy client such as curl cannot produce Tailvault-Signature, and the proxy
// rewrites the path, so no per-request signature exists. This mode therefore
// checks everything else exactly as Authenticate does: the session token
// (from Proxy-Authorization, supplied by the proxy as Authorization), bound to
// the tailnet node of the real RemoteAddr, with live agent status, expiry and
// key fingerprint. It must only be called by the forward proxy, which hands
// the resulting Caller to the broker internally (never via a header).
func (a *AgentAuth) AuthenticateProxy(r *http.Request) (contract.Caller, error) {
	now := a.cfg.Clock.Now().UTC()
	tok, ok := contract.ParseAuthorization(r.Header.Get("Authorization"))
	if !ok {
		return contract.Caller{}, problem(contract.CodeSessionExpired, "missing Tailvault token")
	}
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return contract.Caller{}, problem(contract.CodeNotGranted, "unusable remote address")
	}
	caller, ag, err := a.authenticateSession(r.Context(), now, tok, remote)
	if err != nil {
		return contract.Caller{}, err
	}
	if ag.LastSeenAt == nil || now.Sub(*ag.LastSeenAt) > touchEvery {
		_ = a.cfg.Store.TouchAgent(r.Context(), ag.ID, now)
	}
	caller.Kind = contract.CallerAgent
	caller.AgentID = ag.ID
	caller.Profile = ag.Profile
	caller.KeyFP = ag.Fingerprint
	return caller, nil
}

// authenticateSession is the signature-independent part of agent
// authentication: session lookup and expiry, live agent status/expiry/key
// fingerprint, and the tailnet identity + grant bound to the session's node.
func (a *AgentAuth) authenticateSession(ctx context.Context, now time.Time, tok string, remote netip.AddrPort) (contract.Caller, contract.Agent, error) {
	idHash := hashToken(tok)
	sess, err := a.cfg.Store.GetSession(ctx, idHash)
	if err != nil {
		if errors.Is(err, contract.ErrNotFound) {
			return contract.Caller{}, contract.Agent{}, problem(contract.CodeSessionExpired, "unknown or expired session")
		}
		return contract.Caller{}, contract.Agent{}, err
	}
	if sess.Kind != contract.CallerAgent || !now.Before(sess.ExpiresAt) {
		_ = a.cfg.Store.DeleteSession(ctx, idHash)
		return contract.Caller{}, contract.Agent{}, problem(contract.CodeSessionExpired, "session expired")
	}

	// Live agent state on EVERY request: revocation, expiry and key rotation
	// take effect on the next call.
	ag, err := a.cfg.Store.GetAgent(ctx, sess.PrincipalID)
	if err != nil {
		if errors.Is(err, contract.ErrNotFound) {
			_ = a.cfg.Store.DeleteSession(ctx, idHash)
			return contract.Caller{}, contract.Agent{}, problem(contract.CodeSessionExpired, "session no longer valid")
		}
		return contract.Caller{}, contract.Agent{}, err
	}
	if ag.Status != contract.AgentActive || (ag.ExpiresAt != nil && !now.Before(*ag.ExpiresAt)) || ag.Fingerprint != sess.KeyFP {
		_ = a.cfg.Store.DeleteSession(ctx, idHash)
		return contract.Caller{}, contract.Agent{}, problem(contract.CodeSessionExpired, "agent is not active")
	}

	// Network identity, bound to the session's node.
	caller, err := a.resolveAgent(ctx, remote, ag)
	if err != nil {
		return contract.Caller{}, contract.Agent{}, err
	}
	if caller.NodeID != sess.NodeID || caller.NodeID != ag.NodeID {
		return contract.Caller{}, contract.Agent{}, problem(contract.CodeNotGranted, "session is bound to a different node")
	}
	return caller, ag, nil
}

// nonceCache remembers (principal, nonce) pairs until they can no longer pass
// the skew check. Check-and-insert is atomic. Keys look like "r|<agent>|<nonce>";
// each agent has its own quota of live entries, and the total is capped only
// as a backstop.
type nonceCache struct {
	mu       sync.Mutex
	max      int // global backstop
	perAgent int
	seen     map[string]time.Time // key -> expiry
	count    map[string]int       // principal -> entries not yet swept
	next     time.Time            // earliest time a sweep can free something
	sweeps   int                  // full sweeps run (tests assert the quota path avoids them)
}

func newNonceCache(perAgent, total int) *nonceCache {
	return &nonceCache{max: total, perAgent: perAgent, seen: make(map[string]time.Time), count: make(map[string]int)}
}

// nonceOwner extracts the principal from a "<kind>|<principal>|<nonce>" key.
func nonceOwner(key string) string {
	_, rest, ok := strings.Cut(key, "|")
	if !ok {
		return ""
	}
	owner, _, _ := strings.Cut(rest, "|")
	return owner
}

// sweep drops expired entries and recomputes the earliest remaining expiry.
func (n *nonceCache) sweep(now time.Time) {
	n.sweeps++
	var earliest time.Time
	for k, exp := range n.seen {
		if !now.Before(exp) {
			delete(n.seen, k)
			o := nonceOwner(k)
			if n.count[o]--; n.count[o] <= 0 {
				delete(n.count, o)
			}
		} else if earliest.IsZero() || exp.Before(earliest) {
			earliest = exp
		}
	}
	n.next = earliest
}

// add records key; it fails with bad_signature if key was already seen and
// not yet expired, and with rate_limited if the key's agent is over its quota
// or the whole cache is full of live entries.
func (n *nonceCache) add(key string, now time.Time, ttl time.Duration) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if exp, ok := n.seen[key]; ok && now.Before(exp) {
		return problem(contract.CodeBadSignature, "nonce already used (replay)")
	}
	owner := nonceOwner(key)
	// Sweeping is O(entries) under the shared lock, so it runs only when an
	// entry can actually have expired. An agent over its quota is otherwise
	// refused in O(1) and cannot slow the other agents down (AUTH-4).
	if !n.next.IsZero() && !now.Before(n.next) {
		n.sweep(now)
	}
	if n.count[owner] >= n.perAgent {
		return problem(contract.CodeRateLimited, "too many requests from this agent; retry shortly")
	}
	if len(n.seen) >= n.max {
		return problem(contract.CodeRateLimited, "replay cache full; retry shortly")
	}
	if _, ok := n.seen[key]; !ok {
		n.count[owner]++
	}
	n.seen[key] = now.Add(ttl)
	if n.next.IsZero() || now.Add(ttl).Before(n.next) {
		n.next = now.Add(ttl)
	}
	return nil
}
