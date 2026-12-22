// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package static implements the "static" raw lease: a stored secret value is
// released to an agent only with an approval and a TTL, and the release is
// logged (with the agent's reason) before the value leaves the process.
//
// The provider consumes the approval itself (Consume, else Request): the API
// layer must NOT call approvals.Consume before Issue for static leases, or the
// grant is spent and every Issue returns pending_approval again.
package static

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
)

const (
	// DefaultMaxTTL is the ceiling when the lease definition sets no max_ttl.
	DefaultMaxTTL = 24 * time.Hour
	// MaxReasonLen bounds the reason recorded in the audit log.
	MaxReasonLen = 500
	// ValueEnv is the Material.Env key used when the secret is not a JSON
	// object of env vars.
	ValueEnv = "TAILVAULT_LEASE_VALUE"
)

// Provider is the static contract.LeaseProvider.
type Provider struct {
	store     contract.Store
	ring      contract.Keyring
	clock     contract.Clock
	approvals contract.Approvals
	audit     contract.AuditLog
}

var _ contract.LeaseProvider = (*Provider)(nil)

// New returns a Provider. approvals and audit are both mandatory: a static
// lease without an approval gate or an audit trail would defeat its purpose,
// so Issue fails closed if either is nil.
func New(store contract.Store, ring contract.Keyring, clock contract.Clock, approvals contract.Approvals, audit contract.AuditLog) *Provider {
	return &Provider{store: store, ring: ring, clock: clock, approvals: approvals, audit: audit}
}

// Kind implements contract.LeaseProvider.
func (p *Provider) Kind() string { return string(contract.LeaseStatic) }

// RuleID is the policy rule ID under which approvals for lease name are
// requested/consumed (matches policy.Engine's lease decision).
func RuleID(c contract.Caller, name string) string { return c.Profile + "/lease/" + name }

// Issue releases the secret at spec.Secret. Order matters: validate, consume
// an approval (requesting one and returning pending_approval if none), write
// the audit event, and only then open the secret.
func (p *Provider) Issue(ctx context.Context, c contract.Caller, spec contract.LeaseSpec) (contract.Lease, contract.Material, error) {
	var zl contract.Lease
	var zm contract.Material
	bad := func(m string) (contract.Lease, contract.Material, error) {
		return zl, zm, contract.NewProblem(contract.CodeInvalidRequest, m)
	}
	if spec.Mode != contract.LeaseStatic {
		return bad("lease mode is not static")
	}
	if c.Kind != contract.CallerAgent || c.AgentID == "" {
		return bad("static leases are issued to agents only")
	}
	if spec.Secret == "" {
		return bad("static lease has no secret")
	}
	reason := strings.TrimSpace(spec.Reason)
	if reason == "" {
		return bad("a reason is required for a static lease")
	}
	if utf8.RuneCountInString(reason) > MaxReasonLen || !utf8.ValidString(reason) {
		return bad("reason is too long or not valid UTF-8")
	}
	ttl := spec.TTL.D()
	if ttl <= 0 {
		return bad("ttl must be positive")
	}
	max := spec.MaxTTL.D()
	if max <= 0 {
		max = DefaultMaxTTL
	}
	if ttl > max {
		return bad("ttl exceeds the lease maximum")
	}
	if p.approvals == nil || p.audit == nil {
		return zl, zm, contract.NewProblem(contract.CodeLeaseUnavailable, "static leases are not configured")
	}

	act := contract.Action{Kind: contract.ActionLease, Lease: spec.Name}
	rule := RuleID(c, spec.Name)
	ap, ok, err := p.approvals.Consume(ctx, c, act, rule)
	if err != nil {
		return zl, zm, err
	}
	if !ok {
		req, err := p.approvals.Request(ctx, c, act, rule, reason)
		if err != nil {
			return zl, zm, err
		}
		pr := contract.NewProblem(contract.CodePendingApproval, "static lease needs approval")
		pr.ApprovalID = req.ID
		pr.PollAfterS = 2
		return zl, zm, pr
	}

	leaseID, err := randHex(16)
	if err != nil {
		return zl, zm, contract.NewProblem(contract.CodeInternal, "")
	}
	now := p.clock.Now().UTC()
	exp := now.Add(ttl)

	// Audit first, fail closed: no log, no value.
	if _, err := p.audit.Append(ctx, contract.Event{
		TS: now, ActorType: contract.ActorAgent, ActorID: c.AgentID, NodeID: c.NodeID,
		Action: "lease.issue", Target: "static " + spec.Name, Decision: "allow", RuleID: rule,
		Meta: map[string]any{"lease_id": leaseID, "kind": "static", "reason": reason, "ttl_s": int64(ttl / time.Second), "approval_id": ap.ID},
	}); err != nil {
		return zl, zm, contract.NewProblem(contract.CodeLeaseUnavailable, "audit log unavailable")
	}

	pt, err := p.open(ctx, spec.Secret)
	if err != nil {
		return zl, zm, err
	}
	defer crypto.Zero(pt)
	env := map[string]string{}
	var obj map[string]string
	if len(pt) > 0 && pt[0] == '{' && json.Unmarshal(pt, &obj) == nil && len(obj) > 0 {
		env = obj
	} else {
		env[ValueEnv] = string(pt)
	}
	lease := contract.Lease{
		ID: leaseID, AgentID: c.AgentID, Name: spec.Name, Kind: contract.LeaseStatic,
		Status: contract.LeaseActive, IssuedAt: now, ExpiresAt: exp,
	}
	return lease, contract.Material{Env: env}, nil
}

func (p *Provider) open(ctx context.Context, path string) ([]byte, error) {
	sec, err := p.store.GetSecretByPath(ctx, path)
	if err != nil {
		return nil, contract.NewProblem(contract.CodeLeaseUnavailable, "static secret not found")
	}
	if !sec.Usable() {
		return nil, contract.NewProblem(contract.CodeLeaseUnavailable, "static secret not found")
	}
	v, err := p.store.GetSecretVersion(ctx, sec.ID, sec.CurrentVersion)
	if err != nil {
		return nil, contract.NewProblem(contract.CodeLeaseUnavailable, "static secret version unavailable")
	}
	pt, err := p.ring.Open(contract.VersionAAD(sec, v), v.Envelope)
	if err != nil {
		if pr := contract.AsProblem(err); pr.Code == contract.CodeSealed {
			return nil, pr
		}
		return nil, contract.NewProblem(contract.CodeLeaseUnavailable, "static secret could not be opened")
	}
	return pt, nil
}

// Revoke is a no-op: a released static value cannot be recalled. Expiry
// bounds the lease record; rotate the secret to invalidate the value.
func (p *Provider) Revoke(context.Context, contract.Lease) error { return nil }

func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
