// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Broker serves /b/{service}/... (S8): authenticate, decide, strip inbound
// credentials, inject, forward via EgressGuard, stream and redact.
type Broker interface {
	ServeHTTP(http.ResponseWriter, *http.Request)
}

// EgressGuard is the only way upstream connections are made (S9).
// DialContext pins the resolved IP and refuses denied ranges; CheckURL
// validates scheme/host against the service before any request is sent.
// Refusals are *Problem with CodeUpstreamBlocked.
type EgressGuard interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	CheckURL(u *url.URL, svc ServiceSpec) error
}

// LeaseStatus is the lifecycle state of a lease.
type LeaseStatus string

const (
	LeaseActive  LeaseStatus = "active"
	LeaseExpired LeaseStatus = "expired"
	LeaseRevoked LeaseStatus = "revoked"
)

// Lease is lease metadata. It never contains the credential value and is
// safe to return over MCP and --json.
type Lease struct {
	ID          string      `json:"id"`
	AgentID     string      `json:"agent_id"`
	Name        string      `json:"name"`                   // LeaseSpec.Name, e.g. pg-analytics
	Kind        LeaseMode   `json:"kind"`                   // dynamic | ssh_cert | static
	Target      string      `json:"target,omitempty"`       // host/db or principals, informational
	ExternalRef string      `json:"external_ref,omitempty"` // PG role name, cert serial, ...
	Status      LeaseStatus `json:"status"`
	IssuedAt    time.Time   `json:"issued_at"`
	ExpiresAt   time.Time   `json:"expires_at"`
	RevokedAt   *time.Time  `json:"revoked_at,omitempty"`
}

// Material is the raw credential produced by a lease. It travels only to
// `tailvault run` (child process env/files) or an explicit --reveal, never to
// MCP output, logs or audit. Call Zero when done.
type Material struct {
	Env   map[string]string `json:"env,omitempty"`   // e.g. PGHOST, PGUSER, PGPASSWORD
	Files map[string][]byte `json:"files,omitempty"` // e.g. "id_ed25519-cert.pub"
}

// Zero overwrites file contents and drops all values.
func (m *Material) Zero() {
	for k, b := range m.Files {
		for i := range b {
			b[i] = 0
		}
		delete(m.Files, k)
	}
	for k := range m.Env {
		delete(m.Env, k)
	}
}

// LeaseProvider issues and revokes one kind of raw lease (S10, S11).
// Unreachable backends return *Problem with CodeLeaseUnavailable.
type LeaseProvider interface {
	Kind() string // string(LeaseMode)
	Issue(ctx context.Context, c Caller, spec LeaseSpec) (Lease, Material, error)
	Revoke(ctx context.Context, l Lease) error
}

// ApprovalKind is what an approval unlocks.
type ApprovalKind string

const (
	ApprovalHTTP       ApprovalKind = "http"
	ApprovalLease      ApprovalKind = "lease"
	ApprovalEnrollment ApprovalKind = "enrollment"
	// ApprovalSecret is an activation approval for an agent-written secret
	// version (S26). The value is never part of it: only path, version and
	// the keyed fingerprint.
	ApprovalSecret ApprovalKind = "secret"
)

// ApprovalStatus is the lifecycle state of an approval.
type ApprovalStatus string

const (
	ApprovalPending  ApprovalStatus = "pending"
	ApprovalApproved ApprovalStatus = "approved"
	ApprovalDenied   ApprovalStatus = "denied"
	ApprovalExpired  ApprovalStatus = "expired"  // pending > 15 min, or window elapsed
	ApprovalConsumed ApprovalStatus = "consumed" // once-scope approval used
)

// ApprovalTTL is how long a pending approval waits for a human.
const ApprovalTTL = 15 * time.Minute

// Verdict is the operator's answer.
type Verdict string

const (
	VerdictApprove Verdict = "approve"
	VerdictDeny    Verdict = "deny"
)

// ScopeMode says how far an approval reaches.
type ScopeMode string

const (
	ScopeOnce   ScopeMode = "once"   // exactly this request, one use
	ScopeWindow ScopeMode = "window" // same agent + rule for Duration
)

// Scope of an approval decision.
type Scope struct {
	Mode     ScopeMode `json:"mode"`
	Duration Duration  `json:"duration,omitempty"` // window only, e.g. 15m
}

// Approval is a human-in-the-loop request.
type Approval struct {
	ID        string         `json:"id"`
	AgentID   string         `json:"agent_id"`
	NodeID    string         `json:"node_id,omitempty"`
	Kind      ApprovalKind   `json:"kind"`
	Action    Action         `json:"action"`
	RuleID    string         `json:"rule_id,omitempty"`
	Reason    string         `json:"reason,omitempty"` // agent's stated reason
	Status    ApprovalStatus `json:"status"`
	Scope     Scope          `json:"scope"`
	DecidedBy string         `json:"decided_by,omitempty"` // operator id
	DecidedAt *time.Time     `json:"decided_at,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
	ExpiresAt time.Time      `json:"expires_at"` // pending: CreatedAt+15m; window: DecidedAt+Duration
}

// ApprovalFilter selects approvals for List. Zero fields match all.
type ApprovalFilter struct {
	Status  ApprovalStatus
	AgentID string
	Limit   int
}

// Approvals is the approval lifecycle (S12).
type Approvals interface {
	// Request creates a pending approval and notifies operators. ruleID is the
	// policy rule (Decision.RuleID) that demanded approval; it is recorded in
	// Approval.RuleID and is what Consume later matches. Direct agent requests
	// (POST /v1/approvals) that match no rule pass "" — such approvals are
	// ScopeOnce only (Decide rejects a window scope with invalid_request).
	Request(ctx context.Context, c Caller, a Action, ruleID, reason string) (Approval, error)
	// Await blocks until the approval leaves pending or ctx ends.
	Await(ctx context.Context, id string) (Approval, error)
	// Decide records an operator verdict. Approvals OWNS step-up enforcement:
	// op must be CallerOperator and op.StepUpAt must be within StepUpTTL of
	// the implementation's Clock, else CodeStepUpRequired (CodeNotGranted for
	// non-operators). The API layer (S14) only passes the Caller through; it
	// must not be the sole check.
	Decide(ctx context.Context, id string, op Caller, d Verdict, scope Scope) error
	Get(ctx context.Context, id string) (Approval, error)
	List(ctx context.Context, f ApprovalFilter) ([]Approval, error)
	// Consume finds an approved, unexpired approval for the caller's agent and
	// ruleID and uses it. ScopeOnce must match the exact Action and becomes
	// consumed; ScopeWindow matches any action with the same Kind and Service
	// under the same non-empty ruleID, for the window. An empty ruleID never
	// matches a window approval. ok=false if none applies.
	Consume(ctx context.Context, c Caller, a Action, ruleID string) (ap Approval, ok bool, err error)
}

// ActorType is who caused an audit event.
type ActorType string

const (
	ActorAgent    ActorType = "agent"
	ActorOperator ActorType = "operator"
	ActorSystem   ActorType = "system"
	ActorNode     ActorType = "node" // un-enrolled tailnet node
)

// Event is one audit record (SPEC §8/§9). Seq, PrevHash and Hash are set by
// AuditLog.Append; callers fill the rest. Meta must never contain secrets or,
// unless the service opts in, request/response bodies.
type Event struct {
	Seq       int64          `json:"seq"`
	TS        time.Time      `json:"ts"`
	ActorType ActorType      `json:"actor_type"`
	ActorID   string         `json:"actor_id,omitempty"`
	NodeID    string         `json:"node_id,omitempty"`
	Action    string         `json:"action"`             // e.g. broker.request, lease.issue, approval.decide, policy.apply
	Target    string         `json:"target,omitempty"`   // e.g. "github GET /repos/acme/x"
	Decision  string         `json:"decision,omitempty"` // allow | deny | needs_approval
	RuleID    string         `json:"rule_id,omitempty"`
	Status    int            `json:"status,omitempty"` // HTTP status returned
	LatencyMS int64          `json:"latency_ms,omitempty"`
	Bytes     int64          `json:"bytes,omitempty"`
	Meta      map[string]any `json:"meta,omitempty"`
	PrevHash  []byte         `json:"prev_hash,omitempty"`
	Hash      []byte         `json:"hash,omitempty"`
}

// Checkpoint is a signed snapshot of the audit chain head, also pushed to keyd.
type Checkpoint struct {
	Seq       int64     `json:"seq"`
	RootHash  []byte    `json:"root_hash"`
	Signature []byte    `json:"signature"` // Ed25519 over the S13-defined checkpoint message
	CreatedAt time.Time `json:"created_at"`
}

// RebaseRecord is the signed, operator-initiated move of keyd's witnessed
// head to a different (usually older) audit chain position, used only when an
// operator accepts a rollback on restore (STORE-5). It names the witnessed
// head it replaces so it cannot be replayed against any other state.
type RebaseRecord struct {
	PrevSeq   int64     `json:"prev_seq"`
	PrevRoot  []byte    `json:"prev_root"`
	Seq       int64     `json:"seq"`
	RootHash  []byte    `json:"root_hash"`
	Signature []byte    `json:"signature"` // Ed25519 over audit.RebaseMessage
	CreatedAt time.Time `json:"created_at"`
}

// AuditKeyTransition authorises keyd to replace its pinned audit public key
// after an MK rotation. It is the same signed transition the vault records in
// its system.mk_rotate event: the RETIRED audit key signed audit.TransitionMessage
// over (Seq, PrevHash, OldPub, NewPub). keyd accepts it only when OldPub is
// the key it has pinned and the signature verifies, so a party without the
// retired audit key cannot move the pin.
type AuditKeyTransition struct {
	Seq       int64  `json:"seq"`
	PrevHash  []byte `json:"prev_hash"`
	OldPub    []byte `json:"old_pub"`
	NewPub    []byte `json:"new_pub"`
	Signature []byte `json:"signature"`
}

// TransitionMessage is what the retired audit key signs in a system.mk_rotate
// event and in the keyd re-pin: the seq, the hash of the previous event and
// both public keys.
func TransitionMessage(seq int64, prevHash, oldPub, newPub []byte) []byte {
	m := []byte("tailvault-mk-rotate-v1\x00")
	m = append(m, []byte(fmt.Sprintf("%d\x00", seq))...)
	m = append(m, prevHash...)
	m = append(m, oldPub...)
	return append(m, newPub...)
}

// Verify reports whether the transition is signed by its OldPub.
func (t AuditKeyTransition) Verify() bool {
	return len(t.OldPub) == ed25519.PublicKeySize && len(t.NewPub) == ed25519.PublicKeySize &&
		ed25519.Verify(t.OldPub, TransitionMessage(t.Seq, t.PrevHash, t.OldPub, t.NewPub), t.Signature)
}

// ChainError is returned by AuditLog.Verify at the first bad sequence number.
type ChainError struct {
	Seq    int64
	Reason string
}

func (e *ChainError) Error() string {
	return "audit chain broken at seq " + strconv.FormatInt(e.Seq, 10) + ": " + e.Reason
}

// AuditLog is the append-only hash-chained log (S13).
type AuditLog interface {
	Append(ctx context.Context, e Event) (seq int64, err error)
	// Verify recomputes the chain for [from, to] (to<=0 means head) and
	// returns *ChainError at the first mismatch.
	Verify(ctx context.Context, from, to int64) error
	// Read returns up to limit events with seq >= from, ascending.
	Read(ctx context.Context, from int64, limit int) ([]Event, error)
}

// Clock lets tests control time. Production uses SystemClock.
type Clock interface{ Now() time.Time }

// SystemClock is the real clock.
type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now() }

// ConstantTimeEqual compares secrets without timing leaks.
func ConstantTimeEqual(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }
