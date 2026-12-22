// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// One-request agent enrollment (docs/design/agent-enrollment-one-request.md).
// An agent node files ONE request; an operator approves it with a passkey. The
// request is not authority: nothing exists in policy or in the agent table
// until approval. api/openapi.yaml is the source of truth for the wire shapes.

// Enrollment limits and defaults (ADR §3.2, §3.4).
const (
	// DefaultTagEnroll is the single tag whose grant carries only {"enroll": true}.
	DefaultTagEnroll = "tag:tailvault-agent"

	// JoinCredentialRecord is the system-table key of the sealed path-B join credential and the AAD
	// it is sealed under. `rotate mk` re-seals this row with the secret versions (SEC-9).
	JoinCredentialRecord = "join-credential/v1"

	EnrollTTL        = 15 * time.Minute // request lifetime (TAILVAULT_ENROLL_TTL may override within bounds)
	EnrollTTLMin     = time.Minute
	EnrollTTLMax     = 24 * time.Hour
	EnrollBindWindow = time.Hour          // approved path-B agent must bind within this
	EnrollRetention  = 7 * 24 * time.Hour // rejected/expired rows are kept this long

	EnrollMaxBody                = 16 << 10
	EnrollMaxPendingGlobal       = 50
	EnrollMaxPendingOperatorNode = 3  // path B
	EnrollMaxPendingTaggedNode   = 1  // path A
	EnrollMaxPerNodeHour         = 10 // requests (any outcome) per node per hour
	EnrollPollAfterS             = 3

	// HeaderEnrollProof carries the requester's proof of key possession on
	// poll and join: "v1 ts=<unix>,sig=<base64>".
	HeaderEnrollProof = "Tailvault-Enroll-Proof"
)

// AgentOrigin says how an agent row came to exist (ADR §3.6, B3).
type AgentOrigin string

const (
	AgentOriginLegacy     AgentOrigin = "legacy"     // POST /v1/enroll; ACL profile grant is checked
	AgentOriginEnrollment AgentOrigin = "enrollment" // approved EnrollmentRequest; enrollment tag + enroll grant + node match
)

// EnrollmentStatus is the request lifecycle (ADR §3.4).
type EnrollmentStatus string

const (
	EnrollPending  EnrollmentStatus = "pending"
	EnrollApproved EnrollmentStatus = "approved"
	EnrollRejected EnrollmentStatus = "rejected"
	EnrollExpired  EnrollmentStatus = "expired"
)

// Valid reports whether s is one of the four states.
func (s EnrollmentStatus) Valid() bool {
	switch s {
	case EnrollPending, EnrollApproved, EnrollRejected, EnrollExpired:
		return true
	}
	return false
}

// Access kinds of an enrollment request (ADR §4.1).
const (
	AccessProfile  = "profile"  // attach to an existing profile
	AccessSameAs   = "same_as"  // same access as an existing profile (attach, or copy)
	AccessTemplate = "template" // a built-in template, expanded server-side
)

// Approval modes for same_as.
const (
	ModeAttach = "attach"
	ModeCopy   = "copy"
)

// Plan actions. Approval never edits an existing profile (M1).
const (
	ActionCreateProfile = "create_profile"
	ActionAttachProfile = "attach_profile"
)

// EnrollmentParams are the bounded template parameters. The set is closed:
// unknown JSON fields are refused, so the canonical form is unambiguous (m2).
type EnrollmentParams struct {
	Namespace string   `json:"namespace,omitempty"`
	Services  []string `json:"services,omitempty"`
	Leases    []string `json:"leases,omitempty"`
}

// EnrollmentAccess names what an agent asks for. The agent supplies no policy
// text; it can only point at a profile or a built-in template.
type EnrollmentAccess struct {
	Kind   string            `json:"kind"`
	Name   string            `json:"name"`
	Params *EnrollmentParams `json:"params,omitempty"`
}

// EnrollJoin carries the throw-away age recipient the join key is sealed to.
type EnrollJoin struct {
	Recipient string `json:"recipient,omitempty"`
}

// EnrollmentRequest is POST /v1/enrollments.
type EnrollmentRequest struct {
	Name      string           `json:"name"`
	Host      string           `json:"host"`
	Reason    string           `json:"reason"`
	Access    EnrollmentAccess `json:"access"`
	PublicKey []byte           `json:"public_key"` // raw 32-byte Ed25519 key (base64 in JSON)
	Join      *EnrollJoin      `json:"join,omitempty"`
	TS        int64            `json:"ts"`
	Signature []byte           `json:"signature"` // over EnrollRequestSigningString
}

// enrollCanonical is the canonical body: the request without the signature,
// marshalled from a fixed struct (field order fixed, no maps).
type enrollCanonical struct {
	Name      string           `json:"name"`
	Host      string           `json:"host"`
	Reason    string           `json:"reason"`
	Access    EnrollmentAccess `json:"access"`
	PublicKey []byte           `json:"public_key"`
	Join      *EnrollJoin      `json:"join,omitempty"`
	TS        int64            `json:"ts"`
}

// CanonicalBody is the exact byte string the signature covers (after
// SHA-256). Every field except the signature is part of it.
func (r EnrollmentRequest) CanonicalBody() []byte {
	b, _ := json.Marshal(enrollCanonical{Name: r.Name, Host: r.Host, Reason: r.Reason, Access: r.Access,
		PublicKey: r.PublicKey, Join: r.Join, TS: r.TS})
	return b
}

// EnrollRequestSigningString is signed by the enrollment key (v2). authority
// is the host[:port] of the vault URL the client was given, so a signed body
// cannot be replayed to another vault (m2).
func EnrollRequestSigningString(authority string, r EnrollmentRequest) []byte {
	sum := sha256.Sum256(r.CanonicalBody())
	return []byte("tailvault-enroll-v2\n" + authority + "\n" + hex.EncodeToString(sum[:]))
}

// EnrollProofSigningString is signed by the enrollment key on poll and join
// (header HeaderEnrollProof). It binds vault, request id, method, path, time.
func EnrollProofSigningString(authority, id, method, path string, ts int64) []byte {
	return []byte(strings.Join([]string{"tailvault-enroll-proof-v1", authority, id, strings.ToUpper(method), path, strconv.FormatInt(ts, 10)}, "\n"))
}

// SignatureHash is the stored form of a request signature (accepted once, m3).
func SignatureHash(sig []byte) string {
	sum := sha256.Sum256(sig)
	return hex.EncodeToString(sum[:])
}

// EnrollmentRequester is the verified network identity behind a request.
type EnrollmentRequester struct {
	NodeID   string   `json:"node_id"`
	NodeName string   `json:"node_name,omitempty"`
	Login    string   `json:"login,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Addr     string   `json:"addr,omitempty"`
}

// EnrollmentRecord is the stored request. It is immutable except for the
// decision fields.
type EnrollmentRecord struct {
	ID        string              `json:"id"`
	Status    EnrollmentStatus    `json:"status"`
	Requester EnrollmentRequester `json:"requester"`
	// Declared are self-declared, untrusted strings (shown as plain text).
	Name         string           `json:"name"`
	Host         string           `json:"host"`
	Reason       string           `json:"reason"`
	Access       EnrollmentAccess `json:"access"`
	PublicKey    []byte           `json:"public_key"`
	Fingerprint  string           `json:"fingerprint"`
	SigHash      string           `json:"sig_hash"`
	JoinRecip    string           `json:"join_recipient,omitempty"`
	JoinRequired bool             `json:"join_required"`
	CreatedAt    time.Time        `json:"created_at"`
	ExpiresAt    time.Time        `json:"expires_at"`
	UpdatedAt    time.Time        `json:"updated_at"`

	// Decision (set once, by CAS on status = pending).
	DecidedBy    string     `json:"decided_by,omitempty"`
	DecidedAt    *time.Time `json:"decided_at,omitempty"`
	RejectReason string     `json:"reject_reason,omitempty"`
	// Applied* are what approval did.
	AgentID        string            `json:"agent_id,omitempty"`
	Effective      *EnrollmentAccess `json:"effective_access,omitempty"`
	Mode           string            `json:"mode,omitempty"`
	ExcludeSvcs    []string          `json:"exclude_services,omitempty"`
	AppliedDigest  string            `json:"applied_digest,omitempty"`
	AppliedVersion int               `json:"applied_policy_version,omitempty"`
	AppliedSHA256  string            `json:"applied_policy_sha256,omitempty"`
	StepUpAgeS     int               `json:"step_up_age_s,omitempty"`

	// Post-approval progress (path B).
	JoinClaimedAt *time.Time `json:"join_claimed_at,omitempty"`
	BoundAt       *time.Time `json:"bound_at,omitempty"`
}

// EnrollmentFilter selects requests. Zero fields match all.
type EnrollmentFilter struct {
	Status      EnrollmentStatus
	NodeID      string // requester node
	Fingerprint string
	SigHash     string
	CreatedFrom time.Time // created_at >= this
	Limit       int
}

// Enrollment is the agent-facing view (GET /v1/enrollments/{id}, create).
type Enrollment struct {
	ID            string           `json:"id"`
	Status        EnrollmentStatus `json:"status"`
	ExpiresAt     time.Time        `json:"expires_at"`
	PollAfterS    int              `json:"poll_after_s,omitempty"`
	Fingerprint   string           `json:"fingerprint"`
	AgentID       string           `json:"agent_id,omitempty"`
	JoinRequired  bool             `json:"join_required"`
	JoinAvailable bool             `json:"join_available"`
	Reason        string           `json:"reason,omitempty"` // operator rejection reason
}

// PlanDiffRow is one row of the access diff (what policy.Diff reports).
type PlanDiffRow struct {
	Scope     string `json:"scope"`
	Kind      string `json:"kind"`
	Direction string `json:"direction"` // widened | narrowed | changed
	Profile   string `json:"profile,omitempty"`
	Service   string `json:"service,omitempty"`
	Subject   string `json:"subject,omitempty"`
	Summary   string `json:"summary"`
	// Via names the secret set an operator-path entry in this row came from
	// ("set:dns-ops"); empty for a profile's own entry. Additive.
	Via string `json:"via,omitempty"`
}

// EnrollmentPlan is what approval would do, computed by the server. The
// console renders it and never computes anything itself.
type EnrollmentPlan struct {
	PlanDigest      string            `json:"plan_digest"`
	PolicyVersion   int               `json:"policy_version"`
	PolicySHA256    string            `json:"policy_sha256"`
	Mode            string            `json:"mode,omitempty"`
	ExcludeServices []string          `json:"exclude_services,omitempty"`
	AccessOverride  *EnrollmentAccess `json:"access_override,omitempty"`
	Effective       EnrollmentAccess  `json:"effective_access"`
	Profile         string            `json:"profile"`
	Action          string            `json:"action"`
	TemplateVersion string            `json:"template_version,omitempty"`
	Summary         []string          `json:"summary"`
	Widens          []string          `json:"widens"`
	Diff            []PlanDiffRow     `json:"diff"`
	// SharedWith names the agents already attached to the target profile.
	SharedWith []string `json:"shared_with,omitempty"`
	// ProfileYAML is the raw change of a create_profile plan: the one-profile
	// YAML document approval writes (the same bytes bound into the digest as
	// PlanBinding.ProfileYAML). Absent for attach_profile plans, which change
	// no policy.
	ProfileYAML string `json:"profile_yaml,omitempty"`
}

// PlanBinding is everything that decides what approval does. plan_digest is
// the hash of its JSON form; anything that changes what approval does changes
// the digest (B2).
type PlanBinding struct {
	RequestID       string            `json:"request_id"`
	RequesterNodeID string            `json:"requester_node_id"`
	KeyFP           string            `json:"key_fp"`
	Access          EnrollmentAccess  `json:"access"`
	Effective       EnrollmentAccess  `json:"effective_access"`
	TemplateVersion string            `json:"template_version"`
	Mode            string            `json:"mode"`
	ExcludeServices []string          `json:"exclude_services"`
	AccessOverride  *EnrollmentAccess `json:"access_override"`
	Action          string            `json:"action"`
	ProfileName     string            `json:"profile_name"`
	ProfileYAML     string            `json:"profile_yaml"`
	PolicyVersion   int               `json:"policy_version"`
	PolicySHA256    string            `json:"policy_sha256"`
	JoinRequired    bool              `json:"join_required"`
	// AgentTTLS is the template's bound on the agent's life in seconds (0 = none).
	AgentTTLS int64 `json:"agent_ttl_s"`
}

// Digest is hex(sha256(json(b))). ExcludeServices is sorted and never nil so
// equal plans always hash equal.
func (b PlanBinding) Digest() string {
	b.ExcludeServices = slices.Sorted(slices.Values(b.ExcludeServices))
	if b.ExcludeServices == nil {
		b.ExcludeServices = []string{}
	}
	raw, _ := json.Marshal(b)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// EnrollmentAdminView is the operator's list entry.
type EnrollmentAdminView struct {
	Enrollment
	Requester EnrollmentRequester `json:"requester"`
	Declared  EnrollmentDeclared  `json:"declared"`
	Access    EnrollmentAccess    `json:"access"`
	// Path is "tagged" (path A: the node already carries the enrollment tag)
	// or "private_node" (path B: the host will create its own agent node).
	Path string `json:"path"`
	// Warnings are chips the card shows next to unverified fields.
	Warnings   []string        `json:"warnings"`
	CreatedAt  time.Time       `json:"created_at"`
	DecidedBy  string          `json:"decided_by,omitempty"`
	DecidedAt  *time.Time      `json:"decided_at,omitempty"`
	Plan       *EnrollmentPlan `json:"plan,omitempty"`
	PlanError  string          `json:"plan_error,omitempty"`
	AppliedVer int             `json:"applied_policy_version,omitempty"`
}

// EnrollmentDeclared is the self-declared text. Never interpreted.
type EnrollmentDeclared struct {
	Name   string `json:"name"`
	Host   string `json:"host"`
	Reason string `json:"reason"`
}

// EnrollmentApproval is POST /v1/enrollments/{id}/approve.
type EnrollmentApproval struct {
	PlanDigest      string            `json:"plan_digest"`
	PolicyVersion   int               `json:"policy_version"`
	PolicySHA256    string            `json:"policy_sha256"`
	Mode            string            `json:"mode,omitempty"`
	ExcludeServices []string          `json:"exclude_services,omitempty"`
	AccessOverride  *EnrollmentAccess `json:"access_override,omitempty"`
}

// EnrollmentPreviewOptions are the approval options a preview is computed for.
type EnrollmentPreviewOptions struct {
	Mode            string
	ExcludeServices []string
	AccessOverride  *EnrollmentAccess
}

// EnrollmentJoin is the sealed single-use tailnet join key (path B).
type EnrollmentJoin struct {
	SealedKey string    `json:"sealed_key"`
	ExpiresAt time.Time `json:"expires_at"`
	Tags      []string  `json:"tags"`
}

// Enrollments is the enrollment service (ADR §11.1). Implemented by
// internal/enrollment; the API layer authenticates callers and maps errors.
type Enrollments interface {
	// Create files a request from the verified network caller. The second
	// result is false when an identical pending request already existed.
	Create(ctx context.Context, c Caller, authority string, req EnrollmentRequest) (Enrollment, bool, error)
	// Get is the requester's poll; proof is the Tailvault-Enroll-Proof header.
	Get(ctx context.Context, c Caller, authority, id, method, path, proof string) (Enrollment, error)
	// ClaimJoin mints the sealed join key (path B).
	ClaimJoin(ctx context.Context, c Caller, authority, id, method, path, proof string) (EnrollmentJoin, error)
	List(ctx context.Context, op Caller, status EnrollmentStatus) ([]EnrollmentAdminView, error)
	Preview(ctx context.Context, op Caller, id string, o EnrollmentPreviewOptions) (EnrollmentPlan, error)
	Approve(ctx context.Context, op Caller, id string, a EnrollmentApproval) (Enrollment, error)
	Reject(ctx context.Context, op Caller, id, reason string) (Enrollment, error)
}

// EnrollSituation selects among the fixed messages of a code that serves more
// than one enrollment situation (ADR §8).
type EnrollSituation string

const (
	EnrollSitAny      EnrollSituation = ""
	EnrollSitPending  EnrollSituation = "pending"
	EnrollSitRejected EnrollSituation = "rejected"
	EnrollSitExpired  EnrollSituation = "expired"
	EnrollSitRevoked  EnrollSituation = "revoked"
)

// EnrollVars are the only interpolations in the fixed messages.
type EnrollVars struct {
	ID       string
	VaultURL string
	Expires  time.Time
}

type enrollMsg struct{ kind, message, command string }

// enrollMessages is the closed map (code, situation) -> fixed text. The agent
// relays it verbatim; none tells it to have the operator edit YAML or the
// ACL, mint a key or move a file, because none of those is a correct next
// step in this flow.
var enrollMessages = map[ErrorCode]map[EnrollSituation]enrollMsg{
	CodeNotAgentNode: {EnrollSitAny: {"enroll", NotAgentNodeDetail, "tailvault enroll <vault-url>"}},
	CodeNotGranted: {EnrollSitAny: {"stop",
		"This node has no Tailvault grant. Tell the operator in one sentence that this node was refused, then stop. " +
			"Do not edit the tailnet policy or try other nodes.", ""},
		// Served only after the request signature verified for the revoked agent's own key.
		EnrollSitRevoked: {"enroll",
			"This key belonged to an agent that was revoked. Run `tailvault enroll --leave --yes`, " +
				"then `tailvault enroll <vault-url>` again to create a new key.", "tailvault enroll --leave --yes"}},
	CodeProfileUnknown: {EnrollSitAny: {"retry",
		"No such profile or template. Retry with `--template builder-namespace-only`, `--template hermes-like`, `--template ci`, " +
			"or `--same-as <profile name the operator gave you>`. Do not write policy YAML.", ""}},
	CodeEnrollmentPending: {EnrollSitPending: {"poll_approval",
		"Ask the operator to approve request <id> in the Tailvault console; do not ask them to edit YAML. " +
			"Then run `tailvault enroll --resume <id>`. It expires at <time>.", "tailvault enroll --resume <id>"}},
	CodeApprovalDenied: {EnrollSitRejected: {"stop",
		"The operator rejected request <id>. Report that to the operator and stop. Do not file another request or work around it.", ""}},
	CodeNotEnrolled: {EnrollSitExpired: {"enroll",
		"Request <id> expired before it was approved. Run `tailvault enroll <vault-url>` again to file a new request. " +
			"Do not ask the operator for anything else.", "tailvault enroll <vault-url>"}},
	CodeJoinUnavailable: {EnrollSitAny: {"stop",
		"This vault is not set up to create agent nodes for untagged hosts. Tell the operator that and stop. " +
			"Do not mint auth keys or run `tailscale up` yourself.", ""}},
}

// HasEnrollMessage reports whether (code, sit) has a fixed enrollment message.
func HasEnrollMessage(code ErrorCode, sit EnrollSituation) bool {
	_, ok := enrollMessages[code][sit]
	return ok
}

// EnrollMessageKey names one fixed message in enrollMessages.
type EnrollMessageKey struct {
	Code ErrorCode
	Sit  EnrollSituation
}

// EnrollMessageKeys lists every (code, situation) that has a fixed message, in a stable order.
// The docs tests derive their lists from it so a new situation cannot be left out of the docs.
func EnrollMessageKeys() []EnrollMessageKey {
	var out []EnrollMessageKey
	for c, m := range enrollMessages {
		for s := range m {
			out = append(out, EnrollMessageKey{c, s})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Code != out[j].Code {
			return out[i].Code < out[j].Code
		}
		return out[i].Sit < out[j].Sit
	})
	return out
}

// EnrollProblem builds the problem for an enrollment situation: the fixed
// message is both the detail (the CLI prints detail) and next_action.message.
// An unknown (code, situation) falls back to a plain problem of that code.
func EnrollProblem(code ErrorCode, sit EnrollSituation, v EnrollVars) *Problem {
	m, ok := enrollMessages[code][sit]
	if !ok {
		return NewProblem(code, "")
	}
	r := strings.NewReplacer("<id>", orPlaceholder(v.ID, "<id>"), "<vault-url>", orPlaceholder(v.VaultURL, "<vault-url>"),
		"<time>", orPlaceholder(timeText(v.Expires), "<time>"))
	p := NewProblem(code, r.Replace(m.message))
	p.NextAction = &NextAction{Kind: m.kind, Message: p.Detail}
	if m.command != "" {
		p.NextAction.Command = r.Replace(m.command)
	}
	return p
}

func orPlaceholder(v, ph string) string {
	if v == "" {
		return ph
	}
	return v
}

func timeText(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
