// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract

import "time"

// Wire DTOs for /v1/* shared by the API (S14), MCP (S15) and CLI (S16).
// api/openapi.yaml is the source of truth; keep these in sync with it.

// EnrollRequest is POST /v1/enroll.
type EnrollRequest struct {
	Profile   string `json:"profile"`
	Name      string `json:"name,omitempty"`
	PublicKey []byte `json:"public_key"` // raw 32-byte Ed25519 key (base64 in JSON)
	TS        int64  `json:"ts"`
	Signature []byte `json:"signature"` // over EnrollSigningString(profile, fp, ts)
}

// EnrollResponse is the result of POST /v1/enroll.
type EnrollResponse struct {
	AgentID     string      `json:"agent_id"`
	Fingerprint string      `json:"fingerprint"`
	Status      AgentStatus `json:"status"`
}

// SessionRequest is POST /v1/auth/session.
type SessionRequest struct {
	KeyFP     string `json:"key_fp"`
	TS        int64  `json:"ts"`
	Nonce     string `json:"nonce"`
	Signature []byte `json:"signature"` // over SessionSigningString(fp, ts, nonce)
}

// SessionResponse carries the opaque session token.
type SessionResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// WhoAmI is GET /v1/whoami: everything an agent can do in one call.
type WhoAmI struct {
	Kind     CallerKind          `json:"kind"`
	Agent    string              `json:"agent,omitempty"` // agent id
	Operator string              `json:"operator,omitempty"`
	Profile  string              `json:"profile,omitempty"`
	Node     string              `json:"node"`
	Tags     []string            `json:"tags"`
	Services []ServiceCapability `json:"services"`
	Leases   []LeaseCapability   `json:"leases"`
	// Secrets lists what this profile may write (S26); omitted when nothing.
	Secrets          *SecretCapabilities `json:"secrets,omitempty"`
	SessionExpiresAt *time.Time          `json:"session_expires_at,omitempty"`
}

// SecretCapabilities is the secret-write part of whoami (S26): the writable
// namespaces (path globs) and how each write activates. No values, ever.
type SecretCapabilities struct {
	Create     []string `json:"create,omitempty"`      // path globs a new secret may be created under
	CreateMode string   `json:"create_mode,omitempty"` // auto | approve
	Rotate     []string `json:"rotate,omitempty"`      // path globs whose secrets may get a new version
	RotateMode string   `json:"rotate_mode,omitempty"`
	Use        []string `json:"use,omitempty"` // path globs injectable with `tailvault run --secret`
	// UseOperator are the explicitly listed folders of operator-imported secrets injectable with `run --secret`.
	UseOperator []string `json:"use_operator,omitempty"`
	// UseApprove are operator-imported folders injectable only after an operator approves each use.
	UseApprove []string `json:"use_approve,omitempty"`
	Kinds      []string `json:"kinds"`      // kinds the profile may write
	Namespaces []string `json:"namespaces"` // union of create+rotate globs: "where can I write?"
	MaxBytes   int      `json:"max_bytes"`
}

// GenerateSpec asks the vault to create the value itself, so it never enters
// the agent's (or the model's) context.
type GenerateSpec struct {
	Length  int    `json:"length,omitempty"`  // default 32, 16..1024
	Charset string `json:"charset,omitempty"` // alnum (default) | hex | base64url | ascii
}

// SecretWriteRequest is POST /v1/agent/secrets (create) and
// POST /v1/agent/secrets/{path}/versions (rotate; Path and Kind are taken
// from the URL / the existing secret). Exactly one of Value or Generate.
type SecretWriteRequest struct {
	Path     string         `json:"path,omitempty"`
	Kind     SecretKind     `json:"kind,omitempty"`
	Value    string         `json:"value,omitempty"`
	Generate *GenerateSpec  `json:"generate,omitempty"`
	Reason   string         `json:"reason"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

// SecretWriteResponse is the metadata-only answer to a secret write: 201/200
// with Status "active", or 202 with Status "pending_approval" (the version is
// stored as pending_activation and approval_id says how to follow it). The
// value is never part of any response.
type SecretWriteResponse struct {
	Status        string        `json:"status"` // active | pending_approval
	ID            string        `json:"id"`     // secret id
	Path          string        `json:"path"`
	Kind          SecretKind    `json:"kind"`
	Version       int           `json:"version"`
	VersionStatus VersionStatus `json:"version_status"` // active | pending_activation
	Fingerprint   string        `json:"fingerprint"`
	Origin        SecretOrigin  `json:"origin"`
	ApprovalID    string        `json:"approval_id,omitempty"`
	PollAfterS    int           `json:"poll_after_s,omitempty"`
}

// AgentSecret is one row of GET /v1/agent/secrets: metadata only.
type AgentSecret struct {
	ID              string       `json:"id"`
	Path            string       `json:"path"`
	Kind            SecretKind   `json:"kind"`
	Origin          SecretOrigin `json:"origin"`
	CurrentVersion  int          `json:"current_version"`
	Fingerprint     string       `json:"fingerprint,omitempty"` // of the current version
	PendingVersion  int          `json:"pending_version,omitempty"`
	PendingApproval string       `json:"pending_approval_id,omitempty"`
	RotatedAt       *time.Time   `json:"rotated_at,omitempty"`
	CreatedAt       time.Time    `json:"created_at"`
	CanRotate       bool         `json:"can_rotate"`
	CanUse          bool         `json:"can_use"`
	// UseNeedsApproval: can_use is true but every release waits for an operator approval.
	UseNeedsApproval bool `json:"use_needs_approval,omitempty"`
}

// SecretEnvRequest is POST /v1/agent/secret-env (`tailvault run --secret`).
type SecretEnvRequest struct {
	Items  []SecretEnvItem `json:"items"`
	Reason string          `json:"reason,omitempty"`
}

// SecretEnvItem maps one secret path to a child environment variable.
type SecretEnvItem struct {
	Path string `json:"path"`
	Env  string `json:"env"`
}

// SecretEnvResponse carries the values for `tailvault run --secret` ONLY: the
// single agent-facing response that contains a secret value (like lease
// deliver=material). It is limited to agent-written secrets under a `use`
// rule, is audited before release, and no MCP tool exposes it.
type SecretEnvResponse struct {
	Material Material `json:"material"`
}

// ServiceCapability summarises one service for a caller.
type ServiceCapability struct {
	Name          string   `json:"name"`
	BaseURL       string   `json:"base_url"` // https://tailvault.<tailnet>.ts.net/b/<name>
	Allowed       []string `json:"allowed"`  // "GET /repos/acme/**"
	NeedsApproval []string `json:"needs_approval"`
	Rate          string   `json:"rate,omitempty"`
	// Secret is the bound secret path (operators only; agents have no use for it).
	Secret string `json:"secret,omitempty"`
	// Status is empty when the service is usable and ServiceStatusSecretMissing
	// when its bound secret does not exist (calls fail until an operator creates it).
	Status string `json:"status,omitempty"`
}

// ServiceStatusSecretMissing marks a service whose bound secret path has no secret.
const ServiceStatusSecretMissing = "secret_missing"

// LeaseCapability summarises one lease definition for a caller.
type LeaseCapability struct {
	Name    string    `json:"name"`
	Mode    LeaseMode `json:"mode"`
	TTL     Duration  `json:"ttl"`
	Approve bool      `json:"approve"`
	Command string    `json:"command"` // e.g. "tailvault run --lease pg-analytics -- psql"
}

// PendingApproval is the one wire shape for a 202 pending_approval response
// (SPEC §6): {status:"pending_approval", approval_id, poll_after_s}. It is NOT
// a Problem document. WriteProblem renders a CodePendingApproval problem in
// this shape (taking ApprovalID and PollAfterS from the Problem), so
// every producer gets the same body whichever helper it uses.
type PendingApproval struct {
	Status     string `json:"status"` // "pending_approval"
	ApprovalID string `json:"approval_id"`
	PollAfterS int    `json:"poll_after_s"`
}

// ApprovalRequest is POST /v1/approvals (agent asks ahead of time).
type ApprovalRequest struct {
	Service string `json:"service,omitempty"`
	Method  string `json:"method,omitempty"`
	Path    string `json:"path,omitempty"`
	Lease   string `json:"lease,omitempty"`
	Reason  string `json:"reason"`
}

// ApprovalDecision is POST /v1/approvals/{id}/decide (operator, step-up).
type ApprovalDecision struct {
	Verdict Verdict `json:"verdict"`
	Scope   Scope   `json:"scope"`
}

// LeaseRequest is POST /v1/leases.
type LeaseRequest struct {
	Lease     string   `json:"lease"`
	TTL       Duration `json:"ttl,omitempty"`
	PublicKey string   `json:"public_key,omitempty"` // ssh_cert
	Reason    string   `json:"reason,omitempty"`
	// Deliver is "metadata" (default; MCP always) or "material" (CLI `run`
	// / --reveal only; the server re-checks policy for material delivery).
	Deliver string `json:"deliver,omitempty"`
	// Reveal marks a `tailvault lease --reveal` request (the CLI will print
	// the value). The server then additionally requires the profile's
	// allow_reveal flag (ActionReveal); plain `tailvault run` delivery does
	// not. Only meaningful with Deliver=="material". (S14 addition.)
	Reveal bool `json:"reveal,omitempty"`
}

// LeaseResponse is lease metadata plus, only for `tailvault run`/--reveal
// callers that asked for it with deliver=material, the material.
type LeaseResponse struct {
	Lease    Lease     `json:"lease"`
	Command  string    `json:"command,omitempty"`
	Material *Material `json:"material,omitempty"`
}

// KeydInfo is what keyd reports about itself on GET /v1/health.
type KeydInfo struct {
	Seal string // "tpm2" or "software"
	Mode string // "production" or "evaluation"
}

// AuditWitnessStatus reports whether keyd is witnessing the audit chain.
type AuditWitnessStatus struct {
	Healthy bool `json:"healthy"`
	// LastOK is the last successful key registration or checkpoint push.
	LastOK *time.Time `json:"last_ok,omitempty"`
	// LastError names the failing step and its error code (no URLs, no
	// addresses); the full error is in the server log.
	LastError string `json:"last_error,omitempty"`
	// Rollback is set when the check run once after unseal found the local
	// audit log older than, or diverging from, the checkpoint keyd has
	// witnessed: the database was rolled back or replaced. It stays set until
	// the next unseal re-runs the check.
	Rollback string `json:"rollback,omitempty"`
}

// BackupStatus is the in-server scheduled backup (TAILVAULT_BACKUP_TARGET).
type BackupStatus struct {
	Enabled      bool       `json:"enabled"`
	Every        string     `json:"every,omitempty"`
	LastSuccess  *time.Time `json:"last_success,omitempty"`
	LastSnapshot string     `json:"last_snapshot,omitempty"`
	LastError    string     `json:"last_error,omitempty"`
	LastErrorAt  *time.Time `json:"last_error_at,omitempty"`
}

// SystemStatus is GET /v1/system/status (unauthenticated on the tailnet).
type SystemStatus struct {
	Sealed      bool   `json:"sealed"`
	SealReason  string `json:"seal_reason,omitempty"` // e.g. "keyd unreachable"
	Version     string `json:"version"`
	KeydHealthy bool   `json:"keyd_healthy"`
	// Commit is the source commit the binary was stamped with ("" when not).
	Commit string `json:"commit,omitempty"`
	// KeydVersion is the version keyd reported on its last health check;
	// empty when keyd reports none (an old or unstamped build).
	KeydVersion string `json:"keyd_version,omitempty"`
	// AuditWitness is the health of the audit-key registration and the
	// checkpoint pushes to keyd. KeydHealthy is false while it is failing.
	AuditWitness AuditWitnessStatus `json:"audit_witness"`
	// Degraded is true when the vault is unsealed but something it relies on
	// is failing (keyd unreachable, audit witness failing). Warnings explain.
	Degraded bool     `json:"degraded"`
	Warnings []string `json:"warnings,omitempty"`
	// Backup is present only when scheduled in-server backups are enabled.
	Backup *BackupStatus `json:"backup,omitempty"`
	// MemoryLocked reports whether the master key is pinned in RAM (mlock
	// succeeded). False while sealed, and false when mlock failed (for
	// example RLIMIT_MEMLOCK too low), in which case MK may reach swap.
	MemoryLocked bool `json:"memory_locked"`
	// KeydSeal is how keyd protects its KEK: "tpm2" or "software". Empty until
	// the vault has heard from keyd.
	KeydSeal string `json:"keyd_seal,omitempty"`
	// KeydMode is "evaluation" when keyd runs in evaluation mode (not for
	// production), otherwise "production". Empty until the vault has heard
	// from keyd.
	KeydMode string `json:"keyd_mode,omitempty"`
	// BreakGlassRejected counts rejected break-glass unseal attempts since boot.
	BreakGlassRejected int64 `json:"breakglass_rejected"`
}
