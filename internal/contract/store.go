// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract

import (
	"context"
	"time"
)

// Store is the persistence port (SPEC §8), implemented by S2 on SQLite
// (WAL, goose migrations, sqlc). It is a domain-level repository rather than
// raw sqlc Queries so other slices can code and test against the fake.
//
// Conventions:
//   - Get*/Delete* return ErrNotFound when the row does not exist.
//   - Create* return ErrConflict on unique violations.
//   - IDs are assigned by the caller (prefixed ULIDs/random, e.g. "agt_…");
//     an empty ID on Create is an error. Timestamps are UTC.
//   - Tx runs fn atomically; the Store passed to fn must be used inside it.
//     Nested Tx calls join the outer transaction.
//   - Secret values only ever appear as Envelope ciphertext.
type Store interface {
	Tx(ctx context.Context, fn func(tx Store) error) error

	// system(key, value): mk_wrapped_keyd, mk_wrapped_recovery, ssh_ca_pub, schema_version, ...
	GetSystem(ctx context.Context, key string) ([]byte, error)
	PutSystem(ctx context.Context, key string, value []byte) error

	CreateOperator(ctx context.Context, o Operator) error
	GetOperatorByLogin(ctx context.Context, login string) (Operator, error)
	ListOperators(ctx context.Context) ([]Operator, error)

	CreatePasskey(ctx context.Context, p Passkey) error
	GetPasskeyByCredentialID(ctx context.Context, credentialID []byte) (Passkey, error)
	ListPasskeys(ctx context.Context, operatorID string) ([]Passkey, error)
	UpdatePasskeyUse(ctx context.Context, id string, signCount uint32, usedAt time.Time) error
	DeletePasskey(ctx context.Context, id string) error
	// RenamePasskey sets the display name (ErrNotFound when the id is unknown).
	RenamePasskey(ctx context.Context, id, name string) error

	UpsertProfile(ctx context.Context, p Profile) error
	GetProfileByName(ctx context.Context, name string) (Profile, error)
	ListProfiles(ctx context.Context) ([]Profile, error)

	CreateAgent(ctx context.Context, a Agent) error
	GetAgent(ctx context.Context, id string) (Agent, error)
	GetAgentByFingerprint(ctx context.Context, fp string) (Agent, error)
	ListAgents(ctx context.Context, f AgentFilter) ([]Agent, error)
	UpdateAgentStatus(ctx context.Context, id string, st AgentStatus, by string) error
	TouchAgent(ctx context.Context, id string, at time.Time) error
	// BindAgentNode sets the node of an enrollment-origin agent that has none
	// (ADR §3.6, M8). It is a compare-and-set on node_id = '': ErrConflict when
	// the agent is already bound (or the node already carries another
	// enrollment agent), ErrNotFound when there is no such agent.
	BindAgentNode(ctx context.Context, id, nodeID, nodeName string) error
	// SetAgentProfile re-points an enrollment-origin agent from one profile to
	// another (policy-ux §3.1, split_profile). It is a compare-and-set on the
	// profile NAME fromProfile: ErrConflict when the agent is no longer on it, or
	// when toProfile has no profile row yet (create it first, in the same Tx).
	// ErrNotFound when there is no such agent; a legacy-origin agent is refused
	// with an invalid_request problem, because its binding is a tailnet ACL grant.
	// Callers that also write the policy document do both inside Store.Tx.
	SetAgentProfile(ctx context.Context, agentID, fromProfile, toProfile string) error

	// Enrollment requests (ADR §3). UpdateEnrollment is a compare-and-set:
	// the stored status must equal from, else ErrConflict (ErrNotFound when
	// the row is gone). CreateEnrollment returns ErrConflict when the id or
	// the signature hash already exists.
	CreateEnrollment(ctx context.Context, e EnrollmentRecord) error
	GetEnrollment(ctx context.Context, id string) (EnrollmentRecord, error)
	ListEnrollments(ctx context.Context, f EnrollmentFilter) ([]EnrollmentRecord, error)
	UpdateEnrollment(ctx context.Context, e EnrollmentRecord, from EnrollmentStatus) error
	// DeleteEnrollmentsBefore deletes rejected and expired rows last updated before cutoff.
	DeleteEnrollmentsBefore(ctx context.Context, cutoff time.Time) (int, error)

	// Agent access requests (design §8). UpdateAccessRequest is a compare-and-set on
	// the stored status (ErrConflict on a lost race, ErrNotFound when the row is
	// gone). ListAccessRequests is newest first. DeleteAccessRequestsBefore deletes
	// every non-pending row last updated before cutoff.
	CreateAccessRequest(ctx context.Context, r AccessRequestRecord) error
	GetAccessRequest(ctx context.Context, id string) (AccessRequestRecord, error)
	ListAccessRequests(ctx context.Context, f AccessRequestFilter) ([]AccessRequestRecord, error)
	UpdateAccessRequest(ctx context.Context, r AccessRequestRecord, from AccessRequestStatus) error
	DeleteAccessRequestsBefore(ctx context.Context, cutoff time.Time) (int, error)

	// Sessions are keyed by SHA-256 of the token; tokens are never stored.
	CreateSession(ctx context.Context, s Session) error
	GetSession(ctx context.Context, idHash []byte) (Session, error)
	DeleteSession(ctx context.Context, idHash []byte) error
	DeleteSessionsForPrincipal(ctx context.Context, principalID string) (int, error)
	// DeleteSessionsForCredential deletes every session of the operator that
	// was created or stepped up with credID, plus sessions whose credentials
	// are unknown (created before SEC-7; they cannot be attributed).
	DeleteSessionsForCredential(ctx context.Context, operatorID string, credID []byte) (int, error)
	// DeleteSessionsExcept deletes all of the principal's sessions except keep.
	DeleteSessionsExcept(ctx context.Context, principalID string, keep []byte) (int, error)
	DeleteExpiredSessions(ctx context.Context, now time.Time) (int, error)

	// CreateSecret inserts the secret and its first version (v.Version must be 1).
	// The store sets Secret.CurrentVersion itself (callers' value is ignored):
	// 1 normally, 0 when v.Status is VersionPending (S26: an agent-created
	// secret waiting for operator activation has no current version, so no
	// consumer can use it). An empty v.Status means VersionActive. An empty
	// Secret.Origin means OriginOperator.
	CreateSecret(ctx context.Context, s Secret, v SecretVersion) error
	GetSecret(ctx context.Context, id string) (Secret, error)
	GetSecretByPath(ctx context.Context, path string) (Secret, error)
	ListSecrets(ctx context.Context, pathPrefix string) ([]Secret, error)
	// AddSecretVersion appends v (v.Version must be max(existing version)+1,
	// which equals current+1 unless a version was rolled back or is pending,
	// else ErrConflict; an existing (secret_id, version) is never overwritten)
	// and makes it current (advances current_version and rotated_at).
	AddSecretVersion(ctx context.Context, v SecretVersion) error
	// AddPendingSecretVersion appends v (same numbering rule) with status
	// VersionPending WITHOUT changing current_version (S26 activation
	// approvals). ErrConflict when the secret already has a pending version.
	AddPendingSecretVersion(ctx context.Context, v SecretVersion) error
	// ActivateSecretVersion makes an existing version of the secret current
	// (rollback, or activation of a pending version) and marks it active.
	// ErrNotFound for an unknown secret/version, ErrConflict for a rejected one.
	ActivateSecretVersion(ctx context.Context, secretID string, version int, at time.Time) error
	// RejectSecretVersion marks a pending version rejected (it can never
	// become current). ErrConflict when the version is not pending.
	RejectSecretVersion(ctx context.Context, secretID string, version int) error
	GetSecretVersion(ctx context.Context, secretID string, version int) (SecretVersion, error)
	ListSecretVersions(ctx context.Context, secretID string) ([]SecretVersion, error)
	// PruneSecretVersions deletes non-current versions created before cutoff.
	PruneSecretVersions(ctx context.Context, cutoff time.Time) (int, error)
	// ReapSupersededVersions deletes versions that are not current once the
	// API's rollback window for them ended: secrets.rotated_at < cutoff (every
	// activation and rollback resets it). Rejected versions go by created_at <
	// cutoff. The current version and pending versions are never deleted
	// (STORE-3).
	ReapSupersededVersions(ctx context.Context, cutoff time.Time) (int, error)
	// ReplaceSecretEnvelope overwrites one version's envelope and fingerprint
	// in place (MK rotation). It returns ErrNotFound for an unknown version.
	ReplaceSecretEnvelope(ctx context.Context, secretID string, version int, env Envelope, fingerprint string) error
	DeleteSecret(ctx context.Context, id string) error
	// MoveSecret renames secrets.path of one secret in place: id, versions,
	// rotation state and audit history stay. ErrNotFound for an unknown id,
	// ErrConflict when another secret already holds newPath. It does NOT touch
	// the sealed versions: a v2 AAD binds the path, so the caller re-seals every
	// version (ReplaceSecretEnvelopeAAD) in the same Tx (secretmove).
	MoveSecret(ctx context.Context, id, newPath string) error
	// ReplaceSecretEnvelopeAAD is ReplaceSecretEnvelope that also stores the new
	// AAD hash (a re-seal under a different AAD, i.e. a path move).
	ReplaceSecretEnvelopeAAD(ctx context.Context, secretID string, version int, env Envelope, fingerprint string, aadHash []byte) error
	// Secret aliases (grace paths after a move). PutSecretAlias upserts by old
	// path; GetSecretAlias/DeleteSecretAlias return ErrNotFound for an unknown
	// path. Expiry is the caller's check: GetSecretAlias returns expired rows too
	// (an expired alias answers not_found and is audited as a straggler).
	PutSecretAlias(ctx context.Context, a SecretAlias) error
	GetSecretAlias(ctx context.Context, oldPath string) (SecretAlias, error)
	ListSecretAliases(ctx context.Context) ([]SecretAlias, error)
	DeleteSecretAlias(ctx context.Context, oldPath string) error

	// Trash. TrashSecret moves a secret and all its versions into the trash
	// tables and removes the live rows (and the grace aliases, which are not
	// kept). ErrNotFound for an unknown id. The trash keeps the sealed
	// envelopes as they are; nothing is opened.
	TrashSecret(ctx context.Context, id string, info TrashInfo) error
	// ListTrashedSecrets returns the trash, newest deletion first.
	ListTrashedSecrets(ctx context.Context) ([]TrashedSecret, error)
	GetTrashedSecret(ctx context.Context, id string) (TrashedSecret, error)
	ListTrashedSecretVersions(ctx context.Context, id string) ([]SecretVersion, error)
	// RestoreTrashedSecret moves a trashed secret back under its original id
	// and path with every version. ErrNotFound for an unknown trash id,
	// ErrConflict when a live secret holds the path. It never overwrites.
	RestoreTrashedSecret(ctx context.Context, id string) error
	// DestroyTrashedSecret deletes a trash entry for good and truncates the
	// write-ahead log. ErrNotFound for an unknown id.
	DestroyTrashedSecret(ctx context.Context, id string) error
	// PurgeTrash destroys every trash entry deleted before cutoff and returns
	// how many it removed.
	PurgeTrash(ctx context.Context, cutoff time.Time) (int, error)
	// ReplaceTrashedEnvelope overwrites one trashed version's envelope and
	// fingerprint in place (MK rotation).
	ReplaceTrashedEnvelope(ctx context.Context, secretID string, version int, env Envelope, fingerprint string) error

	UpsertService(ctx context.Context, s ServiceRecord) error
	GetServiceByName(ctx context.Context, name string) (ServiceRecord, error)
	ListServices(ctx context.Context) ([]ServiceRecord, error)
	DeleteService(ctx context.Context, name string) error

	// InsertPolicyDoc stores a new version (must be latest+1, else ErrConflict).
	InsertPolicyDoc(ctx context.Context, d PolicyDoc) error
	GetPolicyDoc(ctx context.Context, version int) (PolicyDoc, error)
	LatestPolicyDoc(ctx context.Context) (PolicyDoc, error)
	ListPolicyDocs(ctx context.Context, limit int) ([]PolicyDoc, error)

	CreateApproval(ctx context.Context, a Approval) error
	GetApproval(ctx context.Context, id string) (Approval, error)
	UpdateApproval(ctx context.Context, a Approval) error
	ListApprovals(ctx context.Context, f ApprovalFilter) ([]Approval, error)

	CreateLease(ctx context.Context, l Lease) error
	GetLease(ctx context.Context, id string) (Lease, error)
	UpdateLease(ctx context.Context, l Lease) error
	ListLeases(ctx context.Context, f LeaseFilter) ([]Lease, error)

	// AppendAuditEvent stores e exactly as given (Seq/PrevHash/Hash computed
	// by AuditLog). Seq must be last+1, else ErrConflict.
	AppendAuditEvent(ctx context.Context, e Event) error
	LastAuditEvent(ctx context.Context) (Event, error) // ErrNotFound when empty
	ListAuditEvents(ctx context.Context, f AuditFilter) ([]Event, error)
	InsertCheckpoint(ctx context.Context, cp Checkpoint) error
	LatestCheckpoint(ctx context.Context) (Checkpoint, error)
	ListCheckpoints(ctx context.Context, fromSeq int64, limit int) ([]Checkpoint, error)

	// Backup writes a consistent snapshot to path (VACUUM INTO).
	Backup(ctx context.Context, path string) error
	Close() error
}

// Operator is a human allowed to use the UI (matched by Tailscale login).
type Operator struct {
	ID             string    `json:"id"`
	TailscaleLogin string    `json:"tailscale_login"`
	CreatedAt      time.Time `json:"created_at"`
}

// Passkey is a WebAuthn credential.
type Passkey struct {
	ID           string     `json:"id"`
	OperatorID   string     `json:"operator_id"`
	CredentialID []byte     `json:"credential_id"`
	PublicKey    []byte     `json:"public_key"` // COSE key
	SignCount    uint32     `json:"sign_count"`
	AAGUID       []byte     `json:"aaguid,omitempty"`
	Name         string     `json:"name"`
	CreatedAt    time.Time  `json:"created_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
}

// Profile is materialised from the policy document.
type Profile struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	PolicyVersion int    `json:"policy_version"`
}

// AgentStatus is the enrollment state of an agent key.
type AgentStatus string

const (
	AgentPending AgentStatus = "pending"
	AgentActive  AgentStatus = "active"
	AgentRevoked AgentStatus = "revoked"
)

// Agent is one enrolled agent installation (one Ed25519 key).
type Agent struct {
	ID            string   `json:"id"`
	ProfileID     string   `json:"profile_id"`
	Profile       string   `json:"profile"` // profile name (denormalised for convenience)
	Name          string   `json:"name"`
	NodeID        string   `json:"node_id"`
	NodeName      string   `json:"node_name"`
	Tags          []string `json:"tags"`
	PubKeyEd25519 []byte   `json:"pubkey_ed25519"`
	// Origin is how the row was created; empty means AgentOriginLegacy.
	Origin AgentOrigin `json:"origin,omitempty"`
	// BindUntil: an enrollment-origin agent with no node must bind before this.
	BindUntil   *time.Time  `json:"bind_until,omitempty"`
	Fingerprint string      `json:"fingerprint"` // KeyFingerprint(pub)
	Status      AgentStatus `json:"status"`
	EnrolledBy  string      `json:"enrolled_by,omitempty"` // operator id, or "auto"
	ExpiresAt   *time.Time  `json:"expires_at,omitempty"`  // auto-enrolled key_ttl
	CreatedAt   time.Time   `json:"created_at"`
	LastSeenAt  *time.Time  `json:"last_seen_at,omitempty"`
}

// AgentFilter selects agents. Zero fields match all.
type AgentFilter struct {
	Status    AgentStatus
	ProfileID string
	NodeID    string
}

// Session is an agent or operator session; the token itself is never stored.
type Session struct {
	IDHash      []byte     `json:"-"` // SHA-256(token)
	Kind        CallerKind `json:"kind"`
	PrincipalID string     `json:"principal_id"` // agent_id or operator_id
	NodeID      string     `json:"node_id"`
	KeyFP       string     `json:"key_fp,omitempty"`     // agents
	StepUpAt    *time.Time `json:"step_up_at,omitempty"` // operators
	// CredID is the WebAuthn credential the operator signed in with and
	// StepUpCredID the one behind the last step-up (SEC-7). Empty for agents
	// and for sessions created before the columns existed.
	CredID       []byte    `json:"-"`
	StepUpCredID []byte    `json:"-"`
	ExpiresAt    time.Time `json:"expires_at"`
	CreatedAt    time.Time `json:"created_at"`
}

// SecretKind classifies a secret.
type SecretKind string

const (
	SecretAPIKey   SecretKind = "api_key"
	SecretPassword SecretKind = "password"
	SecretDBAdmin  SecretKind = "db_admin"
	SecretSSHCA    SecretKind = "ssh_ca"
	SecretGeneric  SecretKind = "generic"
)

// DefaultSecretKinds are the kinds an agent may write without listing them.
// db_admin and ssh_ca hold credentials with a large blast radius and must be
// listed under secrets.kinds explicitly. policy.DefaultSecretKinds is this
// same list; it lives here so secretwrite need not import policy (policy.Reach
// is built on secretwrite.ResolveUse).
var DefaultSecretKinds = []SecretKind{SecretAPIKey, SecretPassword, SecretGeneric}

// SecretOrigin says who put a secret into the vault (S26).
type SecretOrigin string

const (
	OriginOperator SecretOrigin = "operator" // created in the console / API by a human (default)
	OriginAgent    SecretOrigin = "agent"    // written by an agent under a `secrets.create` rule
	OriginImport   SecretOrigin = "import"   // written by `tailvault import`
)

// VersionStatus is the lifecycle of one secret version (S26).
type VersionStatus string

const (
	VersionActive   VersionStatus = "active"             // is, or once was, current (rollback target)
	VersionPending  VersionStatus = "pending_activation" // waiting for operator approval; never usable
	VersionRejected VersionStatus = "rejected"           // denied or expired; never becomes current
)

// Secret is secret metadata (no value).
type Secret struct {
	ID   string     `json:"id"`
	Path string     `json:"path"` // unique, e.g. github/pat-acme
	Kind SecretKind `json:"kind"`
	// Origin is who created it; CreatedBy is that principal's id (agent or operator).
	Origin    SecretOrigin `json:"origin,omitempty"`
	CreatedBy string       `json:"created_by,omitempty"`
	// CurrentVersion is the version consumers use; 0 means none is active yet
	// (an agent-created secret still pending activation).
	CurrentVersion int            `json:"current_version"`
	RotatedAt      *time.Time     `json:"rotated_at,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	Metadata       map[string]any `json:"metadata,omitempty"`
}

// SecretVersion is one encrypted value. AAD is SecretAAD(...); AADHash is
// SHA-256 of it, stored to detect row swaps early.
type SecretVersion struct {
	SecretID  string    `json:"secret_id"`
	Version   int       `json:"version"`
	Envelope  Envelope  `json:"envelope"`
	AADHash   []byte    `json:"aad_hash"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	// S26: status (empty = active), keyed fingerprint of the value (safe to
	// show; see secretwrite.Fingerprint) and the activation approval, if any.
	Status      VersionStatus `json:"status,omitempty"`
	Fingerprint string        `json:"fingerprint,omitempty"`
	ApprovalID  string        `json:"approval_id,omitempty"`
	// SEC-10: AADVersion is 2 for versions sealed with SecretAADv2 (0/1 =
	// legacy). WriterProfile is the profile of the agent that wrote the
	// version ("" for operator-written versions); it is bound into the v2 AAD.
	AADVersion    int    `json:"aad_version,omitempty"`
	WriterProfile string `json:"writer_profile,omitempty"`
}

// TrashInfo is the delete record written with a trashed secret. RemovedEntries
// is a JSON list of the policy entries that were removed with it (display
// only; a restore never re-applies them by itself).
type TrashInfo struct {
	At             time.Time
	By             string
	RemovedEntries string
}

// TrashedSecret is a deleted secret waiting in the trash. The embedded Secret
// keeps its original id, path, origin and timestamps.
type TrashedSecret struct {
	Secret
	DeletedAt      time.Time `json:"deleted_at"`
	DeletedBy      string    `json:"deleted_by,omitempty"`
	RemovedEntries string    `json:"removed_entries,omitempty"`
}

// SecretAlias keeps the old path of a moved secret usable until ExpiresAt. It
// is keyed by secret id, so the alias follows the secret through further moves.
type SecretAlias struct {
	OldPath   string    `json:"old_path"`
	SecretID  string    `json:"secret_id"`
	MovedBy   string    `json:"moved_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Live reports whether the alias is still within its grace period at now.
func (a SecretAlias) Live(now time.Time) bool { return now.Before(a.ExpiresAt) }

// Usable reports whether the secret has an active current version.
func (s Secret) Usable() bool { return s.CurrentVersion >= 1 }

// ServiceRecord is a stored service definition (UI-managed services; the
// policy document's services section is merged on top by S7).
type ServiceRecord struct {
	ID        string      `json:"id"`
	Name      string      `json:"name"`
	Spec      ServiceSpec `json:"spec"`
	SecretID  string      `json:"secret_id,omitempty"`
	CreatedAt time.Time   `json:"created_at"`
}

// PolicyDoc is one applied version of the policy YAML.
type PolicyDoc struct {
	Version   int       `json:"version"`
	YAML      []byte    `json:"yaml"`
	SHA256    string    `json:"sha256"` // hex
	AppliedBy string    `json:"applied_by"`
	AppliedAt time.Time `json:"applied_at"`
}

// LeaseFilter selects leases. Zero fields match all.
type LeaseFilter struct {
	AgentID        string
	Status         LeaseStatus
	ExpiringBefore time.Time // active leases with expires_at < this (reaper)
	Limit          int
}

// AuditFilter selects audit events (ascending by seq).
type AuditFilter struct {
	FromSeq int64 // inclusive; 0 = start
	ToSeq   int64 // inclusive; 0 = head
	ActorID string
	Action  string
	Since   time.Time
	Limit   int
}
