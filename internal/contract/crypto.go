// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract

import (
	"context"
	"encoding/binary"
	"time"
)

// Envelope is one sealed plaintext (SPEC §3): a fresh 256-bit DEK encrypts
// exactly one plaintext with AES-256-GCM; the DEK is wrapped by MK.
// The byte layout of WrappedDEK is owned by S1 (it includes its own nonce).
type Envelope struct {
	Version    uint8  `json:"v"`     // envelope format version (S1 starts at 1)
	KeyID      string `json:"kid"`   // identifies the MK generation that wrapped the DEK
	WrappedDEK []byte `json:"dek"`   // DEK sealed under MK
	Nonce      []byte `json:"nonce"` // 96-bit GCM nonce for Ciphertext
	Ciphertext []byte `json:"ct"`    // plaintext sealed under DEK, tag appended
}

// Keyring seals and opens secret values with the in-memory master key (S1).
// While sealed, Seal/Open return a *Problem with CodeSealed.
type Keyring interface {
	Seal(aad, pt []byte) (Envelope, error)
	Open(aad []byte, e Envelope) ([]byte, error)
	Sealed() bool
}

// Unsealer is implemented by the Keyring to move between sealed and
// unsealed (driven by the S3 unseal state machine). Unlock copies mk; the
// caller zeroes its own buffer.
type Unsealer interface {
	Unlock(mk []byte) error
	Lock()
}

// KeyDeriver derives purpose-bound subkeys from MK with HKDF-SHA256, e.g.
// Derive(AuditKeyLabel, 32) for the audit checkpoint Ed25519 seed.
type KeyDeriver interface {
	Derive(label string, n int) ([]byte, error)
}

// KeyService is the server's client view of keyd (S3): it wraps/unwraps MK
// under the KEK and witnesses audit checkpoints.
// keyd HTTP surface: POST /v1/wrap, POST /v1/unwrap, POST /v1/checkpoint,
// POST /v1/audit-key, GET /v1/checkpoints/latest, GET /v1/health.
type KeyService interface {
	Wrap(ctx context.Context, pt []byte) ([]byte, error)
	Unwrap(ctx context.Context, ct []byte) ([]byte, error)
	Checkpoint(ctx context.Context, cp Checkpoint) error
	// LatestCheckpoint returns the witnessed checkpoint with the highest seq,
	// or an error matching ErrNotFound when keyd has witnessed none.
	LatestCheckpoint(ctx context.Context) (Checkpoint, error)
	// RegisterAuditKey pins the vault's audit-checkpoint Ed25519 public key
	// in keyd (first registration wins; a different key is refused).
	RegisterAuditKey(ctx context.Context, pub []byte) error
	// RotateAuditKey moves the pinned audit key to rec.NewPub after an MK
	// rotation. keyd verifies rec.Signature under the key it has pinned
	// (rec.OldPub must equal it); a key it has not pinned yet is treated as a
	// first registration. Replaying an already-applied transition is a no-op.
	RotateAuditKey(ctx context.Context, rec AuditKeyTransition) error
	// RebaseCheckpoint moves the witnessed head to rec after an accepted
	// restore rollback. keyd verifies the signature under the pinned audit
	// key and that rec.PrevSeq/PrevRoot is exactly the current head.
	RebaseCheckpoint(ctx context.Context, rec RebaseRecord) error
	Health(ctx context.Context) error
}

// SecretAAD is the canonical AAD for a secret version:
// secret_id ‖ version ‖ kind ‖ created_at, each field length-prefixed
// (uint32 big-endian) so concatenation is unambiguous. created_at is encoded
// as Unix nanoseconds (UTC). S1 and S2 must both use this function.
func SecretAAD(secretID string, version int, kind SecretKind, createdAt time.Time) []byte {
	var buf []byte
	put := func(b []byte) {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(b)))
		buf = append(buf, b...)
	}
	put([]byte("tailvault/secret/v1"))
	put([]byte(secretID))
	put(binary.BigEndian.AppendUint64(nil, uint64(version)))
	put([]byte(kind))
	put(binary.BigEndian.AppendUint64(nil, uint64(createdAt.UTC().UnixNano())))
	return buf
}

// SecretAADVersion2 is the SecretVersion.AADVersion of versions sealed with
// SecretAADv2. A stored AADVersion of 0 or 1 means the original SecretAAD
// (rows written before SEC-10).
const SecretAADVersion2 = 2

// SecretAADv2 is the AAD of every version written from SEC-10 on. On top of
// the v1 fields it binds each column the vault later uses to decide who may
// receive the value: the secret path, its origin, the version author
// (created_by) and the writer's profile. Anyone who edits those columns in
// vault.db without the master key makes the envelope fail to open. Origin is
// normalised ("" means operator). Fields are length-prefixed like v1.
func SecretAADv2(secretID string, version int, kind SecretKind, createdAt time.Time, path string, origin SecretOrigin, createdBy, writerProfile string) []byte {
	if origin == "" {
		origin = OriginOperator
	}
	var buf []byte
	put := func(b []byte) {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(b)))
		buf = append(buf, b...)
	}
	put([]byte("tailvault/secret/v2"))
	put([]byte(secretID))
	put(binary.BigEndian.AppendUint64(nil, uint64(version)))
	put([]byte(kind))
	put(binary.BigEndian.AppendUint64(nil, uint64(createdAt.UTC().UnixNano())))
	put([]byte(path))
	put([]byte(origin))
	put([]byte(createdBy))
	put([]byte(writerProfile))
	return buf
}

// NewVersionAAD is the AAD to seal a new version v of sec with (always v2);
// the caller sets v.AADVersion = SecretAADVersion2.
func NewVersionAAD(sec Secret, v SecretVersion) []byte {
	return SecretAADv2(sec.ID, v.Version, sec.Kind, v.CreatedAt, sec.Path, sec.Origin, v.CreatedBy, v.WriterProfile)
}

// VersionAAD is the AAD a stored version must be opened with: v2 for versions
// sealed under SecretAADv2, the original SecretAAD for legacy rows. The format
// follows the stored AADVersion; raising or lowering it in the database only
// makes Open fail, because the two formats never produce the same bytes.
func VersionAAD(sec Secret, v SecretVersion) []byte {
	if v.AADVersion >= SecretAADVersion2 {
		return NewVersionAAD(sec, v)
	}
	return SecretAAD(sec.ID, v.Version, sec.Kind, v.CreatedAt)
}
