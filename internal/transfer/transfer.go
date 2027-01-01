// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package transfer is the file format of an encrypted folder transfer between
// two vaults: a set of secrets (path, kind, metadata, value) sealed to one age
// recipient. It is pure (no store, no keys of a vault, no network).
//
// The backup format (internal/backup) is not reusable for this: its file key is
// derived from one vault's master key, so only that vault can open it. A
// transfer file is sealed to a per-transfer age X25519 recipient that the
// destination operator generates, so the source vault never holds anything that
// can open it again and the destination needs nothing from the source.
//
// age authenticates the whole stream, so an edit of the file fails decryption.
// It does not prove who made the file: anyone who knows the public recipient can
// make a valid one. The operator binds the file to the source by comparing its
// SHA-256 (Digest) with the one the source printed.
package transfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// Format limits.
const (
	// FormatVersion is the payload format written and the newest one read.
	FormatVersion = 1
	// MaxItems bounds one transfer (one passkey, one transaction, one audit event).
	MaxItems = 1000
	// MaxBatchBytes bounds the JSON encoding of the items of one transfer. The
	// import endpoint has its own body limit of MaxBatchBytes + BodySlack, and
	// export enforces MaxBatchBytes, so no file is made that cannot be imported.
	MaxBatchBytes = 8 << 20
	// BodySlack is the room the import request has for its fixed fields.
	BodySlack = 64 << 10
	// MaxFileBytes bounds a transfer file before it is decrypted.
	MaxFileBytes = MaxBatchBytes + 2<<20
	// MaxValueBytes is the per-secret value limit (the same as secret create).
	MaxValueBytes = 64 << 10
	// DefaultExpiry and MaxExpiry bound the validity the importer accepts.
	DefaultExpiry = 24 * time.Hour
	MaxExpiry     = 72 * time.Hour
	MinExpiry     = time.Minute

	maxMetadataBytes = 4 << 10
	maxMetadataKeys  = 16
)

// Reserved metadata keys: the destination sets them on every imported secret
// and overwrites whatever the file carried.
const (
	MetaSource     = "source"
	MetaOrigin     = "import_origin"
	MetaTransferID = "transfer_id"
	SourceValue    = "transfer"
)

// Item is one secret of a transfer.
type Item struct {
	Path     string              `json:"path"`
	Kind     contract.SecretKind `json:"kind"`
	Metadata map[string]any      `json:"metadata,omitempty"`
	Value    string              `json:"value"`
	// AgentWritten marks a secret whose current value an agent wrote.
	AgentWritten bool `json:"agent_written,omitempty"`
}

// Payload is the JSON inside the age envelope.
type Payload struct {
	Format        int       `json:"format"`
	SourceVersion string    `json:"source_version,omitempty"`
	TransferID    string    `json:"transfer_id"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	SourcePrefix  string    `json:"source_prefix"`
	Items         []Item    `json:"items"`
}

// UnsupportedVersionError reports a payload format this build cannot read.
type UnsupportedVersionError struct{ Got, Max int }

func (e *UnsupportedVersionError) Error() string {
	if e.Got > e.Max {
		return fmt.Sprintf("transfer: file format version %d is newer than this tailvault supports (1..%d); upgrade tailvault to import it", e.Got, e.Max)
	}
	return fmt.Sprintf("transfer: file has an unknown or invalid format version %d (this tailvault supports 1..%d); the file is not a valid tailvault transfer", e.Got, e.Max)
}

// ErrDecrypt is the only thing a failed decryption says: the wrong identity, a
// file that was edited and a file that is not a transfer look the same.
var ErrDecrypt = errors.New("transfer: cannot decrypt the file: wrong identity file, or the file is damaged or not a transfer file")

// ErrExpired is returned for a file past its expires_at.
var ErrExpired = errors.New("transfer: the file has expired; ask the source operator for a new export")

// GenerateIdentity makes a new per-transfer age identity.
//
// The key is an age X25519 key on purpose: it is made for one transfer, the file is valid for at most 72 hours
// and is deleted after the import, and a 62-character public key is one an operator can read out and check.
// A post-quantum hybrid key would make the recipient about 2000 characters long.
func GenerateIdentity() (*age.X25519Identity, error) {
	//lint:ignore SA1019 per-transfer throw-away key; see above
	return age.GenerateX25519Identity()
}

// ParseRecipient parses a public age recipient ("age1...").
func ParseRecipient(s string) (*age.X25519Recipient, error) {
	//lint:ignore SA1019 per-transfer throw-away key; see GenerateIdentity
	r, err := age.ParseX25519Recipient(strings.TrimSpace(s))
	if err != nil {
		return nil, errors.New("transfer: the recipient is not a valid age public key (age1...)")
	}
	return r, nil
}

// ParseIdentity reads the identity from the text of an identity file (comment
// lines are ignored). Exactly one X25519 identity is expected.
func ParseIdentity(b []byte) (*age.X25519Identity, error) {
	var found *age.X25519Identity
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if found != nil {
			return nil, errors.New("transfer: the identity file holds more than one key")
		}
		id, err := age.ParseX25519Identity(line)
		if err != nil {
			return nil, errors.New("transfer: the identity file is not an age identity")
		}
		found = id
	}
	if found == nil {
		return nil, errors.New("transfer: the identity file holds no key")
	}
	return found, nil
}

// RecipientFingerprint is a short, public fingerprint of a recipient for audit
// entries and screens (not secret: the recipient is public).
func RecipientFingerprint(recipient string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(recipient)))
	return hex.EncodeToString(sum[:8])
}

// Digest is the SHA-256 of a transfer file, lower-case hex.
func Digest(file []byte) string {
	sum := sha256.Sum256(file)
	return hex.EncodeToString(sum[:])
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// ValidDigest reports whether s is a lower-case hex SHA-256.
func ValidDigest(s string) bool { return isLowerHex(s, 64) }

// ValidID reports whether s is a transfer id (32 lower-case hex digits).
func ValidID(s string) bool { return isLowerHex(s, 32) }

// ItemsSize is the size of the JSON encoding of items, the quantity MaxBatchBytes
// bounds. The import request carries the same encoding.
func ItemsSize(items []Item) (int, error) {
	b, err := json.Marshal(items)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

// FinalMetadata is the metadata a destination stores for an item: the file's
// metadata with the reserved keys replaced. It applies the limits secret create
// applies (16 keys, 4 KiB as JSON; metadata may not contain the value), so export
// can refuse what the import would refuse.
func FinalMetadata(md map[string]any, transferID, value string) (map[string]any, error) {
	out := make(map[string]any, len(md)+3)
	for k, v := range md {
		out[k] = v
	}
	out[MetaSource] = SourceValue
	out[MetaOrigin] = "transfer:" + transferID
	out[MetaTransferID] = transferID
	if len(out) > maxMetadataKeys {
		return nil, errors.New("at most 16 metadata keys (three are set by the transfer)")
	}
	b, err := json.Marshal(out)
	if err != nil || len(b) > maxMetadataBytes {
		return nil, errors.New("metadata must be JSON of at most 4 KiB")
	}
	if len(value) >= 8 && strings.Contains(string(b), value) {
		return nil, errors.New("metadata must not contain the secret value")
	}
	return out, nil
}

// CheckValue applies the value limits of secret create.
func CheckValue(v string) error {
	if v == "" || len(v) > MaxValueBytes {
		return fmt.Errorf("a value must be 1..%d bytes", MaxValueBytes)
	}
	return nil
}

// Encrypt seals p to the recipient and returns the file.
func Encrypt(p Payload, recipient string) ([]byte, error) {
	rc, err := ParseRecipient(recipient)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, errors.New("transfer: cannot encode the payload")
	}
	defer wipe(raw)
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, rc)
	if err != nil {
		return nil, errors.New("transfer: cannot start encryption")
	}
	if _, err := w.Write(raw); err != nil {
		return nil, errors.New("transfer: cannot encrypt")
	}
	if err := w.Close(); err != nil {
		return nil, errors.New("transfer: cannot finish encryption")
	}
	return buf.Bytes(), nil
}

// Decrypt opens a transfer file. Every failure to open it is ErrDecrypt. The
// payload is checked for shape (Validate) but not for expiry or paths.
func Decrypt(file []byte, id *age.X25519Identity) (Payload, error) {
	var p Payload
	if len(file) > MaxFileBytes {
		return p, ErrDecrypt
	}
	r, err := age.Decrypt(bytes.NewReader(file), id)
	if err != nil {
		return p, ErrDecrypt
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxBatchBytes+BodySlack+1))
	defer wipe(raw)
	if err != nil || len(raw) > MaxBatchBytes+BodySlack {
		return p, ErrDecrypt
	}
	var head struct {
		Format int `json:"format"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return p, ErrDecrypt
	}
	if head.Format < 1 || head.Format > FormatVersion {
		return p, &UnsupportedVersionError{Got: head.Format, Max: FormatVersion}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil || dec.More() {
		return Payload{}, ErrDecrypt
	}
	if err := p.Validate(); err != nil {
		return Payload{}, err
	}
	return p, nil
}

// Validate checks the shape of a decrypted payload.
func (p Payload) Validate() error {
	if !ValidID(p.TransferID) {
		return errors.New("transfer: the file carries no valid transfer id")
	}
	if len(p.Items) == 0 || len(p.Items) > MaxItems {
		return fmt.Errorf("transfer: a file holds 1..%d secrets", MaxItems)
	}
	if p.ExpiresAt.IsZero() || p.CreatedAt.IsZero() || !p.ExpiresAt.After(p.CreatedAt) || p.ExpiresAt.Sub(p.CreatedAt) > MaxExpiry {
		return errors.New("transfer: the file carries an invalid validity period")
	}
	n, err := ItemsSize(p.Items)
	if err != nil || n > MaxBatchBytes {
		return errors.New("transfer: the file is larger than this tailvault imports")
	}
	seen := make(map[string]bool, len(p.Items))
	for _, it := range p.Items {
		if seen[it.Path] {
			return errors.New("transfer: the file names a path twice")
		}
		seen[it.Path] = true
		if err := CheckValue(it.Value); err != nil {
			return errors.New("transfer: " + err.Error())
		}
	}
	return nil
}

// CheckExpiry returns ErrExpired for a file past its expires_at. It guards
// against importing a forgotten file by mistake; it is not a protection against
// someone who holds the identity file. Deleting the identity file is.
func (p Payload) CheckExpiry(now time.Time) error {
	if !now.Before(p.ExpiresAt) {
		return ErrExpired
	}
	return nil
}

// Strip removes prefix (a folder, ending in "/") from path.
func Strip(path, prefix string) (string, bool) {
	if prefix == "" || !strings.HasSuffix(prefix, "/") || !strings.HasPrefix(path, prefix) {
		return "", false
	}
	n := strings.TrimPrefix(path, prefix)
	return n, n != ""
}

// ValidPrefix reports whether p names a folder: valid path segments, ending in "/".
func ValidPrefix(p string) bool {
	return strings.HasSuffix(p, "/") && secretwrite.ValidPath(strings.TrimSuffix(p, "/"))
}

// Restricted reports whether path is under restricted/.
func Restricted(path string) bool { return strings.Split(path, "/")[0] == "restricted" }

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
