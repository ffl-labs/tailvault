// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/ffl-labs/tailvault/internal/contract"
)

const (
	// EnvelopeVersion is the envelope format version emitted by Seal.
	EnvelopeVersion = 1
	// KeySize is the size of MK and DEKs in bytes.
	KeySize   = 32
	nonceSize = 12
	tagSize   = 16

	dekWrapLabel = "tailvault/dek-wrap/v1"
	keyIDLabel   = "tailvault/keyid/v1"

	mkCheckLabel = "tailvault/mk-check/v1"
	mkCheckMsg   = "tailvault mk check"
)

// ErrKeyMismatch is returned by Keyring.Check when a candidate MK does not
// match the stored key-check value.
var ErrKeyMismatch = errors.New("crypto: unwrapped key does not match this vault")

// MKCheckValue returns the key-check value for mk:
// HMAC-SHA256(HKDF(mk, "tailvault/mk-check/v1"), "tailvault mk check").
// It is stored in the system table as mk_check at Initialize and lets every
// path that loads an MK prove the candidate is this vault's key (CRYPTO-1).
func MKCheckValue(mk []byte) ([]byte, error) {
	if len(mk) != KeySize {
		return nil, fmt.Errorf("crypto: master key must be %d bytes, got %d", KeySize, len(mk))
	}
	k, err := hkdf.Key(sha256.New, mk, nil, mkCheckLabel, sha256.Size)
	if err != nil {
		return nil, err
	}
	defer Zero(k)
	h := hmac.New(sha256.New, k)
	h.Write([]byte(mkCheckMsg))
	return h.Sum(nil), nil
}

// CheckDeriver is Check for a holder of a loaded key that exposes only
// Derive (a *Keyring, or anything implementing contract.KeyDeriver). Because
// the check value is HMAC(HKDF(mk, mkCheckLabel), msg) it can be recomputed
// from Derive(mkCheckLabel, 32) without seeing MK. Backup uses it to refuse a
// snapshot from a keyring that predates an MK rotation.
func CheckDeriver(d contract.KeyDeriver, want []byte) error {
	k, err := d.Derive(mkCheckLabel, sha256.Size)
	if err != nil {
		return err
	}
	defer Zero(k)
	h := hmac.New(sha256.New, k)
	h.Write([]byte(mkCheckMsg))
	if got := h.Sum(nil); len(want) != len(got) || subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrKeyMismatch
	}
	return nil
}

// Check reports whether mk matches the stored key-check value want, in
// constant time. It never loads mk into the keyring and may be called on a
// sealed or zero-value Keyring. Callers MUST call it before Unlock.
func (k *Keyring) Check(mk, want []byte) error {
	got, err := MKCheckValue(mk)
	if err != nil {
		return ErrKeyMismatch
	}
	if len(want) != len(got) || subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrKeyMismatch
	}
	return nil
}

// ErrDecrypt is returned for any failure to open an envelope (bad AAD,
// tampering, wrong key, malformed layout). It is deliberately uninformative.
var ErrDecrypt = errors.New("crypto: cannot decrypt envelope")

// Keyring implements contract.Keyring, Unsealer and KeyDeriver. It starts sealed.
type Keyring struct {
	mu     sync.RWMutex
	mk     []byte
	keyID  string
	locked bool // mlock succeeded
	// mkAEAD is the AES-GCM for mk, built once at Unlock and dropped at Lock
	// (CRYPTO-7): no per-call key schedule. The stdlib expands the AES key
	// schedule on the Go heap, outside the mlocked mk buffer, so dropping the
	// reference (not zeroing it) is the best Go allows; the process is also
	// non-dumpable with core dumps off (internal/hardening).
	mkAEAD cipher.AEAD
}

var (
	_ contract.Keyring    = (*Keyring)(nil)
	_ contract.Unsealer   = (*Keyring)(nil)
	_ contract.KeyDeriver = (*Keyring)(nil)
)

// NewKeyring returns a sealed Keyring.
func NewKeyring() *Keyring { return &Keyring{} }

// GenerateMK returns a fresh random 256-bit master key. Caller should Zero it.
func GenerateMK() ([]byte, error) {
	mk := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, mk); err != nil {
		return nil, fmt.Errorf("crypto: random: %w", err)
	}
	return mk, nil
}

// Unlock copies mk into locked memory and unseals. The caller zeroes its buffer.
func (k *Keyring) Unlock(mk []byte) error {
	if len(mk) != KeySize {
		return fmt.Errorf("crypto: master key must be %d bytes, got %d", KeySize, len(mk))
	}
	id, err := hkdf.Key(sha256.New, mk, nil, keyIDLabel, 8)
	if err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.wipeLocked()
	aead, err := newGCM(mk)
	if err != nil {
		return err
	}
	k.mk = make([]byte, KeySize)
	copy(k.mk, mk)
	k.mkAEAD = aead
	k.locked = lockMem(k.mk)
	k.keyID = hex.EncodeToString(id)
	register(k)
	return nil
}

// liveRings tracks every unlocked Keyring in the process so an in-process MK
// rotation can re-key them (RekeyAll). Entries are removed on Lock.
var liveRings = struct {
	sync.Mutex
	set map[*Keyring]struct{}
}{set: map[*Keyring]struct{}{}}

func register(k *Keyring) {
	liveRings.Lock()
	liveRings.set[k] = struct{}{}
	liveRings.Unlock()
}

func unregister(k *Keyring) {
	liveRings.Lock()
	delete(liveRings.set, k)
	liveRings.Unlock()
}

// RekeyAll replaces the MK in every keyring of this process that currently
// holds the key with ID oldKeyID. RotateMK calls it after the database commit
// so a long-lived process (the server, a backup scheduler) keeps working
// against the rotated database instead of sealing under a retired key. It
// returns the number of keyrings re-keyed. Other processes must be restarted.
func RekeyAll(oldKeyID string, newMK []byte) int {
	liveRings.Lock()
	rings := make([]*Keyring, 0, len(liveRings.set))
	for k := range liveRings.set {
		rings = append(rings, k)
	}
	liveRings.Unlock()
	n := 0
	for _, k := range rings {
		k.mu.RLock()
		match := k.mk != nil && k.keyID == oldKeyID
		k.mu.RUnlock()
		if match && k.rekey(oldKeyID, newMK) {
			n++
		}
	}
	return n
}

func (k *Keyring) rekey(oldKeyID string, newMK []byte) bool {
	id, err := hkdf.Key(sha256.New, newMK, nil, keyIDLabel, 8)
	if err != nil || len(newMK) != KeySize {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.mk == nil || k.keyID != oldKeyID {
		return false
	}
	aead, err := newGCM(newMK)
	if err != nil {
		return false
	}
	k.wipeLocked()
	k.mk = make([]byte, KeySize)
	copy(k.mk, newMK)
	k.mkAEAD = aead
	k.locked = lockMem(k.mk)
	k.keyID = hex.EncodeToString(id)
	register(k)
	return true
}

// Lock zeroes MK and seals the keyring.
func (k *Keyring) Lock() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.wipeLocked()
}

func (k *Keyring) wipeLocked() {
	unregister(k)
	if k.mk != nil {
		Zero(k.mk)
		if k.locked {
			unlockMem(k.mk)
		}
	}
	k.mk, k.keyID, k.locked, k.mkAEAD = nil, "", false, nil
}

// Sealed reports whether no MK is loaded.
func (k *Keyring) Sealed() bool {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.mk == nil
}

// KeyID identifies the loaded MK ("" while sealed).
func (k *Keyring) KeyID() string {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.keyID
}

// MemoryLocked reports whether mlock succeeded for the loaded MK.
func (k *Keyring) MemoryLocked() bool {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.locked
}

func sealedErr() error { return contract.NewProblem(contract.CodeSealed, "") }

func newGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// dekAAD binds the wrapped DEK to the same row context as the ciphertext.
func dekAAD(aad []byte) []byte {
	out := make([]byte, 0, len(dekWrapLabel)+len(aad))
	out = append(out, dekWrapLabel...)
	return append(out, aad...)
}

// Seal encrypts pt under a fresh DEK (AES-256-GCM, random 96-bit nonce, aad
// authenticated) and wraps the DEK under MK. WrappedDEK = nonce(12)‖ct‖tag.
func (k *Keyring) Seal(aad, pt []byte) (contract.Envelope, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.mk == nil {
		return contract.Envelope{}, sealedErr()
	}
	dek := make([]byte, KeySize)
	defer Zero(dek)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return contract.Envelope{}, fmt.Errorf("crypto: random: %w", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return contract.Envelope{}, fmt.Errorf("crypto: random: %w", err)
	}
	dg, err := newGCM(dek)
	if err != nil {
		return contract.Envelope{}, err
	}
	ct := dg.Seal(nil, nonce, pt, aad)

	wnonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, wnonce); err != nil {
		return contract.Envelope{}, fmt.Errorf("crypto: random: %w", err)
	}
	wrapped := k.mkAEAD.Seal(wnonce, wnonce, dek, dekAAD(aad))
	return contract.Envelope{
		Version: EnvelopeVersion, KeyID: k.keyID,
		WrappedDEK: wrapped, Nonce: nonce, Ciphertext: ct,
	}, nil
}

// Open verifies and decrypts e under aad. Any failure other than sealed
// returns ErrDecrypt.
func (k *Keyring) Open(aad []byte, e contract.Envelope) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.mk == nil {
		return nil, sealedErr()
	}
	if e.Version != EnvelopeVersion ||
		subtle.ConstantTimeCompare([]byte(e.KeyID), []byte(k.keyID)) != 1 ||
		len(e.Nonce) != nonceSize ||
		len(e.WrappedDEK) != nonceSize+KeySize+tagSize ||
		len(e.Ciphertext) < tagSize {
		return nil, ErrDecrypt
	}
	dek, err := k.mkAEAD.Open(nil, e.WrappedDEK[:nonceSize], e.WrappedDEK[nonceSize:], dekAAD(aad))
	if err != nil {
		return nil, ErrDecrypt
	}
	defer Zero(dek)
	dg, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	pt, err := dg.Open(nil, e.Nonce, e.Ciphertext, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// WithMasterKey calls fn with a copy of the loaded master key and zeroes the
// copy when fn returns. fn must not retain, log or return the slice. It exists
// for the one operation that must hand MK to keyd again (re-wrap after a
// recovery-kit unseal); it fails with the sealed problem while sealed.
func (k *Keyring) WithMasterKey(fn func(mk []byte) error) error {
	k.mu.RLock()
	if k.mk == nil {
		k.mu.RUnlock()
		return sealedErr()
	}
	cp := make([]byte, len(k.mk))
	copy(cp, k.mk)
	k.mu.RUnlock()
	defer Zero(cp)
	return fn(cp)
}

// Derive returns n bytes of HKDF-SHA256(MK, info=label), e.g.
// Derive(contract.AuditKeyLabel, 32).
func (k *Keyring) Derive(label string, n int) ([]byte, error) {
	if n <= 0 || n > 255*sha256.Size {
		return nil, fmt.Errorf("crypto: invalid derive length %d", n)
	}
	if label == "" {
		return nil, errors.New("crypto: empty derive label")
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.mk == nil {
		return nil, sealedErr()
	}
	return hkdf.Key(sha256.New, k.mk, nil, label, n)
}
