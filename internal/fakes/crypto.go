// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package fakes

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"sync"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Keyring is a functional AES-256-GCM keyring. It is not the S1 envelope
// format; only round-trip behaviour is meant to match.
type Keyring struct {
	mu sync.RWMutex
	mk []byte
}

// NewKeyring returns an unsealed keyring with a random MK.
func NewKeyring() *Keyring {
	mk := make([]byte, 32)
	_, _ = rand.Read(mk)
	return &Keyring{mk: mk}
}

// NewSealedKeyring returns a sealed keyring.
func NewSealedKeyring() *Keyring { return &Keyring{} }

func (k *Keyring) Sealed() bool {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.mk == nil
}

func (k *Keyring) Unlock(mk []byte) error {
	if len(mk) != 32 {
		return errors.New("fakes.Keyring: MK must be 32 bytes")
	}
	k.mu.Lock()
	k.mk = bytes.Clone(mk)
	k.mu.Unlock()
	return nil
}

func (k *Keyring) Lock() {
	k.mu.Lock()
	clear(k.mk)
	k.mk = nil
	k.mu.Unlock()
}

func (k *Keyring) Derive(label string, n int) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.mk == nil {
		return nil, contract.NewProblem(contract.CodeSealed, "")
	}
	return hkdf.Key(sha256.New, k.mk, nil, label, n)
}

func gcmSeal(key, aad, pt []byte) (nonce, ct []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, g.NonceSize())
	_, _ = rand.Read(nonce)
	return nonce, g.Seal(nil, nonce, pt, aad), nil
}

func gcmOpen(key, aad, nonce, ct []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != g.NonceSize() {
		return nil, errors.New("bad nonce")
	}
	return g.Open(nil, nonce, ct, aad)
}

func (k *Keyring) Seal(aad, pt []byte) (contract.Envelope, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.mk == nil {
		return contract.Envelope{}, contract.NewProblem(contract.CodeSealed, "")
	}
	dek := make([]byte, 32)
	_, _ = rand.Read(dek)
	defer clear(dek)
	dn, wrapped, err := gcmSeal(k.mk, nil, dek)
	if err != nil {
		return contract.Envelope{}, err
	}
	n, ct, err := gcmSeal(dek, aad, pt)
	if err != nil {
		return contract.Envelope{}, err
	}
	return contract.Envelope{Version: 1, KeyID: "fake", WrappedDEK: append(dn, wrapped...), Nonce: n, Ciphertext: ct}, nil
}

func (k *Keyring) Open(aad []byte, e contract.Envelope) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.mk == nil {
		return nil, contract.NewProblem(contract.CodeSealed, "")
	}
	if len(e.WrappedDEK) < 12 {
		return nil, errors.New("fakes.Keyring: bad envelope")
	}
	dek, err := gcmOpen(k.mk, nil, e.WrappedDEK[:12], e.WrappedDEK[12:])
	if err != nil {
		return nil, errors.New("fakes.Keyring: unwrap failed")
	}
	defer clear(dek)
	pt, err := gcmOpen(dek, aad, e.Nonce, e.Ciphertext)
	if err != nil {
		return nil, errors.New("fakes.Keyring: open failed")
	}
	return pt, nil
}

// KeyService is an in-memory keyd. Set Down to simulate keyd being unreachable.
type KeyService struct {
	mu          sync.Mutex
	kek         []byte
	Down        bool
	Checkpoints []contract.Checkpoint
	AuditKey    []byte // pinned by RegisterAuditKey
	UnwrapCalls int
}

// NewKeyService returns a keyd fake with a random KEK.
func NewKeyService() *KeyService {
	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	return &KeyService{kek: kek}
}

func (k *KeyService) down() error {
	if k.Down {
		return contract.NewProblem(contract.CodeSealed, "keyd unreachable")
	}
	return nil
}

func (k *KeyService) Wrap(_ context.Context, pt []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.down(); err != nil {
		return nil, err
	}
	n, ct, err := gcmSeal(k.kek, []byte("keyd"), pt)
	if err != nil {
		return nil, err
	}
	return append(n, ct...), nil
}

func (k *KeyService) Unwrap(_ context.Context, ct []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.UnwrapCalls++
	if err := k.down(); err != nil {
		return nil, err
	}
	if len(ct) < 12 {
		return nil, errors.New("fakes.KeyService: bad ciphertext")
	}
	return gcmOpen(k.kek, []byte("keyd"), ct[:12], ct[12:])
}

func (k *KeyService) Checkpoint(_ context.Context, cp contract.Checkpoint) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.down(); err != nil {
		return err
	}
	k.Checkpoints = append(k.Checkpoints, cp)
	if len(k.Checkpoints) > 10000 {
		k.Checkpoints = k.Checkpoints[len(k.Checkpoints)-10000:]
	}
	return nil
}

// LatestCheckpoint returns the highest-seq witnessed checkpoint.
func (k *KeyService) LatestCheckpoint(context.Context) (contract.Checkpoint, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.down(); err != nil {
		return contract.Checkpoint{}, err
	}
	if len(k.Checkpoints) == 0 {
		return contract.Checkpoint{}, contract.ErrNotFound
	}
	return k.Checkpoints[len(k.Checkpoints)-1], nil
}

// RegisterAuditKey pins the key on first use and refuses a different one.
func (k *KeyService) RegisterAuditKey(_ context.Context, pub []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.down(); err != nil {
		return err
	}
	if k.AuditKey != nil && string(k.AuditKey) != string(pub) {
		return contract.NewProblem(contract.CodeInvalidRequest, "audit key already pinned")
	}
	k.AuditKey = append([]byte(nil), pub...)
	return nil
}

// RotateAuditKey moves the pin after an authenticated transition, like keyd.
func (k *KeyService) RotateAuditKey(_ context.Context, rec contract.AuditKeyTransition) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.down(); err != nil {
		return err
	}
	switch {
	case k.AuditKey == nil || string(k.AuditKey) == string(rec.NewPub):
	case string(k.AuditKey) != string(rec.OldPub):
		return contract.NewProblem(contract.CodeInvalidRequest, "audit key transition does not start at the pinned key")
	case !rec.Verify():
		return contract.NewProblem(contract.CodeInvalidRequest, "audit key transition signature does not verify")
	}
	k.AuditKey = append([]byte(nil), rec.NewPub...)
	return nil
}

// RebaseCheckpoint replaces the witnessed head when rec names it exactly.
func (k *KeyService) RebaseCheckpoint(_ context.Context, rec contract.RebaseRecord) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.down(); err != nil {
		return err
	}
	n := len(k.Checkpoints)
	if n == 0 || k.Checkpoints[n-1].Seq != rec.PrevSeq || string(k.Checkpoints[n-1].RootHash) != string(rec.PrevRoot) {
		return contract.NewProblem(contract.CodeInvalidRequest, "rebase does not name the witnessed head")
	}
	k.Checkpoints = append(k.Checkpoints, contract.Checkpoint{Seq: rec.Seq, RootHash: rec.RootHash, Signature: rec.Signature, CreatedAt: rec.CreatedAt})
	return nil
}

func (k *KeyService) Health(context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.down()
}
