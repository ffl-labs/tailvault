// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// witnessPin is what keyd trusts about the vault that feeds its checkpoint
// witness: the node that holds the unwrap grant (first one to register or to
// push a checkpoint) and the audit public key that node registered.
// Both are trust-on-first-use. To move the vault to a new node, an operator
// deletes the pin file on the keyd host (see docs/SPEC-addendum-security-hardening.md).
type witnessPin struct {
	NodeID string `json:"node_id"`
	// PublicKey is empty until the vault registers its audit key; checkpoints
	// accepted before that are unsigned-by-policy and are marked as such in
	// the SPEC addendum.
	PublicKey []byte `json:"public_key,omitempty"`
}

var (
	errPinNode = errors.New("keyd: checkpoint witness is pinned to another node")
	errPinKey  = errors.New("keyd: audit key already pinned")
	// errPinTransition: a re-pin that does not start at the pinned key or is
	// not signed by it.
	errPinTransition = errors.New("keyd: audit key transition is not signed by the pinned key")
	errBadKeySize    = errors.New("keyd: audit key must be a 32-byte Ed25519 public key")
)

type auditKeyReq struct {
	PublicKey []byte `json:"public_key"`
}

type pinStore struct {
	mu   sync.Mutex
	path string // "" = memory only
	pin  witnessPin
	set  bool
}

func openPinStore(path string) (*pinStore, error) {
	p := &pinStore{path: path}
	if path == "" {
		return p, nil
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &p.pin); err != nil || p.pin.NodeID == "" {
		return nil, errors.New("keyd: witness pin file is corrupt; refusing to start (delete it to re-pin)")
	}
	p.set = true
	return p, nil
}

func (p *pinStore) saveLocked() error {
	if p.path == "" {
		return nil
	}
	b, err := json.Marshal(p.pin)
	if err != nil {
		return err
	}
	tmp := p.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	f, err := os.Open(tmp)
	if err == nil {
		_ = f.Sync()
		f.Close()
	}
	if err := os.Rename(tmp, p.path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(p.path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// admit checks that node may feed the witness and pins it on first use. It
// returns the pinned audit key (nil if not registered yet).
func (p *pinStore) admit(node string) (ed25519.PublicKey, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.set {
		p.pin, p.set = witnessPin{NodeID: node}, true
		if err := p.saveLocked(); err != nil {
			p.set = false
			return nil, err
		}
		return nil, nil
	}
	if p.pin.NodeID != node {
		return nil, errPinNode
	}
	if len(p.pin.PublicKey) == 0 {
		return nil, nil
	}
	return ed25519.PublicKey(append([]byte(nil), p.pin.PublicKey...)), nil
}

// register pins the audit key for node (first registration wins).
func (p *pinStore) register(node string, pub []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return errBadKeySize
	}
	if _, err := p.admit(node); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.pin.PublicKey) != 0 {
		if string(p.pin.PublicKey) != string(pub) {
			return errPinKey
		}
		return nil
	}
	p.pin.PublicKey = append([]byte(nil), pub...)
	if err := p.saveLocked(); err != nil {
		p.pin.PublicKey = nil
		return err
	}
	return nil
}

// rotate moves the pinned audit key after an MK rotation (CRYPTO-5). The
// transition must be signed by the key currently pinned, so nobody who lacks
// the retired audit key can move the pin. A vault that never registered a key
// is treated like a first registration. Replaying a transition that is
// already applied (pin == new key) is a no-op, so a crashed rotation can be
// re-pushed.
func (p *pinStore) rotate(node string, rec contract.AuditKeyTransition) error {
	if len(rec.OldPub) != ed25519.PublicKeySize || len(rec.NewPub) != ed25519.PublicKeySize {
		return errBadKeySize
	}
	cur, err := p.admit(node)
	if err != nil {
		return err
	}
	if cur == nil {
		return p.register(node, rec.NewPub)
	}
	if bytes.Equal(cur, rec.NewPub) {
		return nil
	}
	if !bytes.Equal(cur, rec.OldPub) || !rec.Verify() {
		return errPinTransition
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !bytes.Equal(p.pin.PublicKey, rec.OldPub) {
		return errPinTransition // lost a race with another transition
	}
	prev := p.pin.PublicKey
	p.pin.PublicKey = append([]byte(nil), rec.NewPub...)
	if err := p.saveLocked(); err != nil {
		p.pin.PublicKey = prev
		return err
	}
	return nil
}
