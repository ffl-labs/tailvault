// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package fwdproxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// caAAD binds the sealed CA key to its purpose.
var caAAD = []byte("tailvault/fwdproxy/ca/v1")

// CAStore persists the sealed CA blob. The blob is a Keyring envelope; the
// store never sees the private key in the clear.
type CAStore interface {
	// Load returns the stored blob or ErrNoCA.
	Load() ([]byte, error)
	Save(blob []byte) error
}

// ErrNoCA is returned by CAStore.Load when no CA has been created yet.
var ErrNoCA = errors.New("fwdproxy: no CA stored")

// FileCAStore keeps the sealed CA in one 0600 file.
type FileCAStore struct{ Path string }

func (f FileCAStore) Load() ([]byte, error) {
	b, err := os.ReadFile(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoCA
	}
	return b, err
}

func (f FileCAStore) Save(blob []byte) error {
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o700); err != nil {
		return err
	}
	tmp := f.Path + ".tmp"
	if err := os.WriteFile(tmp, blob, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.Path)
}

// MemCAStore is an in-memory CAStore (tests, ephemeral installs).
type MemCAStore struct {
	mu   sync.Mutex
	blob []byte
}

func (m *MemCAStore) Load() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.blob == nil {
		return nil, ErrNoCA
	}
	return append([]byte(nil), m.blob...), nil
}

func (m *MemCAStore) Save(b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.blob = append([]byte(nil), b...)
	return nil
}

// authority is the per-install CA. The private key is an unexported field and
// no method returns it: it can only sign leaf certificates in this package.
type authority struct {
	cert    *x509.Certificate
	certPEM []byte
	key     *ecdsa.PrivateKey

	leafKey *ecdsa.PrivateKey // shared, in-memory only
	mu      sync.Mutex
	leaves  map[string]*leaf
}

type leaf struct {
	der      []byte
	notAfter time.Time
}

// loadOrCreateCA opens the sealed CA or generates and seals a new one.
func loadOrCreateCA(st CAStore, kr contract.Keyring, now time.Time) (*authority, error) {
	blob, err := st.Load()
	switch {
	case err == nil:
		var env contract.Envelope
		if err := json.Unmarshal(blob, &env); err != nil {
			return nil, fmt.Errorf("fwdproxy: stored CA is corrupt: %w", err)
		}
		pt, err := kr.Open(caAAD, env)
		if err != nil {
			return nil, fmt.Errorf("fwdproxy: open stored CA: %w", err)
		}
		defer clear(pt)
		return parseCA(pt)
	case errors.Is(err, ErrNoCA):
	default:
		return nil, err
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Tailvault forward-proxy CA", Organization: []string{"Tailvault"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(2, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	defer clear(keyDER)
	pt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pt = append(pt, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...)
	defer clear(pt)
	env, err := kr.Seal(caAAD, pt)
	if err != nil {
		return nil, fmt.Errorf("fwdproxy: seal CA: %w", err)
	}
	out, _ := json.Marshal(env)
	if err := st.Save(out); err != nil {
		return nil, err
	}
	return parseCA(pt)
}

func parseCA(pemData []byte) (*authority, error) {
	var cert *x509.Certificate
	var key *ecdsa.PrivateKey
	var certPEM []byte
	rest := pemData
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		var err error
		switch blk.Type {
		case "CERTIFICATE":
			if cert, err = x509.ParseCertificate(blk.Bytes); err != nil {
				return nil, err
			}
			certPEM = pem.EncodeToMemory(blk)
		case "EC PRIVATE KEY":
			if key, err = x509.ParseECPrivateKey(blk.Bytes); err != nil {
				return nil, err
			}
		}
	}
	if cert == nil || key == nil {
		return nil, errors.New("fwdproxy: stored CA incomplete")
	}
	lk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &authority{cert: cert, certPEM: certPEM, key: key, leafKey: lk, leaves: map[string]*leaf{}}, nil
}

// leafFor returns a short-lived leaf certificate DER for host, signed by the CA.
func (a *authority) leafFor(host string, now time.Time) ([]byte, *ecdsa.PrivateKey, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if l, ok := a.leaves[host]; ok && l.notAfter.Sub(now) > time.Hour {
		return l.der, a.leafKey, nil
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &a.leafKey.PublicKey, a.key)
	if err != nil {
		return nil, nil, err
	}
	a.leaves[host] = &leaf{der: der, notAfter: tmpl.NotAfter}
	return der, a.leafKey, nil
}
