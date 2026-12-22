// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package sshca

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
)

const (
	// MaxTTL is the hard ceiling on certificate lifetime.
	MaxTTL = 10 * time.Minute
	// ClockSkew is how far ValidAfter is backdated.
	ClockSkew = 30 * time.Second
	// SystemKeyCAPub is the system(key) under which the CA public key is kept.
	SystemKeyCAPub = "ssh_ca_pub"
	// CertFile is the Material.Files name for the issued certificate.
	CertFile = "id_ed25519-cert.pub"
	// CAPubFile is the Material.Files name for the CA public key.
	CAPubFile = "tailvault_user_ca.pub"
)

// Options configure a Provider.
type Options struct {
	// ForceCommand is the force-command critical option set on every issued
	// certificate (empty = none). It is provider-wide; LeaseSpec.Role is
	// dynamic-only in the contract and is rejected for ssh_cert.
	ForceCommand string
	// KeyID prefix for certificates; defaults to "tailvault".
	KeyIDPrefix string
}

// Provider is the ssh_cert contract.LeaseProvider.
type Provider struct {
	store contract.Store
	ring  contract.Keyring
	clock contract.Clock
	opts  Options
}

var _ contract.LeaseProvider = (*Provider)(nil)

// New returns a Provider.
func New(store contract.Store, ring contract.Keyring, clock contract.Clock, opts Options) *Provider {
	if opts.KeyIDPrefix == "" {
		opts.KeyIDPrefix = "tailvault"
	}
	return &Provider{store: store, ring: ring, clock: clock, opts: opts}
}

// Kind implements contract.LeaseProvider.
func (p *Provider) Kind() string { return string(contract.LeaseSSHCert) }

// GenerateCA creates a new Ed25519 CA, stores it as an ssh_ca secret at path
// and publishes its public key in system(ssh_ca_pub). It returns the public
// key in authorized_keys format. Fails if path exists.
func GenerateCA(ctx context.Context, store contract.Store, ring contract.Keyring, clock contract.Clock, path, createdBy string) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	defer crypto.Zero(priv)
	blk, err := ssh.MarshalPrivateKey(priv, "tailvault-ssh-ca")
	if err != nil {
		return "", err
	}
	pemBytes := pem.EncodeToMemory(blk)
	defer crypto.Zero(pemBytes)
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", err
	}
	id, err := randHex(16)
	if err != nil {
		return "", err
	}
	now := clock.Now().UTC()
	sec := contract.Secret{ID: id, Path: path, Kind: contract.SecretSSHCA, CurrentVersion: 1, CreatedAt: now, Origin: contract.OriginOperator, CreatedBy: createdBy}
	ver := contract.SecretVersion{SecretID: id, Version: 1, CreatedBy: createdBy, CreatedAt: now, Status: contract.VersionActive, AADVersion: contract.SecretAADVersion2}
	aad := contract.NewVersionAAD(sec, ver)
	env, err := ring.Seal(aad, pemBytes)
	if err != nil {
		return "", err
	}
	ver.Envelope, ver.AADHash = env, sha256Sum(aad)
	if err := store.CreateSecret(ctx, sec, ver); err != nil {
		return "", err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp)))
	if err := store.PutSystem(ctx, SystemKeyCAPub, []byte(line)); err != nil {
		return "", err
	}
	return line, nil
}

// CAPublicKey returns the authorized_keys line of the CA stored at secretPath.
func (p *Provider) CAPublicKey(ctx context.Context, secretPath string) (string, error) {
	signer, err := p.loadCA(ctx, secretPath)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), nil
}

func (p *Provider) loadCA(ctx context.Context, path string) (ssh.Signer, error) {
	if path == "" {
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "ssh_cert lease has no CA secret")
	}
	sec, err := p.store.GetSecretByPath(ctx, path)
	if err != nil {
		return nil, contract.NewProblem(contract.CodeLeaseUnavailable, "ssh CA secret not found")
	}
	if sec.Kind != contract.SecretSSHCA {
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "secret is not of kind ssh_ca")
	}
	v, err := p.store.GetSecretVersion(ctx, sec.ID, sec.CurrentVersion)
	if err != nil {
		return nil, contract.NewProblem(contract.CodeLeaseUnavailable, "ssh CA version unavailable")
	}
	pt, err := p.ring.Open(contract.VersionAAD(sec, v), v.Envelope)
	if err != nil {
		if pr := contract.AsProblem(err); pr.Code == contract.CodeSealed {
			return nil, pr
		}
		return nil, contract.NewProblem(contract.CodeLeaseUnavailable, "ssh CA could not be opened")
	}
	defer crypto.Zero(pt)
	raw, err := ssh.ParseRawPrivateKey(pt)
	if err != nil {
		return nil, contract.NewProblem(contract.CodeLeaseUnavailable, "ssh CA key malformed")
	}
	k, ok := raw.(*ed25519.PrivateKey)
	if !ok {
		return nil, contract.NewProblem(contract.CodeLeaseUnavailable, "ssh CA key is not Ed25519")
	}
	// Signer holds its own copy semantics; zero the parsed key after copying.
	cp := make(ed25519.PrivateKey, len(*k))
	copy(cp, *k)
	crypto.Zero(*k)
	return ssh.NewSignerFromSigner(cp)
}

// Issue signs spec.PublicKey for the caller.
func (p *Provider) Issue(ctx context.Context, c contract.Caller, spec contract.LeaseSpec) (contract.Lease, contract.Material, error) {
	bad := func(m string) (contract.Lease, contract.Material, error) {
		return contract.Lease{}, contract.Material{}, contract.NewProblem(contract.CodeInvalidRequest, m)
	}
	if spec.Mode != contract.LeaseSSHCert {
		return bad("lease mode is not ssh_cert")
	}
	if c.Kind != contract.CallerAgent || c.AgentID == "" {
		return bad("ssh_cert leases are issued to agents only")
	}
	if !c.Addr.IsValid() || c.Addr.IsUnspecified() {
		return bad("caller has no tailnet address")
	}
	principals, err := cleanPrincipals(spec.Principals)
	if err != nil {
		return bad(err.Error())
	}
	if spec.Role != "" {
		return bad("role does not apply to ssh_cert")
	}
	ttl := spec.TTL.D()
	if ttl < 0 {
		return bad("ttl must not be negative")
	}
	if ttl == 0 {
		ttl = MaxTTL
	}
	if ttl > MaxTTL {
		return bad("ttl exceeds the 10m SSH certificate maximum")
	}
	if strings.TrimSpace(spec.PublicKey) == "" {
		return bad("public_key is required for ssh_cert")
	}
	userKey, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(spec.PublicKey))
	if err != nil || len(strings.TrimSpace(string(rest))) != 0 {
		return bad("public_key is not a single authorized_keys-format key")
	}
	if _, isCert := userKey.(*ssh.Certificate); isCert {
		return bad("public_key must be a plain public key, not a certificate")
	}
	switch userKey.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoSKECDSA256:
	case ssh.KeyAlgoRSA:
		if pk, ok := userKey.(ssh.CryptoPublicKey); !ok || rsaBits(pk.CryptoPublicKey()) < 2048 {
			return bad("RSA public_key must be at least 2048 bits")
		}
	default:
		return bad("unsupported public_key type " + userKey.Type())
	}
	forceCmd := p.opts.ForceCommand

	signer, err := p.loadCA(ctx, spec.Secret)
	if err != nil {
		return contract.Lease{}, contract.Material{}, err
	}
	var serialB [8]byte
	if _, err := rand.Read(serialB[:]); err != nil {
		return contract.Lease{}, contract.Material{}, contract.NewProblem(contract.CodeInternal, "")
	}
	serial := binary.BigEndian.Uint64(serialB[:])
	leaseID, err := randHex(16)
	if err != nil {
		return contract.Lease{}, contract.Material{}, contract.NewProblem(contract.CodeInternal, "")
	}
	now := p.clock.Now().UTC()
	exp := now.Add(ttl)
	crit := map[string]string{"source-address": c.Addr.Unmap().String()}
	if forceCmd != "" {
		crit["force-command"] = forceCmd
	}
	cert := &ssh.Certificate{
		Key:             userKey,
		Serial:          serial,
		CertType:        ssh.UserCert,
		KeyId:           fmt.Sprintf("%s:%s:%s", p.opts.KeyIDPrefix, c.AgentID, leaseID),
		ValidPrincipals: principals,
		ValidAfter:      uint64(now.Add(-ClockSkew).Unix()),
		ValidBefore:     uint64(exp.Unix()),
		Permissions:     ssh.Permissions{CriticalOptions: crit, Extensions: map[string]string{}},
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		return contract.Lease{}, contract.Material{}, contract.NewProblem(contract.CodeInternal, "")
	}
	certLine := ssh.MarshalAuthorizedKey(cert)
	caLine := ssh.MarshalAuthorizedKey(signer.PublicKey())
	lease := contract.Lease{
		ID: leaseID, AgentID: c.AgentID, Name: spec.Name, Kind: contract.LeaseSSHCert,
		Target:      strings.Join(principals, ","),
		ExternalRef: fmt.Sprintf("%d", serial),
		Status:      contract.LeaseActive, IssuedAt: now, ExpiresAt: exp,
	}
	mat := contract.Material{
		Env:   map[string]string{"TAILVAULT_SSH_CERT_FILE": CertFile},
		Files: map[string][]byte{CertFile: certLine, CAPubFile: caLine},
	}
	return lease, mat, nil
}

// Revoke is a no-op: SSH certificates cannot be recalled; TTL bounds exposure.
func (p *Provider) Revoke(context.Context, contract.Lease) error { return nil }

func cleanPrincipals(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("ssh_cert lease has no principals")
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		if s == "" || strings.ContainsAny(s, "*?,\n\r \t") {
			// An empty or wildcard principal would make a certificate valid for
			// any account on hosts that accept it.
			return nil, fmt.Errorf("invalid principal %q", s)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, nil
}

func rsaBits(k any) int {
	if r, ok := k.(*rsa.PublicKey); ok {
		return r.N.BitLen()
	}
	return 0
}

func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func sha256Sum(b []byte) []byte { h := sha256.Sum256(b); return h[:] }
