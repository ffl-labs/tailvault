// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package sshca_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/lease/sshca"
)

const caPath = "ssh/ca"

type env struct {
	p     *sshca.Provider
	clock *fakes.Clock
	store *fakes.Store
	ring  *fakes.Keyring
	caPub string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{clock: fakes.NewClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)), store: fakes.NewStore(), ring: fakes.NewKeyring()}
	pub, err := sshca.GenerateCA(context.Background(), e.store, e.ring, e.clock, caPath, "test")
	if err != nil {
		t.Fatal(err)
	}
	e.caPub = pub
	e.p = sshca.New(e.store, e.ring, e.clock, sshca.Options{})
	return e
}

func agent(addr string) contract.Caller {
	return contract.Caller{Kind: contract.CallerAgent, AgentID: "ag1", Addr: netip.MustParseAddr(addr)}
}

func spec(pub string) contract.LeaseSpec {
	return contract.LeaseSpec{Name: "ssh-prod", Mode: contract.LeaseSSHCert, Secret: caPath,
		Principals: []string{"deploy"}, TTL: contract.Duration(10 * time.Minute), PublicKey: pub}
}

func newKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, string(ssh.MarshalAuthorizedKey(s.PublicKey()))
}

// testServer is an in-process sshd that trusts the CA like TrustedUserCAKeys,
// judging validity against the fake clock.
type testServer struct {
	addr string
	mu   sync.Mutex
	perm map[string]string
}

func startServer(t *testing.T, caPub string, clock contract.Clock) *testServer {
	t.Helper()
	ca, _, _, _, err := ssh.ParseAuthorizedKey([]byte(caPub))
	if err != nil {
		t.Fatal(err)
	}
	ts := &testServer{}
	checker := &ssh.CertChecker{
		IsUserAuthority:          func(k ssh.PublicKey) bool { return string(k.Marshal()) == string(ca.Marshal()) },
		Clock:                    clock.Now,
		SupportedCriticalOptions: []string{"force-command"},
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		perms, err := checker.Authenticate(c, k)
		if err == nil {
			ts.mu.Lock()
			ts.perm = perms.CriticalOptions
			ts.mu.Unlock()
		}
		return perms, err
	}}
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	hs, _ := ssh.NewSignerFromKey(hk)
	cfg.AddHostKey(hs)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	ts.addr = l.Addr().String()
	go func() {
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer nc.Close()
				conn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for range chans {
				}
				conn.Close()
			}()
		}
	}()
	return ts
}

func (ts *testServer) login(t *testing.T, user string, signer ssh.Signer) error {
	t.Helper()
	c, err := ssh.Dial("tcp", ts.addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		return err
	}
	return c.Close()
}

func certSigner(t *testing.T, key ssh.Signer, mat contract.Material) ssh.Signer {
	t.Helper()
	pk, _, _, _, err := ssh.ParseAuthorizedKey(mat.Files[sshca.CertFile])
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewCertSigner(pk.(*ssh.Certificate), key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func issue(t *testing.T, e *env, addr string, mut func(*contract.LeaseSpec)) (ssh.Signer, contract.Lease, contract.Material) {
	t.Helper()
	key, pub := newKey(t)
	sp := spec(pub)
	if mut != nil {
		mut(&sp)
	}
	l, m, err := e.p.Issue(context.Background(), agent(addr), sp)
	if err != nil {
		t.Fatal(err)
	}
	return key, l, m
}

// Acceptance: ssh works within TTL, fails after.
func TestSSHWorksWithinTTLFailsAfter(t *testing.T) {
	e := newEnv(t)
	srv := startServer(t, e.caPub, e.clock)
	key, lease, mat := issue(t, e, "127.0.0.1", nil)
	s := certSigner(t, key, mat)

	if err := srv.login(t, "deploy", s); err != nil {
		t.Fatalf("login within TTL: %v", err)
	}
	e.clock.Advance(9 * time.Minute)
	if err := srv.login(t, "deploy", s); err != nil {
		t.Fatalf("login at 9m: %v", err)
	}
	e.clock.Advance(2 * time.Minute)
	if err := srv.login(t, "deploy", s); err == nil {
		t.Fatal("login after TTL succeeded")
	}
	if got := lease.ExpiresAt.Sub(lease.IssuedAt); got != 10*time.Minute {
		t.Fatalf("lease ttl = %v", got)
	}
}

// Acceptance: wrong principal fails.
func TestWrongPrincipalFails(t *testing.T) {
	e := newEnv(t)
	srv := startServer(t, e.caPub, e.clock)
	key, _, mat := issue(t, e, "127.0.0.1", nil)
	s := certSigner(t, key, mat)
	if err := srv.login(t, "root", s); err == nil {
		t.Fatal("login as non-listed principal succeeded")
	}
	if err := srv.login(t, "deploy", s); err != nil {
		t.Fatal(err)
	}
}

func TestSourceAddressEnforced(t *testing.T) {
	e := newEnv(t)
	srv := startServer(t, e.caPub, e.clock)
	key, _, mat := issue(t, e, "100.64.0.9", nil) // not where we connect from
	if err := srv.login(t, "deploy", certSigner(t, key, mat)); err == nil {
		t.Fatal("login from foreign source address succeeded")
	}
	cert := parseCert(t, mat)
	if cert.CriticalOptions["source-address"] != "100.64.0.9" {
		t.Fatalf("source-address = %q", cert.CriticalOptions["source-address"])
	}
}

func parseCert(t *testing.T, mat contract.Material) *ssh.Certificate {
	t.Helper()
	pk, _, _, _, err := ssh.ParseAuthorizedKey(mat.Files[sshca.CertFile])
	if err != nil {
		t.Fatal(err)
	}
	return pk.(*ssh.Certificate)
}

func TestForceCommandAndFields(t *testing.T) {
	e := newEnv(t)
	srv := startServer(t, e.caPub, e.clock)
	e.p = sshca.New(e.store, e.ring, e.clock, sshca.Options{ForceCommand: "/usr/bin/deploy-only"})
	key, lease, mat := issue(t, e, "127.0.0.1", nil)
	// Role is dynamic-only; it must not become a force-command.
	_, pub := newKey(t)
	sp := spec(pub)
	sp.Role = "/bin/evil"
	if _, _, err := e.p.Issue(context.Background(), agent("127.0.0.1"), sp); err == nil {
		t.Fatal("role accepted on ssh_cert")
	}
	sp.Role = ""
	sp.TTL = contract.Duration(-time.Minute)
	if _, _, err := e.p.Issue(context.Background(), agent("127.0.0.1"), sp); err == nil {
		t.Fatal("negative ttl accepted")
	}
	if err := srv.login(t, "deploy", certSigner(t, key, mat)); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	fc := srv.perm["force-command"]
	srv.mu.Unlock()
	if fc != "/usr/bin/deploy-only" {
		t.Fatalf("server saw force-command %q", fc)
	}
	c := parseCert(t, mat)
	if c.CertType != ssh.UserCert || len(c.ValidPrincipals) != 1 || c.ValidPrincipals[0] != "deploy" {
		t.Fatalf("cert = %+v", c)
	}
	if len(c.Extensions) != 0 {
		t.Fatalf("unexpected extensions %v", c.Extensions)
	}
	if lease.ExternalRef == "" || lease.Status != contract.LeaseActive || lease.AgentID != "ag1" {
		t.Fatalf("lease = %+v", lease)
	}
	if parseCert(t, mat).CriticalOptions["force-command"] != "/usr/bin/deploy-only" {
		t.Fatal("force-command missing from cert")
	}
}

func TestTTLCapped(t *testing.T) {
	e := newEnv(t)
	_, pub := newKey(t)
	sp := spec(pub)
	sp.TTL = contract.Duration(time.Hour)
	_, _, err := e.p.Issue(context.Background(), agent("127.0.0.1"), sp)
	if !errors.Is(err, contract.NewProblem(contract.CodeInvalidRequest, "")) {
		t.Fatalf("ttl 1h: %v", err)
	}
	sp.TTL = contract.Duration(2 * time.Minute)
	_, m, err := e.p.Issue(context.Background(), agent("127.0.0.1"), sp)
	if err != nil {
		t.Fatal(err)
	}
	c := parseCert(t, m)
	if d := time.Unix(int64(c.ValidBefore), 0).Sub(e.clock.Now()); d != 2*time.Minute {
		t.Fatalf("validity = %v", d)
	}
	if c.ValidBefore-c.ValidAfter > uint64((10*time.Minute + sshca.ClockSkew).Seconds()) {
		t.Fatal("window exceeds cap")
	}
	sp.TTL = 0
	_, m, err = e.p.Issue(context.Background(), agent("127.0.0.1"), sp)
	if err != nil {
		t.Fatal(err)
	}
	if time.Unix(int64(parseCert(t, m).ValidBefore), 0).Sub(e.clock.Now()) != sshca.MaxTTL {
		t.Fatal("zero ttl should default to MaxTTL")
	}
}

func TestRejects(t *testing.T) {
	e := newEnv(t)
	_, pub := newKey(t)
	// A certificate as public_key.
	_, _, certMat := issue(t, e, "127.0.0.1", nil)
	cases := map[string]func(*contract.LeaseSpec, *contract.Caller){
		"no principals":   func(s *contract.LeaseSpec, _ *contract.Caller) { s.Principals = nil },
		"wildcard":        func(s *contract.LeaseSpec, _ *contract.Caller) { s.Principals = []string{"*"} },
		"comma principal": func(s *contract.LeaseSpec, _ *contract.Caller) { s.Principals = []string{"a,root"} },
		"empty principal": func(s *contract.LeaseSpec, _ *contract.Caller) { s.Principals = []string{""} },
		"no key":          func(s *contract.LeaseSpec, _ *contract.Caller) { s.PublicKey = "" },
		"garbage key":     func(s *contract.LeaseSpec, _ *contract.Caller) { s.PublicKey = "ssh-ed25519 AAAA" },
		"two keys":        func(s *contract.LeaseSpec, _ *contract.Caller) { s.PublicKey = pub + pub },
		"cert as key":     func(s *contract.LeaseSpec, _ *contract.Caller) { s.PublicKey = string(certMat.Files[sshca.CertFile]) },
		"wrong mode":      func(s *contract.LeaseSpec, _ *contract.Caller) { s.Mode = contract.LeaseStatic },
		"no addr":         func(_ *contract.LeaseSpec, c *contract.Caller) { c.Addr = netip.Addr{} },
		"unspecified":     func(_ *contract.LeaseSpec, c *contract.Caller) { c.Addr = netip.IPv4Unspecified() },
		"operator":        func(_ *contract.LeaseSpec, c *contract.Caller) { c.Kind = contract.CallerOperator },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			sp, c := spec(pub), agent("127.0.0.1")
			mut(&sp, &c)
			_, _, err := e.p.Issue(context.Background(), c, sp)
			if !errors.Is(err, contract.NewProblem(contract.CodeInvalidRequest, "")) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestCASecretProblems(t *testing.T) {
	e := newEnv(t)
	_, pub := newKey(t)
	sp := spec(pub)
	sp.Secret = "nope"
	if _, _, err := e.p.Issue(context.Background(), agent("127.0.0.1"), sp); !errors.Is(err, contract.NewProblem(contract.CodeLeaseUnavailable, "")) {
		t.Fatalf("missing CA: %v", err)
	}
	// A secret of the wrong kind is refused.
	ctx := context.Background()
	err := e.store.CreateSecret(ctx, contract.Secret{ID: "g1", Path: "gen", Kind: contract.SecretGeneric, CreatedAt: e.clock.Now()},
		contract.SecretVersion{SecretID: "g1", Version: 1, CreatedAt: e.clock.Now()})
	if err != nil {
		t.Fatal(err)
	}
	sp.Secret = "gen"
	if _, _, err := e.p.Issue(ctx, agent("127.0.0.1"), sp); !errors.Is(err, contract.NewProblem(contract.CodeInvalidRequest, "")) {
		t.Fatalf("wrong kind: %v", err)
	}
	// Sealed keyring surfaces CodeSealed.
	sealed := fakes.NewSealedKeyring()
	p := sshca.New(e.store, sealed, e.clock, sshca.Options{})
	sp.Secret = caPath
	if _, _, err := p.Issue(ctx, agent("127.0.0.1"), sp); !errors.Is(err, contract.NewProblem(contract.CodeSealed, "")) {
		t.Fatalf("sealed: %v", err)
	}
}

func TestCAStoredSealedAndPublished(t *testing.T) {
	e := newEnv(t)
	sec, err := e.store.GetSecretByPath(context.Background(), caPath)
	if err != nil || sec.Kind != contract.SecretSSHCA {
		t.Fatalf("secret = %+v, %v", sec, err)
	}
	v, _ := e.store.GetSecretVersion(context.Background(), sec.ID, 1)
	if strings.Contains(string(v.Envelope.Ciphertext), "OPENSSH PRIVATE KEY") {
		t.Fatal("CA key stored in plaintext")
	}
	sys, err := e.store.GetSystem(context.Background(), sshca.SystemKeyCAPub)
	if err != nil || string(sys) != e.caPub {
		t.Fatalf("system ssh_ca_pub = %q, %v", sys, err)
	}
	got, err := e.p.CAPublicKey(context.Background(), caPath)
	if err != nil || got != e.caPub {
		t.Fatalf("CAPublicKey = %q, %v", got, err)
	}
	if !strings.HasPrefix(e.caPub, "ssh-ed25519 ") {
		t.Fatal("CA is not ed25519")
	}
	if _, err := sshca.GenerateCA(context.Background(), e.store, e.ring, e.clock, caPath, "x"); err == nil {
		t.Fatal("GenerateCA overwrote an existing CA")
	}
}

func TestUntrustedCARejected(t *testing.T) {
	e := newEnv(t)
	other := newEnv(t) // different CA
	srv := startServer(t, other.caPub, e.clock)
	key, _, mat := issue(t, e, "127.0.0.1", nil)
	if err := srv.login(t, "deploy", certSigner(t, key, mat)); err == nil {
		t.Fatal("cert from untrusted CA accepted")
	}
}

func TestRevokeNoopAndKind(t *testing.T) {
	e := newEnv(t)
	if e.p.Kind() != "ssh_cert" || e.p.Revoke(context.Background(), contract.Lease{}) != nil {
		t.Fatal("kind/revoke")
	}
}

// SEC-10 (STORE-4): a generated CA is sealed under AAD v2, so relabelling its
// path or origin in the database makes it fail to open.
func TestCASealedWithAADv2(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	sec, err := e.store.GetSecretByPath(ctx, caPath)
	if err != nil {
		t.Fatal(err)
	}
	v, err := e.store.GetSecretVersion(ctx, sec.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if v.AADVersion != contract.SecretAADVersion2 {
		t.Fatalf("CA version sealed with aad_version %d, want 2", v.AADVersion)
	}
	if _, err := e.ring.Open(contract.VersionAAD(sec, v), v.Envelope); err != nil {
		t.Fatalf("honest open: %v", err)
	}
	for name, mut := range map[string]func(*contract.Secret){
		"path":   func(s *contract.Secret) { s.Path = "agents/me/ca" },
		"origin": func(s *contract.Secret) { s.Origin = contract.OriginAgent },
	} {
		s2 := sec
		mut(&s2)
		if _, err := e.ring.Open(contract.VersionAAD(s2, v), v.Envelope); err == nil {
			t.Errorf("relabelled %s still opens", name)
		}
	}
}
