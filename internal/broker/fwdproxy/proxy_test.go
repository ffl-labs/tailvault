// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package fwdproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/authn"
	"github.com/ffl-labs/tailvault/internal/broker"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/policy"
)

const testSecret = "sk-live-fwdproxy-secret-123"

const policyYAML = `
version: 1
profiles:
  builder:
    tailnet: { tags: [tag:agent] }
    enrollment: approve
    services:
      api:
        allow:
          - { methods: [GET, POST], paths: ["/**"] }
      base:
        allow:
          - { methods: [GET], paths: ["/**"] }
      narrow:
        allow:
          - { methods: [GET], paths: ["/ok/*"] }
      baseevil:
        allow:
          - { methods: [GET], paths: ["/**"] }
      dup1:
        allow:
          - { methods: [GET], paths: ["/**"] }
      dup2:
        allow:
          - { methods: [GET], paths: ["/**"] }
services:
  api:
    upstream: https://api.example.com
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: svc/key
  base:
    upstream: https://base.example.com/v1
    inject: { header: X-Token, format: "{{secret}}" }
    secret: svc/key
  narrow:
    upstream: https://narrow.example.com
    inject: { header: X-Token, format: "{{secret}}" }
    secret: svc/key
  baseevil:
    upstream: https://sibling.example.com
    inject: { header: X-Token, format: "{{secret}}" }
    secret: svc/key
  dup1:
    upstream: https://dup.example.com
    inject: { header: X-Token, format: "{{secret}}" }
    secret: svc/key
  dup2:
    upstream: https://dup.example.com
    inject: { header: X-Token, format: "{{secret}}" }
    secret: svc/key
`

type recUpstream struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (u *recUpstream) Do(req *http.Request, _ contract.ServiceSpec) (*http.Response, error) {
	u.mu.Lock()
	u.reqs = append(u.reqs, req)
	u.mu.Unlock()
	body := "hello " + req.URL.Path + "?" + req.URL.RawQuery
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}
func (u *recUpstream) count() int { u.mu.Lock(); defer u.mu.Unlock(); return len(u.reqs) }

type env struct {
	p     *Proxy
	srv   *httptest.Server
	up    *recUpstream
	audit *fakes.AuditLog
	kr    *fakes.Keyring
	cas   *MemCAStore
	pool  *x509.CertPool

	// real-authenticator mode
	aa      *authn.AgentAuth
	st      *fakes.Store
	token   string
	agent   string
	gateway *broker.Broker
}

// fakeProxyAuth adapts the token-only fake to the proxy-auth interface.
type fakeProxyAuth struct{ *fakes.Authenticator }

func (f fakeProxyAuth) AuthenticateProxy(r *http.Request) (contract.Caller, error) {
	return f.Authenticate(r)
}

func newEnv(t *testing.T, enabled bool) *env { t.Helper(); return newEnvOpts(t, enabled, false) }

func newEnvOpts(t *testing.T, enabled, real bool) *env {
	t.Helper()
	e := &env{up: &recUpstream{}, audit: &fakes.AuditLog{}, kr: fakes.NewKeyring(), cas: &MemCAStore{}}
	st := fakes.NewStore()
	ctx := context.Background()
	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	sec := contract.Secret{ID: "sec_1", Path: "svc/key", Kind: contract.SecretAPIKey, CreatedAt: created}
	en, err := e.kr.Seal(contract.SecretAAD(sec.ID, 1, sec.Kind, created), []byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSecret(ctx, sec, contract.SecretVersion{SecretID: sec.ID, Version: 1, Envelope: en, CreatedAt: created}); err != nil {
		t.Fatal(err)
	}
	pe := policy.NewEngine()
	if _, err := pe.Load(ctx, []byte(policyYAML)); err != nil {
		t.Fatal(err)
	}
	auth := fakes.NewAuthenticator()
	auth.Add("tok", contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_1", Profile: "builder", NodeID: "n1", Tags: []string{"tag:agent"}})
	auth.Add("optok", contract.Caller{Kind: contract.CallerOperator, OperatorID: "op_1", NodeID: "n2"})

	var gwAuth contract.Authenticator = auth
	var pauth ProxyAuthenticator = fakeProxyAuth{auth}
	if real {
		e.setupReal(t, st, pe)
		gwAuth, pauth = e.aa, e.aa
	}
	b := broker.New(broker.Config{Auth: gwAuth, Policy: pe, Approvals: &fakes.Approvals{}, Audit: e.audit, Store: st, Keyring: e.kr, Upstream: e.up})
	e.gateway = b
	p, err := New(Config{Enabled: enabled, Broker: b, Auth: pauth, Policy: pe, Audit: e.audit, Keyring: e.kr, CAStore: e.cas})
	if err != nil {
		t.Fatal(err)
	}
	e.p = p
	e.srv = httptest.NewServer(p.Handler())
	t.Cleanup(e.srv.Close)
	if enabled {
		e.pool = x509.NewCertPool()
		if !e.pool.AppendCertsFromPEM(p.CACertPEM()) {
			t.Fatal("bad CA pem")
		}
	}
	return e
}

func (e *env) client(token string, pool *x509.CertPool) *http.Client {
	pu, _ := url.Parse(e.srv.URL)
	if token != "" {
		pu.User = url.UserPassword("agent", token)
	}
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool}}, Timeout: 10 * time.Second}
}

func get(t *testing.T, c *http.Client, u string) (*http.Response, string) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// Acceptance: a proxy client that trusts the CA reaches a mapped host and the
// credential is injected upstream, never shown to the client.
func TestProxyWithCAWorks(t *testing.T) {
	e := newEnv(t, true)
	resp, body := get(t, e.client("tok", e.pool), "https://api.example.com/things?x=1")
	if resp.StatusCode != 200 || !strings.Contains(body, "hello /things?x=1") {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if e.up.count() != 1 {
		t.Fatalf("upstream hits=%d", e.up.count())
	}
	if got := e.up.reqs[0].Header.Get("Authorization"); got != "Bearer "+testSecret {
		t.Fatalf("injected = %q", got)
	}
	if strings.Contains(body, testSecret) {
		t.Fatal("secret leaked to client")
	}
	// The same audit path: exactly one broker.request event for the call.
	evs, _ := e.audit.Read(context.Background(), 0, 100)
	n := 0
	for _, ev := range evs {
		if ev.Action == "broker.request" && ev.Decision == "allow" && ev.ActorID == "agt_1" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("broker.request allow events = %d (%+v)", n, evs)
	}
}

// Without the CA the client must refuse the leaf (it is a real MITM, not a
// pass-through with a public cert).
func TestUntrustedWithoutCA(t *testing.T) {
	e := newEnv(t, true)
	if _, err := e.client("tok", x509.NewCertPool()).Get("https://api.example.com/x"); err == nil {
		t.Fatal("expected certificate error without the CA")
	}
	if e.up.count() != 0 {
		t.Fatal("upstream reached without trust")
	}
}

func TestCurlWithCA(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl not installed")
	}
	e := newEnv(t, true)
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, e.p.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	ps := strings.TrimPrefix(e.srv.URL, "http://")
	out, err := exec.Command(curl, "-sS", "--max-time", "10", "--proxy", "http://agent:tok@"+ps, "--cacert", ca, "https://api.example.com/curl?a=b").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "hello /curl?a=b") {
		t.Fatalf("curl: %v %q", err, out)
	}
	// and with a CA file that does not contain our CA, curl fails
	other := newEnv(t, true)
	bad := filepath.Join(dir, "other.pem")
	if err := os.WriteFile(bad, other.p.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = exec.Command(curl, "-sS", "--max-time", "10", "--proxy", "http://agent:tok@"+ps, "--cacert", bad, "https://api.example.com/").CombinedOutput()
	if err == nil {
		t.Fatalf("curl with a foreign CA should fail: %q", out)
	}
}

func TestUnknownHostDenied(t *testing.T) {
	e := newEnv(t, true)
	for _, host := range []string{"evil.example.org:443", "api.example.com:8443", "169.254.169.254:80"} {
		conn, err := net.Dial("tcp", strings.TrimPrefix(e.srv.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		auth := base64.StdEncoding.EncodeToString([]byte("agent:tok"))
		io.WriteString(conn, "CONNECT "+host+" HTTP/1.1\r\nHost: "+host+"\r\nProxy-Authorization: Basic "+auth+"\r\n\r\n")
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		resp, err := http.ReadResponse(bufioReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		conn.Close()
		if resp.StatusCode != 403 || !strings.Contains(string(b), "service_unknown") {
			t.Fatalf("%s: status=%d body=%s", host, resp.StatusCode, b)
		}
	}
	// via the client library as well: CONNECT refused → request error
	if _, err := e.client("tok", e.pool).Get("https://evil.example.org/"); err == nil {
		t.Fatal("expected failure for unknown host")
	}
	if e.up.count() != 0 {
		t.Fatal("unknown host reached upstream")
	}
	evs, _ := e.audit.Read(context.Background(), 0, 100)
	denies := 0
	for _, ev := range evs {
		if ev.Action == "fwdproxy.connect" && ev.Decision == "deny" && ev.ActorID == "agt_1" {
			denies++
		}
	}
	if denies != 4 {
		t.Fatalf("audited denies = %d (%+v)", denies, evs)
	}
}

func TestUnauthenticatedAndOperatorDenied(t *testing.T) {
	e := newEnv(t, true)
	if _, err := e.client("", e.pool).Get("https://api.example.com/x"); err == nil {
		t.Fatal("anonymous CONNECT must fail")
	}
	if _, err := e.client("bad", e.pool).Get("https://api.example.com/x"); err == nil {
		t.Fatal("bad token CONNECT must fail")
	}
	if _, err := e.client("optok", e.pool).Get("https://api.example.com/x"); err == nil {
		t.Fatal("operator CONNECT must fail")
	}
	if e.up.count() != 0 {
		t.Fatal("upstream reached")
	}
}

// Policy applies through the tunnel exactly as in gateway mode.
func TestPolicyDenyThroughTunnel(t *testing.T) {
	e := newEnv(t, true)
	c := e.client("tok", e.pool)
	resp, _ := get(t, c, "https://narrow.example.com/other")
	if resp.StatusCode == 200 || e.up.count() != 0 {
		t.Fatalf("narrow path should be denied: %d hits=%d", resp.StatusCode, e.up.count())
	}
	resp, _ = get(t, c, "https://narrow.example.com/ok/a")
	if resp.StatusCode != 200 {
		t.Fatalf("allowed path: %d", resp.StatusCode)
	}
}

// Inbound Authorization (a placeholder or stolen key) never reaches upstream.
func TestInboundAuthorizationNotForwarded(t *testing.T) {
	e := newEnv(t, true)
	req, _ := http.NewRequest("GET", "https://api.example.com/x", nil)
	req.Header.Set("Authorization", "Bearer client-supplied")
	resp, err := e.client("tok", e.pool).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	got := e.up.reqs[0].Header.Get("Authorization")
	if got != "Bearer "+testSecret {
		t.Fatalf("upstream Authorization = %q", got)
	}
}

// A Host header that differs from the CONNECT target is refused.
func TestHostMismatchRefused(t *testing.T) {
	e := newEnv(t, true)
	conn, err := net.Dial("tcp", strings.TrimPrefix(e.srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	auth := base64.StdEncoding.EncodeToString([]byte("agent:tok"))
	io.WriteString(conn, "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nProxy-Authorization: Basic "+auth+"\r\n\r\n")
	br := bufioReader(conn)
	if resp, err := http.ReadResponse(br, nil); err != nil || resp.StatusCode != 200 {
		t.Fatalf("connect: %v %v", resp, err)
	}
	tc := tls.Client(conn, &tls.Config{RootCAs: e.pool, ServerName: "api.example.com"})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	io.WriteString(tc, "GET / HTTP/1.1\r\nHost: narrow.example.com\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufioReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusMisdirectedRequest || e.up.count() != 0 {
		t.Fatalf("status=%d hits=%d", resp.StatusCode, e.up.count())
	}
	if ev := lastDeny(t, e); ev.ActorID != "agt_1" || ev.NodeID != "n1" {
		t.Fatalf("host-mismatch deny not attributed: %+v", ev)
	}
}

func TestBasePathMapping(t *testing.T) {
	e := newEnv(t, true)
	c := e.client("tok", e.pool)
	resp, body := get(t, c, "https://base.example.com/v1/items?q=1")
	if resp.StatusCode != 200 || !strings.Contains(body, "/v1/items?q=1") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if resp, _ = get(t, c, "https://base.example.com/v2/items"); resp.StatusCode == 200 {
		t.Fatal("path outside the base path must be denied")
	}
	// /v1evil/items must be refused by the PROXY's own base-path check. A
	// sibling service named "baseevil" exists, so without that check the
	// request would be rewritten to /b/baseevil/items and succeed.
	resp, body = get(t, c, "https://base.example.com/v1evil/items")
	if resp.StatusCode == 200 || !strings.Contains(body, "path_not_allowed") || e.up.count() != 1 {
		t.Fatalf("prefix confusion: %d %q hits=%d", resp.StatusCode, body, e.up.count())
	}
	if ev := lastDeny(t, e); ev.ActorID != "agt_1" || ev.Action != "fwdproxy.connect" {
		t.Fatalf("base-path deny not attributed: %+v", ev)
	}
}

// Two services on one host:port with no HostMap entry is ambiguous: fail closed.
func TestAmbiguousHostDenied(t *testing.T) {
	e := newEnv(t, true)
	if resp, err := e.client("tok", e.pool).Get("https://dup.example.com/x"); err == nil {
		t.Fatalf("unexpected success: %d", resp.StatusCode)
	}
}

func lastDeny(t *testing.T, e *env) contract.Event {
	t.Helper()
	evs, _ := e.audit.Read(context.Background(), 0, 1000)
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i].Decision == "deny" {
			return evs[i]
		}
	}
	t.Fatal("no deny event")
	return contract.Event{}
}

func TestDisabledByDefault(t *testing.T) {
	e := newEnv(t, false)
	if e.p.Enabled() || e.p.CACertPEM() != nil {
		t.Fatal("disabled proxy must have no CA")
	}
	if _, err := e.cas.Load(); err != ErrNoCA {
		t.Fatal("disabled proxy created a CA")
	}
	if err := e.p.ListenAndServe(context.Background(), "127.0.0.1:0"); err != ErrDisabled {
		t.Fatalf("err=%v", err)
	}
	if _, err := e.client("tok", x509.NewCertPool()).Get("https://api.example.com/"); err == nil {
		t.Fatal("disabled proxy must not tunnel")
	}
}

// Acceptance: the CA private key never leaves Tailvault.
func TestCAPrivateKeyNeverLeaves(t *testing.T) {
	e := newEnv(t, true)
	keyDER, _ := x509ECDER(e.p.ca.key)

	// 1. At rest: the persisted blob is sealed, contains no PEM key nor DER.
	blob, _ := e.cas.Load()
	if len(blob) == 0 || bytes.Contains(blob, []byte("PRIVATE KEY")) || bytes.Contains(blob, keyDER) {
		t.Fatal("persisted CA blob contains key material in the clear")
	}
	var env contract.Envelope
	if err := json.Unmarshal(blob, &env); err != nil || len(env.Ciphertext) == 0 {
		t.Fatalf("blob is not a sealed envelope: %v", err)
	}
	if _, err := loadOrCreateCA(e.cas, fakes.NewKeyring(), time.Now()); err == nil {
		t.Fatal("foreign keyring opened the sealed CA")
	}

	// 2. Public surface: published cert contains no key; /ca.pem too.
	if bytes.Contains(e.p.CACertPEM(), []byte("PRIVATE")) {
		t.Fatal("CACertPEM leaks key")
	}
	resp, body := get(t, http.DefaultClient, e.srv.URL+"/ca.pem")
	if resp.StatusCode != 200 || strings.Contains(body, "PRIVATE") || !strings.Contains(body, "BEGIN CERTIFICATE") {
		t.Fatalf("/ca.pem: %d", resp.StatusCode)
	}
	if blk, _ := pem.Decode([]byte(body)); blk == nil || bytes.Contains(blk.Bytes, keyDER) {
		t.Fatal("ca.pem malformed or leaks key")
	}

	// 3. Tunnel body and audit are free of it.
	_, tunnelBody := get(t, e.client("tok", e.pool), "https://api.example.com/x")
	if strings.Contains(tunnelBody, string(keyDER)) {
		t.Fatal("key in tunnel body")
	}
	evs, _ := e.audit.Read(context.Background(), 0, 100)
	js, _ := json.Marshal(evs)
	if bytes.Contains(js, keyDER) || bytes.Contains(js, []byte(base64.StdEncoding.EncodeToString(keyDER))) {
		t.Fatal("key in audit")
	}

	// 4. A restart reloads the same CA and its leaves verify against it.
	p2, err := New(Config{Enabled: true, Broker: nopBroker{}, Auth: fakeProxyAuth{fakes.NewAuthenticator()}, Policy: policy.NewEngine(), Audit: e.audit, Keyring: e.kr, CAStore: e.cas})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p2.CACertPEM(), e.p.CACertPEM()) {
		t.Fatal("CA not persisted across restart")
	}
	der, _, err := p2.ca.leafFor("api.example.com", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	leafCert, _ := x509.ParseCertificate(der)
	if _, err := leafCert.Verify(x509.VerifyOptions{DNSName: "api.example.com", Roots: e.pool}); err != nil {
		t.Fatal(err)
	}

	// 5. No exported API exposes the key.
	assertNoKeyAPI(t)
}

type nopBroker struct{}

func (nopBroker) ServeAuthenticated(http.ResponseWriter, *http.Request, contract.Caller) {}

func TestFileCAStoreIsPrivate(t *testing.T) {
	kr := fakes.NewKeyring()
	path := filepath.Join(t.TempDir(), "sub", "ca.sealed")
	ca, err := loadOrCreateCA(FileCAStore{Path: path}, kr, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("stat: %v %v", fi, err)
	}
	raw, _ := os.ReadFile(path)
	kd, _ := x509ECDER(ca.key)
	if bytes.Contains(raw, kd) || bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Fatal("key in file")
	}
	if _, err := loadOrCreateCA(FileCAStore{Path: path}, kr, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestSealedKeyringRefusesStart(t *testing.T) {
	_, err := New(Config{Enabled: true, Broker: nopBroker{}, Auth: fakeProxyAuth{fakes.NewAuthenticator()}, Policy: policy.NewEngine(), Audit: &fakes.AuditLog{}, Keyring: fakes.NewSealedKeyring(), CAStore: &MemCAStore{}})
	if err == nil {
		t.Fatal("expected error with sealed keyring")
	}
}
