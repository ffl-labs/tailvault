// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	_ "modernc.org/sqlite"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/approval"
	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/authn"
	"github.com/ffl-labs/tailvault/internal/broker"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/lease"
	"github.com/ffl-labs/tailvault/internal/lease/static"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/store"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

const (
	nodeBuilder   = "100.64.0.1"  // granted profile "builder"
	nodeOther     = "100.64.0.2"  // granted profile "builder", a second agent
	nodeReveal    = "100.64.0.3"  // granted profile "revealer"
	nodeStranger  = "100.64.0.9"  // tagged, no grant
	nodeNoEnroll  = "100.64.0.8"  // granted "builder", never enrolls
	nodeUserDev   = "100.64.0.30" // user-owned (untagged) device: an operator laptop, never an agent
	nodeEnroll    = "100.64.0.40" // carries tag:tailvault-agent and the {"enroll": true} grant
	nodeEnroll2   = "100.64.0.41" // a second such node
	nodeStranger2 = "100.64.0.42" // untagged device of someone who is not an operator

	secretGitHub = "ghp_CANARY_github_token_0123456789"
	secretSMTP   = "smtp-CANARY-password-xyz"
	secretLease  = "lease-CANARY-password-abc"
)

const testPolicy = `
version: 1
profiles:
  builder:
    tailnet: { tags: [tag:agent-test] }
    enrollment: approve
    services:
      github:
        allow:
          - { methods: [GET], paths: ["/repos/acme/**", "/boom", "/blocked"] }
        approve:
          - { methods: [DELETE], paths: ["/repos/acme/**"] }
        rate: 600/h
      limited:
        allow: [{ methods: [GET], paths: ["/**"] }]
        rate: 1/h
    leases:
      pg-analytics: { mode: dynamic, secret: db/admin, role: readonly, ttl: 30m, max_ttl: 4h }
      pg-approve:   { mode: dynamic, secret: db/admin, role: readonly, ttl: 10m, approve: true }
      legacy-smtp:  { mode: static, secret: smtp/pass, ttl: 15m, approve: true }
  revealer:
    tailnet: { tags: [tag:agent-reveal] }
    enrollment: approve
    allow_reveal: true
    services: {}
    leases:
      pg-analytics: { mode: dynamic, secret: db/admin, role: readonly, ttl: 30m, max_ttl: 4h }
services:
  github:
    upstream: https://api.github.com
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: github/pat
  limited:
    upstream: https://example.com
    inject: { header: X-Key, format: "{{secret}}" }
    secret: github/pat
`

// stubOp is the S6 stand-in: the cookie value names a canned operator session.
type stubOp struct {
	mu       sync.Mutex
	sessions map[string]contract.Caller
}

func newStubOp() *stubOp {
	now := time.Now().Unix()
	return &stubOp{sessions: map[string]contract.Caller{
		"op-fresh": {Kind: contract.CallerOperator, OperatorID: "op_1", NodeID: "nOp", NodeName: "laptop", Login: "me@example.com", StepUpAt: now},
		"op-stale": {Kind: contract.CallerOperator, OperatorID: "op_1", NodeID: "nOp", NodeName: "laptop", Login: "me@example.com"},
	}}
}

func (s *stubOp) Authenticate(r *http.Request) (contract.Caller, error) {
	ck, err := r.Cookie(contract.OperatorCookie)
	if err != nil {
		return contract.Caller{}, contract.NewProblem(contract.CodeSessionExpired, "no operator session")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.sessions[ck.Value]
	if !ok {
		return contract.Caller{}, contract.NewProblem(contract.CodeSessionExpired, "unknown operator session")
	}
	return c, nil
}

func (s *stubOp) RequireStepUp(c contract.Caller) error {
	if c.Kind != contract.CallerOperator || c.StepUpAt == 0 || time.Since(time.Unix(c.StepUpAt, 0)) > contract.StepUpTTL {
		return contract.NewProblem(contract.CodeStepUpRequired, "fresh passkey assertion needed")
	}
	return nil
}

// fakeUpstream stands in for the egress guard.
type fakeUpstream struct{}

func (fakeUpstream) Do(req *http.Request, _ contract.ServiceSpec) (*http.Response, error) {
	switch req.URL.Path {
	case "/boom":
		return nil, contract.NewProblem(contract.CodeUpstreamError, "upstream timed out")
	case "/blocked":
		return nil, contract.NewProblem(contract.CodeUpstreamBlocked, "destination refused")
	}
	body := `{"ok":true,"path":"` + req.URL.Path + `"}`
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

// testDynamic is a deterministic stand-in for the Postgres provider.
type testDynamic struct {
	mu          sync.Mutex
	fail        bool
	issued      []contract.Lease
	revoked     []string
	lastCaller  contract.Caller
	lastSpecTTL time.Duration
}

func (p *testDynamic) Kind() string { return string(contract.LeaseDynamic) }
func (p *testDynamic) Issue(_ context.Context, c contract.Caller, spec contract.LeaseSpec) (contract.Lease, contract.Material, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fail {
		return contract.Lease{}, contract.Material{}, contract.NewProblem(contract.CodeLeaseUnavailable, "database unreachable")
	}
	now := time.Now().UTC()
	l := contract.Lease{ID: "lse_" + base64.RawURLEncoding.EncodeToString(randBytes(6)), AgentID: c.AgentID, Name: spec.Name, Kind: contract.LeaseDynamic,
		Target: "db/analytics", ExternalRef: "tv_0123456789abcdef", Status: contract.LeaseActive, IssuedAt: now, ExpiresAt: now.Add(spec.TTL.D())}
	p.issued = append(p.issued, l)
	p.lastCaller, p.lastSpecTTL = c, spec.TTL.D()
	return l, contract.Material{Env: map[string]string{"PGUSER": l.ExternalRef, "PGPASSWORD": secretLease}}, nil
}
func (p *testDynamic) Revoke(_ context.Context, l contract.Lease) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.revoked = append(p.revoked, l.ID)
	return nil
}

func randBytes(n int) []byte { b := make([]byte, n); _, _ = rand.Read(b); return b }

type env struct {
	t       *testing.T
	st      *store.Store
	ring    *fakes.Keyring
	audit   *audit.Log
	engine  *policy.Engine
	approvl *approval.Service
	agents  *authn.AgentAuth
	dyn     *testDynamic
	srv     *api.Server
	h       http.Handler
	idr     *fakes.IdentityResolver
	ops     *stubOp
	cfg     api.Config
	// setupCode is the one-time first-passkey code issued by humanEnv.
	setupCode string
	dbPath    string
	clock     *shiftClock
}

func grant(profiles ...string) map[string][]json.RawMessage {
	b, _ := json.Marshal(contract.CapAgentGrant{Profiles: profiles})
	return map[string][]json.RawMessage{contract.CapAgent: {b}}
}

// newEnv builds the API over the REAL store, audit chain, policy engine,
// approvals, agent authn, static lease provider and broker; only the
// operator passkey layer, the upstream HTTP client and the Postgres provider
// are stubs.
func newEnv(t *testing.T, mutate ...func(*api.Config)) *env {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tv.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ring := fakes.NewKeyring()
	clock := &shiftClock{}
	alog := audit.New(st, ring, nil, clock)
	engine := policy.NewEngine()
	idr := fakes.NewIdentityResolver()
	idr.Set(netip.MustParseAddr(nodeBuilder), contract.Caller{NodeID: "nA", NodeName: "builder-1", Tags: []string{"tag:agent-test"}, Caps: grant("builder")})
	idr.Set(netip.MustParseAddr(nodeOther), contract.Caller{NodeID: "nB", NodeName: "builder-2", Tags: []string{"tag:agent-test"}, Caps: grant("builder")})
	idr.Set(netip.MustParseAddr(nodeNoEnroll), contract.Caller{NodeID: "nE", NodeName: "builder-3", Tags: []string{"tag:agent-test"}, Caps: grant("builder")})
	idr.Set(netip.MustParseAddr(nodeReveal), contract.Caller{NodeID: "nR", NodeName: "revealer-1", Tags: []string{"tag:agent-reveal"}, Caps: grant("revealer")})
	idr.Set(netip.MustParseAddr(nodeUserDev), contract.Caller{NodeID: "nU", NodeName: "owner-laptop", Login: "me@example.com"})
	idr.Set(netip.MustParseAddr(nodeEnroll), contract.Caller{NodeID: "nN1", NodeName: "devbox", Tags: []string{contract.DefaultTagEnroll}, Caps: enrollGrantCaps()})
	idr.Set(netip.MustParseAddr(nodeEnroll2), contract.Caller{NodeID: "nN2", NodeName: "devbox-2", Tags: []string{contract.DefaultTagEnroll}, Caps: enrollGrantCaps()})
	idr.Set(netip.MustParseAddr(nodeStranger2), contract.Caller{NodeID: "nS", NodeName: "friend-laptop", Login: "friend@example.com"})
	agents, err := authn.NewAgentAuth(authn.AgentConfig{Store: st, Identity: idr, Policy: engine, Clock: clock, Audit: alog, VaultURL: "https://tailvault.example.ts.net:8443"})
	if err != nil {
		t.Fatal(err)
	}
	apprv := &approval.Service{Store: st, Clock: clock, Audit: alog}
	dyn := &testDynamic{}
	provs := []contract.LeaseProvider{dyn, static.New(st, ring, clock, apprv, alog)}
	leases := lease.NewManager(st, clock, alog, provs...)
	brk := broker.New(broker.Config{Auth: api.WithEnrollmentHints(agents, st, idr), Policy: engine, Approvals: apprv, Audit: alog, Store: st, Keyring: ring, Upstream: fakeUpstream{}, Clock: clock})
	ops := newStubOp()
	cfg := api.Config{
		Store: st, Agents: agents, Operators: ops, Identity: idr, Policy: engine, Approvals: apprv, Audit: alog,
		Keyring: ring, Leases: leases, Providers: provs, Broker: brk, BaseURL: "https://tailvault.example.ts.net:8443", Version: "test", Clock: clock,
		Enroll: &api.EnrollOptions{Operators: func() []string { return []string{"me@example.com"} }},
	}
	for _, m := range mutate {
		m(&cfg)
	}
	srv, err := api.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, st: st, ring: ring, audit: alog, engine: engine, approvl: apprv, agents: agents, dyn: dyn, srv: srv, h: srv.Handler(), idr: idr, ops: ops, cfg: cfg, dbPath: dbPath, clock: clock}
	return e
}

// seed stores the secrets and applies the test policy through the API.
func (e *env) seed() {
	e.t.Helper()
	for path, v := range map[string]struct {
		kind  string
		value string
	}{"github/pat": {"api_key", secretGitHub}, "smtp/pass": {"password", secretSMTP}, "db/admin": {"db_admin", "postgres://admin:pw@db/analytics"}} {
		rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": path, "kind": v.kind, "value": v.value}), asOp("op-fresh"))
		if rec.Code != 201 {
			e.t.Fatalf("seed secret %s: %d %s", path, rec.Code, rec.Body)
		}
	}
	rec := e.putPolicy(strings.NewReader(testPolicy))
	if rec.Code != 200 {
		e.t.Fatalf("seed policy: %d %s", rec.Code, rec.Body)
	}
}

type reqOpt func(*http.Request)

func asOp(cookie string) reqOpt {
	return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: contract.OperatorCookie, Value: cookie}) }
}
func from(addr string) reqOpt { return func(r *http.Request) { r.RemoteAddr = addr + ":5000" } }
func withHeader(k, v string) reqOpt {
	return func(r *http.Request) { r.Header.Set(k, v) }
}
func jsonBody(v any) io.Reader {
	b, _ := json.Marshal(v)
	return bytes.NewReader(b)
}

func (e *env) do(method, target string, body io.Reader, opts ...reqOpt) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(method, target, body)
	req.RemoteAddr = nodeBuilder + ":5000"
	for _, o := range opts {
		o(req)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

// agent plays the agent side with a real Ed25519 key.
type agent struct {
	e     *env
	addr  string
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	token string
	id    string
}

func (e *env) newAgent(addr string) *agent {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &agent{e: e, addr: addr, pub: pub, priv: priv}
}

func (a *agent) fp() string { return contract.KeyFingerprint(a.pub) }

func nonce() string { return base64.RawURLEncoding.EncodeToString(randBytes(16)) }

// bootstrap enrolls, has an operator approve (step-up) and opens a session.
func (e *env) bootstrap(addr, profile string) *agent {
	e.t.Helper()
	a := e.newAgent(addr)
	ts := time.Now().Unix()
	rec := e.do("POST", "/v1/enroll", jsonBody(contract.EnrollRequest{
		Profile: profile, Name: "t", PublicKey: a.pub, TS: ts,
		Signature: ed25519.Sign(a.priv, contract.EnrollSigningString(profile, a.fp(), ts)),
	}), from(addr))
	if rec.Code != 200 {
		e.t.Fatalf("enroll: %d %s", rec.Code, rec.Body)
	}
	var er contract.EnrollResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &er)
	a.id = er.AgentID
	if rec := e.do("POST", "/v1/agents/"+a.id+"/approve", nil, asOp("op-fresh")); rec.Code != 204 {
		e.t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	a.session()
	return a
}

func (a *agent) session() {
	a.e.t.Helper()
	ts, n := a.e.clock.Now().Unix(), nonce()
	rec := a.e.do("POST", "/v1/auth/session", jsonBody(contract.SessionRequest{
		KeyFP: a.fp(), TS: ts, Nonce: n, Signature: ed25519.Sign(a.priv, contract.SessionSigningString(a.fp(), ts, n)),
	}), from(a.addr))
	if rec.Code != 200 {
		a.e.t.Fatalf("session: %d %s", rec.Code, rec.Body)
	}
	var sr contract.SessionResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &sr)
	a.token = sr.Token
}

// sign returns the options that authenticate one request.
func (a *agent) sign(method, target string, body []byte) []reqOpt {
	ts, n := a.e.clock.Now().Unix(), nonce() // the vault's clock, which tests may have shifted
	sig := contract.SignatureHeader{TS: ts, Nonce: n, Sig: ed25519.Sign(a.priv, contract.RequestSigningString(method, target, body, a.token, ts, n))}
	return []reqOpt{from(a.addr), withHeader("Authorization", contract.AuthScheme+" "+a.token), withHeader(contract.HeaderSignature, sig.Format())}
}

func (a *agent) do(method, target string, body any, extra ...reqOpt) *httptest.ResponseRecorder {
	a.e.t.Helper()
	var b []byte
	switch v := body.(type) {
	case nil:
	case []byte:
		b = v
	case string:
		b = []byte(v)
	default:
		b, _ = json.Marshal(v)
	}
	opts := append(a.sign(method, target, b), extra...)
	var rd io.Reader
	if b != nil {
		rd = bytes.NewReader(b)
	}
	return a.e.do(method, target, rd, opts...)
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %T from %d %q: %v", v, rec.Code, rec.Body.String(), err)
	}
	return v
}

func problemOf(t *testing.T, rec *httptest.ResponseRecorder) contract.Problem {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, contract.ProblemContentType) {
		t.Fatalf("status %d content-type %q, want problem+json; body %s", rec.Code, ct, rec.Body)
	}
	checkProblem(t, rec)
	return decode[contract.Problem](t, rec)
}

func wantCode(t *testing.T, rec *httptest.ResponseRecorder, code contract.ErrorCode) contract.Problem {
	t.Helper()
	p := problemOf(t, rec)
	if p.Code != code || rec.Code != code.HTTPStatus() {
		t.Fatalf("got %d code=%q (%s), want %d %q", rec.Code, p.Code, p.Detail, code.HTTPStatus(), code)
	}
	return p
}

func apiApplies(c contract.ErrorCode) bool { return api.NextActionApplies(c) }

func encode(v any) string { b, _ := json.Marshal(v); return string(b) }

// serveOn runs one request through h.
func serveOn(h http.Handler, method, target string, opts ...reqOpt) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = nodeBuilder + ":5000"
	for _, o := range opts {
		o(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// bootstrapNoApprove enrolls but leaves the key pending.
func (e *env) bootstrapNoApprove(addr, profile string) *agent {
	e.t.Helper()
	a := e.newAgent(addr)
	ts := time.Now().Unix()
	rec := e.do("POST", "/v1/enroll", jsonBody(contract.EnrollRequest{
		Profile: profile, Name: "t", PublicKey: a.pub, TS: ts,
		Signature: ed25519.Sign(a.priv, contract.EnrollSigningString(profile, a.fp(), ts)),
	}), from(addr))
	if rec.Code != 200 {
		e.t.Fatalf("enroll: %d %s", rec.Code, rec.Body)
	}
	a.id = decode[contract.EnrollResponse](e.t, rec).AgentID
	return a
}

// newSealedGate is the full handler of a server whose vault is sealed.
func newSealedGate(t *testing.T, e *env) http.Handler {
	t.Helper()
	mgr := unseal.New(unseal.Config{KeyService: fakes.NewKeyService(), Store: e.st, Keyring: fakes.NewSealedKeyring(), Version: "test"})
	cfg := e.cfg
	cfg.System = mgr
	cfg.Gate = func(h http.Handler) http.Handler { return mgr.Gate(h) }
	srv, err := api.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler()
}

func decodeInto(b []byte, v any) error { return json.Unmarshal(b, v) }

func newRecorderWith(s string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	_, _ = rec.WriteString(s)
	return rec
}

// failAudit makes Append fail on demand.
type failAudit struct {
	inner contract.AuditLog
	fail  atomic.Bool
}

func (f *failAudit) Append(ctx context.Context, e contract.Event) (int64, error) {
	if f.fail.Load() {
		return 0, errors.New("audit unavailable")
	}
	return f.inner.Append(ctx, e)
}
func (f *failAudit) Verify(ctx context.Context, from, to int64) error {
	return f.inner.Verify(ctx, from, to)
}
func (f *failAudit) Read(ctx context.Context, from int64, limit int) ([]contract.Event, error) {
	return f.inner.Read(ctx, from, limit)
}

// rawDB opens a second connection to the vault database (tests tamper with it).
func (e *env) rawDB() *sql.DB {
	db, err := sql.Open("sqlite", e.dbPath)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { db.Close() })
	return db
}

func enrollGrantCaps() map[string][]json.RawMessage {
	b, _ := json.Marshal(contract.CapAgentGrant{Enroll: true})
	return map[string][]json.RawMessage{contract.CapAgent: {b}}
}

// shiftClock is the system clock plus an adjustable offset, so a test can move time forward
// without sleeping (it is shared by every component of the env).
type shiftClock struct{ off atomic.Int64 }

func (c *shiftClock) Now() time.Time          { return time.Now().Add(time.Duration(c.off.Load())) }
func (c *shiftClock) Advance(d time.Duration) { c.off.Add(int64(d)) }

// cond is the precondition every policy-document write must carry (428
// precondition_required otherwise): If-Match with the ETag of the active
// document, or If-None-Match: * while no policy is stored yet. It is read when
// the request is built, so a test that has just written sends the new ETag.
func (e *env) cond() reqOpt {
	return func(r *http.Request) {
		rec := e.do("GET", "/v1/policy", nil, asOp("op-fresh"))
		if etag := rec.Header().Get("ETag"); rec.Code == http.StatusOK && etag != "" {
			r.Header.Set("If-Match", etag)
			return
		}
		r.Header.Set("If-None-Match", "*")
	}
}

// putPolicy is PUT /v1/policy as a fresh operator with the current
// precondition (see cond); extra opts run after it and may override headers.
func (e *env) putPolicy(body io.Reader, opts ...reqOpt) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do("PUT", "/v1/policy", body, append([]reqOpt{asOp("op-fresh"), e.cond()}, opts...)...)
}
