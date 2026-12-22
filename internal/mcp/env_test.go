// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package mcp_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	_ "modernc.org/sqlite"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/approval"
	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/authn"
	"github.com/ffl-labs/tailvault/internal/broker"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/lease"
	"github.com/ffl-labs/tailvault/internal/lease/static"
	"github.com/ffl-labs/tailvault/internal/mcp"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/store"
)

const (
	loopback = "127.0.0.1"

	secretGitHub = "ghp_CANARY_github_token_0123456789"
	secretSMTP   = "smtp-CANARY-password-xyz"
	secretLease  = "lease-CANARY-password-abc"
)

var canaries = []string{secretGitHub, secretSMTP, secretLease, "CANARY"}

const testPolicy = `
version: 1
profiles:
  builder:
    tailnet: { tags: [tag:agent-test] }
    enrollment: approve
    services:
      github:
        allow:
          - { methods: [GET, POST], paths: ["/repos/acme/**", "/big", "/echo", "/bin"] }
        approve:
          - { methods: [DELETE], paths: ["/repos/acme/**"] }
        rate: 600/h
    leases:
      pg-analytics: { mode: dynamic, secret: db/admin, role: readonly, ttl: 30m, max_ttl: 4h }
      legacy-smtp:  { mode: static, secret: smtp/pass, ttl: 15m, approve: true }
services:
  github:
    upstream: https://api.github.com
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: github/pat
`

// upstream echoes every request header and body, so the injected credential
// comes back in the response unless the broker redacts it.
type upstream struct {
	mu   sync.Mutex
	seen []string
}

func (u *upstream) Do(req *http.Request, _ contract.ServiceSpec) (*http.Response, error) {
	u.mu.Lock()
	u.seen = append(u.seen, req.Method+" "+req.URL.RequestURI())
	u.mu.Unlock()
	h := http.Header{"Content-Type": {"application/json"}, "Set-Cookie": {"sid=1"}}
	switch req.URL.Path {
	case "/big":
		return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(strings.Repeat("A", 200_000))), Request: req}, nil
	case "/bin":
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/octet-stream"}}, Body: io.NopCloser(bytes.NewReader([]byte{0xff, 0xfe, 0x00, 0x01})), Request: req}, nil
	}
	body, _ := io.ReadAll(req.Body)
	echo := map[string]any{"path": req.URL.Path, "query": req.URL.RawQuery, "auth": req.Header.Get("Authorization"), "body": string(body)}
	b, _ := json.Marshal(echo)
	return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(bytes.NewReader(b)), Request: req}, nil
}

type dynProv struct {
	mu      sync.Mutex
	revoked []string
}

func (p *dynProv) Kind() string { return string(contract.LeaseDynamic) }
func (p *dynProv) Issue(_ context.Context, c contract.Caller, spec contract.LeaseSpec) (contract.Lease, contract.Material, error) {
	now := time.Now().UTC()
	id := "lse_" + base64.RawURLEncoding.EncodeToString(rnd(6))
	return contract.Lease{ID: id, AgentID: c.AgentID, Name: spec.Name, Kind: contract.LeaseDynamic, Target: "db/analytics", ExternalRef: "tv_0123456789abcdef",
			Status: contract.LeaseActive, IssuedAt: now, ExpiresAt: now.Add(spec.TTL.D())},
		contract.Material{Env: map[string]string{"PGUSER": "tv_0123456789abcdef", "PGPASSWORD": secretLease}}, nil
}
func (p *dynProv) Revoke(_ context.Context, l contract.Lease) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.revoked = append(p.revoked, l.ID)
	return nil
}

func rnd(n int) []byte { b := make([]byte, n); _, _ = rand.Read(b); return b }

type stubOp struct{}

func (stubOp) Authenticate(r *http.Request) (contract.Caller, error) {
	if ck, err := r.Cookie(contract.OperatorCookie); err != nil || ck.Value != "op" {
		return contract.Caller{}, contract.NewProblem(contract.CodeSessionExpired, "no operator session")
	}
	return contract.Caller{Kind: contract.CallerOperator, OperatorID: "op_1", NodeID: "nOp", NodeName: "laptop", StepUpAt: time.Now().Unix()}, nil
}
func (stubOp) RequireStepUp(contract.Caller) error { return nil }

type env struct {
	t      *testing.T
	pub    http.Handler // the full public API, /mcp mounted
	srv    *httptest.Server
	up     *upstream
	dyn    *dynProv
	engine *policy.Engine
	audit  *audit.Log
}

func grant(profiles ...string) map[string][]json.RawMessage {
	b, _ := json.Marshal(contract.CapAgentGrant{Profiles: profiles})
	return map[string][]json.RawMessage{contract.CapAgent: {b}}
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "tv.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ring := fakes.NewKeyring()
	clock := contract.SystemClock{}
	alog := audit.New(st, ring, nil, clock)
	engine := policy.NewEngine()
	idr := fakes.NewIdentityResolver()
	idr.Set(netip.MustParseAddr(loopback), contract.Caller{NodeID: "nA", NodeName: "builder-1", Tags: []string{"tag:agent-test"}, Caps: grant("builder")})
	agents, err := authn.NewAgentAuth(authn.AgentConfig{Store: st, Identity: idr, Policy: engine, Clock: clock, Audit: alog})
	if err != nil {
		t.Fatal(err)
	}
	apprv := &approval.Service{Store: st, Clock: clock, Audit: alog}
	dyn := &dynProv{}
	provs := []contract.LeaseProvider{dyn, static.New(st, ring, clock, apprv, alog)}
	leases := lease.NewManager(st, clock, alog, provs...)
	up := &upstream{}
	brk := broker.New(broker.Config{Auth: api.WithEnrollmentHints(agents, st, idr), Policy: engine, Approvals: apprv, Audit: alog, Store: st, Keyring: ring, Upstream: up, Clock: clock})

	base := api.Config{AllowNonTailnet: true, Store: st, Operators: stubOp{}, Identity: idr, Policy: engine, Approvals: apprv, Audit: alog,
		Keyring: ring, Leases: leases, Providers: provs, Broker: brk, BaseURL: "https://tailvault.example.ts.net:8443", Version: "test"}

	// in-process API for MCP: trusts only the Caller mcp puts in the context
	inner := base
	inner.Agents = mcp.ContextAgents(agents)
	innerSrv, err := api.New(inner)
	if err != nil {
		t.Fatal(err)
	}
	mh, err := mcp.New(mcp.Config{Auth: api.WithEnrollmentHints(agents, st, idr), Policy: engine, Broker: brk, API: innerSrv.Handler(), Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	pubCfg := base
	pubCfg.Agents = agents
	pubCfg.MCP = mh
	pubSrv, err := api.New(pubCfg)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, pub: pubSrv.Handler(), up: up, dyn: dyn, engine: engine, audit: alog}
	e.srv = httptest.NewServer(e.pub)
	t.Cleanup(e.srv.Close)

	for path, v := range map[string][2]string{"github/pat": {"api_key", secretGitHub}, "smtp/pass": {"password", secretSMTP}, "db/admin": {"db_admin", "postgres://admin:x@db/analytics"}} {
		if rec := e.op("POST", "/v1/secrets", map[string]any{"path": path, "kind": v[0], "value": v[1]}); rec.Code != 201 {
			t.Fatalf("seed secret: %d %s", rec.Code, rec.Body)
		}
	}
	if rec := e.putPolicy(testPolicy); rec.Code != 200 {
		t.Fatalf("seed policy: %d %s", rec.Code, rec.Body)
	}
	return e
}

// op calls the REST API as the stub operator.
func (e *env) op(method, target string, body any) *httptest.ResponseRecorder {
	var rd io.Reader
	switch v := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(v)
	default:
		b, _ := json.Marshal(v)
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, target, rd)
	req.RemoteAddr = "100.64.9.9:1"
	req.AddCookie(&http.Cookie{Name: contract.OperatorCookie, Value: "op"})
	rec := httptest.NewRecorder()
	e.pub.ServeHTTP(rec, req)
	return rec
}

// agent holds a real Ed25519 key and a session; its transport signs every
// request the way the CLI does.
type agent struct {
	e     *env
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	token string
	id    string
}

func (e *env) bootstrap() *agent {
	e.t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	a := &agent{e: e, pub: pub, priv: priv}
	fp := contract.KeyFingerprint(pub)
	ts := time.Now().Unix()
	post := func(path string, v any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(v)
		req := httptest.NewRequest("POST", path, bytes.NewReader(b))
		req.RemoteAddr = loopback + ":5000"
		rec := httptest.NewRecorder()
		e.pub.ServeHTTP(rec, req)
		return rec
	}
	rec := post("/v1/enroll", contract.EnrollRequest{Profile: "builder", Name: "t", PublicKey: pub, TS: ts,
		Signature: ed25519.Sign(priv, contract.EnrollSigningString("builder", fp, ts))})
	if rec.Code != 200 {
		e.t.Fatalf("enroll: %d %s", rec.Code, rec.Body)
	}
	var er contract.EnrollResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &er)
	a.id = er.AgentID
	if rec := e.op("POST", "/v1/agents/"+a.id+"/approve", nil); rec.Code != 204 {
		e.t.Fatalf("approve agent: %d %s", rec.Code, rec.Body)
	}
	n := base64.RawURLEncoding.EncodeToString(rnd(16))
	rec = post("/v1/auth/session", contract.SessionRequest{KeyFP: fp, TS: ts, Nonce: n, Signature: ed25519.Sign(priv, contract.SessionSigningString(fp, ts, n))})
	if rec.Code != 200 {
		e.t.Fatalf("session: %d %s", rec.Code, rec.Body)
	}
	var sr contract.SessionResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &sr)
	a.token = sr.Token
	return a
}

type signer struct {
	a    *agent
	next http.RoundTripper
}

func (s signer) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		req.Body.Close()
	}
	r2 := req.Clone(req.Context())
	r2.Body = io.NopCloser(bytes.NewReader(body))
	r2.ContentLength = int64(len(body))
	ts, n := time.Now().Unix(), base64.RawURLEncoding.EncodeToString(rnd(16))
	sig := contract.SignatureHeader{TS: ts, Nonce: n, Sig: ed25519.Sign(s.a.priv, contract.RequestSigningString(req.Method, req.URL.RequestURI(), body, s.a.token, ts, n))}
	r2.Header.Set("Authorization", contract.AuthScheme+" "+s.a.token)
	r2.Header.Set(contract.HeaderSignature, sig.Format())
	return s.next.RoundTrip(r2)
}

// connect opens a real MCP client session over Streamable HTTP, signing like
// the CLI would: the same thing MCP Inspector does against /mcp.
func (a *agent) connect(t *testing.T) *sdk.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	tr := &sdk.StreamableClientTransport{Endpoint: a.e.srv.URL + "/mcp", HTTPClient: &http.Client{Transport: signer{a, http.DefaultTransport}}}
	c := sdk.NewClient(&sdk.Implementation{Name: "test-inspector", Version: "1"}, nil)
	cs, err := c.Connect(ctx, tr, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// call runs a tool and returns the result plus all output text (for canary scans).
func call(t *testing.T, cs *sdk.ClientSession, name string, args map[string]any) (*sdk.CallToolResult, string) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("call %s: %v", name, err)
	}
	b, _ := json.Marshal(res) // content + structured content, everything the model could see
	scanned = append(scanned, string(b))
	var texts []string
	for _, c := range res.Content {
		if tc, ok := c.(*sdk.TextContent); ok {
			texts = append(texts, tc.Text)
		}
	}
	return res, strings.Join(texts, "\n")
}

func nowUnix() int64 { return time.Now().Unix() }

func signRaw(a *agent, method, target string, body []byte, nonce string) []byte {
	return ed25519.Sign(a.priv, contract.RequestSigningString(method, target, body, a.token, nowUnix(), nonce))
}

// scanned collects every byte of tool output seen by any test in this
// process; TestZZNoSecretInAnyOutput scans it at the end.
var scanned []string

func decode[T any](t *testing.T, text string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatalf("decode %q: %v", text, err)
	}
	return v
}

func problemCode(t *testing.T, res *sdk.CallToolResult, text string) contract.ErrorCode {
	t.Helper()
	if !res.IsError {
		t.Fatalf("want tool error, got success: %s", text)
	}
	return decode[contract.Problem](t, text).Code
}

// putPolicy is PUT /v1/policy as the stub operator with the precondition every
// policy write must carry: If-Match with the active ETag, else If-None-Match: *.
func (e *env) putPolicy(doc string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("PUT", "/v1/policy", strings.NewReader(doc))
	req.RemoteAddr = "100.64.9.9:1"
	req.AddCookie(&http.Cookie{Name: contract.OperatorCookie, Value: "op"})
	if etag := e.op("GET", "/v1/policy", nil).Header().Get("ETag"); etag != "" {
		req.Header.Set("If-Match", etag)
	} else {
		req.Header.Set("If-None-Match", "*")
	}
	rec := httptest.NewRecorder()
	e.pub.ServeHTTP(rec, req)
	return rec
}
