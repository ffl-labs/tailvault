// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package authn_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/authn"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/store"
)

const (
	nodeA = "100.64.0.1"
	nodeB = "100.64.0.2"
)

// lossyStore simulates a lost session delete on revoke, to prove that
// Authenticate re-checks the agent row on every request.
type lossyStore struct {
	contract.Store
	dropDelete bool
}

func (l *lossyStore) DeleteSessionsForPrincipal(ctx context.Context, id string) (int, error) {
	if l.dropDelete {
		return 0, nil
	}
	return l.Store.DeleteSessionsForPrincipal(ctx, id)
}

func (l *lossyStore) Tx(ctx context.Context, fn func(tx contract.Store) error) error {
	return l.Store.Tx(ctx, func(tx contract.Store) error { return fn(&lossyStore{Store: tx, dropDelete: l.dropDelete}) })
}

type env struct {
	t     *testing.T
	st    *lossyStore
	clock *fakes.Clock
	id    *fakes.IdentityResolver
	pol   *fakes.PolicyEngine
	aa    *authn.AgentAuth
	op    contract.Caller
}

func grant(profiles ...string) map[string][]json.RawMessage {
	b, _ := json.Marshal(contract.CapAgentGrant{Profiles: profiles})
	return map[string][]json.RawMessage{contract.CapAgent: {b}}
}

func newEnv(t *testing.T, real bool) *env {
	t.Helper()
	var base contract.Store = fakes.NewStore()
	if real {
		s, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "tv.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		base = s
	}
	e := &env{t: t, st: &lossyStore{Store: base}, clock: fakes.NewClock(fakes.FixedEpoch), id: fakes.NewIdentityResolver(), pol: &fakes.PolicyEngine{}}
	e.pol.Policy = contract.Policy{Version: 1, Profiles: map[string]contract.ProfileSpec{
		"builder": {Name: "builder", Enrollment: contract.EnrollApprove},
		"ci":      {Name: "ci", Enrollment: contract.EnrollAuto, KeyTTL: contract.Duration(time.Hour), Tailnet: contract.TailnetMatch{Tags: []string{"tag:agent-ci"}}},
		"ci-open": {Name: "ci-open", Enrollment: contract.EnrollAuto}, // auto without tag pin
	}}
	e.id.Set(netip.MustParseAddr(nodeA), contract.Caller{NodeID: "nA", NodeName: "node-a", Tags: []string{"tag:agent-claude"}, Caps: grant("builder", "ci-open")})
	e.id.Set(netip.MustParseAddr(nodeB), contract.Caller{NodeID: "nB", NodeName: "node-b", Tags: []string{"tag:agent-claude"}, Caps: grant("builder")})
	e.id.Set(netip.MustParseAddr("100.64.0.3"), contract.Caller{NodeID: "nC", NodeName: "ci-1", Tags: []string{"tag:agent-ci"}, Caps: grant("ci")})
	e.id.Set(netip.MustParseAddr("100.64.0.4"), contract.Caller{NodeID: "nD", NodeName: "ci-2", Tags: []string{"tag:other"}, Caps: grant("ci")})
	aa, err := authn.NewAgentAuth(authn.AgentConfig{Store: e.st, Identity: e.id, Policy: e.pol, Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	e.aa = aa
	e.op = contract.Caller{Kind: contract.CallerOperator, OperatorID: "op_1", StepUpAt: e.clock.Now().Unix()}
	return e
}

func eachStore(t *testing.T, fn func(t *testing.T, e *env)) {
	for _, real := range []bool{false, true} {
		name := "fake"
		if real {
			name = "sqlite"
		}
		t.Run(name, func(t *testing.T) { fn(t, newEnv(t, real)) })
	}
}

// client plays the agent side using the shared wire helpers.
type client struct {
	e     *env
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	addr  string
	token string
	id    string
}

func (e *env) newClient(addr string) *client {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &client{e: e, pub: pub, priv: priv, addr: addr}
}

func (c *client) fp() string { return contract.KeyFingerprint(c.pub) }

func nonce() string {
	var b [16]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func (c *client) enroll(profile string) (contract.EnrollResponse, error) {
	ts := c.e.clock.Now().Unix()
	return c.e.aa.Enroll(context.Background(), netip.MustParseAddrPort(c.addr+":4000"), contract.EnrollRequest{
		Profile: profile, Name: "t", PublicKey: c.pub, TS: ts,
		Signature: ed25519.Sign(c.priv, contract.EnrollSigningString(profile, c.fp(), ts)),
	})
}

func (c *client) sessionReq(ts int64, n string) contract.SessionRequest {
	return contract.SessionRequest{KeyFP: c.fp(), TS: ts, Nonce: n, Signature: ed25519.Sign(c.priv, contract.SessionSigningString(c.fp(), ts, n))}
}

func (c *client) session() (contract.SessionResponse, error) {
	r, err := c.e.aa.CreateSession(context.Background(), netip.MustParseAddrPort(c.addr+":4000"), c.sessionReq(c.e.clock.Now().Unix(), nonce()))
	if err == nil {
		c.token = r.Token
	}
	return r, err
}

// request builds a fully signed request (overridable pieces via opts).
type reqOpt struct {
	ts       int64
	nonce    string
	token    string // token used in Authorization
	signTok  string // token mixed into the signature
	method   string // method signed (if different from sent)
	target   string // target signed (if different from sent)
	body     string // body signed (if different from sent)
	noSig    bool
	badSig   bool
	remote   string
	signWith ed25519.PrivateKey
}

func (c *client) request(method, target, body string, o reqOpt) *http.Request {
	if o.ts == 0 {
		o.ts = c.e.clock.Now().Unix()
	}
	if o.nonce == "" {
		o.nonce = nonce()
	}
	if o.token == "" {
		o.token = c.token
	}
	if o.signTok == "" {
		o.signTok = o.token
	}
	sm, st, sb := method, target, body
	if o.method != "" {
		sm = o.method
	}
	if o.target != "" {
		st = o.target
	}
	if o.body != "" {
		sb = o.body
	}
	key := c.priv
	if o.signWith != nil {
		key = o.signWith
	}
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.RemoteAddr = c.addr + ":5555"
	if o.remote != "" {
		r.RemoteAddr = o.remote + ":5555"
	}
	r.Header.Set("Authorization", contract.AuthScheme+" "+o.token)
	if !o.noSig {
		sig := ed25519.Sign(key, contract.RequestSigningString(sm, st, []byte(sb), o.signTok, o.ts, o.nonce))
		if o.badSig {
			sig[0] ^= 0xff
		}
		r.Header.Set(contract.HeaderSignature, contract.SignatureHeader{TS: o.ts, Nonce: o.nonce, Sig: sig}.Format())
	}
	return r
}

func (e *env) wantCode(err error, code contract.ErrorCode) {
	e.t.Helper()
	if err == nil {
		e.t.Fatalf("expected %s, got success", code)
	}
	if got := contract.CodeOf(err); got != code {
		e.t.Fatalf("expected %s, got %s (%v)", code, got, err)
	}
}

// active returns an enrolled, approved agent with a live session on nodeA.
func (e *env) active() *client {
	e.t.Helper()
	c := e.newClient(nodeA)
	r, err := c.enroll("builder")
	if err != nil {
		e.t.Fatal(err)
	}
	c.id = r.AgentID
	if err := e.aa.Approve(context.Background(), e.op, r.AgentID); err != nil {
		e.t.Fatal(err)
	}
	if _, err := c.session(); err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *env) auth(r *http.Request) (contract.Caller, error) { return e.aa.Authenticate(r) }

// ---- flow ----

func TestEnrollApproveSessionAndRequest(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		c := e.newClient(nodeA)
		r, err := c.enroll("builder")
		if err != nil || r.Status != contract.AgentPending || r.Fingerprint != c.fp() {
			t.Fatalf("enroll: %+v %v", r, err)
		}
		// Idempotent re-enroll returns the same agent.
		if r2, err := c.enroll("builder"); err != nil || r2.AgentID != r.AgentID {
			t.Fatalf("re-enroll: %+v %v", r2, err)
		}
		_, err = c.session()
		e.wantCode(err, contract.CodeEnrollmentPending)
		if err := e.aa.Approve(context.Background(), e.op, r.AgentID); err != nil {
			t.Fatal(err)
		}
		s, err := c.session()
		if err != nil {
			t.Fatal(err)
		}
		if want := e.clock.Now().Add(contract.SessionTTL); !s.ExpiresAt.Equal(want) {
			t.Fatalf("expiry %v want %v", s.ExpiresAt, want)
		}
		req := c.request("POST", "/v1/leases?x=1", `{"lease":"a"}`, reqOpt{})
		caller, err := e.auth(req)
		if err != nil {
			t.Fatal(err)
		}
		if caller.Kind != contract.CallerAgent || caller.AgentID != r.AgentID || caller.Profile != "builder" || caller.KeyFP != c.fp() || caller.NodeID != "nA" {
			t.Fatalf("caller: %+v", caller)
		}
		if b, _ := io.ReadAll(req.Body); string(b) != `{"lease":"a"}` {
			t.Fatalf("body not restored: %q", b)
		}
		// Token is stored only hashed.
		if _, err := e.st.GetSession(context.Background(), []byte(c.token)); err == nil {
			t.Fatal("raw token must not be a store key")
		}
	})
}

func TestEnrollRefusals(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		// Node B holds only "builder": enrolling "ci-open" is not granted.
		c := e.newClient(nodeB)
		_, err := c.enroll("ci-open")
		e.wantCode(err, contract.CodeNotGranted)
		// Unknown node.
		c2 := e.newClient("100.64.9.9")
		_, err = c2.enroll("builder")
		e.wantCode(err, contract.CodeNotGranted)
		// Profile not in policy.
		e.id.Set(netip.MustParseAddr("100.64.0.7"), contract.Caller{NodeID: "nG", Caps: grant("ghost")})
		_, err = e.newClient("100.64.0.7").enroll("ghost")
		e.wantCode(err, contract.CodeInvalidRequest)
		if err == nil || !strings.Contains(err.Error(), `tailvault enroll <vault-url> --template builder-namespace-only --reason "..."`) {
			t.Errorf("unknown-profile error lacks the one-request pointer: %v", err)
		}
		// Tag pin mismatch (node D lacks tag:agent-ci).
		_, err = e.newClient("100.64.0.4").enroll("ci")
		e.wantCode(err, contract.CodeNotGranted)
		// No proof of key possession: signature by another key.
		c3 := e.newClient(nodeA)
		ts := e.clock.Now().Unix()
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		_, err = e.aa.Enroll(context.Background(), netip.MustParseAddrPort(nodeA+":1"), contract.EnrollRequest{Profile: "builder", PublicKey: c3.pub, TS: ts,
			Signature: ed25519.Sign(other, contract.EnrollSigningString("builder", c3.fp(), ts))})
		e.wantCode(err, contract.CodeBadSignature)
		// Stale enrollment timestamp.
		_, err = e.aa.Enroll(context.Background(), netip.MustParseAddrPort(nodeA+":1"), contract.EnrollRequest{Profile: "builder", PublicKey: c3.pub, TS: ts - 120,
			Signature: ed25519.Sign(c3.priv, contract.EnrollSigningString("builder", c3.fp(), ts-120))})
		e.wantCode(err, contract.CodeBadSignature)
		// Bad key length.
		_, err = e.aa.Enroll(context.Background(), netip.MustParseAddrPort(nodeA+":1"), contract.EnrollRequest{Profile: "builder", PublicKey: []byte{1, 2}, TS: ts})
		e.wantCode(err, contract.CodeInvalidRequest)
		// Same key enrolled from another node is refused and does not leak state.
		cc := e.newClient(nodeA)
		if _, err := cc.enroll("builder"); err != nil {
			t.Fatal(err)
		}
		cc.addr = nodeB
		_, err = cc.enroll("builder")
		e.wantCode(err, contract.CodeInvalidRequest)
	})
}

func TestPendingEnrollmentCapPerNode(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		for range authn.MaxPendingPerNode {
			if _, err := e.newClient(nodeA).enroll("builder"); err != nil {
				t.Fatal(err)
			}
		}
		_, err := e.newClient(nodeA).enroll("builder")
		e.wantCode(err, contract.CodeRateLimited)
	})
}

func TestAutoEnrollWithKeyTTL(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		c := e.newClient("100.64.0.3")
		r, err := c.enroll("ci")
		if err != nil || r.Status != contract.AgentActive {
			t.Fatalf("auto enroll: %+v %v", r, err)
		}
		ag, _ := e.st.GetAgent(context.Background(), r.AgentID)
		if ag.EnrolledBy != "auto" || ag.ExpiresAt == nil || !ag.ExpiresAt.Equal(e.clock.Now().Add(time.Hour)) {
			t.Fatalf("agent: %+v", ag)
		}
		s, err := c.session()
		if err != nil {
			t.Fatal(err)
		}
		if !s.ExpiresAt.Equal(e.clock.Now().Add(contract.SessionTTL)) {
			t.Fatalf("exp %v", s.ExpiresAt)
		}
		// Re-issue sessions near key expiry: session never outlives the key.
		e.clock.Advance(55 * time.Minute)
		s, err = c.session()
		if err != nil {
			t.Fatal(err)
		}
		if !s.ExpiresAt.Equal(*ag.ExpiresAt) {
			t.Fatalf("session must be capped at key expiry: %v vs %v", s.ExpiresAt, ag.ExpiresAt)
		}
		if _, err := e.auth(c.request("GET", "/v1/whoami", "", reqOpt{})); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(5*time.Minute + time.Second)
		_, err = e.auth(c.request("GET", "/v1/whoami", "", reqOpt{}))
		e.wantCode(err, contract.CodeSessionExpired)
		_, err = c.session()
		e.wantCode(err, contract.CodeNotEnrolled)
	})
}

func TestAutoEnrollNeedsTagPinElseApproval(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		r, err := e.newClient(nodeA).enroll("ci-open")
		if err != nil || r.Status != contract.AgentPending {
			t.Fatalf("auto without tag pin must stay pending: %+v %v", r, err)
		}
	})
}

func TestApproveRequiresOperatorWithFreshStepUp(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		r, _ := e.newClient(nodeA).enroll("builder")
		ctx := context.Background()
		e.wantCode(e.aa.Approve(ctx, contract.Caller{Kind: contract.CallerAgent, AgentID: "x"}, r.AgentID), contract.CodeNotGranted)
		stale := e.op
		stale.StepUpAt = e.clock.Now().Add(-contract.StepUpTTL - time.Second).Unix()
		e.wantCode(e.aa.Approve(ctx, stale, r.AgentID), contract.CodeStepUpRequired)
		none := e.op
		none.StepUpAt = 0
		e.wantCode(e.aa.Approve(ctx, none, r.AgentID), contract.CodeStepUpRequired)
		e.wantCode(e.aa.Approve(ctx, e.op, "agt_nope"), contract.CodeNotFound)
		if err := e.aa.Approve(ctx, e.op, r.AgentID); err != nil {
			t.Fatal(err)
		}
		e.wantCode(e.aa.Approve(ctx, e.op, r.AgentID), contract.CodeInvalidRequest) // not pending any more
		ag, _ := e.st.GetAgent(ctx, r.AgentID)
		if ag.Status != contract.AgentActive || ag.EnrolledBy != "op_1" {
			t.Fatalf("%+v", ag)
		}
	})
}

// ---- acceptance: token replay from other node fails ----

func TestTokenReplayFromOtherNodeFails(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		c := e.active()
		if _, err := e.auth(c.request("GET", "/v1/whoami", "", reqOpt{})); err != nil {
			t.Fatal(err)
		}
		// Node B holds the same profile grant. Attacker has the token AND the key.
		_, err := e.auth(c.request("GET", "/v1/whoami", "", reqOpt{remote: nodeB}))
		e.wantCode(err, contract.CodeNotGranted)
		// Attacker on a node with no grant at all, and off-tailnet peer.
		_, err = e.auth(c.request("GET", "/v1/whoami", "", reqOpt{remote: "100.64.9.9"}))
		e.wantCode(err, contract.CodeNotGranted)
		// Attacker has the token only: signs with own key from node B.
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		_, err = e.auth(c.request("GET", "/v1/whoami", "", reqOpt{remote: nodeB, signWith: other}))
		if err == nil {
			t.Fatal("must fail")
		}
		// Legit node still works.
		if _, err := e.auth(c.request("GET", "/v1/whoami", "", reqOpt{})); err != nil {
			t.Fatal(err)
		}
		// A session cannot be minted for the key from node B either.
		cb := *c
		cb.addr = nodeB
		_, err = cb.session()
		e.wantCode(err, contract.CodeNotGranted)
	})
}

// ---- acceptance: missing or invalid signature fails ----

func TestMissingOrInvalidSignatureFails(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		c := e.active()
		cases := map[string]struct {
			mk   func() *http.Request
			code contract.ErrorCode
		}{
			"no signature header": {func() *http.Request { return c.request("GET", "/v1/x", "", reqOpt{noSig: true}) }, contract.CodeBadSignature},
			"flipped bit":         {func() *http.Request { return c.request("GET", "/v1/x", "", reqOpt{badSig: true}) }, contract.CodeBadSignature},
			"other key": {func() *http.Request {
				_, k, _ := ed25519.GenerateKey(rand.Reader)
				return c.request("GET", "/v1/x", "", reqOpt{signWith: k})
			}, contract.CodeBadSignature},
			"method swapped":     {func() *http.Request { return c.request("DELETE", "/v1/x", "", reqOpt{method: "GET"}) }, contract.CodeBadSignature},
			"path swapped":       {func() *http.Request { return c.request("GET", "/v1/y", "", reqOpt{target: "/v1/x"}) }, contract.CodeBadSignature},
			"query swapped":      {func() *http.Request { return c.request("GET", "/v1/x?a=2", "", reqOpt{target: "/v1/x?a=1"}) }, contract.CodeBadSignature},
			"body swapped":       {func() *http.Request { return c.request("POST", "/v1/x", `{"a":2}`, reqOpt{body: `{"a":1}`}) }, contract.CodeBadSignature},
			"signed other token": {func() *http.Request { return c.request("GET", "/v1/x", "", reqOpt{signTok: "some-other-token"}) }, contract.CodeBadSignature},
			"timestamp altered":  {func() *http.Request { r := c.request("GET", "/v1/x", "", reqOpt{}); return bumpTS(r) }, contract.CodeBadSignature},
			"garbage header": {func() *http.Request {
				r := c.request("GET", "/v1/x", "", reqOpt{})
				r.Header.Set(contract.HeaderSignature, "garbage")
				return r
			}, contract.CodeBadSignature},
			"short nonce": {func() *http.Request { return c.request("GET", "/v1/x", "", reqOpt{nonce: "abc"}) }, contract.CodeBadSignature},
			"no token": {func() *http.Request {
				r := c.request("GET", "/v1/x", "", reqOpt{})
				r.Header.Del("Authorization")
				return r
			}, contract.CodeSessionExpired},
			"unknown token": {func() *http.Request { return c.request("GET", "/v1/x", "", reqOpt{token: "nope"}) }, contract.CodeSessionExpired},
		}
		for name, tc := range cases {
			t.Run(name, func(t *testing.T) {
				_, err := e.auth(tc.mk())
				e.wantCode(err, tc.code)
			})
		}
		// The failures above must not have burned or poisoned anything: a good request still works.
		if _, err := e.auth(c.request("GET", "/v1/x", "", reqOpt{})); err != nil {
			t.Fatal(err)
		}
	})
}

func sha(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

func bumpTS(r *http.Request) *http.Request {
	h, _ := contract.ParseSignatureHeader(r.Header.Get(contract.HeaderSignature))
	h.TS++
	r.Header.Set(contract.HeaderSignature, h.Format())
	return r
}

func TestReplayedRequestFails(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		c := e.active()
		n := nonce()
		if _, err := e.auth(c.request("GET", "/v1/x", "", reqOpt{nonce: n, ts: e.clock.Now().Unix()})); err != nil {
			t.Fatal(err)
		}
		_, err := e.auth(c.request("GET", "/v1/x", "", reqOpt{nonce: n, ts: e.clock.Now().Unix()}))
		e.wantCode(err, contract.CodeBadSignature)
		// Still rejected near the end of the skew window.
		e.clock.Advance(50 * time.Second)
		_, err = e.auth(c.request("GET", "/v1/x", "", reqOpt{nonce: n, ts: e.clock.Now().Unix() - 50}))
		e.wantCode(err, contract.CodeBadSignature)
	})
}

func TestConcurrentReplayExactlyOneWins(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		c := e.active()
		n := nonce()
		ts := e.clock.Now().Unix()
		var ok atomic.Int32
		var wg sync.WaitGroup
		for range 40 {
			r := c.request("GET", "/v1/x", "", reqOpt{nonce: n, ts: ts})
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := e.auth(r); err == nil {
					ok.Add(1)
				}
			}()
		}
		wg.Wait()
		if ok.Load() != 1 {
			t.Fatalf("%d concurrent replays succeeded; want exactly 1", ok.Load())
		}
	})
}

// ---- acceptance: skew > 60 s fails ----

func TestSkewBeyond60sFails(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		c := e.active()
		now := e.clock.Now().Unix()
		for _, d := range []int64{-60, 60, 0, -59, 59} {
			if _, err := e.auth(c.request("GET", "/v1/x", "", reqOpt{ts: now + d})); err != nil {
				t.Fatalf("skew %d should pass: %v", d, err)
			}
		}
		for _, d := range []int64{-61, 61, -3600, 3600} {
			_, err := e.auth(c.request("GET", "/v1/x", "", reqOpt{ts: now + d}))
			if contract.CodeOf(err) != contract.CodeBadSignature {
				t.Fatalf("skew %d: want bad_signature, got %v", d, err)
			}
		}
		for _, ts := range []int64{1 << 62, math.MaxInt64 - 62135596800, math.MaxInt64, math.MinInt64, math.MinInt64 + 1} {
			_, err := e.auth(c.request("GET", "/v1/x", "", reqOpt{ts: ts}))
			e.wantCode(err, contract.CodeBadSignature)
			_, err = e.aa.CreateSession(context.Background(), netip.MustParseAddrPort(nodeA+":1"), c.sessionReq(ts, nonce()))
			e.wantCode(err, contract.CodeBadSignature)
			_, err = e.aa.Enroll(context.Background(), netip.MustParseAddrPort(c.addr+":4000"), contract.EnrollRequest{
				Profile: "builder", Name: "t", PublicKey: c.pub, TS: ts,
				Signature: ed25519.Sign(c.priv, contract.EnrollSigningString("builder", c.fp(), ts)),
			})
			e.wantCode(err, contract.CodeBadSignature)
		}
		// Challenge for session issue obeys the same window.
		_, err := e.aa.CreateSession(context.Background(), netip.MustParseAddrPort(nodeA+":1"), c.sessionReq(now-61, nonce()))
		e.wantCode(err, contract.CodeBadSignature)
		_, err = e.aa.CreateSession(context.Background(), netip.MustParseAddrPort(nodeA+":1"), c.sessionReq(now+61, nonce()))
		e.wantCode(err, contract.CodeBadSignature)
		// A request signed "now" but delivered later than the window fails.
		old := c.request("GET", "/v1/x", "", reqOpt{})
		e.clock.Advance(61 * time.Second)
		_, err = e.auth(old)
		e.wantCode(err, contract.CodeBadSignature)
	})
}

// ---- acceptance: revoked agent's live session dies within 1 request ----

func TestRevokedAgentLiveSessionDiesWithinOneRequest(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		c := e.active()
		if _, err := e.auth(c.request("GET", "/v1/x", "", reqOpt{})); err != nil {
			t.Fatal(err)
		}
		if err := e.aa.Revoke(context.Background(), e.op, c.id); err != nil {
			t.Fatal(err)
		}
		// Checked before any Authenticate call, which would also delete it.
		if _, err := e.st.GetSession(context.Background(), sha(c.token)); err == nil {
			t.Fatal("revoke must delete the agent's session rows")
		}
		_, err := e.auth(c.request("GET", "/v1/x", "", reqOpt{}))
		e.wantCode(err, contract.CodeSessionExpired)
		if _, err := c.session(); contract.CodeOf(err) != contract.CodeNotGranted {
			t.Fatalf("revoked agent must not mint sessions: %v", err)
		}
		if _, err := c.enroll("builder"); contract.CodeOf(err) != contract.CodeNotGranted {
			t.Fatalf("revoked key must not re-enroll: %v", err)
		}
	})
}

func TestRevokeHoldsEvenIfSessionDeleteIsLost(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		c := e.active()
		e.st.dropDelete = true
		if err := e.aa.Revoke(context.Background(), e.op, c.id); err != nil {
			t.Fatal(err)
		}
		if _, err := e.st.GetSession(context.Background(), sha(c.token)); err != nil {
			t.Fatalf("test premise: session row should survive: %v", err)
		}
		_, err := e.auth(c.request("GET", "/v1/x", "", reqOpt{}))
		e.wantCode(err, contract.CodeSessionExpired)
	})
}

func TestRevokeAuthorization(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		c := e.active()
		e.wantCode(e.aa.Revoke(context.Background(), contract.Caller{Kind: contract.CallerAgent, AgentID: c.id}, c.id), contract.CodeNotGranted)
		e.wantCode(e.aa.Revoke(context.Background(), e.op, "agt_nope"), contract.CodeNotFound)
		if _, err := e.auth(c.request("GET", "/v1/x", "", reqOpt{})); err != nil {
			t.Fatalf("agent must be unaffected by refused revokes: %v", err)
		}
	})
}

// ---- session lifecycle & grants ----

func TestSessionExpiresAfterTTL(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		c := e.active()
		e.clock.Advance(contract.SessionTTL - time.Second)
		if _, err := e.auth(c.request("GET", "/v1/x", "", reqOpt{})); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(time.Second)
		_, err := e.auth(c.request("GET", "/v1/x", "", reqOpt{}))
		e.wantCode(err, contract.CodeSessionExpired)
	})
}

func TestGrantRemovedKillsSession(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		c := e.active()
		e.id.Set(netip.MustParseAddr(nodeA), contract.Caller{NodeID: "nA", NodeName: "node-a", Tags: []string{"tag:agent-claude"}})
		_, err := e.auth(c.request("GET", "/v1/x", "", reqOpt{}))
		e.wantCode(err, contract.CodeNotGranted)
		// Grant for another profile does not help.
		e.id.Set(netip.MustParseAddr(nodeA), contract.Caller{NodeID: "nA", Tags: []string{"tag:agent-claude"}, Caps: grant("ci-open")})
		_, err = e.auth(c.request("GET", "/v1/x", "", reqOpt{}))
		e.wantCode(err, contract.CodeNotGranted)
	})
}

func TestNodeIDChangeKillsSession(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		c := e.active()
		// Same address, different underlying node (address reuse / re-registration).
		e.id.Set(netip.MustParseAddr(nodeA), contract.Caller{NodeID: "nOTHER", Caps: grant("builder")})
		_, err := e.auth(c.request("GET", "/v1/x", "", reqOpt{}))
		e.wantCode(err, contract.CodeNotGranted)
	})
}

func TestSessionChallengeReplayAndBadProofs(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		c := e.active()
		ctx := context.Background()
		ap := netip.MustParseAddrPort(nodeA + ":1")
		n := nonce()
		req := c.sessionReq(e.clock.Now().Unix(), n)
		if _, err := e.aa.CreateSession(ctx, ap, req); err != nil {
			t.Fatal(err)
		}
		_, err := e.aa.CreateSession(ctx, ap, req)
		e.wantCode(err, contract.CodeBadSignature) // replayed challenge
		bad := c.sessionReq(e.clock.Now().Unix(), nonce())
		bad.Signature[3] ^= 1
		_, err = e.aa.CreateSession(ctx, ap, bad)
		e.wantCode(err, contract.CodeBadSignature)
		unk := c.sessionReq(e.clock.Now().Unix(), nonce())
		unk.KeyFP = "SHA256:unknown"
		_, err = e.aa.CreateSession(ctx, ap, unk)
		e.wantCode(err, contract.CodeNotEnrolled)
		short := c.sessionReq(e.clock.Now().Unix(), "short")
		_, err = e.aa.CreateSession(ctx, ap, short)
		e.wantCode(err, contract.CodeInvalidRequest)
		// Challenge for another purpose (enroll string) is not a session proof.
		wrong := c.sessionReq(e.clock.Now().Unix(), nonce())
		wrong.Signature = ed25519.Sign(c.priv, contract.EnrollSigningString("builder", c.fp(), wrong.TS))
		_, err = e.aa.CreateSession(ctx, ap, wrong)
		e.wantCode(err, contract.CodeBadSignature)
	})
}

func TestBodyLimit(t *testing.T) {
	e := newEnv(t, false)
	aa, _ := authn.NewAgentAuth(authn.AgentConfig{Store: e.st, Identity: e.id, Policy: e.pol, Clock: e.clock, MaxBody: 16})
	e.aa = aa
	c := e.active()
	_, err := e.auth(c.request("POST", "/v1/x", strings.Repeat("a", 17), reqOpt{}))
	e.wantCode(err, contract.CodeInvalidRequest)
	if _, err := e.auth(c.request("POST", "/v1/x", strings.Repeat("a", 16), reqOpt{})); err != nil {
		t.Fatal(err)
	}
}

func TestAuthenticatorInterfaceAndConfigValidation(t *testing.T) {
	if _, err := authn.NewAgentAuth(authn.AgentConfig{}); err == nil {
		t.Fatal("empty config must fail")
	}
	var _ contract.Authenticator = (*authn.AgentAuth)(nil)
}

func TestAuditEventsRecorded(t *testing.T) {
	e := newEnv(t, false)
	al := &fakes.AuditLog{}
	aa, _ := authn.NewAgentAuth(authn.AgentConfig{Store: e.st, Identity: e.id, Policy: e.pol, Clock: e.clock, Audit: al})
	e.aa = aa
	c := e.active()
	_ = e.aa.Revoke(context.Background(), e.op, c.id)
	evs, _ := al.Read(context.Background(), 0, 100)
	var got []string
	for _, ev := range evs {
		got = append(got, ev.Action)
		if strings.Contains(ev.Target+ev.ActorID, c.token) {
			t.Fatal("token leaked into audit")
		}
	}
	if strings.Join(got, ",") != "agent.enroll,agent.approve,session.create,agent.revoke" {
		t.Fatalf("audit actions: %v", got)
	}
}

// SEC-5 (AUTH-3): revoking an agent expires its pending and approved
// approvals, and leaves other agents' approvals alone.
func TestRevokeExpiresAgentApprovals(t *testing.T) {
	eachStore(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		c := e.active()
		now := time.Now().UTC()
		for id, ag := range map[string]struct {
			agent string
			st    contract.ApprovalStatus
		}{
			"ap_pending": {c.id, contract.ApprovalPending}, "ap_approved": {c.id, contract.ApprovalApproved},
			"ap_denied": {c.id, contract.ApprovalDenied}, "ap_other": {"agt_other", contract.ApprovalPending},
		} {
			if err := e.st.CreateApproval(ctx, contract.Approval{ID: id, AgentID: ag.agent, Kind: contract.ApprovalKind("http"), Status: ag.st, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
		}
		if err := e.aa.Revoke(ctx, e.op, c.id); err != nil {
			t.Fatal(err)
		}
		want := map[string]contract.ApprovalStatus{"ap_pending": contract.ApprovalExpired, "ap_approved": contract.ApprovalExpired,
			"ap_denied": contract.ApprovalDenied, "ap_other": contract.ApprovalPending}
		for id, st := range want {
			got, err := e.st.GetApproval(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != st {
				t.Errorf("%s: status %s, want %s", id, got.Status, st)
			}
		}
	})
}
