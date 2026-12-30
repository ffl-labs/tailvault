// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

const (
	testRP     = "tailvault.example.ts.net"
	testOrigin = "https://" + testRP

	aliceAddr   = "100.64.0.1:5000"
	malloryAddr = "100.64.0.2:5000"
	taggedAddr  = "100.64.0.3:5000"
	bobAddr     = "100.64.0.4:5000"
	alice2Addr  = "100.64.0.5:5000" // a second node owned by alice
)

type env struct {
	code string // one-time setup code issued at "init" (consumed by the first passkey)
	t    *testing.T
	st   contract.Store
	clk  *fakes.Clock
	svc  *Service
	h    http.Handler
	ops  []string
}

func newEnv(t *testing.T) *env { return newEnvWith(t, fakes.NewStore()) }

func newEnvWith(t *testing.T, st contract.Store) *env { return newEnvCfg(t, st, nil) }

// newEnvCfg is newEnvWith with a hook to extend the Service Config.
func newEnvCfg(t *testing.T, st contract.Store, mut func(*Config)) *env {
	t.Helper()
	e := &env{t: t, st: st, clk: fakes.NewClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)),
		ops: []string{"alice@example.com", "bob@example.com"}}
	idr := fakes.NewIdentityResolver()
	set := func(addr, node, login string, tags ...string) {
		a := netip.MustParseAddrPort(addr).Addr()
		idr.Set(a, contract.Caller{Kind: contract.CallerAnonymous, NodeID: node, NodeName: node, Login: login, Tags: tags})
	}
	set(aliceAddr, "nodeA", "Alice@Example.com")
	set(malloryAddr, "nodeM", "mallory@example.com")
	set(taggedAddr, "nodeT", "", "tag:agent")
	set(bobAddr, "nodeB", "bob@example.com")
	set(alice2Addr, "nodeA2", "alice@example.com")
	cfg := Config{Store: e.st, Identity: idr, Operators: func() []string { return e.ops },
		RPID: testRP, Origins: []string{testOrigin}, Clock: e.clk}
	if mut != nil {
		mut(&cfg)
	}
	var cerr error
	if e.code, cerr = IssueSetupCode(context.Background(), st); cerr != nil {
		t.Fatal(cerr)
	}
	svc, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.svc, e.h = svc, svc.Handler()
	return e
}

func (e *env) do(path, remote string, body any, cookie *http.Cookie) *httptest.ResponseRecorder {
	e.t.Helper()
	b, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", path, bytes.NewReader(b))
	r.RemoteAddr = remote
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func code(w *httptest.ResponseRecorder) contract.ErrorCode {
	var p struct {
		Code contract.ErrorCode `json:"code"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &p)
	return p.Code
}

func (e *env) wantCode(w *httptest.ResponseRecorder, status int, c contract.ErrorCode) {
	e.t.Helper()
	if w.Code != status || code(w) != c {
		e.t.Fatalf("want %d/%s, got %d %s", status, c, w.Code, w.Body.String())
	}
}

func (e *env) wantOK(w *httptest.ResponseRecorder) {
	e.t.Helper()
	if w.Code/100 != 2 {
		e.t.Fatalf("want 2xx, got %d %s", w.Code, w.Body.String())
	}
}

type begun struct {
	ChallengeID string         `json:"challenge_id"`
	Options     map[string]any `json:"options"`
}

func (e *env) begin(path, remote string, body any, cookie *http.Cookie) begun {
	e.t.Helper()
	w := e.do(path, remote, body, cookie)
	e.wantOK(w)
	var b begun
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		e.t.Fatal(err)
	}
	return b
}

// setupBody is a register/begin body carrying the setup code.
func (e *env) setupBody(name string) map[string]string {
	return map[string]string{"name": name, "setup_code": e.code}
}

// bobBody is a first-run register/begin body for bob: it issues a fresh code,
// as another vault init would (the first one was spent by alice).
func (e *env) bobBody() map[string]string {
	e.t.Helper()
	c, err := IssueSetupCode(context.Background(), e.st)
	if err != nil {
		e.t.Fatal(err)
	}
	e.code = c
	return e.setupBody("k")
}

// register runs a full registration ceremony for k as alice.
func (e *env) register(k *softKey, remote string, cookie *http.Cookie) (*httptest.ResponseRecorder, []byte) {
	e.t.Helper()
	body := e.setupBody("key")
	if remote == bobAddr && cookie == nil {
		body = e.bobBody() // bob is a second operator: his first registration needs a fresh code
	}
	b := e.begin("/v1/auth/passkey/register/begin", remote, body, cookie)
	uid, _ := b64.DecodeString(b.Options["publicKey"].(map[string]any)["user"].(map[string]any)["id"].(string))
	cred := k.create(b.Options)
	return e.do("/v1/auth/passkey/register/finish", remote, map[string]any{"challenge_id": b.ChallengeID, "credential": cred}, cookie), uid
}

// addSecond registers k2 the way the console does: signed in with k1. The
// temporary session is logged out again, so callers start without sessions.
func (e *env) addSecond(k1, k2 *softKey, uid []byte, remote string) {
	e.t.Helper()
	w, ck := e.login(k1, uid, remote)
	e.wantOK(w)
	w, _ = e.register(k2, remote, ck)
	e.wantOK(w)
	e.wantOK(e.do("/v1/auth/logout", remote, struct{}{}, ck))
}

// setup registers two passkeys for alice and returns them and her user handle.
func (e *env) setup() (k1, k2 *softKey, uid []byte) {
	e.t.Helper()
	k1, k2 = newSoftKey(e.t, testRP, testOrigin), newSoftKey(e.t, testRP, testOrigin)
	w, uid := e.register(k1, aliceAddr, nil)
	e.wantOK(w)
	e.addSecond(k1, k2, uid, aliceAddr)
	return k1, k2, uid
}

func (e *env) login(k *softKey, uid []byte, remote string) (*httptest.ResponseRecorder, *http.Cookie) {
	e.t.Helper()
	b := e.begin("/v1/auth/passkey/login/begin", remote, struct{}{}, nil)
	w := e.do("/v1/auth/passkey/login/finish", remote, map[string]any{"challenge_id": b.ChallengeID, "credential": k.get(b.Options, uid)}, nil)
	for _, c := range w.Result().Cookies() {
		if c.Name == contract.OperatorCookie {
			return w, c
		}
	}
	return w, nil
}

func (e *env) auth(remote string, c *http.Cookie) (contract.Caller, error) {
	r := httptest.NewRequest("GET", "/x", nil)
	r.RemoteAddr = remote
	// Browser semantics: an expired cookie is never sent.
	if c != nil && (c.Expires.IsZero() || e.clk.Now().Before(c.Expires)) {
		r.AddCookie(c)
	}
	return e.svc.Authenticate(r)
}

// authRaw always sends the cookie, as a stolen cookie replayed by curl would:
// only the server can enforce lifetimes on this path.
func (e *env) authRaw(remote string, c *http.Cookie) (contract.Caller, error) {
	r := httptest.NewRequest("GET", "/x", nil)
	r.RemoteAddr = remote
	r.AddCookie(c)
	return e.svc.Authenticate(r)
}

// ---- acceptance: login from non-operator node refused -----------------------

func TestLoginFromNonOperatorNodeRefused(t *testing.T) {
	e := newEnv(t)
	k1, _, uid := e.setup()

	// Control: alice's own node logs in.
	w, ck := e.login(k1, uid, aliceAddr)
	if w.Code != 204 || ck == nil {
		t.Fatalf("operator login failed: %d %s", w.Code, w.Body.String())
	}

	// A user-owned node whose login is not in operators, and a tagged node,
	// cannot even begin.
	for _, remote := range []string{malloryAddr, taggedAddr, "203.0.113.9:1"} {
		e.wantCode(e.do("/v1/auth/passkey/login/begin", remote, struct{}{}, nil), 403, contract.CodeNotGranted)
		e.wantCode(e.do("/v1/auth/passkey/register/begin", remote, map[string]string{"name": "x"}, nil), 403, contract.CodeNotGranted)
	}

	// Alice's begun challenge completed from mallory's node is refused even
	// with a valid assertion.
	b := e.begin("/v1/auth/passkey/login/begin", aliceAddr, struct{}{}, nil)
	w = e.do("/v1/auth/passkey/login/finish", malloryAddr, map[string]any{"challenge_id": b.ChallengeID, "credential": k1.get(b.Options, uid)}, nil)
	e.wantCode(w, 403, contract.CodeNotGranted)

	// Alice's cookie stolen and replayed from another node is refused.
	if _, err := e.auth(malloryAddr, ck); contract.CodeOf(err) != contract.CodeNotGranted {
		t.Fatalf("stolen cookie from non-operator node: %v", err)
	}
	// ... and from another *operator's* node (bob): bound to nodeA.
	if _, err := e.auth(bobAddr, ck); contract.CodeOf(err) != contract.CodeSessionExpired {
		t.Fatalf("stolen cookie from bob's node: %v", err)
	}
}

func TestBobCannotUseAlicesPasskey(t *testing.T) {
	e := newEnv(t)
	k1, _, uid := e.setup()
	// Bob has no passkeys, so he cannot begin at all.
	e.wantCode(e.do("/v1/auth/passkey/login/begin", bobAddr, struct{}{}, nil), 400, contract.CodeInvalidRequest)
	// Give bob a passkey of his own; alice's key from bob's node still fails.
	w, _ := e.register(newSoftKey(t, testRP, testOrigin), bobAddr, nil)
	e.wantOK(w)
	b := e.begin("/v1/auth/passkey/login/begin", bobAddr, struct{}{}, nil)
	w = e.do("/v1/auth/passkey/login/finish", bobAddr, map[string]any{"challenge_id": b.ChallengeID, "credential": k1.get(b.Options, uid)}, nil)
	e.wantCode(w, 403, contract.CodeNotGranted)
}

func TestRemovedOperatorLosesSession(t *testing.T) {
	e := newEnv(t)
	k1, _, uid := e.setup()
	_, ck := e.login(k1, uid, aliceAddr)
	if _, err := e.auth(aliceAddr, ck); err != nil {
		t.Fatal(err)
	}
	e.ops = []string{"bob@example.com"}
	if _, err := e.auth(aliceAddr, ck); contract.CodeOf(err) != contract.CodeNotGranted {
		t.Fatalf("want not_granted after removal, got %v", err)
	}
}

// ---- acceptance: one passkey completes setup, a second is recommended ---------

func TestOnePasskeyCompletesSetup(t *testing.T) {
	e := newEnv(t)
	e.wantCode(e.do("/v1/auth/passkey/login/begin", aliceAddr, struct{}{}, nil), 400, contract.CodeInvalidRequest) // zero passkeys

	// A second ceremony is already pending when the first passkey lands.
	pending := e.begin("/v1/auth/passkey/register/begin", aliceAddr, e.setupBody("pending"), nil)

	k1 := newSoftKey(t, testRP, testOrigin)
	w, uid := e.register(k1, aliceAddr, nil)
	e.wantOK(w)
	var rr RegisterResult
	_ = json.Unmarshal(w.Body.Bytes(), &rr)
	if rr != (RegisterResult{Registered: 1, Required: 1, Recommended: 2}) {
		t.Fatalf("got %+v", rr)
	}

	// The first passkey closes unauthenticated registration, for new
	// ceremonies and for the one begun before it.
	e.wantCode(e.do("/v1/auth/passkey/register/begin", aliceAddr, map[string]string{"name": "x"}, nil), 401, contract.CodeSessionExpired)
	evil := newSoftKey(t, testRP, testOrigin)
	e.wantCode(e.do("/v1/auth/passkey/register/finish", aliceAddr, map[string]any{"challenge_id": pending.ChallengeID, "credential": evil.create(pending.Options)}, nil), 401, contract.CodeSessionExpired)

	// One passkey signs in, and that session can add the recommended second.
	lw, ck := e.login(k1, uid, aliceAddr)
	if lw.Code != 204 || ck == nil {
		t.Fatalf("login with one passkey: %d %s", lw.Code, lw.Body.String())
	}

	// The same authenticator cannot be registered twice to fake a second key.
	b := e.begin("/v1/auth/passkey/register/begin", aliceAddr, map[string]string{"name": "dup"}, ck)
	w = e.do("/v1/auth/passkey/register/finish", aliceAddr, map[string]any{"challenge_id": b.ChallengeID, "credential": k1.create(b.Options)}, ck)
	if w.Code/100 == 2 {
		t.Fatalf("duplicate credential accepted: %s", w.Body.String())
	}

	k2 := newSoftKey(t, testRP, testOrigin)
	w, _ = e.register(k2, aliceAddr, ck)
	e.wantOK(w)
	_ = json.Unmarshal(w.Body.Bytes(), &rr)
	if rr.Registered != 2 {
		t.Fatalf("got %+v", rr)
	}
	if lw, ck := e.login(k2, uid, aliceAddr); lw.Code != 204 || ck == nil {
		t.Fatalf("login with 2nd key: %d %s", lw.Code, lw.Body.String())
	}
}

func TestThirdPasskeyNeedsSessionAndStepUp(t *testing.T) {
	e := newEnv(t)
	k1, _, uid := e.setup()
	_, ck := e.login(k1, uid, aliceAddr)
	e.clk.Advance(6 * time.Minute)
	e.wantCode(e.do("/v1/auth/passkey/register/begin", aliceAddr, map[string]string{"name": "x"}, ck), 401, contract.CodeStepUpRequired)
	e.stepUp(k1, uid, ck)
	w, _ := e.register(newSoftKey(t, testRP, testOrigin), aliceAddr, ck)
	e.wantOK(w)
}

// ---- acceptance: step-up expires at 5 min ------------------------------------

func (e *env) stepUp(k *softKey, uid []byte, ck *http.Cookie) {
	e.t.Helper()
	b := e.begin("/v1/auth/passkey/stepup/begin", aliceAddr, struct{}{}, ck)
	w := e.do("/v1/auth/passkey/stepup/finish", aliceAddr, map[string]any{"challenge_id": b.ChallengeID, "credential": k.get(b.Options, uid)}, ck)
	if w.Code != 204 {
		e.t.Fatalf("step-up: %d %s", w.Code, w.Body.String())
	}
}

func TestStepUpExpiresAtFiveMinutes(t *testing.T) {
	e := newEnv(t)
	k1, k2, uid := e.setup()
	_, ck := e.login(k1, uid, aliceAddr)

	check := func() error {
		c, err := e.auth(aliceAddr, ck)
		if err != nil {
			t.Fatal(err)
		}
		return e.svc.RequireStepUp(c)
	}
	if err := check(); err != nil { // login is itself a fresh assertion
		t.Fatalf("fresh login should satisfy step-up: %v", err)
	}
	e.clk.Advance(4*time.Minute + 59*time.Second)
	if err := check(); err != nil {
		t.Fatalf("4m59s: %v", err)
	}
	e.clk.Advance(2 * time.Second) // 5m01s
	if err := check(); contract.CodeOf(err) != contract.CodeStepUpRequired {
		t.Fatalf("5m01s: want step_up_required, got %v", err)
	}
	// A session that is still valid is not enough...
	if _, err := e.auth(aliceAddr, ck); err != nil {
		t.Fatalf("session should still be valid: %v", err)
	}
	// ...but a fresh passkey assertion (with the other key) restores it.
	e.stepUp(k2, uid, ck)
	if err := check(); err != nil {
		t.Fatalf("after step-up: %v", err)
	}
	e.clk.Advance(5*time.Minute + time.Second)
	if err := check(); contract.CodeOf(err) != contract.CodeStepUpRequired {
		t.Fatalf("expired again: %v", err)
	}
}

func TestCheckStepUpUnit(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	op := func(at int64) contract.Caller { return contract.Caller{Kind: contract.CallerOperator, StepUpAt: at} }
	cases := []struct {
		name string
		c    contract.Caller
		want contract.ErrorCode
	}{
		{"fresh", op(now.Unix()), ""},
		{"exactly 5m", op(now.Add(-5 * time.Minute).Unix()), ""},
		{"5m+1s", op(now.Add(-5*time.Minute - time.Second).Unix()), contract.CodeStepUpRequired},
		{"never", op(0), contract.CodeStepUpRequired},
		{"far future", op(now.Add(time.Hour).Unix()), contract.CodeStepUpRequired},
		{"agent", contract.Caller{Kind: contract.CallerAgent, StepUpAt: now.Unix()}, contract.CodeNotGranted},
		{"anonymous", contract.Caller{StepUpAt: now.Unix()}, contract.CodeNotGranted},
	}
	for _, tc := range cases {
		if got := contract.CodeOf(CheckStepUp(tc.c, now)); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}

func TestStepUpRejectsForeignAssertion(t *testing.T) {
	e := newEnv(t)
	k1, _, uid := e.setup()
	_, ck := e.login(k1, uid, aliceAddr)
	e.clk.Advance(10 * time.Minute)
	// An unregistered authenticator cannot step up.
	rogue := newSoftKey(t, testRP, testOrigin)
	b := e.begin("/v1/auth/passkey/stepup/begin", aliceAddr, struct{}{}, ck)
	w := e.do("/v1/auth/passkey/stepup/finish", aliceAddr, map[string]any{"challenge_id": b.ChallengeID, "credential": rogue.get(b.Options, uid)}, ck)
	if w.Code/100 == 2 {
		t.Fatal("rogue key stepped up")
	}
	c, _ := e.auth(aliceAddr, ck)
	if contract.CodeOf(e.svc.RequireStepUp(c)) != contract.CodeStepUpRequired {
		t.Fatal("step-up must still be required")
	}
	// A login challenge cannot be reused as a step-up challenge.
	lb := e.begin("/v1/auth/passkey/login/begin", aliceAddr, struct{}{}, nil)
	w = e.do("/v1/auth/passkey/stepup/finish", aliceAddr, map[string]any{"challenge_id": lb.ChallengeID, "credential": k1.get(lb.Options, uid)}, ck)
	e.wantCode(w, 400, contract.CodeInvalidRequest)
	// Step-up without a session is refused.
	e.wantCode(e.do("/v1/auth/passkey/stepup/begin", aliceAddr, struct{}{}, nil), 401, contract.CodeSessionExpired)
}

// ---- cookie and session lifetime ------------------------------------------------

func TestCookieAttributes(t *testing.T) {
	e := newEnv(t)
	k1, _, uid := e.setup()
	w, ck := e.login(k1, uid, aliceAddr)
	if ck == nil {
		t.Fatal("no cookie")
	}
	if ck.Name != "__Host-tailvault_session" || !ck.Secure || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode ||
		ck.Path != "/" || ck.Domain != "" {
		t.Fatalf("bad cookie: %v", w.Header().Get("Set-Cookie"))
	}
	if d := ck.Expires.Sub(e.clk.Now()); d < AbsoluteTimeout-time.Minute || d > AbsoluteTimeout+time.Minute {
		t.Fatalf("cookie expiry %v, want the 24h absolute deadline", d)
	}
	// Token is not stored in clear.
	if _, err := e.st.GetSession(context.Background(), []byte(ck.Value)); err == nil {
		t.Fatal("session stored under raw token")
	}
}

func TestIdleAndAbsoluteExpiry(t *testing.T) {
	e := newEnv(t)
	k1, _, uid := e.setup()

	// Idle: 12h without use expires.
	_, ck := e.login(k1, uid, aliceAddr)
	e.clk.Advance(IdleTimeout - time.Minute)
	if _, err := e.auth(aliceAddr, ck); err != nil {
		t.Fatalf("11h59m: %v", err)
	}
	e.clk.Advance(2 * time.Minute) // 12h01m after login, but only 2m after last use
	if _, err := e.auth(aliceAddr, ck); err != nil {
		t.Fatalf("activity must slide the idle window: %v", err)
	}
	e.clk.Advance(IdleTimeout + time.Minute)
	if _, err := e.auth(aliceAddr, ck); contract.CodeOf(err) != contract.CodeSessionExpired {
		t.Fatalf("idle 12h: %v", err)
	}

	// Absolute: constant use still dies at 24h from login.
	_, ck = e.login(k1, uid, aliceAddr)
	for i := 0; i < 23; i++ {
		e.clk.Advance(time.Hour)
		if _, err := e.auth(aliceAddr, ck); err != nil {
			t.Fatalf("hour %d: %v", i+1, err)
		}
	}
	e.clk.Advance(59 * time.Minute)
	if _, err := e.auth(aliceAddr, ck); err != nil {
		t.Fatalf("23h59m: %v", err)
	}
	e.clk.Advance(2 * time.Minute)
	if _, err := e.auth(aliceAddr, ck); contract.CodeOf(err) != contract.CodeSessionExpired {
		t.Fatalf("24h absolute: %v", err)
	}
}

// A replayed cookie ignores Expires, so the server alone must enforce both
// windows.
func TestServerEnforcesIdleWithinAbsoluteWindow(t *testing.T) {
	e := newEnv(t)
	k1, _, uid := e.setup()
	_, ck := e.login(k1, uid, aliceAddr)
	e.clk.Advance(6 * time.Hour)
	if _, err := e.authRaw(aliceAddr, ck); err != nil {
		t.Fatalf("6h: %v", err)
	}
	e.clk.Advance(IdleTimeout - time.Minute) // 11h59m idle, still inside 24h
	if _, err := e.authRaw(aliceAddr, ck); err != nil {
		t.Fatalf("11h59m idle: %v", err)
	}
	// Fresh session: last use at 6h, probe at 18h01m (12h01m idle, < 24h abs).
	_, ck = e.login(k1, uid, aliceAddr)
	e.clk.Advance(6 * time.Hour)
	if _, err := e.authRaw(aliceAddr, ck); err != nil {
		t.Fatalf("6h: %v", err)
	}
	e.clk.Advance(IdleTimeout + time.Minute)
	if _, err := e.authRaw(aliceAddr, ck); contract.CodeOf(err) != contract.CodeSessionExpired {
		t.Fatalf("idle 12h01m inside 24h window must expire server-side: %v", err)
	}
}

func TestServerEnforcesAbsoluteWithCookieStillSent(t *testing.T) {
	e := newEnv(t)
	k1, _, uid := e.setup()
	_, ck := e.login(k1, uid, aliceAddr)
	for i := 0; i < 23; i++ {
		e.clk.Advance(time.Hour)
		if _, err := e.authRaw(aliceAddr, ck); err != nil {
			t.Fatalf("hour %d: %v", i+1, err)
		}
	}
	e.clk.Advance(59 * time.Minute)
	if _, err := e.authRaw(aliceAddr, ck); err != nil {
		t.Fatalf("23h59m: %v", err)
	}
	e.clk.Advance(2 * time.Minute)
	if _, err := e.authRaw(aliceAddr, ck); contract.CodeOf(err) != contract.CodeSessionExpired {
		t.Fatalf("24h01m absolute must expire server-side: %v", err)
	}
}

func TestLogoutAndMissingCookie(t *testing.T) {
	e := newEnv(t)
	k1, _, uid := e.setup()
	_, ck := e.login(k1, uid, aliceAddr)
	if _, err := e.auth(aliceAddr, nil); contract.CodeOf(err) != contract.CodeSessionExpired {
		t.Fatalf("no cookie: %v", err)
	}
	if _, err := e.auth(aliceAddr, &http.Cookie{Name: ck.Name, Value: "garbage"}); contract.CodeOf(err) != contract.CodeSessionExpired {
		t.Fatalf("garbage cookie: %v", err)
	}
	w := e.do("/v1/auth/logout", aliceAddr, struct{}{}, ck)
	if w.Code != 204 {
		t.Fatalf("logout: %d", w.Code)
	}
	if cl := w.Result().Cookies(); len(cl) != 1 || cl[0].MaxAge >= 0 {
		t.Fatalf("logout must clear the cookie: %v", cl)
	}
	if _, err := e.auth(aliceAddr, ck); contract.CodeOf(err) != contract.CodeSessionExpired {
		t.Fatalf("after logout: %v", err)
	}
}

// ---- ceremony hygiene -----------------------------------------------------------

func TestChallengeSingleUseAndReplay(t *testing.T) {
	e := newEnv(t)
	k1, _, uid := e.setup()
	b := e.begin("/v1/auth/passkey/login/begin", aliceAddr, struct{}{}, nil)
	cred := k1.get(b.Options, uid)
	body := map[string]any{"challenge_id": b.ChallengeID, "credential": cred}
	e.wantOK(e.do("/v1/auth/passkey/login/finish", aliceAddr, body, nil))
	e.wantCode(e.do("/v1/auth/passkey/login/finish", aliceAddr, body, nil), 400, contract.CodeInvalidRequest)

	// A bad assertion burns the challenge too.
	b = e.begin("/v1/auth/passkey/login/begin", aliceAddr, struct{}{}, nil)
	rogue := newSoftKey(t, testRP, testOrigin)
	e.wantCode(e.do("/v1/auth/passkey/login/finish", aliceAddr, map[string]any{"challenge_id": b.ChallengeID, "credential": rogue.get(b.Options, uid)}, nil), 403, contract.CodeNotGranted)
	e.wantCode(e.do("/v1/auth/passkey/login/finish", aliceAddr, map[string]any{"challenge_id": b.ChallengeID, "credential": k1.get(b.Options, uid)}, nil), 400, contract.CodeInvalidRequest)

	// Expired challenge.
	b = e.begin("/v1/auth/passkey/login/begin", aliceAddr, struct{}{}, nil)
	e.clk.Advance(ChallengeTTL + time.Second)
	e.wantCode(e.do("/v1/auth/passkey/login/finish", aliceAddr, map[string]any{"challenge_id": b.ChallengeID, "credential": k1.get(b.Options, uid)}, nil), 400, contract.CodeInvalidRequest)
}

func TestWrongOriginAndRPRejected(t *testing.T) {
	e := newEnv(t)
	k1, _, uid := e.setup()
	evil := *k1
	evil.origin = "https://evil.example"
	b := e.begin("/v1/auth/passkey/login/begin", aliceAddr, struct{}{}, nil)
	w := e.do("/v1/auth/passkey/login/finish", aliceAddr, map[string]any{"challenge_id": b.ChallengeID, "credential": evil.get(b.Options, uid)}, nil)
	e.wantCode(w, 403, contract.CodeNotGranted)
}

func TestClonedAuthenticatorRefused(t *testing.T) {
	e := newEnv(t)
	k1, _, uid := e.setup()
	e.wantOK(func() *httptest.ResponseRecorder { w, _ := e.login(k1, uid, aliceAddr); return w }())
	k1.count = 0 // counter regresses (cloned key)
	w, ck := e.login(k1, uid, aliceAddr)
	if ck != nil || w.Code/100 == 2 {
		t.Fatalf("cloned authenticator logged in: %d", w.Code)
	}
}

func TestNewRequiresDeps(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("expected error")
	}
}
