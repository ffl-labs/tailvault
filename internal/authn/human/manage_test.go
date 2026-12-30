// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/store"
)

const goodKit = "AGE-SECRET-KEY-1GOODKIT"

// menv is an env with audit, notification and kit verification wired.
type menv struct {
	*env
	audit *fakes.AuditLog
	mu    sync.Mutex
	notes []string
	kit   int // VerifyKit calls
}

func (m *menv) notified() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.notes...)
}

func newMenv(t *testing.T, st contract.Store) *menv {
	m := &menv{audit: &fakes.AuditLog{}}
	m.env = newEnvCfg(t, st, func(c *Config) {
		c.Audit = m.audit
		c.Notify = func(event, _, _, _ string) {
			m.mu.Lock()
			m.notes = append(m.notes, event)
			m.mu.Unlock()
		}
		c.VerifyKit = func(_ context.Context, kit string) error {
			m.mu.Lock()
			m.kit++
			m.mu.Unlock()
			if kit != goodKit {
				return contract.NewProblem(contract.CodeInvalidRequest, "recovery kit rejected")
			}
			return nil
		}
	})
	m.audit.Clock = m.clk
	return m
}

// forStores runs f against the in-memory fake and the real SQLite store.
func forStores(t *testing.T, f func(t *testing.T, st contract.Store)) {
	t.Run("fake", func(t *testing.T) { f(t, fakes.NewStore()) })
	t.Run("sqlite", func(t *testing.T) {
		st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "tv.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		f(t, st)
	})
}

func (e *env) req(method, path, remote string, body any, ck *http.Cookie, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	r := httptest.NewRequest(method, path, rd)
	r.RemoteAddr = remote
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	if ck != nil {
		r.AddCookie(ck)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

// stepUpWith performs a step-up with k on the session ck from remote.
func (e *env) stepUpWith(k *softKey, uid []byte, remote string, ck *http.Cookie) {
	e.t.Helper()
	b := e.begin("/v1/auth/passkey/stepup/begin", remote, struct{}{}, ck)
	w := e.do("/v1/auth/passkey/stepup/finish", remote, map[string]any{"challenge_id": b.ChallengeID, "credential": k.get(b.Options, uid)}, ck)
	if w.Code != 204 {
		e.t.Fatalf("step-up: %d %s", w.Code, w.Body.String())
	}
}

func (e *env) pkID(k *softKey) string {
	e.t.Helper()
	pks, _ := e.st.ListPasskeys(context.Background(), "")
	for _, pk := range pks {
		if bytes.Equal(pk.CredentialID, k.credID) {
			return pk.ID
		}
	}
	e.t.Fatal("passkey not stored")
	return ""
}

func (m *menv) count(action, decision string) int {
	n := 0
	for _, ev := range m.audit.Events {
		if ev.Action == action && (decision == "" || ev.Decision == decision) {
			n++
		}
	}
	return n
}

func (e *env) alive(remote string, ck *http.Cookie) bool {
	_, err := e.authRaw(remote, ck)
	return err == nil
}

// ---- list ------------------------------------------------------------------

func TestListPasskeysMetadataOnly(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		k1, k2, uid := m.setup()
		_, ck := m.login(k1, uid, aliceAddr)

		w := m.req("GET", "/v1/operator/passkeys", aliceAddr, nil, ck)
		m.wantOK(w)
		var list PasskeyList
		if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
			t.Fatal(err)
		}
		if len(list.Passkeys) != 2 || list.Recommended != 2 || list.Warning != "" {
			t.Fatalf("list = %+v", list)
		}
		cur := 0
		for _, p := range list.Passkeys {
			if p.Current {
				cur++
				if p.ID != m.pkID(k1) {
					t.Fatalf("current marker on wrong passkey: %+v", p)
				}
			}
			if p.Fingerprint == "" || p.Name != "key" {
				t.Fatalf("row = %+v", p)
			}
		}
		if cur != 1 {
			t.Fatalf("current markers = %d", cur)
		}

		// Canary: neither public keys nor credential IDs may appear in any
		// encoding, only the short fingerprint.
		pks, _ := st.ListPasskeys(context.Background(), "")
		body := w.Body.String()
		for _, pk := range pks {
			for _, secret := range [][]byte{pk.PublicKey, pk.CredentialID} {
				for _, enc := range []string{
					base64.RawURLEncoding.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret),
					hex.EncodeToString(secret), string(mustJSON(secret)),
				} {
					if strings.Contains(body, enc) {
						t.Fatalf("response leaks key material (%q)", enc)
					}
				}
			}
		}
		for _, field := range []string{"public_key", "credential_id", "sign_count"} {
			if strings.Contains(body, field) {
				t.Fatalf("response has field %s", field)
			}
		}
		_ = k2

		// Unauthenticated / non-operator callers get nothing.
		m.wantCode(m.req("GET", "/v1/operator/passkeys", aliceAddr, nil, nil), 401, contract.CodeSessionExpired)
		m.wantCode(m.req("GET", "/v1/operator/passkeys", malloryAddr, nil, ck), 403, contract.CodeNotGranted)
	})
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func TestAAGUIDModelNames(t *testing.T) {
	yk := []byte{0xfa, 0x2b, 0x99, 0xdc, 0x9e, 0x39, 0x42, 0x57, 0x8f, 0x92, 0x4a, 0x30, 0xd2, 0x3c, 0x41, 0x18}
	if got := aaguidString(yk); got != "fa2b99dc-9e39-4257-8f92-4a30d23c4118" {
		t.Fatalf("aaguid = %q", got)
	}
	if aaguidModel(yk) != "YubiKey 5 Series (NFC)" {
		t.Fatalf("model = %q", aaguidModel(yk))
	}
	if aaguidString(make([]byte, 16)) != "" || aaguidModel(make([]byte, 16)) != "" || aaguidString(nil) != "" {
		t.Fatal("zero/empty AAGUID must be blank")
	}
}

// ---- rename ----------------------------------------------------------------

func TestRenameNeedsStepUp(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		k1, k2, uid := m.setup()
		_, ck := m.login(k1, uid, aliceAddr)
		id := m.pkID(k2)
		m.clk.Advance(6 * time.Minute)

		m.wantCode(m.req("PATCH", "/v1/operator/passkeys/"+id, aliceAddr, map[string]string{"name": "yubikey"}, ck), 401, contract.CodeStepUpRequired)
		if m.count("operator.passkey.renamed", "") != 0 {
			t.Fatal("refused rename was audited")
		}
		m.stepUpWith(k1, uid, aliceAddr, ck)
		w := m.req("PATCH", "/v1/operator/passkeys/"+id, aliceAddr, map[string]string{"name": "  yubikey  "}, ck)
		m.wantOK(w)
		pks, _ := st.ListPasskeys(context.Background(), "")
		for _, pk := range pks {
			if pk.ID == id && pk.Name != "yubikey" {
				t.Fatalf("name = %q", pk.Name)
			}
		}
		if m.count("operator.passkey.renamed", "allow") != 1 {
			t.Fatalf("rename audit events = %d", m.count("operator.passkey.renamed", ""))
		}
		// Validation and ownership.
		m.wantCode(m.req("PATCH", "/v1/operator/passkeys/"+id, aliceAddr, map[string]string{"name": ""}, ck), 400, contract.CodeInvalidRequest)
		m.wantCode(m.req("PATCH", "/v1/operator/passkeys/"+id, aliceAddr, map[string]string{"name": "a\nb"}, ck), 400, contract.CodeInvalidRequest)
		m.wantCode(m.req("PATCH", "/v1/operator/passkeys/pk_nope", aliceAddr, map[string]string{"name": "x"}, ck), 404, contract.CodeNotFound)
	})
}

// ---- delete ----------------------------------------------------------------

func TestDeletePasskeyRules(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		k1, k2, uid := m.setup()
		// S1: signed in with k1 on node A. S2: signed in with k2 on node A2.
		_, s1 := m.login(k1, uid, aliceAddr)
		_, s2 := m.login(k2, uid, alice2Addr)
		id1 := m.pkID(k1)
		del := func(id string, ck *http.Cookie) *httptest.ResponseRecorder {
			return m.req("DELETE", "/v1/operator/passkeys/"+id, aliceAddr, nil, ck)
		}

		// Stale step-up.
		m.clk.Advance(6 * time.Minute)
		m.wantCode(del(id1, s1), 401, contract.CodeStepUpRequired)
		// Fresh step-up made by the SAME credential as the one removed.
		m.stepUpWith(k1, uid, aliceAddr, s1)
		m.wantCode(del(id1, s1), 401, contract.CodeStepUpRequired)
		if m.count("operator.passkey.removed", "") != 0 {
			t.Fatal("refused removal was audited")
		}
		// Step-up exclusion: the prompt never offers the removed credential.
		bb := m.begin("/v1/auth/passkey/stepup/begin", aliceAddr, map[string]string{"exclude_passkey_id": id1}, s1)
		allow := bb.Options["publicKey"].(map[string]any)["allowCredentials"].([]any)
		if len(allow) != 1 {
			t.Fatalf("allowCredentials = %v", allow)
		}
		if got := allow[0].(map[string]any)["id"]; got != b64.EncodeToString(k2.credID) {
			t.Fatalf("excluded passkey still offered: %v", got)
		}
		// ... and a k1 assertion on that challenge is rejected.
		w := m.do("/v1/auth/passkey/stepup/finish", aliceAddr, map[string]any{"challenge_id": bb.ChallengeID, "credential": k1.get(bb.Options, uid)}, s1)
		m.wantCode(w, 403, contract.CodeNotGranted)

		// Step-up with the other credential: removal succeeds.
		m.stepUpWith(k2, uid, aliceAddr, s1)
		w = del(id1, s1)
		m.wantOK(w)
		var res RemoveResult
		_ = json.Unmarshal(w.Body.Bytes(), &res)
		if res.Removed != id1 || res.Remaining != 1 || res.Warning == "" || !res.CurrentSessionRevoked || res.SessionsRevoked < 1 {
			t.Fatalf("result = %+v", res)
		}
		// The session created with k1 is dead on its next request; the one
		// created with k2 survives.
		if _, err := m.authRaw(aliceAddr, s1); contract.CodeOf(err) != contract.CodeSessionExpired {
			t.Fatalf("revoked session: %v", err)
		}
		if _, err := m.authRaw(alice2Addr, s2); err != nil {
			t.Fatalf("unrelated session died: %v", err)
		}
		if m.count("operator.passkey.removed", "allow") != 1 {
			t.Fatalf("removal audit events = %d", m.count("operator.passkey.removed", ""))
		}
		if n := m.notified(); len(n) != 1 || n[0] != "operator.passkey.removed" {
			t.Fatalf("notifications = %v", n)
		}

		// The last passkey cannot be removed (even with a perfect step-up).
		id2 := m.pkID(k2)
		m.stepUpWith(k2, uid, alice2Addr, s2)
		w = m.req("DELETE", "/v1/operator/passkeys/"+id2, alice2Addr, nil, s2)
		m.wantCode(w, 400, contract.CodeInvalidRequest)
		if len(mustList(t, st)) != 1 {
			t.Fatal("last passkey was removed")
		}
		// Removing down to one does NOT re-open unauthenticated registration,
		// and login keeps working with the single key.
		m.wantCode(m.req("POST", "/v1/auth/passkey/register/begin", aliceAddr, map[string]string{"name": "evil"}, nil), 401, contract.CodeSessionExpired)
		if w, ck := m.login(k2, uid, aliceAddr); w.Code != 204 || ck == nil {
			t.Fatalf("login with one passkey: %d %s", w.Code, w.Body.String())
		}
	})
}

func mustList(t *testing.T, st contract.Store) []contract.Passkey {
	pks, err := st.ListPasskeys(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	return pks
}

func TestDeleteOtherOperatorsPasskeyIs404(t *testing.T) {
	m := newMenv(t, fakes.NewStore())
	k1, k2, uid := m.setup()
	bobKeys := []*softKey{newSoftKey(t, testRP, testOrigin), newSoftKey(t, testRP, testOrigin)}
	bw, buid := m.register(bobKeys[0], bobAddr, nil)
	m.wantOK(bw)
	m.addSecond(bobKeys[0], bobKeys[1], buid, bobAddr)
	_, ck := m.login(k1, uid, aliceAddr)
	m.stepUpWith(k2, uid, aliceAddr, ck)
	m.wantCode(m.req("DELETE", "/v1/operator/passkeys/pk_unknown", aliceAddr, nil, ck), 404, contract.CodeNotFound)
	bobID := m.pkID(bobKeys[0])
	m.wantCode(m.req("DELETE", "/v1/operator/passkeys/"+bobID, aliceAddr, nil, ck), 404, contract.CodeNotFound)
	m.wantCode(m.req("PATCH", "/v1/operator/passkeys/"+bobID, aliceAddr, map[string]string{"name": "x"}, ck), 404, contract.CodeNotFound)
	if len(mustList(t, m.st)) != 4 {
		t.Fatal("another operator's passkey was touched")
	}
}

// TOCTOU: two sessions each remove the other's key; both removals race on the
// last-passkey check and exactly one may win.
func TestConcurrentRemovalsKeepAtLeastOnePasskey(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		k1, k2, uid := m.setup()
		_, s1 := m.login(k1, uid, aliceAddr)
		_, s2 := m.login(k2, uid, alice2Addr)
		m.stepUpWith(k2, uid, aliceAddr, s1)  // s1 may remove k1
		m.stepUpWith(k1, uid, alice2Addr, s2) // s2 may remove k2
		id1, id2 := m.pkID(k1), m.pkID(k2)
		var wg sync.WaitGroup
		codes := make([]int, 2)
		wg.Add(2)
		go func() {
			defer wg.Done()
			codes[0] = m.req("DELETE", "/v1/operator/passkeys/"+id1, aliceAddr, nil, s1).Code
		}()
		go func() {
			defer wg.Done()
			codes[1] = m.req("DELETE", "/v1/operator/passkeys/"+id2, alice2Addr, nil, s2).Code
		}()
		wg.Wait()
		if left := len(mustList(t, st)); left != 1 {
			t.Fatalf("passkeys left = %d (codes %v)", left, codes)
		}
		if (codes[0] == 200) == (codes[1] == 200) {
			t.Fatalf("exactly one removal must win: %v", codes)
		}
	})
}

// ---- sign out everywhere ----------------------------------------------------

func TestSignOutEverywhereKeepsOnlyCurrent(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		k1, k2, uid := m.setup()
		_, s1 := m.login(k1, uid, aliceAddr)
		_, s2 := m.login(k2, uid, alice2Addr)
		_, s3 := m.login(k1, uid, aliceAddr)
		url := "/v1/operator/sessions/revoke-others"

		m.clk.Advance(6 * time.Minute)
		m.wantCode(m.req("POST", url, aliceAddr, struct{}{}, s1), 401, contract.CodeStepUpRequired)
		m.stepUpWith(k1, uid, aliceAddr, s1)
		w := m.req("POST", url, aliceAddr, struct{}{}, s1)
		m.wantOK(w)
		var res SignOutResult
		_ = json.Unmarshal(w.Body.Bytes(), &res)
		if res.Revoked != 2 {
			t.Fatalf("revoked = %d", res.Revoked)
		}
		if !m.alive(aliceAddr, s1) || m.alive(alice2Addr, s2) || m.alive(aliceAddr, s3) {
			t.Fatal("only the current session may survive")
		}
		if m.count("operator.sessions.revoked_others", "allow") != 1 {
			t.Fatal("sign-out-everywhere not audited exactly once")
		}
	})
}

// ---- recovery --------------------------------------------------------------

func recoverReq(m *menv, remote, kit string, hdr ...string) *httptest.ResponseRecorder {
	return m.req("POST", "/v1/system/operator-recovery", remote, map[string]string{"recovery_kit": kit}, nil, hdr...)
}

func TestRecoveryRefusedForNonOperatorAndTaggedNodes(t *testing.T) {
	m := newMenv(t, fakes.NewStore())
	m.setup()
	for _, remote := range []string{malloryAddr, taggedAddr, "203.0.113.9:1"} {
		m.wantCode(recoverReq(m, remote, goodKit), 403, contract.CodeNotGranted)
	}
	if m.kit != 0 {
		t.Fatal("the kit was checked for a refused node")
	}
	if m.count("operator.recovery", "") != 0 {
		t.Fatal("refused node left audit events")
	}
	// Cross-site browser request is refused before the kit is looked at.
	m.wantCode(recoverReq(m, aliceAddr, goodKit, "Sec-Fetch-Site", "cross-site"), 403, contract.CodeNotGranted)
	m.wantCode(recoverReq(m, aliceAddr, goodKit, "Origin", "https://evil.example"), 403, contract.CodeNotGranted)
	if m.kit != 0 {
		t.Fatal("the kit was checked for a cross-site request")
	}
}

func TestRecoveryWrongKitRefusedAndRateLimited(t *testing.T) {
	m := newMenv(t, fakes.NewStore())
	k1, _, uid := m.setup()
	_, ck := m.login(k1, uid, aliceAddr)
	for i := 0; i < recoveryMax; i++ {
		m.wantCode(recoverReq(m, aliceAddr, "AGE-SECRET-KEY-1WRONG"), 400, contract.CodeInvalidRequest)
	}
	w := recoverReq(m, aliceAddr, "AGE-SECRET-KEY-1WRONG")
	m.wantCode(w, 429, contract.CodeRateLimited)
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	// Even the right kit is held back while limited; nothing was revoked.
	m.wantCode(recoverReq(m, aliceAddr, goodKit), 429, contract.CodeRateLimited)
	if len(mustList(t, m.st)) != 2 || !m.alive(aliceAddr, ck) {
		t.Fatal("a refused recovery changed state")
	}
	// Another peer is not locked out by this one (no global lockout).
	m.wantCode(recoverReq(m, alice2Addr, "AGE-SECRET-KEY-1WRONG"), 400, contract.CodeInvalidRequest)
	if got := m.count("operator.recovery", "deny"); got != recoveryMax+1 {
		t.Fatalf("deny events = %d, want %d (one per refused attempt, none for rate-limited)", got, recoveryMax+1)
	}
	if m.count("operator.recovery", "allow") != 0 {
		t.Fatal("allow event for refused attempts")
	}
}

func TestRecoveryEmptyBodyAndNoVerifier(t *testing.T) {
	m := newMenv(t, fakes.NewStore())
	m.setup()
	m.wantCode(recoverReq(m, aliceAddr, "   "), 400, contract.CodeInvalidRequest)
	m.wantCode(m.req("POST", "/v1/system/operator-recovery", aliceAddr, "nonsense", nil), 400, contract.CodeInvalidRequest)

	e := newEnv(t) // no VerifyKit configured
	e.setup()
	e.wantCode(e.req("POST", "/v1/system/operator-recovery", aliceAddr, map[string]string{"recovery_kit": goodKit}, nil), 403, contract.CodeNotGranted)
}

func TestRecoveryRevokesEverythingAndOpensBoundWindow(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		k1, k2, uid := m.setup()
		_, s1 := m.login(k1, uid, aliceAddr)
		_, s2 := m.login(k2, uid, alice2Addr)
		// Bob is unaffected by alice's recovery.
		bk1, bk2 := newSoftKey(t, testRP, testOrigin), newSoftKey(t, testRP, testOrigin)
		bw, buid := m.register(bk1, bobAddr, nil)
		m.wantOK(bw)
		m.addSecond(bk1, bk2, buid, bobAddr)

		// A ceremony begun before recovery cannot complete after it.
		pre := m.begin("/v1/auth/passkey/stepup/begin", aliceAddr, struct{}{}, s1)

		w := recoverReq(m, aliceAddr, goodKit)
		m.wantOK(w)
		var res RecoveryResult
		_ = json.Unmarshal(w.Body.Bytes(), &res)
		if res.PasskeysRevoked != 2 || res.SessionsRevoked != 2 || res.Required != 1 || res.Recommended != 2 {
			t.Fatalf("result = %+v", res)
		}
		if want := m.clk.Now().Add(RecoveryWindow).UTC(); !res.RegistrationExpiresAt.Equal(want) {
			t.Fatalf("window ends %v, want %v", res.RegistrationExpiresAt, want)
		}
		if m.alive(aliceAddr, s1) || m.alive(alice2Addr, s2) {
			t.Fatal("sessions survived recovery")
		}
		if left := mustList(t, st); len(left) != 2 { // only bob's
			t.Fatalf("passkeys left = %d, want bob's 2", len(left))
		}
		m.wantCode(m.do("/v1/auth/passkey/stepup/finish", aliceAddr, map[string]any{"challenge_id": pre.ChallengeID, "credential": k1.get(pre.Options, uid)}, s1), 400, contract.CodeInvalidRequest)
		// Old keys no longer log in.
		m.wantCode(m.do("/v1/auth/passkey/login/begin", aliceAddr, struct{}{}, nil), 400, contract.CodeInvalidRequest)

		// Exactly one loud allow event; a notification.
		if m.count("operator.recovery", "allow") != 1 || m.count("operator.recovery", "") != 1 {
			t.Fatalf("recovery audit events: %+v", m.audit.Events)
		}
		for _, ev := range m.audit.Events {
			if ev.Action == "operator.recovery" {
				if ev.NodeID != "nodeA" || ev.Meta["peer"] != aliceAddr || ev.Meta["node_id"] != "nodeA" {
					t.Fatalf("event lacks node/peer: %+v", ev)
				}
			}
		}
		if n := m.notified(); len(n) == 0 || n[len(n)-1] != "operator.recovery" {
			t.Fatalf("notifications = %v", n)
		}

		// The window is bound to the node: alice's OTHER node, mallory and
		// tagged nodes cannot use it.
		for _, remote := range []string{alice2Addr, malloryAddr, taggedAddr} {
			m.wantCode(m.do("/v1/auth/passkey/register/begin", remote, map[string]string{"name": "x"}, nil), 403, contract.CodeNotGranted)
		}
		// Finish from another node of the same login is refused too.
		nb := m.begin("/v1/auth/passkey/register/begin", aliceAddr, map[string]string{"name": "n1"}, nil)
		nk1 := newSoftKey(t, testRP, testOrigin)
		m.wantCode(m.do("/v1/auth/passkey/register/finish", alice2Addr, map[string]any{"challenge_id": nb.ChallengeID, "credential": nk1.create(nb.Options)}, nil), 400, contract.CodeInvalidRequest)

		// One registration from the bound node, then the window is shut.
		m.clk.Advance(5 * time.Minute)
		w, nuid := m.register(nk1, aliceAddr, nil)
		m.wantOK(w)
		m.wantCode(m.req("POST", "/v1/auth/passkey/register/begin", aliceAddr, map[string]string{"name": "second"}, nil), 401, contract.CodeSessionExpired)
		if w, ck := m.login(nk1, nuid, aliceAddr); w.Code != 204 || ck == nil {
			t.Fatalf("login with the new passkey: %d %s", w.Code, w.Body.String())
		}
	})
}

func TestRecoveryWindowExpiresAfter15Minutes(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		m.setup()
		m.wantOK(recoverReq(m, aliceAddr, goodKit))

		// A ceremony begun inside the window cannot finish after the deadline ...
		m.clk.Advance(14 * time.Minute)
		nb := m.begin("/v1/auth/passkey/register/begin", aliceAddr, map[string]string{"name": "late"}, nil)
		cred := newSoftKey(t, testRP, testOrigin).create(nb.Options)
		m.clk.Advance(2 * time.Minute)
		m.wantCode(m.do("/v1/auth/passkey/register/finish", aliceAddr, map[string]any{"challenge_id": nb.ChallengeID, "credential": cred}, nil), 403, contract.CodeNotGranted)
		// ... a new one cannot begin ...
		m.wantCode(m.do("/v1/auth/passkey/register/begin", aliceAddr, map[string]string{"name": "late"}, nil), 403, contract.CodeNotGranted)
		// ... and the operator stays locked out (no first-run fallback): only
		// another recovery re-opens registration.
		m.wantCode(m.do("/v1/auth/passkey/login/begin", aliceAddr, struct{}{}, nil), 400, contract.CodeInvalidRequest)
		if len(mustList(t, st)) != 0 {
			t.Fatal("late registration stored")
		}
		m.wantOK(recoverReq(m, aliceAddr, goodKit)) // fresh window
		w, _ := m.register(newSoftKey(t, testRP, testOrigin), aliceAddr, nil)
		m.wantOK(w)
	})
}

func TestRecoveryWithoutOperatorRow(t *testing.T) {
	m := newMenv(t, fakes.NewStore())
	m.wantCode(recoverReq(m, aliceAddr, goodKit), 400, contract.CodeInvalidRequest)
	// First-run setup is unaffected: still open, no window needed.
	w, _ := m.register(newSoftKey(t, testRP, testOrigin), aliceAddr, nil)
	m.wantOK(w)
}

// Only recovery re-opens registration once setup is done.
func TestNoOtherPathOpensRegistrationAfterSetup(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		k1, k2, uid := m.setup()
		_, ck := m.login(k1, uid, aliceAddr)
		m.wantCode(m.do("/v1/auth/passkey/register/begin", aliceAddr, map[string]string{"name": "x"}, nil), 401, contract.CodeSessionExpired)
		// Remove down to a single key; still session-gated.
		m.stepUpWith(k2, uid, aliceAddr, ck)
		m.wantOK(m.req("DELETE", "/v1/operator/passkeys/"+m.pkID(k1), aliceAddr, nil, ck))
		m.wantCode(m.do("/v1/auth/passkey/register/begin", aliceAddr, map[string]string{"name": "x"}, nil), 401, contract.CodeSessionExpired)
		// A fresh begin/finish pair cannot be split across the gate either.
		m.wantCode(m.do("/v1/auth/passkey/register/finish", aliceAddr, map[string]any{"challenge_id": "nope", "credential": map[string]any{}}, nil), 400, contract.CodeInvalidRequest)
	})
}

func TestPasskeyAuditEventsAddedOncePerRegistration(t *testing.T) {
	m := newMenv(t, fakes.NewStore())
	m.setup()
	if n := m.count("operator.passkey.added", "allow"); n != 2 {
		t.Fatalf("added events = %d", n)
	}
	for _, ev := range m.audit.Events {
		if ev.Action == "operator.passkey.added" && (ev.Meta["passkey_id"] == "" || ev.NodeID != "nodeA") {
			t.Fatalf("event = %+v", ev)
		}
	}
}

func TestLimiterWindowAndPeerCap(t *testing.T) {
	var l peerLimiter
	l.hits = map[string][]time.Time{}
	now := time.Now()
	for i := 0; i < recoveryMax; i++ {
		if ok, _ := l.allow("p", now); !ok {
			t.Fatal("limited early")
		}
	}
	if ok, wait := l.allow("p", now); ok || wait < 1 {
		t.Fatalf("allow=%v wait=%d", ok, wait)
	}
	if ok, _ := l.allow("p", now.Add(recoveryEvery+time.Second)); !ok {
		t.Fatal("window did not slide")
	}
	for i := 0; i < recoveryPeers+5; i++ { // bounded memory, never blocks a new peer
		if ok, _ := l.allow(string(rune('a'+i%26))+string(rune(i)), now); !ok {
			t.Fatal("new peer blocked")
		}
	}
	if len(l.hits) > recoveryPeers+1 {
		t.Fatalf("peers tracked = %d", len(l.hits))
	}
}

// An operator who stopped at 1 of 2 passkeys under the old two-passkey rule has
// no done marker. They can sign in, open registration is shut, and they are
// still told to add a second passkey.
func TestOnePasskeyBeforeUpgrade(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		k1 := newSoftKey(t, testRP, testOrigin)
		w, uid := m.register(k1, aliceAddr, nil)
		m.wantOK(w)
		op, err := st.GetOperatorByLogin(context.Background(), "alice@example.com")
		if err != nil {
			t.Fatal(err)
		}
		// Anything but {1} reads as "not done", like the missing marker.
		if err := st.PutSystem(context.Background(), setupDoneKey(op.ID), []byte{0}); err != nil {
			t.Fatal(err)
		}
		m.wantCode(m.do("/v1/auth/passkey/register/begin", aliceAddr, map[string]string{"name": "x"}, nil), 401, contract.CodeSessionExpired)

		lw, ck := m.login(k1, uid, aliceAddr)
		m.wantOK(lw)
		w = m.req("GET", "/v1/operator/passkeys", aliceAddr, nil, ck)
		m.wantOK(w)
		var list PasskeyList
		if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
			t.Fatal(err)
		}
		if len(list.Passkeys) != 1 || list.Recommended != 2 || list.Warning == "" {
			t.Fatalf("list = %+v", list)
		}
		if w := m.req("DELETE", "/v1/operator/passkeys/"+m.pkID(k1), aliceAddr, nil, ck); w.Code/100 == 2 {
			t.Fatal("the last passkey was removed")
		}
		// Adding the second needs a fresh step-up, not just a session.
		m.clk.Advance(6 * time.Minute)
		m.wantCode(m.do("/v1/auth/passkey/register/begin", aliceAddr, map[string]string{"name": "x"}, ck), 401, contract.CodeStepUpRequired)
	})
}

// Sessions created before the cred_id columns existed cannot be attributed to
// a credential, so removing any passkey revokes them.
func TestRemovalRevokesLegacySessionsWithoutCredential(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		k1, k2, uid := m.setup()
		_, s1 := m.login(k1, uid, aliceAddr)
		ops, _ := st.ListOperators(context.Background())
		now := m.clk.Now().UTC()
		tok := "legacy-token"
		if err := st.CreateSession(context.Background(), contract.Session{
			IDHash: hashToken(tok), Kind: contract.CallerOperator, PrincipalID: ops[0].ID, NodeID: "nodeA",
			StepUpAt: &now, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		legacy := &http.Cookie{Name: contract.OperatorCookie, Value: tok}
		if !m.alive(aliceAddr, legacy) {
			t.Fatal("legacy session should be valid before removal")
		}
		m.stepUpWith(k2, uid, aliceAddr, s1)
		m.wantOK(m.req("DELETE", "/v1/operator/passkeys/"+m.pkID(k1), aliceAddr, nil, s1))
		if m.alive(aliceAddr, legacy) {
			t.Fatal("unattributable session survived a passkey removal")
		}
	})
}
