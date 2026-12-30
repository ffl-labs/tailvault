// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

const beginPath = "/v1/auth/passkey/register/begin"

func opCount(t *testing.T, e *env) int {
	t.Helper()
	ops, err := e.st.ListOperators(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return len(ops)
}

func TestSetupCodeRequiredForFirstPasskey(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		wrong, _ := GenerateSetupCode()
		for name, body := range map[string]map[string]string{
			"missing": {"name": "k"},
			"wrong":   {"name": "k", "setup_code": wrong},
			"prefix":  {"name": "k", "setup_code": m.code[:8]},
		} {
			t.Run(name, func(t *testing.T) {
				w := m.do(beginPath, aliceAddr, body, nil)
				m.wantCode(w, 403, contract.CodeNotGranted)
				if !strings.Contains(w.Body.String(), "setup_code") && !strings.Contains(w.Body.String(), "setup code") {
					t.Fatalf("problem does not mention the setup code: %s", w.Body)
				}
				if strings.Contains(w.Body.String(), m.code) {
					t.Fatal("problem echoes the real code")
				}
			})
		}
		if opCount(t, m.env) != 0 || len(mustList(t, st)) != 0 {
			t.Fatal("refused begin created state")
		}
		// A code in the URL query is never accepted.
		r := httptest.NewRequest("POST", beginPath+"?setup_code="+m.code, strings.NewReader(`{"name":"k"}`))
		r.RemoteAddr = aliceAddr
		rec := httptest.NewRecorder()
		m.h.ServeHTTP(rec, r)
		m.wantCode(rec, 403, contract.CodeNotGranted)
		// The right code (any case, with or without dashes) works.
		loose := strings.ToLower(strings.ReplaceAll(m.code, "-", " "))
		m.wantOK(m.do(beginPath, aliceAddr, map[string]string{"name": "k", "setup_code": loose}, nil))
	})
}

func TestSetupCodeWorksOnce(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		code := m.code
		k1 := newSoftKey(t, testRP, testOrigin)
		w, _ := m.register(k1, aliceAddr, nil)
		m.wantOK(w)
		if h, _ := st.GetSystem(context.Background(), setupCodeKey); len(h) != 0 {
			t.Fatal("setup code hash still stored after the first passkey")
		}
		// Replaying the same code: alice now needs a session; bob (another
		// operator with no passkey) is refused because the code is spent.
		m.wantCode(m.do(beginPath, aliceAddr, map[string]string{"name": "k", "setup_code": code}, nil), 401, contract.CodeSessionExpired)
		wb := m.do(beginPath, bobAddr, map[string]string{"name": "k", "setup_code": code}, nil)
		m.wantCode(wb, 403, contract.CodeNotGranted)
		if !strings.Contains(wb.Body.String(), "recovery kit") {
			t.Fatalf("spent-code error does not point at the kit route: %s", wb.Body)
		}
	})
}

// Two ceremonies begun with the same code: exactly one first passkey is stored.
func TestSetupCodeConsumedAtomically(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		e := newEnvWith(t, st)
		kA, kB := newSoftKey(t, testRP, testOrigin), newSoftKey(t, testRP, testOrigin)
		a := e.begin(beginPath, aliceAddr, e.setupBody("a"), nil)
		b := e.begin(beginPath, aliceAddr, e.setupBody("b"), nil)
		var wg sync.WaitGroup
		res := make([]int, 2)
		for i, c := range []struct {
			k  *softKey
			bg begun
		}{{kA, a}, {kB, b}} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				w := e.do("/v1/auth/passkey/register/finish", aliceAddr, map[string]any{"challenge_id": c.bg.ChallengeID, "credential": c.k.create(c.bg.Options)}, nil)
				res[i] = w.Code
			}()
		}
		wg.Wait()
		ok := 0
		for _, c := range res {
			if c == 200 {
				ok++
			}
		}
		if ok != 1 || len(mustList(t, st)) != 1 {
			t.Fatalf("finish codes %v, %d passkeys stored; want exactly one", res, len(mustList(t, st)))
		}
	})
}

func TestSetupCodeRateLimitedPerPeer(t *testing.T) {
	e := newEnv(t)
	bad := map[string]string{"name": "k", "setup_code": "AAAA-BBBB"}
	for i := 0; i < recoveryMax; i++ {
		e.wantCode(e.do(beginPath, aliceAddr, bad, nil), 403, contract.CodeNotGranted)
	}
	// Over the limit: even the right code is refused for this peer.
	w := e.do(beginPath, aliceAddr, e.setupBody("k"), nil)
	e.wantCode(w, 429, contract.CodeRateLimited)
	if !strings.Contains(w.Body.String(), "retry_after_s") {
		t.Fatalf("no retry_after_s: %s", w.Body)
	}
	// Another peer is unaffected (a second node of the same login).
	e.wantOK(e.do(beginPath, alice2Addr, e.setupBody("k"), nil))
}

// Failed attempts count, successful begins do not, so a console that retries
// a ceremony is not locked out.
func TestSetupCodeSuccessfulBeginsNotLimited(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 3*recoveryMax; i++ {
		e.wantOK(e.do(beginPath, aliceAddr, e.setupBody("k"), nil))
	}
}

// A vault initialised by a version without a setup code and without any
// passkey fails closed and points at the kit route, which works.
func TestNoSetupCodeFailsClosedAndKitRouteWorks(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		if err := st.PutSystem(context.Background(), setupCodeKey, nil); err != nil {
			t.Fatal(err)
		}
		for _, body := range []map[string]string{{"name": "k"}, {"name": "k", "setup_code": m.code}} {
			w := m.do(beginPath, aliceAddr, body, nil)
			m.wantCode(w, 403, contract.CodeNotGranted)
			if !strings.Contains(w.Body.String(), "recovery kit") || !strings.Contains(w.Body.String(), "operator-recovery") {
				t.Fatalf("error does not point to the kit route: %s", w.Body)
			}
		}
		// Kit recovery with no operator and no passkey opens the window...
		m.wantOK(recoverReq(m, aliceAddr, goodKit))
		// ...and the first passkey then registers with no setup code.
		k := newSoftKey(t, testRP, testOrigin)
		b := m.begin(beginPath, aliceAddr, map[string]string{"name": "k"}, nil)
		w := m.do("/v1/auth/passkey/register/finish", aliceAddr, map[string]any{"challenge_id": b.ChallengeID, "credential": k.create(b.Options)}, nil)
		m.wantOK(w)
		// Setup is now done: registration needs a session, a code does not help.
		m.wantCode(m.do(beginPath, aliceAddr, map[string]string{"name": "k2", "setup_code": m.code}, nil), 401, contract.CodeSessionExpired)
		// And the passkey can sign in.
		ops, _ := st.ListOperators(context.Background())
		uid := []byte(ops[0].ID)
		if w, ck := m.login(k, uid, aliceAddr); ck == nil {
			t.Fatalf("login after kit-gated first registration: %d %s", w.Code, w.Body)
		}
	})
}

// Kit recovery for an operator who has passkeys keeps working without a code.
func TestRecoveryRouteDoesNotNeedSetupCode(t *testing.T) {
	m := newMenv(t, fakes.NewStore())
	m.setup()
	m.wantOK(recoverReq(m, aliceAddr, goodKit))
	w, _ := m.register(newSoftKey(t, testRP, testOrigin), aliceAddr, nil)
	m.wantOK(w)
	// register() sends a code, so also prove the code is not required.
	m.wantOK(recoverReq(m, aliceAddr, goodKit))
	b := m.begin(beginPath, aliceAddr, map[string]string{"name": "n"}, nil)
	if b.ChallengeID == "" {
		t.Fatal("no challenge")
	}
}

func TestSetupCodeStoredHashedAndNeverLogged(t *testing.T) {
	var logs bytes.Buffer
	e := newEnvCfg(t, fakes.NewStore(), func(c *Config) {
		c.Log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		c.Audit = &fakes.AuditLog{}
	})
	h, err := e.st.GetSystem(context.Background(), setupCodeKey)
	if err != nil || len(h) != 32 || strings.Contains(string(h), strings.ReplaceAll(e.code, "-", "")) {
		t.Fatalf("stored value is not a 32-byte hash: %d bytes, %v", len(h), err)
	}
	if len(strings.ReplaceAll(e.code, "-", "")) != 32 {
		t.Fatalf("code %q has fewer than 160 bits", "redacted")
	}
	for i := 0; i < recoveryMax+2; i++ {
		e.do(beginPath, aliceAddr, map[string]string{"name": "k", "setup_code": e.code[:len(e.code)-1] + "!"}, nil)
	}
	w, _ := e.register(newSoftKey(t, testRP, testOrigin), alice2Addr, nil)
	e.wantOK(w)
	out := logs.String()
	for _, a := range e.svc.cfg.Audit.(*fakes.AuditLog).Events {
		out += a.Action + " " + a.Target
		for k, v := range a.Meta {
			out += k + "=" + fmt.Sprint(v)
		}
	}
	if strings.Contains(out, e.code) || strings.Contains(out, strings.ReplaceAll(e.code, "-", "")) {
		t.Fatal("setup code leaked into logs or audit")
	}
}

func TestPasskeyAddedNotifiesAndSessionCreateAudited(t *testing.T) {
	m := newMenv(t, fakes.NewStore())
	k1, k2, uid := m.setup()
	if n := m.notified(); len(n) != 2 || n[0] != "operator.passkey.added" || n[1] != "operator.passkey.added" {
		t.Fatalf("notifications after two registrations = %v", n)
	}
	w, ck := m.login(k1, uid, aliceAddr)
	m.wantOK(w)
	_ = k2
	var found []contract.Event
	for _, ev := range m.audit.Events {
		if ev.Action == "operator.session.create" {
			found = append(found, ev)
		}
	}
	// setup() signs in once to add the second passkey, then ours: look at the last.
	if len(found) != 2 {
		t.Fatalf("operator.session.create events = %d, want one per sign-in (2)", len(found))
	}
	ev := found[len(found)-1]
	if ev.Decision != "allow" || ev.NodeID != "nodeA" || ev.Meta["login"] != "alice@example.com" || ev.Meta["node_id"] != "nodeA" {
		t.Fatalf("unexpected event %+v", ev)
	}
	if id, _ := ev.Meta["passkey_id"].(string); id != m.pkID(k1) {
		t.Fatalf("passkey_id = %v, want %v", ev.Meta["passkey_id"], m.pkID(k1))
	}
	for _, v := range ev.Meta {
		if s, ok := v.(string); ok && strings.Contains(s, ck.Value) {
			t.Fatal("session cookie value in audit event")
		}
	}
}
