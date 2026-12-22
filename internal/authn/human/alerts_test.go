// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

// storeAudit appends to the Store itself (the real audit log does), so the
// alert feed, which reads the store's audit rows, sees the events.
type storeAudit struct {
	fakes.AuditLog
	st contract.Store
}

func (a *storeAudit) Append(ctx context.Context, e contract.Event) (int64, error) {
	seq := int64(1)
	if last, err := a.st.LastAuditEvent(ctx); err == nil {
		seq = last.Seq + 1
	}
	e.Seq = seq
	return seq, a.st.AppendAuditEvent(ctx, e)
}

func listAlerts(t *testing.T, m *menv, remote string, ck *http.Cookie) []Alert {
	t.Helper()
	w := m.req("GET", "/v1/operator/alerts", remote, nil, ck)
	m.wantOK(w)
	var res AlertList
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	return res.Alerts
}

// SEC-7: removal, sign-out-everywhere and recovery reach the console inbox;
// a recovery stays until acknowledged.
func TestSecurityAlertsInbox(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		m.svc.cfg.Audit = &storeAudit{st: st}
		k1, k2, uid := m.setup()
		_, s1 := m.login(k1, uid, aliceAddr)
		_, s2 := m.login(k2, uid, alice2Addr)

		// Unauthenticated callers get nothing.
		m.wantCode(m.req("GET", "/v1/operator/alerts", aliceAddr, nil, nil), 401, contract.CodeSessionExpired)
		if got := listAlerts(t, m, aliceAddr, s1); len(got) != 0 {
			t.Fatalf("fresh vault has alerts: %+v", got)
		}

		// Sign out everywhere (S1 steps up, S2 dies), then remove k1 from S2's... S2 is gone,
		// so log in again with k2 and remove k1 with a k2 step-up.
		m.stepUpWith(k1, uid, aliceAddr, s1)
		m.wantOK(m.req("POST", "/v1/operator/sessions/revoke-others", aliceAddr, struct{}{}, s1))
		if m.alive(alice2Addr, s2) {
			t.Fatal("s2 survived sign-out-everywhere")
		}
		_, s3 := m.login(k2, uid, alice2Addr)
		m.stepUpWith(k2, uid, alice2Addr, s3)
		m.wantOK(m.req("DELETE", "/v1/operator/passkeys/"+m.pkID(k1), alice2Addr, nil, s3))

		got := listAlerts(t, m, alice2Addr, s3)
		if len(got) != 2 || got[0].Action != "operator.passkey.removed" || got[1].Action != "operator.sessions.revoked_others" {
			t.Fatalf("alerts (newest first) = %+v", got)
		}
		if got[0].Persistent || got[0].Summary == "" {
			t.Fatalf("removal alert = %+v", got[0])
		}

		// Acknowledge them; they disappear and the ack is monotonic.
		m.wantOK(m.req("POST", "/v1/operator/alerts/ack", alice2Addr, map[string]int64{"seq": got[0].Seq}, s3))
		if left := listAlerts(t, m, alice2Addr, s3); len(left) != 0 {
			t.Fatalf("acked alerts still listed: %+v", left)
		}
		m.wantOK(m.req("POST", "/v1/operator/alerts/ack", alice2Addr, map[string]int64{"seq": 0}, s3))
		if left := listAlerts(t, m, alice2Addr, s3); len(left) != 0 {
			t.Fatal("ack went backwards")
		}
		// Cross-site ack is refused.
		m.wantCode(m.req("POST", "/v1/operator/alerts/ack", alice2Addr, map[string]int64{"seq": 1}, s3, "Sec-Fetch-Site", "cross-site"), 403, contract.CodeNotGranted)

		// Break-glass recovery: all sessions die; after re-registering two keys and
		// signing in, the recovery alert is there, persistent, until acknowledged.
		m.wantOK(recoverReq(m, aliceAddr, goodKit))
		n1, n2 := newSoftKey(t, testRP, testOrigin), newSoftKey(t, testRP, testOrigin)
		_, uid = m.register(n1, aliceAddr, nil)
		w, _ := m.register(n2, aliceAddr, nil)
		m.wantOK(w)
		_, s4 := m.login(n1, uid, aliceAddr)
		got = listAlerts(t, m, aliceAddr, s4)
		if len(got) != 1 || got[0].Action != "operator.recovery" || got[0].Decision != "allow" || !got[0].Persistent {
			t.Fatalf("recovery alert = %+v", got)
		}
		m.clk.Advance(time.Hour)
		if got = listAlerts(t, m, aliceAddr, s4); len(got) != 1 {
			t.Fatal("recovery alert did not persist")
		}
		m.wantOK(m.req("POST", "/v1/operator/alerts/ack", aliceAddr, map[string]int64{"seq": got[0].Seq}, s4))
		if left := listAlerts(t, m, aliceAddr, s4); len(left) != 0 {
			t.Fatal("recovery alert not cleared by ack")
		}
	})
}

// A session logged in with k1 and stepped up with k2 dies when k2 is removed
// (it was "created or stepped up with" the removed credential), while a
// session that only ever used k1 survives. Guards both the SQL
// step_up_cred_id clause of DeleteSessionsForCredential and the
// credential-existence loop in authSession.
func TestRemovalRevokesSessionSteppedUpWithRemovedKey(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		k1, k2, uid := m.setup()
		_, s1 := m.login(k1, uid, aliceAddr)
		m.stepUpWith(k2, uid, aliceAddr, s1) // S1: created with k1, stepped up with k2
		_, s2 := m.login(k1, uid, alice2Addr)
		m.stepUpWith(k1, uid, alice2Addr, s2) // S2: k1 throughout
		if !m.alive(aliceAddr, s1) || !m.alive(alice2Addr, s2) {
			t.Fatal("sessions not alive before removal")
		}
		w := m.req("DELETE", "/v1/operator/passkeys/"+m.pkID(k2), alice2Addr, nil, s2)
		m.wantOK(w)
		var res RemoveResult
		_ = json.Unmarshal(w.Body.Bytes(), &res)
		if res.CurrentSessionRevoked || res.SessionsRevoked != 1 {
			t.Fatalf("result = %+v", res)
		}
		if _, err := m.authRaw(aliceAddr, s1); contract.CodeOf(err) != contract.CodeSessionExpired {
			t.Fatalf("session stepped up with the removed key: %v", err)
		}
		if _, err := m.authRaw(alice2Addr, s2); err != nil {
			t.Fatalf("unrelated session died: %v", err)
		}
	})
}

// An ack must never pass an unlisted unacked row: 60 wrong-kit denies, then a
// successful recovery, then another alert; "acknowledge all" must not swallow
// the recovery alert.
func TestAlertAckNeverPassesUnlistedRows(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		m.svc.cfg.Audit = &storeAudit{st: st}
		k1, _, uid := m.setup()
		_, s1 := m.login(k1, uid, aliceAddr)
		ctx := context.Background()
		base := m.clk.Now()
		last, _ := st.LastAuditEvent(ctx)
		seq := last.Seq
		add := func(action, decision string) int64 {
			seq++
			if err := st.AppendAuditEvent(ctx, contract.Event{Seq: seq, TS: base, Action: action, Decision: decision, Target: "alice"}); err != nil {
				t.Fatal(err)
			}
			return seq
		}
		for i := 0; i < 60; i++ {
			add("operator.recovery", "deny")
		}
		allow := add("operator.recovery", "allow")
		other := add("operator.sessions.revoked_others", "allow")

		has := func(got []Alert, n int64) bool {
			for _, a := range got {
				if a.Seq == n {
					return true
				}
			}
			return false
		}
		if got := listAlerts(t, m, aliceAddr, s1); !has(got, allow) {
			t.Fatalf("recovery allow (seq %d) not listed", allow)
		}
		// Ack-all by a client acking the newest overall seq.
		m.wantOK(m.req("POST", "/v1/operator/alerts/ack", aliceAddr, map[string]int64{"seq": other}, s1))
		if got := listAlerts(t, m, aliceAddr, s1); !has(got, allow) {
			t.Fatalf("recovery allow swallowed by ack: %+v", got)
		}
		// Ack-all as the UI does (ack_through when truncated, else newest) until
		// the backlog drains: the recovery alert stays listed throughout.
		for i := 0; i < 5; i++ {
			w := m.req("GET", "/v1/operator/alerts", aliceAddr, nil, s1)
			var res AlertList
			if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
				t.Fatal(err)
			}
			if !has(res.Alerts, allow) {
				t.Fatalf("recovery allow vanished at step %d", i)
			}
			n := res.AckThrough
			if n < 0 {
				n = res.Alerts[0].Seq
			}
			if n >= allow {
				break
			}
			m.wantOK(m.req("POST", "/v1/operator/alerts/ack", aliceAddr, map[string]int64{"seq": n}, s1))
		}
		m.wantOK(m.req("POST", "/v1/operator/alerts/ack", aliceAddr, map[string]int64{"seq": allow}, s1))
		if has(listAlerts(t, m, aliceAddr, s1), allow) {
			t.Fatal("recovery allow not cleared by an explicit ack")
		}
	})
}

// An ack with a huge seq must not pre-acknowledge alerts that do not exist yet.
func TestAlertAckHugeSeqDoesNotSuppressFutureAlerts(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		m.svc.cfg.Audit = &storeAudit{st: st}
		k1, _, uid := m.setup()
		_, s1 := m.login(k1, uid, aliceAddr)
		ctx := context.Background()
		last, _ := st.LastAuditEvent(ctx)
		m.wantOK(m.req("POST", "/v1/operator/alerts/ack", aliceAddr, map[string]int64{"seq": 1 << 60}, s1))
		seq := last.Seq + 1
		if err := st.AppendAuditEvent(ctx, contract.Event{Seq: seq, TS: m.clk.Now(), Action: "operator.recovery", Decision: "allow", Target: "alice"}); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, a := range listAlerts(t, m, aliceAddr, s1) {
			found = found || a.Seq == seq
		}
		if !found {
			t.Fatal("future recovery alert suppressed by a huge pre-ack")
		}
	})
}
