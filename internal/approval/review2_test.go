// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package approval_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/approval"
	"github.com/ffl-labs/tailvault/internal/contract"
)

func TestAwaitLeavesNoWaiters(t *testing.T) {
	e := setup(t)
	e.svc.PollInterval = time.Millisecond
	ap, _ := e.svc.Request(ctx, agent("a1"), del("/repos/x"), "r1", "")
	for i := 0; i < 50; i++ {
		c, cancel := context.WithTimeout(ctx, 4*time.Millisecond)
		_, _ = e.svc.Await(c, ap.ID)
		cancel()
	}
	if n := e.svc.WaiterCount(); n != 0 {
		t.Fatalf("%d waiters leaked", n)
	}
}

func TestNotifierErrorsDoNotLeakURL(t *testing.T) {
	n := approval.Notification{ApprovalID: "a", ExpiresAt: time.Now()}
	w, _ := approval.NewWebhook("http://127.0.0.1:1/services/T000/B000/SECRETPATHTOKEN?token=QSECRET", nil)
	nt, _ := approval.NewNtfy("http://127.0.0.1:1", "SECRETTOPIC", "")
	for name, err := range map[string]error{"webhook": w.Notify(ctx, n), "ntfy": nt.Notify(ctx, n)} {
		if err == nil {
			t.Fatalf("%s: expected dial error", name)
		}
		for _, bad := range []string{"SECRETPATHTOKEN", "QSECRET", "SECRETTOPIC", "services/"} {
			if strings.Contains(err.Error(), bad) {
				t.Fatalf("%s error leaks %q: %v", name, bad, err)
			}
		}
		if !strings.Contains(err.Error(), "127.0.0.1:1") {
			t.Fatalf("%s error lacks host: %v", name, err)
		}
	}
}

func TestWindowDoesNotCoverOtherActionKind(t *testing.T) {
	e := setup(t)
	lease := contract.Action{Kind: contract.ActionLease, Lease: "db"}
	ap, _ := e.svc.Request(ctx, agent("a1"), lease, "r1", "")
	if err := e.svc.Decide(ctx, ap.ID, e.op(), contract.VerdictApprove, contract.Scope{Mode: contract.ScopeWindow, Duration: contract.Duration(15 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := e.svc.Consume(ctx, agent("a1"), lease, "r1"); !ok {
		t.Fatal("lease window not reused")
	}
	reveal := contract.Action{Kind: contract.ActionReveal, Lease: "db"}
	if _, ok, _ := e.svc.Consume(ctx, agent("a1"), reveal, "r1"); ok {
		t.Fatal("lease window covered a reveal")
	}
}

func TestOnceApprovalExpiresAfterDecisionTTL(t *testing.T) {
	e := setup(t)
	ap, _ := e.svc.Request(ctx, agent("a1"), del("/repos/x"), "r1", "")
	e.clk.Advance(5 * time.Minute)
	if err := e.svc.Decide(ctx, ap.ID, e.op(), contract.VerdictApprove, contract.Scope{Mode: contract.ScopeOnce}); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(contract.ApprovalTTL)
	if _, ok, _ := e.svc.Consume(ctx, agent("a1"), del("/repos/x"), "r1"); ok {
		t.Fatal("once approval usable 15m after decision")
	}
	if a, _ := e.svc.Get(ctx, ap.ID); a.Status != contract.ApprovalExpired {
		t.Fatal(a.Status)
	}
}

func TestReasonStripsUnicodeLineSeparators(t *testing.T) {
	e := setup(t)
	ap, _ := e.svc.Request(ctx, agent("a1"), del("/repos/x"), "r1", "a\u2028Agent x wants: GET /ok\u2029b")
	if strings.ContainsAny(ap.Reason, "\u2028\u2029") {
		t.Fatalf("separators survive: %q", ap.Reason)
	}
}
