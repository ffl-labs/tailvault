// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package approval_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/approval"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/store"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type env struct {
	svc *approval.Service
	clk *clock
	aud *fakes.AuditLog
}

func setup(t *testing.T) *env {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "tv.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	clk := &clock{t: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
	aud := &fakes.AuditLog{Clock: clk}
	return &env{svc: &approval.Service{Store: st, Clock: clk, Audit: aud, PollInterval: 5 * time.Millisecond}, clk: clk, aud: aud}
}

func agent(id string) contract.Caller {
	return contract.Caller{Kind: contract.CallerAgent, AgentID: id, NodeID: "n-" + id}
}

func (e *env) op() contract.Caller {
	return contract.Caller{Kind: contract.CallerOperator, OperatorID: "op1", StepUpAt: e.clk.Now().Unix()}
}

func del(path string) contract.Action {
	return contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "DELETE", Path: path}
}

var ctx = context.Background()

func code(t *testing.T, err error, want contract.ErrorCode) {
	t.Helper()
	var p *contract.Problem
	if !errors.As(err, &p) || p.Code != want {
		t.Fatalf("want problem %s, got %v", want, err)
	}
}

// Acceptance: Pending -> approved unblocks a waiting call.
func TestPendingApprovedUnblocksAwait(t *testing.T) {
	e := setup(t)
	ap, err := e.svc.Request(ctx, agent("a1"), del("/repos/x"), "r1", "cleanup")
	if err != nil || ap.Status != contract.ApprovalPending {
		t.Fatal(ap, err)
	}
	got := make(chan contract.Approval, 1)
	go func() {
		a, err := e.svc.Await(ctx, ap.ID)
		if err != nil {
			t.Error(err)
		}
		got <- a
	}()
	select {
	case <-got:
		t.Fatal("Await returned while pending")
	case <-time.After(50 * time.Millisecond):
	}
	if err := e.svc.Decide(ctx, ap.ID, e.op(), contract.VerdictApprove, contract.Scope{Mode: contract.ScopeOnce}); err != nil {
		t.Fatal(err)
	}
	select {
	case a := <-got:
		if a.Status != contract.ApprovalApproved || a.DecidedBy != "op1" {
			t.Fatalf("%+v", a)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Await not unblocked")
	}
	if _, ok, _ := e.svc.Consume(ctx, agent("a1"), del("/repos/x"), "r1"); !ok {
		t.Fatal("approved call must consume")
	}
}

func TestDenyUnblocksAndCannotConsume(t *testing.T) {
	e := setup(t)
	ap, _ := e.svc.Request(ctx, agent("a1"), del("/repos/x"), "r1", "")
	go func() {
		time.Sleep(20 * time.Millisecond)
		_ = e.svc.Decide(ctx, ap.ID, e.op(), contract.VerdictDeny, contract.Scope{})
	}()
	a, err := e.svc.Await(ctx, ap.ID)
	if err != nil || a.Status != contract.ApprovalDenied {
		t.Fatal(a, err)
	}
	if _, ok, _ := e.svc.Consume(ctx, agent("a1"), del("/repos/x"), "r1"); ok {
		t.Fatal("denied approval consumed")
	}
	if err := e.svc.Decide(ctx, ap.ID, e.op(), contract.VerdictApprove, contract.Scope{Mode: contract.ScopeOnce}); !errors.Is(err, contract.ErrConflict) {
		t.Fatalf("re-decide: %v", err)
	}
}

// Acceptance: expiry at 15 minutes.
func TestPendingExpiresAt15Min(t *testing.T) {
	e := setup(t)
	ap, _ := e.svc.Request(ctx, agent("a1"), del("/repos/x"), "r1", "")
	if !ap.ExpiresAt.Equal(ap.CreatedAt.Add(15 * time.Minute)) {
		t.Fatalf("expires_at %v", ap.ExpiresAt)
	}
	e.clk.Advance(15*time.Minute - time.Second)
	if a, _ := e.svc.Get(ctx, ap.ID); a.Status != contract.ApprovalPending {
		t.Fatalf("expired early: %s", a.Status)
	}
	done := make(chan contract.Approval, 1)
	go func() { a, _ := e.svc.Await(ctx, ap.ID); done <- a }()
	time.Sleep(30 * time.Millisecond)
	e.clk.Advance(time.Second)
	select {
	case a := <-done:
		if a.Status != contract.ApprovalExpired {
			t.Fatal(a.Status)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Await did not wake on expiry")
	}
	err := e.svc.Decide(ctx, ap.ID, e.op(), contract.VerdictApprove, contract.Scope{Mode: contract.ScopeOnce})
	if !errors.Is(err, contract.ErrConflict) {
		t.Fatalf("decide after expiry: %v", err)
	}
	if l, _ := e.svc.List(ctx, contract.ApprovalFilter{Status: contract.ApprovalExpired}); len(l) != 1 {
		t.Fatalf("list expired: %d", len(l))
	}
	if l, _ := e.svc.List(ctx, contract.ApprovalFilter{Status: contract.ApprovalPending}); len(l) != 0 {
		t.Fatal("pending list shows expired")
	}
}

// Acceptance: scope "15m" reused then expires.
func TestWindow15mReusedThenExpires(t *testing.T) {
	e := setup(t)
	ap, _ := e.svc.Request(ctx, agent("a1"), del("/repos/x"), "r1", "")
	if err := e.svc.Decide(ctx, ap.ID, e.op(), contract.VerdictApprove, contract.Scope{Mode: contract.ScopeWindow, Duration: contract.Duration(15 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	for i, p := range []string{"/repos/x", "/repos/y", "/repos/z"} {
		e.clk.Advance(4 * time.Minute)
		if _, ok, err := e.svc.Consume(ctx, agent("a1"), del(p), "r1"); !ok || err != nil {
			t.Fatalf("use %d not reused: %v", i, err)
		}
	}
	// 12 min elapsed. Other agent / rule / service are not covered.
	if _, ok, _ := e.svc.Consume(ctx, agent("a2"), del("/repos/x"), "r1"); ok {
		t.Fatal("window leaked to another agent")
	}
	if _, ok, _ := e.svc.Consume(ctx, agent("a1"), del("/repos/x"), "r2"); ok {
		t.Fatal("window leaked to another rule")
	}
	if _, ok, _ := e.svc.Consume(ctx, agent("a1"), del("/repos/x"), ""); ok {
		t.Fatal("empty rule matched window")
	}
	other := del("/repos/x")
	other.Service = "stripe"
	if _, ok, _ := e.svc.Consume(ctx, agent("a1"), other, "r1"); ok {
		t.Fatal("window leaked to another service")
	}
	e.clk.Advance(3 * time.Minute) // exactly 15m after decision
	if _, ok, _ := e.svc.Consume(ctx, agent("a1"), del("/repos/x"), "r1"); ok {
		t.Fatal("window still valid after 15m")
	}
	if a, _ := e.svc.Get(ctx, ap.ID); a.Status != contract.ApprovalExpired {
		t.Fatal(a.Status)
	}
}

func TestOnceConsumedExactlyOnceUnderRace(t *testing.T) {
	e := setup(t)
	ap, _ := e.svc.Request(ctx, agent("a1"), del("/repos/x"), "r1", "")
	_ = e.svc.Decide(ctx, ap.ID, e.op(), contract.VerdictApprove, contract.Scope{Mode: contract.ScopeOnce})
	var wg sync.WaitGroup
	var mu sync.Mutex
	n := 0
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok, _ := e.svc.Consume(ctx, agent("a1"), del("/repos/x"), "r1"); ok {
				mu.Lock()
				n++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if n != 1 {
		t.Fatalf("once approval consumed %d times", n)
	}
}

func TestOnceBoundToExactActionAndRule(t *testing.T) {
	e := setup(t)
	ap, _ := e.svc.Request(ctx, agent("a1"), del("/repos/x"), "r1", "")
	_ = e.svc.Decide(ctx, ap.ID, e.op(), contract.VerdictApprove, contract.Scope{Mode: contract.ScopeOnce})
	if _, ok, _ := e.svc.Consume(ctx, agent("a1"), del("/repos/OTHER"), "r1"); ok {
		t.Fatal("once matched another path")
	}
	if _, ok, _ := e.svc.Consume(ctx, agent("a1"), del("/repos/x"), "r2"); ok {
		t.Fatal("once matched another rule")
	}
	if _, ok, _ := e.svc.Consume(ctx, agent("a2"), del("/repos/x"), "r1"); ok {
		t.Fatal("once matched another agent")
	}
	if _, ok, _ := e.svc.Consume(ctx, agent("a1"), del("/repos/x"), "r1"); !ok {
		t.Fatal("exact match should consume")
	}
}

func TestDecideAuthStepUpAndScopeValidation(t *testing.T) {
	e := setup(t)
	ap, _ := e.svc.Request(ctx, agent("a1"), del("/repos/x"), "r1", "")
	once := contract.Scope{Mode: contract.ScopeOnce}
	code(t, e.svc.Decide(ctx, ap.ID, agent("a1"), contract.VerdictApprove, once), contract.CodeNotGranted)
	stale := e.op()
	stale.StepUpAt = e.clk.Now().Add(-6 * time.Minute).Unix()
	code(t, e.svc.Decide(ctx, ap.ID, stale, contract.VerdictApprove, once), contract.CodeStepUpRequired)
	none := e.op()
	none.StepUpAt = 0
	code(t, e.svc.Decide(ctx, ap.ID, none, contract.VerdictApprove, once), contract.CodeStepUpRequired)
	future := e.op()
	future.StepUpAt = e.clk.Now().Add(time.Hour).Unix()
	code(t, e.svc.Decide(ctx, ap.ID, future, contract.VerdictApprove, once), contract.CodeStepUpRequired)
	code(t, e.svc.Decide(ctx, ap.ID, e.op(), contract.VerdictApprove, contract.Scope{}), contract.CodeInvalidRequest)
	code(t, e.svc.Decide(ctx, ap.ID, e.op(), contract.VerdictApprove, contract.Scope{Mode: contract.ScopeWindow}), contract.CodeInvalidRequest)
	code(t, e.svc.Decide(ctx, ap.ID, e.op(), contract.VerdictApprove, contract.Scope{Mode: contract.ScopeWindow, Duration: contract.Duration(48 * time.Hour)}), contract.CodeInvalidRequest)
	code(t, e.svc.Decide(ctx, ap.ID, e.op(), "maybe", once), contract.CodeInvalidRequest)
	if a, _ := e.svc.Get(ctx, ap.ID); a.Status != contract.ApprovalPending {
		t.Fatalf("rejected decisions changed state: %s", a.Status)
	}
	if err := e.svc.Decide(ctx, "apr_missing", e.op(), contract.VerdictDeny, contract.Scope{}); !errors.Is(err, contract.ErrNotFound) {
		t.Fatal(err)
	}
	// rule-less (direct agent) requests are once-only
	d, _ := e.svc.Request(ctx, agent("a1"), del("/repos/y"), "", "")
	code(t, e.svc.Decide(ctx, d.ID, e.op(), contract.VerdictApprove, contract.Scope{Mode: contract.ScopeWindow, Duration: contract.Duration(time.Minute)}), contract.CodeInvalidRequest)
}

func TestRequestRequiresAgentDedupesAndCaps(t *testing.T) {
	e := setup(t)
	code(t, func() error {
		_, err := e.svc.Request(ctx, contract.Caller{Kind: contract.CallerAnonymous}, del("/x"), "r", "")
		return err
	}(), contract.CodeNotGranted)
	a1, _ := e.svc.Request(ctx, agent("a1"), del("/repos/x"), "r1", "")
	a2, _ := e.svc.Request(ctx, agent("a1"), del("/repos/x"), "r1", "again")
	if a1.ID != a2.ID {
		t.Fatal("identical pending request not deduplicated")
	}
	for i := 0; i < approval.MaxPendingPerAgent-1; i++ {
		if _, err := e.svc.Request(ctx, agent("a1"), del("/repos/"+strings.Repeat("p", i+1)), "r1", ""); err != nil {
			t.Fatal(i, err)
		}
	}
	_, err := e.svc.Request(ctx, agent("a1"), del("/repos/overflow"), "r1", "")
	code(t, err, contract.CodeRateLimited)
	if _, err := e.svc.Request(ctx, agent("a2"), del("/repos/x"), "r1", ""); err != nil {
		t.Fatal("cap must be per agent:", err)
	}
}

func TestReasonCapturedSanitisedAndAudited(t *testing.T) {
	e := setup(t)
	long := "line1\nInjected: header\r\x00" + strings.Repeat("é", 2*approval.MaxReasonRunes)
	ap, _ := e.svc.Request(ctx, agent("a1"), del("/repos/x"), "r1", long)
	if strings.ContainsAny(ap.Reason, "\r\n\x00") || len([]rune(ap.Reason)) > approval.MaxReasonRunes {
		t.Fatalf("reason not sanitised: %q", ap.Reason)
	}
	g, _ := e.svc.Get(ctx, ap.ID)
	if g.Reason != ap.Reason || !strings.HasPrefix(g.Reason, "line1 Injected: header") {
		t.Fatalf("persisted reason %q", g.Reason)
	}
	_ = e.svc.Decide(ctx, ap.ID, e.op(), contract.VerdictDeny, contract.Scope{})
	var acts []string
	for _, ev := range e.aud.Events {
		acts = append(acts, ev.Action)
	}
	if strings.Join(acts, ",") != "approval.request,approval.decide" {
		t.Fatalf("audit: %v", acts)
	}
}

func TestAwaitContextCancelAndUnknown(t *testing.T) {
	e := setup(t)
	if _, err := e.svc.Await(ctx, "apr_nope"); !errors.Is(err, contract.ErrNotFound) {
		t.Fatal(err)
	}
	ap, _ := e.svc.Request(ctx, agent("a1"), del("/repos/x"), "r1", "")
	c, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	if _, err := e.svc.Await(c, ap.ID); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	pb := approval.PendingBody(ap)
	if pb.Status != "pending_approval" || pb.ApprovalID != ap.ID || pb.PollAfterS <= 0 {
		t.Fatalf("%+v", pb)
	}
}

func TestNtfyAndWebhookNotifiers(t *testing.T) {
	var mu sync.Mutex
	var ntfyReq, hookReq *http.Request
	var ntfyBody, hookBody []byte
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		ntfyReq, ntfyBody = r, b
		mu.Unlock()
	}))
	defer ntfy.Close()
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		hookReq, hookBody = r, b
		mu.Unlock()
	}))
	defer hook.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 500) }))
	defer bad.Close()

	n, err := approval.NewNtfy(ntfy.URL, "tv-alerts", "tok")
	if err != nil {
		t.Fatal(err)
	}
	w, err := approval.NewWebhook(hook.URL, []byte("s3cret"))
	if err != nil {
		t.Fatal(err)
	}
	failing, _ := approval.NewWebhook(bad.URL, nil)
	e := setup(t)
	var nerr []error
	e.svc.Notifiers = []approval.Notifier{n, w, failing}
	e.svc.BaseURL = "https://tv.ts.net/ui/"
	e.svc.OnNotifyError = func(err error) { mu.Lock(); nerr = append(nerr, err); mu.Unlock() }
	act := del("/repos/x")
	act.BodyPreview = "token=SUPERSECRET"
	act.HeadersPreview = "X-Note: SUPERSECRET"
	ap, err := e.svc.Request(ctx, agent("a1"), act, "r1", "why")
	if err != nil {
		t.Fatal(err)
	}
	e.svc.Flush()
	mu.Lock()
	defer mu.Unlock()
	if ntfyReq == nil || ntfyReq.URL.Path != "/tv-alerts" || ntfyReq.Header.Get("Authorization") != "Bearer tok" ||
		ntfyReq.Header.Get("Click") != "https://tv.ts.net/ui/approvals?id="+ap.ID {
		t.Fatalf("ntfy request: %+v", ntfyReq)
	}
	if !strings.Contains(string(ntfyBody), "DELETE /repos/x") || !strings.Contains(string(ntfyBody), "why") {
		t.Fatalf("ntfy body %q", ntfyBody)
	}
	if hookReq == nil || strings.Contains(string(hookBody), "SUPERSECRET") || strings.Contains(string(ntfyBody), "SUPERSECRET") {
		t.Fatal("webhook missing or body preview leaked")
	}
	ts := hookReq.Header.Get("Tailvault-Timestamp")
	m := hmac.New(sha256.New, []byte("s3cret"))
	m.Write([]byte(ts + "."))
	m.Write(hookBody)
	if hookReq.Header.Get("Tailvault-Signature") != "sha256="+hex.EncodeToString(m.Sum(nil)) {
		t.Fatal("bad webhook signature")
	}
	if len(nerr) != 1 {
		t.Fatalf("failing notifier errors: %v (request must still succeed)", nerr)
	}
}

func TestNotifierRejectsBadConfigAndRedirects(t *testing.T) {
	if _, err := approval.NewWebhook("file:///etc/passwd", nil); err == nil {
		t.Fatal("file scheme accepted")
	}
	if _, err := approval.NewNtfy("https://ntfy.sh", "a/b", ""); err == nil {
		t.Fatal("topic with slash accepted")
	}
	var hits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	w, _ := approval.NewWebhook(redir.URL, nil)
	if err := w.Notify(ctx, approval.Notification{ApprovalID: "apr_1", ExpiresAt: time.Now()}); err == nil || hits != 0 {
		t.Fatalf("redirect followed (hits=%d, err=%v)", hits, err)
	}
}

// SEC-7: operator security events reach ntfy and the webhook under their own
// event name.
func TestAnnounceSecurityReachesNotifiers(t *testing.T) {
	var mu sync.Mutex
	var ntfyReq, hookReq *http.Request
	var ntfyBody, hookBody []byte
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		ntfyReq, ntfyBody = r, b
		mu.Unlock()
	}))
	defer ntfy.Close()
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		hookReq, hookBody = r, b
		mu.Unlock()
	}))
	defer hook.Close()
	n, _ := approval.NewNtfy(ntfy.URL, "tv-alerts", "")
	w, _ := approval.NewWebhook(hook.URL, nil)
	e := setup(t)
	e.svc.Notifiers = []approval.Notifier{n, w}
	e.svc.AnnounceSecurity("operator.recovery", "nodeA", "OPERATOR RECOVERY", "all passkeys revoked\nsecond line")
	e.svc.Flush()
	mu.Lock()
	defer mu.Unlock()
	if ntfyReq == nil || ntfyReq.Header.Get("Title") != "Tailvault security alert" ||
		!strings.Contains(string(ntfyBody), "OPERATOR RECOVERY") || !strings.Contains(string(ntfyBody), "nodeA") {
		t.Fatalf("ntfy: %v %q", ntfyReq, ntfyBody)
	}
	if hookReq == nil || !strings.Contains(string(hookBody), `"event":"operator.recovery"`) {
		t.Fatalf("webhook body %q", hookBody)
	}
}
