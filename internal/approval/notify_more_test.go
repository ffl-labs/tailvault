// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package approval_test

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/approval"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

const canary = "CANARY-9f3a-secret-value"

// capture collects every byte any channel receives.
type capture struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (c *capture) add(s string) { c.mu.Lock(); c.buf.WriteString(s + "\n"); c.mu.Unlock() }
func (c *capture) all() string  { c.mu.Lock(); defer c.mu.Unlock(); return c.buf.String() }

// fakeSMTP is a minimal plaintext SMTP server on loopback.
func fakeSMTP(t *testing.T, c *capture) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback listener")
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				r := bufio.NewReader(conn)
				fmt.Fprint(conn, "220 fake ESMTP\r\n")
				data := false
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					c.add(line)
					if data {
						if line == ".\r\n" {
							data = false
							fmt.Fprint(conn, "250 ok\r\n")
						}
						continue
					}
					switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
					case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
						fmt.Fprint(conn, "250 fake\r\n")
					case cmd == "DATA":
						data = true
						fmt.Fprint(conn, "354 go\r\n")
					case cmd == "QUIT":
						fmt.Fprint(conn, "221 bye\r\n")
						return
					default:
						fmt.Fprint(conn, "250 ok\r\n")
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// TestNotifierRedactionCanary: a secret-looking value placed in every field a
// caller could smuggle one into (body preview, query) never reaches any
// channel or the audit log.
func TestNotifierRedactionCanary(t *testing.T) {
	var got capture
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.add(r.URL.String() + " " + fmt.Sprint(r.Header) + " " + string(b))
	})
	hook := httptest.NewServer(h)
	defer hook.Close()
	ntfy := httptest.NewServer(h)
	defer ntfy.Close()
	tg := httptest.NewServer(h)
	defer tg.Close()
	smtpAddr := fakeSMTP(t, &got)

	e := setup(t)
	aud := &fakes.AuditLog{Clock: e.clk}
	wh, _ := approval.NewWebhook(hook.URL, []byte("k"))
	nt, _ := approval.NewNtfy(ntfy.URL, "topic", "")
	te, err := approval.NewTelegram(tg.URL, "123:BOTTOKEN", "42")
	if err != nil {
		t.Fatal(err)
	}
	sm, err := approval.NewSMTP(approval.SMTPConfig{Addr: smtpAddr, From: "tv@example.com", To: []string{"op@example.com"}, TLS: "none"})
	if err != nil {
		t.Fatal(err)
	}
	for name, n := range map[string]approval.Notifier{"webhook": wh, "ntfy": nt, "telegram": te, "smtp": sm} {
		e.svc.Notifiers = append(e.svc.Notifiers, &approval.Retrying{Inner: n, Channel: name, Audit: aud, Attempts: 1})
	}
	e.svc.BaseURL = "https://vault.example.ts.net/ui/approvals"
	act := del("/repos/x")
	act.BodyPreview = "token=" + canary
	act.Query = "api_key=" + canary
	if _, err := e.svc.Request(ctx, agent("a1"), act, "r1", "cleanup"); err != nil {
		t.Fatal(err)
	}
	e.svc.Flush()
	out := got.all()
	for _, want := range []string{"a1", "DELETE", "/repos/x", "approvals?id="} {
		if !strings.Contains(out, want) {
			t.Errorf("notification output lacks %q", want)
		}
	}
	if strings.Contains(out, canary) {
		t.Fatal("canary leaked to a notification channel")
	}
	b, _ := json.Marshal(aud.Events)
	if strings.Contains(string(b), canary) || strings.Contains(string(b), "BOTTOKEN") {
		t.Fatal("canary or bot token leaked to audit")
	}
	if n := len(aud.Events); n != 4 {
		t.Fatalf("want 4 delivery audit events, got %d", n)
	}
}

// TestFailureErrorsDoNotLeakTokens: a failing Telegram call (the token lives
// in the URL path) must not put the token in the returned error.
func TestFailureErrorsDoNotLeakTokens(t *testing.T) {
	tg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := tg.URL
	tg.Close() // connection refused
	te, _ := approval.NewTelegram(url, "123:BOTTOKEN", "42")
	err := te.Notify(ctx, approval.Notification{ApprovalID: "ap1"})
	if err == nil || strings.Contains(err.Error(), "BOTTOKEN") {
		t.Fatalf("want non-nil error without token, got %v", err)
	}
}

func TestRetryBackoffAndAudit(t *testing.T) {
	var calls int
	var mu sync.Mutex
	status := []int{500, 503, 200}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.WriteHeader(status[min(calls, len(status)-1)])
		calls++
	}))
	defer srv.Close()
	wh, _ := approval.NewWebhook(srv.URL, nil)
	aud := &fakes.AuditLog{}
	var sleeps []time.Duration
	r := &approval.Retrying{Inner: wh, Channel: "webhook", Audit: aud, Base: time.Second,
		Sleep: func(_ context.Context, d time.Duration) error { sleeps = append(sleeps, d); return nil }}
	if err := r.Notify(ctx, approval.Notification{ApprovalID: "ap1"}); err != nil {
		t.Fatal(err)
	}
	if calls != 3 || len(sleeps) != 2 || sleeps[0] < time.Second || sleeps[1] < 2*time.Second || sleeps[1] <= sleeps[0] {
		t.Fatalf("calls=%d sleeps=%v", calls, sleeps)
	}
	ev := aud.Events[0]
	if ev.Action != approval.ActionNotifyDelivery || ev.Meta["outcome"] != "delivered" || ev.Meta["attempts"] != 3 || ev.Meta["approval_id"] != "ap1" {
		t.Fatalf("audit: %+v", ev)
	}

	// 4xx is permanent: one attempt, audited as failed.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusForbidden) }))
	defer bad.Close()
	wh2, _ := approval.NewWebhook(bad.URL, nil)
	sleeps = nil
	r2 := &approval.Retrying{Inner: wh2, Channel: "webhook", Audit: aud, Sleep: r.Sleep}
	err := r2.Notify(ctx, approval.Notification{})
	var se *approval.StatusError
	if !errors.As(err, &se) || se.Code != http.StatusForbidden || len(sleeps) != 0 {
		t.Fatalf("err=%v sleeps=%v", err, sleeps)
	}
	if last := aud.Events[len(aud.Events)-1]; last.Meta["outcome"] != "failed" || last.Meta["http_status"] != http.StatusForbidden || last.Decision != "deny" {
		t.Fatalf("audit: %+v", last)
	}
}

// TestWebhookSignatureVerification verifies the header the way a receiver
// would, independently of approval.Sign, and shows tampering is detected.
func TestWebhookSignatureVerification(t *testing.T) {
	secret := []byte("whsec-example")
	var hdr http.Header
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr = r.Header.Clone()
		body, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	wh, _ := approval.NewWebhook(srv.URL, secret)
	if err := wh.Notify(ctx, approval.Notification{ApprovalID: "ap1", AgentID: "a1"}); err != nil {
		t.Fatal(err)
	}
	verify := func(ts string, b []byte, sig string) bool {
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(ts + "."))
		m.Write(b)
		want := "sha256=" + hex.EncodeToString(m.Sum(nil))
		return hmac.Equal([]byte(want), []byte(sig))
	}
	ts, sig := hdr.Get("Tailvault-Timestamp"), hdr.Get("Tailvault-Signature")
	if n, err := strconv.ParseInt(ts, 10, 64); err != nil || time.Since(time.Unix(n, 0)) > time.Minute {
		t.Fatalf("bad timestamp %q", ts)
	}
	if !verify(ts, body, sig) {
		t.Fatal("valid signature rejected")
	}
	tampered := append([]byte{}, body...)
	tampered[0] ^= 1
	if verify(ts, tampered, sig) || verify("1", body, sig) {
		t.Fatal("tampered body or timestamp accepted")
	}
	if approval.Sign([]byte("other"), 1, body) == approval.Sign(secret, 1, body) {
		t.Fatal("different keys, same signature")
	}
}

// TestWebhookPayloadGolden pins the v1 webhook schema: adding or renaming a
// field fails here and needs a deliberate golden update (UPDATE_GOLDEN=1).
func TestWebhookPayloadGolden(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { body, _ = io.ReadAll(r.Body) }))
	defer srv.Close()
	wh, _ := approval.NewWebhook(srv.URL, nil)
	err := wh.Notify(ctx, approval.Notification{ApprovalID: "ap_1", AgentID: "agent-1", NodeID: "node-1", Kind: contract.ApprovalHTTP,
		Summary: "DELETE github /repos/example/x", Service: "github", RuleID: "r1", Reason: "cleanup",
		ExpiresAt: time.Date(2026, 12, 3, 12, 15, 0, 0, time.UTC), URL: "https://vault.example.ts.net/ui/approvals?id=ap_1"})
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	got, _ := json.MarshalIndent(v, "", "  ") // map keys sorted
	got = append(got, '\n')
	const path = "testdata/webhook_v1.golden.json"
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != string(got) {
		t.Fatalf("webhook payload changed.\nwant:\n%s\ngot:\n%s", want, got)
	}
}

func TestSMTPHeaderInjectionAndConfig(t *testing.T) {
	var got capture
	addr := fakeSMTP(t, &got)
	sm, err := approval.NewSMTP(approval.SMTPConfig{Addr: addr, From: "tv@example.com", To: []string{"op@example.com"}, TLS: "none"})
	if err != nil {
		t.Fatal(err)
	}
	err = sm.Notify(ctx, approval.Notification{ApprovalID: "ap1", AgentID: "a1", Summary: "GET x", Reason: "hi\r\nBcc: evil@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	out := got.all()
	if !strings.Contains(out, "RCPT TO:<op@example.com>") || strings.Contains(out, "RCPT TO:<evil") {
		t.Fatalf("recipients wrong:\n%s", out)
	}
	if strings.Contains(out, "\r\nBcc:") {
		t.Fatalf("header injection:\n%s", out)
	}
	if _, err := approval.NewSMTP(approval.SMTPConfig{Addr: addr, From: "a@example.com\r\nBcc: x", To: []string{"b@example.com"}}); err == nil {
		t.Fatal("CRLF in from accepted")
	}
}

func TestNotifiersUseSuppliedDialer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	var dialed string
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = addr
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	wh, _ := approval.NewWebhook("http://hook.tailnet.example:8080/x", nil)
	wh.UseDial(dial)
	if err := wh.Notify(ctx, approval.Notification{}); err != nil || dialed != "hook.tailnet.example:8080" {
		t.Fatalf("err=%v dialed=%q", err, dialed)
	}
}

func TestHeaderSafeStripsCRLF(t *testing.T) {
	for _, in := range []string{"a\r\nBcc: x@example.com", "a\nBcc: x", "a\rBcc: x"} {
		if out := approval.HeaderSafe(in); strings.ContainsAny(out, "\r\n") {
			t.Fatalf("CR/LF survived in %q", out)
		}
	}
	if approval.HeaderSafe("plain subject") != "plain subject" {
		t.Fatal("clean value altered")
	}
}
