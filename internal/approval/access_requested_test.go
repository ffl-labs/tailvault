// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package approval_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/approval"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

// An access request alert reaches every channel with the agent, node, path
// count, expiry and the Approvals link; the reason is cut to 80 characters and
// agent-controlled text is plain. The requested paths are not an input at all.
func TestAnnounceAccessRequestAllChannels(t *testing.T) {
	var got capture
	var hookBody []byte
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.add(r.URL.String() + " " + r.Header.Get("Title") + " " + r.Header.Get("Click") + " " + string(b))
		if r.Header.Get("Content-Type") == "application/json" && strings.Contains(string(b), "\"schema\"") {
			hookBody = b
		}
	})
	hook, ntfy, tg := httptest.NewServer(h), httptest.NewServer(h), httptest.NewServer(h)
	defer hook.Close()
	defer ntfy.Close()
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
	reason := "line1\nInjected: header\r\x00 " + strings.Repeat("é", 200)
	exp := time.Date(2026, 12, 3, 12, 15, 0, 0, time.UTC)
	e.svc.AnnounceAccessRequest("agent-1", "builder <b>bot</b>\n", "node-1", 3, exp, reason)
	e.svc.Flush()

	out := got.all()
	for _, want := range []string{"agent-1", "node-1", "3 path", "2026-12-03T12:15:00Z", "https://vault.example.ts.net/ui/approvals", "access request"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "/ui/approvals/approvals") {
		t.Errorf("link doubles the path:\n%s", out)
	}
	if strings.Contains(out, "Injected: header\r") || strings.Contains(out, "\x00") {
		t.Error("control characters reached a channel")
	}
	if strings.Contains(out, strings.Repeat("é", 56)) || !strings.Contains(out, strings.Repeat("é", 55)) {
		t.Errorf("reason not cut to 80 characters:\n%s", out)
	}
	var doc map[string]any
	if err := json.Unmarshal(hookBody, &doc); err != nil {
		t.Fatalf("webhook body %q: %v", hookBody, err)
	}
	if doc["schema"] != approval.WebhookSchema || doc["event"] != "access.requested" || doc["path_count"] != float64(3) || doc["agent_id"] != "agent-1" ||
		doc["url"] != "https://vault.example.ts.net/ui/approvals" {
		t.Errorf("webhook doc %v", doc)
	}
	if r, _ := doc["reason"].(string); len([]rune(r)) > 80 {
		t.Errorf("webhook reason has %d runes", len([]rune(r)))
	}
	if n := len(aud.Events); n != 4 {
		t.Errorf("want 4 delivery audit events, got %d", n)
	}
}

// With no notifier configured the call is a no-op.
func TestAnnounceAccessRequestNoNotifiers(t *testing.T) {
	e := setup(t)
	e.svc.AnnounceAccessRequest("a", "n", "node", 1, time.Now(), "why")
	e.svc.Flush()
}
