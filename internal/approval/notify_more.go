// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package approval

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/smtp"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// WebhookSchema is the "schema" field of every webhook body. It is bumped
// only for incompatible changes; fields are added without a bump.
const WebhookSchema = "tailvault.notification/1"

// ActionNotifyDelivery is the audit action recorded for every notification
// that was delivered or finally given up on.
const ActionNotifyDelivery = "notify.delivery"

// notifyDeadline bounds one notification including retries.
const notifyDeadline = 2 * time.Minute

// DialFunc dials an outbound connection. In tsnet mode it must reach the
// tailnet, so a self-hosted ntfy or SMTP relay on the tailnet is reachable.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// render turns a Notification into a title and a plain-text body. It only
// uses Notification fields, so a secret value (which Notification never
// carries) cannot appear. Agent-controlled text is control-stripped and
// length-capped.
func render(x Notification) (title, body string) {
	var b strings.Builder
	switch {
	case x.Event == EventSecretWritten:
		title = "Tailvault secret written by an agent"
		fmt.Fprintf(&b, "Agent %s: %s\n", clean(x.AgentID), clean(x.Summary))
	case x.Event == EventAccessRequested:
		title = "Tailvault access request"
		who := clean(x.AgentID)
		if x.AgentName != "" {
			who = clean(x.AgentName) + " (" + clean(x.AgentID) + ")"
		}
		fmt.Fprintf(&b, "Agent %s asks for access to %d path(s)\n", who, x.PathCount)
		if x.NodeID != "" {
			fmt.Fprintf(&b, "Node: %s\n", clean(x.NodeID))
		}
	case x.Event != "":
		title = "Tailvault security alert"
		fmt.Fprintf(&b, "%s\n", clean(x.Summary))
		if x.NodeID != "" {
			fmt.Fprintf(&b, "Node: %s\n", clean(x.NodeID))
		}
	default:
		title = "Tailvault approval needed"
		fmt.Fprintf(&b, "Agent %s wants: %s\n", clean(x.AgentID), clean(x.Summary))
		if x.RuleID != "" {
			fmt.Fprintf(&b, "Rule: %s\n", clean(x.RuleID))
		}
		if x.ApprovalID != "" {
			fmt.Fprintf(&b, "Approval: %s\n", clean(x.ApprovalID))
		}
	}
	if x.Reason != "" {
		fmt.Fprintf(&b, "Reason: %s\n", clean(x.Reason))
	}
	if !x.ExpiresAt.IsZero() {
		fmt.Fprintf(&b, "Expires: %s\n", x.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if x.URL != "" {
		fmt.Fprintf(&b, "Console: %s\n", x.URL)
	}
	return title, strings.TrimRight(b.String(), "\n")
}

// Telegram sends a plain-text message through the Bot API.
type Telegram struct {
	endpoint string // https://api.telegram.org/bot<token>/sendMessage
	chatID   string
	client   *http.Client
}

// NewTelegram builds a Telegram notifier. apiBase is "" for the public API
// (tests and self-hosted Bot API servers override it).
func NewTelegram(apiBase, botToken, chatID string) (*Telegram, error) {
	if botToken == "" || chatID == "" || strings.ContainsAny(botToken, "/?# \r\n") {
		return nil, errors.New("approval: telegram needs a bot token and chat id")
	}
	if apiBase == "" {
		apiBase = "https://api.telegram.org"
	}
	u, err := checkURL(apiBase)
	if err != nil {
		return nil, err
	}
	return &Telegram{endpoint: strings.TrimRight(u.String(), "/") + "/bot" + botToken + "/sendMessage", chatID: chatID, client: httpClient()}, nil
}

// UseDial routes the notifier's connections through dc.
func (t *Telegram) UseDial(dc DialFunc) { t.client = httpClientDial(dc) }

// Notify implements Notifier.
func (t *Telegram) Notify(ctx context.Context, x Notification) error {
	title, body := render(x)
	payload, err := json.Marshal(map[string]any{"chat_id": t.chatID, "text": title + "\n\n" + body, "disable_web_page_preview": true})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return do(t.client, req)
}

// SMTPConfig configures the email notifier.
type SMTPConfig struct {
	Addr     string   // host:port
	From     string   // envelope and header sender
	To       []string // recipients
	Username string   // optional (PLAIN auth)
	Password string
	// TLS is "starttls" (default), "tls" (implicit TLS, port 465) or "none"
	// (only for a loopback or tailnet relay you trust).
	TLS string
	// Dial overrides the dialer (tsnet-aware in production).
	Dial DialFunc
	// TLSConfig overrides the TLS settings (tests).
	TLSConfig *tls.Config
}

// SMTP emails the operator(s).
type SMTP struct{ c SMTPConfig }

func badHeader(s string) bool { return s == "" || strings.ContainsAny(s, "\r\n<>") }

// NewSMTP validates cfg and returns the notifier.
func NewSMTP(cfg SMTPConfig) (*SMTP, error) {
	host, _, err := net.SplitHostPort(cfg.Addr)
	if err != nil || host == "" {
		return nil, errors.New("approval: smtp address must be host:port")
	}
	if badHeader(cfg.From) || len(cfg.To) == 0 {
		return nil, errors.New("approval: smtp needs a from address and at least one recipient")
	}
	for _, r := range cfg.To {
		if badHeader(r) {
			return nil, errors.New("approval: invalid smtp recipient")
		}
	}
	switch cfg.TLS {
	case "":
		cfg.TLS = "starttls"
	case "starttls", "tls", "none":
	default:
		return nil, fmt.Errorf("approval: smtp tls must be starttls, tls or none")
	}
	return &SMTP{c: cfg}, nil
}

// Notify implements Notifier.
func (s *SMTP) Notify(ctx context.Context, x Notification) error {
	title, body := render(x)
	host, _, _ := net.SplitHostPort(s.c.Addr)
	dial := s.c.Dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	conn, err := dial(ctx, "tcp", s.c.Addr)
	if err != nil {
		return fmt.Errorf("approval: smtp dial %s failed", host)
	}
	defer conn.Close()
	dl := time.Now().Add(30 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(dl) {
		dl = d
	}
	_ = conn.SetDeadline(dl)
	tcfg := s.c.TLSConfig
	if tcfg == nil {
		tcfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	tcfg = tcfg.Clone()
	if tcfg.ServerName == "" {
		tcfg.ServerName = host
	}
	if s.c.TLS == "tls" {
		conn = tls.Client(conn, tcfg)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("approval: smtp handshake with %s failed", host)
	}
	defer c.Close()
	if s.c.TLS == "starttls" {
		if err := c.StartTLS(tcfg); err != nil {
			return fmt.Errorf("approval: smtp starttls with %s failed", host)
		}
	}
	if s.c.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", s.c.Username, s.c.Password, host)); err != nil {
			return fmt.Errorf("approval: smtp auth with %s failed", host)
		}
	}
	if err := c.Mail(s.c.From); err != nil {
		return fmt.Errorf("approval: smtp sender rejected")
	}
	for _, r := range s.c.To {
		if err := c.Rcpt(r); err != nil {
			return fmt.Errorf("approval: smtp recipient rejected")
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("approval: smtp data failed")
	}
	msg := "From: " + headerSafe(s.c.From) + "\r\nTo: " + headerSafe(strings.Join(s.c.To, ", ")) + "\r\nSubject: " + headerSafe(title) +
		"\r\nDate: " + time.Now().UTC().Format(time.RFC1123Z) +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" +
		strings.ReplaceAll(body, "\n", "\r\n") + "\r\n"
	if _, err := w.Write([]byte(msg)); err != nil {
		return fmt.Errorf("approval: smtp write failed")
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("approval: smtp delivery failed")
	}
	return c.Quit()
}

// headerSafe removes CR and LF so a value can never end a header line and
// start a new one (SMTP header injection).
func headerSafe(v string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(v)
}

// permanent is implemented by errors that retrying cannot fix.
type permanent interface{ Permanent() bool }

// Retrying wraps a Notifier with exponential backoff and audits the final
// outcome (one notify.delivery event per notification, never the body).
type Retrying struct {
	Inner    Notifier
	Channel  string // "webhook", "ntfy", "telegram", "smtp"
	Attempts int    // default 4
	Base     time.Duration
	Audit    contract.AuditLog
	Sleep    func(context.Context, time.Duration) error // tests
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Notify implements Notifier.
func (r *Retrying) Notify(ctx context.Context, x Notification) error {
	attempts, base, sleep := r.Attempts, r.Base, r.Sleep
	if attempts <= 0 {
		attempts = 4
	}
	if base <= 0 {
		base = time.Second
	}
	if sleep == nil {
		sleep = sleepCtx
	}
	var err error
	n := 0
	for n < attempts {
		n++
		if err = r.Inner.Notify(ctx, x); err == nil {
			break
		}
		var p permanent
		if errors.As(err, &p) && p.Permanent() || n == attempts {
			break
		}
		d := base << (n - 1)
		d += time.Duration(rand.Int64N(int64(d)/4 + 1))
		if serr := sleep(ctx, d); serr != nil {
			err = serr
			break
		}
	}
	r.audit(x, n, err)
	return err
}

func (r *Retrying) audit(x Notification, attempts int, err error) {
	if r.Audit == nil {
		return
	}
	meta := map[string]any{"channel": r.Channel, "event": eventName(x), "attempts": attempts, "outcome": "delivered"}
	if x.ApprovalID != "" {
		meta["approval_id"] = x.ApprovalID
	}
	dec := "allow"
	if err != nil {
		meta["outcome"], dec = "failed", "deny"
		var se *StatusError
		if errors.As(err, &se) {
			meta["http_status"] = se.Code
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = r.Audit.Append(ctx, contract.Event{ActorType: contract.ActorSystem, ActorID: "notifier", Action: ActionNotifyDelivery,
		Target: r.Channel, Decision: dec, Meta: meta})
}

func eventName(x Notification) string {
	if x.Event != "" {
		return x.Event
	}
	return "approval.requested"
}
