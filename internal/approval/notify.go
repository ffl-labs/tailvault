// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package approval

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func httpClient() *http.Client { return httpClientDial(nil) }

func httpClientDial(dc DialFunc) *http.Client {
	c := &http.Client{
		Timeout: 10 * time.Second,
		// Never follow redirects: a notifier URL must not bounce the
		// notification (which names agents and paths) elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if dc != nil {
		c.Transport = &http.Transport{DialContext: dc}
	}
	return c
}

// UseDial routes the notifier's connections through dc (the tsnet-aware
// dialer in the default tailnet mode).
func (n *Ntfy) UseDial(dc DialFunc) { n.client = httpClientDial(dc) }

// UseDial routes the notifier's connections through dc.
func (w *Webhook) UseDial(dc DialFunc) { w.client = httpClientDial(dc) }

func checkURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("approval: notifier URL must be http(s)")
	}
	return u, nil
}

// sanitizeCause strips any URL-derived text from err's message.
func sanitizeCause(err error, u *url.URL) error {
	msg := err.Error()
	for _, secret := range []string{u.String(), u.EscapedPath(), u.Path, u.RawQuery} {
		if len(secret) > 1 {
			msg = strings.ReplaceAll(msg, secret, "[redacted]")
		}
	}
	return errors.New(msg)
}

func do(c *http.Client, req *http.Request) error {
	resp, err := c.Do(req)
	if err != nil {
		// *url.Error embeds the full URL (webhook path tokens, ntfy topic).
		// Keep only the host and the underlying cause.
		var ue *url.Error
		if errors.As(err, &ue) {
			return fmt.Errorf("approval: notifier request to %s failed: %w", req.URL.Host, sanitizeCause(ue.Err, req.URL))
		}
		return fmt.Errorf("approval: notifier request to %s failed", req.URL.Host)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &StatusError{Code: resp.StatusCode}
	}
	return nil
}

// StatusError is a non-2xx response from a notifier endpoint.
type StatusError struct{ Code int }

func (e *StatusError) Error() string {
	return fmt.Sprintf("approval: notifier returned HTTP %d", e.Code)
}

// Permanent reports whether retrying cannot help (client errors other than
// 408 and 429).
func (e *StatusError) Permanent() bool {
	return e.Code >= 400 && e.Code < 500 && e.Code != 408 && e.Code != 429
}

// Ntfy publishes to an ntfy topic (https://ntfy.sh style).
type Ntfy struct {
	url    string // server + "/" + topic
	token  string
	client *http.Client
}

// NewNtfy builds a notifier posting to server/topic. token is optional
// (sent as a Bearer token).
func NewNtfy(server, topic, token string) (*Ntfy, error) {
	if topic == "" || strings.ContainsAny(topic, "/?# \r\n") {
		return nil, errors.New("approval: invalid ntfy topic")
	}
	u, err := checkURL(server)
	if err != nil {
		return nil, err
	}
	return &Ntfy{url: strings.TrimRight(u.String(), "/") + "/" + url.PathEscape(topic), token: token, client: httpClient()}, nil
}

// Notify implements Notifier. Headers are fixed ASCII; agent-controlled text
// only appears in the body.
func (n *Ntfy) Notify(ctx context.Context, x Notification) error {
	body := fmt.Sprintf("Agent %s wants: %s\nRule: %s\nReason: %s\nExpires: %s",
		x.AgentID, x.Summary, x.RuleID, x.Reason, x.ExpiresAt.UTC().Format(time.RFC3339))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.url, strings.NewReader(body))
	if err != nil {
		return err
	}
	title := "Tailvault approval needed"
	if x.Event == EventSecretWritten {
		title = "Tailvault secret written by an agent"
		body = fmt.Sprintf("Agent %s: %s\nReason: %s", x.AgentID, x.Summary, x.Reason)
		req.Body, req.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
	}
	if x.Event == EventAccessRequested {
		title = "Tailvault access request"
		_, body = render(x)
		req.Body, req.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
	}
	if strings.HasPrefix(x.Event, "operator.") {
		body = fmt.Sprintf("%s\nNode: %s\n%s", x.Summary, x.NodeID, x.Reason)
		req.Body, req.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
		title = "Tailvault security alert"
	}
	req.Header.Set("Title", title)
	req.Header.Set("Priority", "high")
	req.Header.Set("Tags", "key")
	if x.URL != "" {
		req.Header.Set("Click", x.URL)
	}
	if n.token != "" {
		req.Header.Set("Authorization", "Bearer "+n.token)
	}
	return do(n.client, req)
}

// Webhook POSTs a JSON document, signed with HMAC-SHA256 when a secret is set:
//
//	Tailvault-Timestamp: <unix>
//	Tailvault-Signature: sha256=hex(HMAC(secret, timestamp + "." + body))
type Webhook struct {
	url    string
	secret []byte
	client *http.Client
	now    func() time.Time
}

// NewWebhook builds a webhook notifier. secret may be empty (unsigned).
func NewWebhook(rawURL string, secret []byte) (*Webhook, error) {
	u, err := checkURL(rawURL)
	if err != nil {
		return nil, err
	}
	return &Webhook{url: u.String(), secret: secret, client: httpClient(), now: time.Now}, nil
}

// Sign returns the signature header value for ts and body.
func Sign(secret []byte, ts int64, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(strconv.FormatInt(ts, 10) + "."))
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// Notify implements Notifier.
func (w *Webhook) Notify(ctx context.Context, x Notification) error {
	event := "approval.requested"
	if x.Event != "" {
		event = x.Event
	}
	doc := map[string]any{
		"schema": WebhookSchema, "event": event, "approval_id": x.ApprovalID, "agent_id": x.AgentID, "node_id": x.NodeID,
		"kind": x.Kind, "action": x.Summary, "service": x.Service, "rule_id": x.RuleID, "reason": x.Reason,
		"expires_at": x.ExpiresAt.UTC().Format(time.RFC3339), "url": x.URL,
	}
	if x.Event == EventAccessRequested {
		doc["agent_name"], doc["path_count"] = x.AgentName, x.PathCount
	}
	body, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if len(w.secret) > 0 {
		ts := w.now().Unix()
		req.Header.Set("Tailvault-Timestamp", strconv.FormatInt(ts, 10))
		req.Header.Set("Tailvault-Signature", Sign(w.secret, ts, body))
	}
	return do(w.client, req)
}
