// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package enrollment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Path-B join broker (ADR §6.4, M5, R7, R8, R11).
//
// The operator pastes one Tailscale OAuth client (scope auth_keys only) into
// Settings → Agent enrollment. The client id and secret live in one sealed
// row of the system table, AAD-bound to JoinCredentialRecord. They are never a
// secret path, never returned, never logged. For each approved untagged host
// the broker exchanges the client for a short-lived token that is asked for
// exactly the enrollment tag, creates one single-use 15-minute key, seals it
// with age to the request's join.recipient and records only the key id.

const (
	// JoinCredentialRecord is the system-table key and the AAD of the sealed row.
	JoinCredentialRecord = contract.JoinCredentialRecord
	// TailscaleAPI is the only destination the broker talks to.
	TailscaleAPI = "https://api.tailscale.com"
	// JoinKeyTTL is the life of a minted key.
	JoinKeyTTL = 15 * time.Minute
	// JoinMintsPerHour caps minted keys vault-wide.
	JoinMintsPerHour = 20

	scopeAuthKeys     = "auth_keys"
	scopeAuthKeysRead = "auth_keys:read"
	maxCredLen        = 512
	maxAPIBody        = 64 << 10
)

// JoinCredentialStatus is all the API ever reveals about the credential.
type JoinCredentialStatus struct {
	Configured   bool       `json:"configured"`
	ConfiguredAt *time.Time `json:"configured_at,omitempty"`
}

// TailscaleBrokerConfig wires a TailscaleBroker.
type TailscaleBrokerConfig struct {
	Store   contract.Store
	Keyring contract.Keyring
	Audit   contract.AuditLog
	Clock   contract.Clock
	// Do sends a request. Production passes the egress guard bound to the fixed
	// Tailscale API service, so the destination is checked on every dial.
	Do func(*http.Request) (*http.Response, error)
	// BaseURL defaults to TailscaleAPI; tests point it at a fake.
	BaseURL string
	// Tag returns the enrollment tag every key must carry.
	Tag    func() string
	Notify func(event, nodeID, summary, detail string)
	Log    *slog.Logger
}

// TailscaleBroker implements JoinBroker and the operator-side credential admin.
type TailscaleBroker struct {
	cfg TailscaleBrokerConfig

	mu       sync.Mutex // serialises mints so the hourly cap cannot be raced
	inflight map[string]bool
	mints    []time.Time // this process's mints; the audit chain covers earlier runs
}

var _ JoinBroker = (*TailscaleBroker)(nil)

// NewTailscaleBroker validates cfg.
func NewTailscaleBroker(cfg TailscaleBrokerConfig) (*TailscaleBroker, error) {
	if cfg.Store == nil || cfg.Keyring == nil || cfg.Audit == nil || cfg.Do == nil || cfg.Tag == nil {
		return nil, errors.New("enrollment: tailscale broker needs Store, Keyring, Audit, Do and Tag")
	}
	if cfg.Clock == nil {
		cfg.Clock = contract.SystemClock{}
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = TailscaleAPI
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &TailscaleBroker{cfg: cfg, inflight: map[string]bool{}}, nil
}

type storedCred struct {
	ClientID     string    `json:"client_id"`
	ClientSecret string    `json:"client_secret"`
	At           time.Time `json:"at"`
}

// Available reports whether a credential is configured.
func (b *TailscaleBroker) Available() bool {
	return b.Status(context.Background()).Configured
}

// Status reports whether a credential is configured and when. It never opens the row.
func (b *TailscaleBroker) Status(ctx context.Context) JoinCredentialStatus {
	if _, ok := b.loadEnvelope(ctx); !ok {
		return JoinCredentialStatus{}
	}
	st := JoinCredentialStatus{Configured: true}
	if raw, err := b.cfg.Store.GetSystem(ctx, JoinCredentialRecord+"/at"); err == nil && len(raw) > 0 {
		var t time.Time
		if t.UnmarshalText(raw) == nil {
			st.ConfiguredAt = &t
		}
	}
	return st
}

func (b *TailscaleBroker) loadEnvelope(ctx context.Context) (contract.Envelope, bool) {
	raw, err := b.cfg.Store.GetSystem(ctx, JoinCredentialRecord)
	if err != nil || len(raw) == 0 {
		return contract.Envelope{}, false
	}
	var env contract.Envelope
	if json.Unmarshal(raw, &env) != nil {
		return contract.Envelope{}, false
	}
	return env, true
}

func (b *TailscaleBroker) openCred(ctx context.Context) (storedCred, error) {
	env, ok := b.loadEnvelope(ctx)
	if !ok {
		return storedCred{}, contract.EnrollProblem(contract.CodeJoinUnavailable, contract.EnrollSitAny, contract.EnrollVars{})
	}
	pt, err := b.cfg.Keyring.Open([]byte(JoinCredentialRecord), env)
	if err != nil {
		return storedCred{}, asProblem(err)
	}
	var c storedCred
	if err := json.Unmarshal(pt, &c); err != nil || c.ClientID == "" || c.ClientSecret == "" {
		return storedCred{}, contract.NewProblem(contract.CodeInternal, "stored join credential is unreadable; configure it again")
	}
	return c, nil
}

// Configure validates the pasted OAuth client against Tailscale and stores it
// sealed. A client whose scopes are anything other than auth_keys (optionally
// plus auth_keys:read) is refused and never stored (M5). The caller has
// already required a fresh passkey step-up.
func (b *TailscaleBroker) Configure(ctx context.Context, op contract.Caller, clientID, clientSecret string) error {
	ev := contract.Event{ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID, Action: "join.configure", Target: JoinCredentialRecord}
	deny := func(code contract.ErrorCode, why string, p *contract.Problem) error {
		ev.Decision, ev.Meta = "deny", map[string]any{"code": string(code), "reason": why}
		if _, err := b.cfg.Audit.Append(ctx, b.stamp(ev)); err != nil {
			b.cfg.Log.Error("enrollment: audit append failed", "action", ev.Action, "err", err)
		}
		return p
	}
	if err := checkCredField(clientID); err != nil {
		return deny(contract.CodeInvalidRequest, "client_id", contract.NewProblem(contract.CodeInvalidRequest, "client_id is empty, too long or has spaces"))
	}
	if err := checkCredField(clientSecret); err != nil {
		return deny(contract.CodeInvalidRequest, "client_secret", contract.NewProblem(contract.CodeInvalidRequest, "client_secret is empty, too long or has spaces"))
	}
	tok, err := b.token(ctx, clientID, clientSecret, "", "") // not narrowed: we want to see every scope it holds
	if err != nil {
		var p *contract.Problem
		if errors.As(err, &p) && p.Code == contract.CodeUpstreamError {
			return deny(contract.CodeUpstreamError, "token_exchange_unreachable", p)
		}
		return deny(contract.CodeInvalidRequest, "token_exchange_refused",
			contract.NewProblem(contract.CodeInvalidRequest, "Tailscale refused the OAuth client; check the client id and secret"))
	}
	if why := scopeProblem(tok.Scope); why != "" {
		return deny(contract.CodeInvalidRequest, "scope", contract.NewProblem(contract.CodeInvalidRequest, why))
	}
	_, rotated := b.loadEnvelope(ctx)
	now := b.cfg.Clock.Now().UTC()
	pt, err := json.Marshal(storedCred{ClientID: clientID, ClientSecret: clientSecret, At: now})
	if err != nil {
		return contract.NewProblem(contract.CodeInternal, "")
	}
	env, err := b.cfg.Keyring.Seal([]byte(JoinCredentialRecord), pt)
	clear(pt)
	if err != nil {
		return asProblem(err)
	}
	blob, err := json.Marshal(env)
	if err != nil {
		return contract.NewProblem(contract.CodeInternal, "")
	}
	ev.Decision, ev.Meta = "allow", map[string]any{"rotated": rotated, "scopes": scopeList(tok.Scope)}
	if _, err := b.cfg.Audit.Append(ctx, b.stamp(ev)); err != nil {
		return auditUnavailable()
	}
	at, _ := now.MarshalText()
	if err := b.cfg.Store.PutSystem(ctx, JoinCredentialRecord+"/at", at); err != nil {
		return contract.NewProblem(contract.CodeInternal, "could not store the join credential")
	}
	if err := b.cfg.Store.PutSystem(ctx, JoinCredentialRecord, blob); err != nil {
		return contract.NewProblem(contract.CodeInternal, "could not store the join credential")
	}
	b.notify("join.configure", op.NodeID, "Tailnet join credential configured", "")
	return nil
}

// Remove deletes the sealed row (overwritten with an empty value; the store
// has no delete for system rows and an empty row reads as not configured).
func (b *TailscaleBroker) Remove(ctx context.Context, op contract.Caller) error {
	ev := contract.Event{ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID, Action: "join.remove", Target: JoinCredentialRecord, Decision: "allow"}
	if _, err := b.cfg.Audit.Append(ctx, b.stamp(ev)); err != nil {
		return auditUnavailable()
	}
	if err := b.cfg.Store.PutSystem(ctx, JoinCredentialRecord, []byte{}); err != nil {
		return contract.NewProblem(contract.CodeInternal, "could not remove the join credential")
	}
	_ = b.cfg.Store.PutSystem(ctx, JoinCredentialRecord+"/at", []byte{})
	b.notify("join.remove", op.NodeID, "Tailnet join credential removed", "")
	return nil
}

func checkCredField(s string) error {
	if s == "" || len(s) > maxCredLen || strings.ContainsAny(s, " \t\r\n\x00") {
		return errors.New("bad")
	}
	return nil
}

func scopeList(s string) []string {
	f := strings.Fields(strings.ReplaceAll(s, ",", " "))
	sort.Strings(f)
	return f
}

// scopeProblem is empty when the scopes Tailscale reported are exactly
// auth_keys, optionally plus auth_keys:read. No reported scopes fails closed.
func scopeProblem(scope string) string {
	got := scopeList(scope)
	if len(got) == 0 {
		return "Tailscale did not report the scopes of this client, so it was not stored"
	}
	hasKeys := false
	for _, s := range got {
		switch s {
		case scopeAuthKeys:
			hasKeys = true
		case scopeAuthKeysRead:
		default:
			return "the OAuth client has scopes beyond auth_keys; create a client with only the auth_keys scope"
		}
	}
	if !hasKeys {
		return "the OAuth client lacks the auth_keys scope"
	}
	return ""
}

type tokenResp struct {
	AccessToken string `json:"access_token"`
	Scope       string `json:"scope"`
}

// token exchanges the client for a short-lived API token. Errors never carry
// the upstream body or URL.
func (b *TailscaleBroker) token(ctx context.Context, id, secret, scope, tag string) (tokenResp, error) {
	form := url.Values{"client_id": {id}, "client_secret": {secret}, "grant_type": {"client_credentials"}}
	if scope != "" {
		form.Set("scope", scope)
	}
	if tag != "" {
		form.Set("tags", tag)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.BaseURL+"/api/v2/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return tokenResp{}, contract.NewProblem(contract.CodeInternal, "")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	var out tokenResp
	if err := b.send(req, &out); err != nil {
		return tokenResp{}, err
	}
	if out.AccessToken == "" {
		return tokenResp{}, contract.NewProblem(contract.CodeUpstreamError, "Tailscale returned no token")
	}
	return out, nil
}

var errRefused = errors.New("refused")

// send runs req and decodes a 2xx JSON body into out (nil to ignore it).
// A 4xx answer is errRefused-wrapped as invalid_request-free *Problem with code
// CodeInvalidRequest; transport errors and 5xx are upstream_error.
func (b *TailscaleBroker) send(req *http.Request, out any) error {
	resp, err := b.cfg.Do(req)
	if err != nil {
		var p *contract.Problem
		if errors.As(err, &p) && p.Code == contract.CodeUpstreamBlocked {
			return p
		}
		return contract.NewProblem(contract.CodeUpstreamError, "could not reach the Tailscale API")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIBody))
	if err != nil {
		return contract.NewProblem(contract.CodeUpstreamError, "could not read the Tailscale API answer")
	}
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		if out != nil {
			if err := json.Unmarshal(body, out); err != nil {
				return contract.NewProblem(contract.CodeUpstreamError, "unexpected answer from the Tailscale API")
			}
		}
		return nil
	case resp.StatusCode >= 400 && resp.StatusCode < 500:
		return fmt.Errorf("%w: status %d", errRefused, resp.StatusCode)
	default:
		return contract.NewProblem(contract.CodeUpstreamError, "the Tailscale API failed")
	}
}

type keyResp struct {
	ID           string `json:"id"`
	Key          string `json:"key"`
	Capabilities struct {
		Devices struct {
			Create struct {
				Reusable      bool     `json:"reusable"`
				Ephemeral     bool     `json:"ephemeral"`
				Preauthorized bool     `json:"preauthorized"`
				Tags          []string `json:"tags"`
			} `json:"create"`
		} `json:"devices"`
	} `json:"capabilities"`
}

// Claim mints one single-use key for the approved request and returns it
// age-sealed to the request's recipient. The plaintext key lives only in this
// function's locals; the audit record and notification carry the key id.
func (b *TailscaleBroker) Claim(ctx context.Context, rec contract.EnrollmentRecord) (contract.EnrollmentJoin, error) {
	ev := contract.Event{ActorType: contract.ActorNode, NodeID: rec.Requester.NodeID, Action: "enrollment.join", Target: rec.ID}
	//lint:ignore SA1019 the CLI sends an age X25519 join.recipient (ADR §3.2)
	rcpt, err := age.ParseX25519Recipient(rec.JoinRecip)
	if err != nil {
		return contract.EnrollmentJoin{}, contract.NewProblem(contract.CodeInvalidRequest, "the request's join recipient is not a valid age recipient")
	}
	b.mu.Lock()
	if b.inflight[rec.ID] {
		b.mu.Unlock()
		return contract.EnrollmentJoin{}, contract.NewProblem(contract.CodeConflict, "the join key is already being minted")
	}
	b.inflight[rec.ID] = true
	b.mu.Unlock()
	defer func() { b.mu.Lock(); delete(b.inflight, rec.ID); b.mu.Unlock() }()

	// The mint cap is read from the audit chain so a restart does not reset it.
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.cfg.Clock.Now().UTC()
	if n, err := b.mintsSince(ctx, now.Add(-time.Hour)); err != nil {
		return contract.EnrollmentJoin{}, contract.NewProblem(contract.CodeInternal, "could not check the join mint cap; nothing was minted")
	} else if n >= JoinMintsPerHour {
		p := contract.NewProblem(contract.CodeRateLimited, "too many join keys were minted this hour")
		p.RetryAfterS = 600
		ev.Decision, ev.Meta = "deny", map[string]any{"code": string(contract.CodeRateLimited), "cap": JoinMintsPerHour}
		if _, aerr := b.cfg.Audit.Append(ctx, b.stamp(ev)); aerr != nil {
			b.cfg.Log.Error("enrollment: audit append failed", "action", ev.Action, "err", aerr)
		}
		b.notify("enrollment.join", rec.Requester.NodeID, "Tailnet join mint cap reached", "request "+rec.ID)
		return contract.EnrollmentJoin{}, p
	}

	cred, err := b.openCred(ctx)
	if err != nil {
		return contract.EnrollmentJoin{}, err
	}
	tag := b.cfg.Tag()
	tok, err := b.token(ctx, cred.ClientID, cred.ClientSecret, scopeAuthKeys, tag)
	cred = storedCred{}
	if err != nil {
		return contract.EnrollmentJoin{}, b.mintFail(ctx, ev, err, "token")
	}
	if why := scopeProblem(tok.Scope); why != "" {
		return contract.EnrollmentJoin{}, b.mintFail(ctx, ev, errRefused, "scope_drift")
	}

	body, _ := json.Marshal(map[string]any{
		"capabilities": map[string]any{"devices": map[string]any{"create": map[string]any{
			"reusable": false, "ephemeral": false, "preauthorized": true, "tags": []string{tag}}}},
		"expirySeconds": int(JoinKeyTTL / time.Second),
		"description":   "tailvault enrollment " + rec.ID,
	})
	kreq, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.BaseURL+"/api/v2/tailnet/-/keys", bytes.NewReader(body))
	if err != nil {
		return contract.EnrollmentJoin{}, contract.NewProblem(contract.CodeInternal, "")
	}
	kreq.Header.Set("Content-Type", "application/json")
	kreq.Header.Set("Accept", "application/json")
	kreq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	var key keyResp
	if err := b.send(kreq, &key); err != nil {
		return contract.EnrollmentJoin{}, b.mintFail(ctx, ev, err, "create")
	}
	revoke := func() { b.deleteKey(context.WithoutCancel(ctx), tok.AccessToken, key.ID) }
	if key.ID == "" || key.Key == "" {
		if key.ID != "" {
			revoke()
		}
		return contract.EnrollmentJoin{}, b.mintFail(ctx, ev, errRefused, "empty_key")
	}
	c := key.Capabilities.Devices.Create
	if !sameTags(c.Tags, []string{tag}) || c.Reusable || c.Ephemeral {
		revoke()
		return contract.EnrollmentJoin{}, b.mintFail(ctx, ev, errRefused, "key_shape")
	}

	var sealed bytes.Buffer
	aw := armor.NewWriter(&sealed)
	w, err := age.Encrypt(aw, rcpt)
	if err == nil {
		_, err = io.WriteString(w, key.Key)
	}
	if err == nil {
		err = w.Close()
	}
	if err == nil {
		err = aw.Close()
	}
	key.Key = ""
	if err != nil {
		revoke()
		return contract.EnrollmentJoin{}, contract.NewProblem(contract.CodeInternal, "could not seal the join key; nothing was delivered")
	}
	expires := now.Add(JoinKeyTTL)
	ev.Decision, ev.Meta = "allow", map[string]any{"key_id": key.ID, "tag": tag, "expires_at": expires.Format(time.RFC3339)}
	if _, err := b.cfg.Audit.Append(ctx, b.stamp(ev)); err != nil {
		revoke() // an unaudited mint must not stay valid
		return contract.EnrollmentJoin{}, auditUnavailable()
	}
	b.mints = append(b.mints, now)
	b.notify("enrollment.join", rec.Requester.NodeID, "Tailnet join key minted", "request "+rec.ID+" key "+key.ID)
	return contract.EnrollmentJoin{SealedKey: sealed.String(), ExpiresAt: expires, Tags: []string{tag}}, nil
}

// mintFail audits a failed mint and maps it to upstream_error (retryable).
func (b *TailscaleBroker) mintFail(ctx context.Context, ev contract.Event, err error, stage string) error {
	var p *contract.Problem
	code := contract.CodeUpstreamError
	if errors.As(err, &p) {
		code = p.Code
	}
	ev.Decision, ev.Meta = "deny", map[string]any{"code": string(code), "stage": stage}
	if _, aerr := b.cfg.Audit.Append(ctx, b.stamp(ev)); aerr != nil {
		b.cfg.Log.Error("enrollment: audit append failed", "action", ev.Action, "err", aerr)
	}
	if p != nil && code == contract.CodeUpstreamBlocked {
		return p
	}
	return contract.NewProblem(contract.CodeUpstreamError, "could not mint the join key; try again")
}

func (b *TailscaleBroker) deleteKey(ctx context.Context, bearer, id string) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, b.cfg.BaseURL+"/api/v2/tailnet/-/keys/"+url.PathEscape(id), nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	if err := b.send(req, nil); err != nil {
		b.cfg.Log.Warn("enrollment: could not delete a rejected join key", "key_id", id)
	}
}

func (b *TailscaleBroker) mintsSince(ctx context.Context, since time.Time) (int, error) {
	kept := b.mints[:0]
	for _, t := range b.mints {
		if !t.Before(since) {
			kept = append(kept, t)
		}
	}
	b.mints = kept
	evs, err := b.cfg.Store.ListAuditEvents(ctx, contract.AuditFilter{Action: "enrollment.join", Since: since, Limit: JoinMintsPerHour * 4})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range evs {
		if e.Decision == "allow" && !e.TS.Before(since) {
			n++
		}
	}
	return max(n, len(b.mints)), nil
}

func sameTags(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	a, c := append([]string(nil), got...), append([]string(nil), want...)
	sort.Strings(a)
	sort.Strings(c)
	for i := range a {
		if a[i] != c[i] {
			return false
		}
	}
	return true
}

func (b *TailscaleBroker) stamp(e contract.Event) contract.Event {
	e.TS = b.cfg.Clock.Now().UTC()
	return e
}

func (b *TailscaleBroker) notify(event, nodeID, summary, detail string) {
	if b.cfg.Notify != nil {
		b.cfg.Notify(event, nodeID, summary, detail)
	}
}
