// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package broker implements the gateway-mode broker (SPEC §6): /b/{service}/…
// authenticates the caller, asks policy for a decision, strips every inbound
// credential, injects the service's own credential, forwards through the
// egress guard, streams the response (SSE included) with the injected secret
// redacted, and writes exactly one audit event per call.
package broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Prefix is the URL prefix the broker serves.
const Prefix = "/b/"

// Upstream sends one guarded request. *egress.Guard satisfies it.
type Upstream interface {
	Do(req *http.Request, svc contract.ServiceSpec) (*http.Response, error)
}

// Config wires the broker. Every field except Log and Clock is required.
type Config struct {
	Auth      contract.Authenticator
	Policy    contract.PolicyEngine
	Approvals contract.Approvals
	Audit     contract.AuditLog
	Store     contract.Store
	Keyring   contract.Keyring
	Upstream  Upstream
	Clock     contract.Clock
	Log       *slog.Logger

	// PollAfterS is advertised in 202 pending_approval bodies (default 5).
	PollAfterS int
}

// Broker implements contract.Broker.
type Broker struct{ cfg Config }

var _ contract.Broker = (*Broker)(nil)

// New returns a Broker. It panics on a missing dependency: a broker that
// silently skips policy or audit is worse than one that refuses to start.
func New(cfg Config) *Broker {
	if cfg.Auth == nil || cfg.Policy == nil || cfg.Approvals == nil || cfg.Audit == nil ||
		cfg.Store == nil || cfg.Keyring == nil || cfg.Upstream == nil {
		panic("broker: incomplete Config")
	}
	if cfg.Clock == nil {
		cfg.Clock = contract.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.PollAfterS <= 0 {
		cfg.PollAfterS = 5
	}
	return &Broker{cfg: cfg}
}

// call is the per-request audit state.
type call struct {
	start    time.Time
	service  string
	method   string
	path     string
	caller   contract.Caller
	haveCall bool
	decision string
	ruleID   string
	meta     map[string]any
}

// hop-by-hop and identity headers never forwarded upstream.
var dropRequest = map[string]bool{
	"Authorization": true, "Proxy-Authorization": true, "Cookie": true, "Cookie2": true,
	"Tailvault-Signature": true, "Forwarded": true, "X-Real-Ip": true,
	"Range": true, "If-Range": true, // slices shorter than a pattern would defeat redaction
	"Accept-Encoding": true, // we negotiate encoding ourselves so redaction sees plaintext
	"Connection":      true, "Keep-Alive": true, "Proxy-Connection": true, "Te": true,
	"Trailer": true, "Transfer-Encoding": true, "Upgrade": true, "Host": true,
	// common credential headers: a placeholder or stolen key must not ride along
	"X-Api-Key": true, "Api-Key": true, "X-Auth-Token": true, "X-Goog-Api-Key": true,
	"X-Amz-Security-Token": true, "X-Csrf-Token": true, "X-Xsrf-Token": true,
}

// dropRequestPrefix reports identity-bearing headers an agent must not be able
// to forge toward an upstream that trusts the vault node's identity headers
// (Tailscale serve, reverse-proxy auth conventions).
func dropRequestPrefix(ck string) bool {
	for _, p := range []string{"X-Tailvault-", "X-Forwarded-", "Tailscale-", "X-Tailscale-", "X-Webauth-"} {
		if strings.HasPrefix(ck, p) {
			return true
		}
	}
	return ck == "Remote-User" || ck == "X-Remote-User"
}

var dropResponse = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Proxy-Connection": true, "Te": true,
	"Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
	"Content-Length": true, // redaction can change the length
	// The policy of the upstream's host, not of the vault's: relayed, its
	// includeSubDomains/preload would apply to the vault's own name.
	"Strict-Transport-Security": true,
}

func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.serve(w, r, nil)
}

// ServeAuthenticated serves r for a caller the forward proxy (S22) has
// already authenticated with its own proxy-auth mode (no Tailvault-Signature
// is possible on a tunnelled request). The caller is passed as an argument,
// never read from the request, so a gateway client cannot forge it; policy,
// approvals, injection, redaction and audit are identical to ServeHTTP.
func (b *Broker) ServeAuthenticated(w http.ResponseWriter, r *http.Request, caller contract.Caller) {
	b.serve(w, r, &caller)
}

func (b *Broker) serve(w http.ResponseWriter, r *http.Request, pre *contract.Caller) {
	c := &call{start: b.cfg.Clock.Now(), method: strings.ToUpper(r.Method), meta: map[string]any{}}
	if reason := r.Header.Get(contract.HeaderReason); reason != "" {
		c.meta["reason"] = truncate(reason, 256)
	}

	// 1. Authenticate. Everything after this point knows who is calling.
	var caller contract.Caller
	var err error
	if pre != nil {
		caller = *pre
	} else {
		caller, err = b.cfg.Auth.Authenticate(r)
	}
	if err != nil {
		c.meta["error"] = string(contract.CodeOf(err))
		b.reject(w, r, c, err, "deny")
		return
	}
	c.caller, c.haveCall = caller, true
	if caller.Kind != contract.CallerAgent || caller.AgentID == "" {
		b.reject(w, r, c, contract.NewProblem(contract.CodeNotGranted, "broker access requires an enrolled agent"), "deny")
		return
	}

	// 2. Route: /b/{service}/rest. The escaped path is what policy decides on
	// and what is forwarded, byte for byte.
	service, rest, ok := splitPath(r.URL.EscapedPath())
	if !ok {
		b.reject(w, r, c, contract.NewProblem(contract.CodeServiceUnknown, "path must be /b/{service}/…"), "deny")
		return
	}
	c.service, c.path = service, rest

	svc, secretID, err := b.lookupService(r.Context(), service)
	if err != nil {
		p := contract.AsProblem(err)
		p.Service = service
		b.reject(w, r, c, p, "deny")
		return
	}

	// 2b. Method-override smuggling (AUTH-1): policy decides on the request-line
	// method only, so refuse anything an upstream might read as another method.
	if name := methodOverride(r, svc); name != "" {
		b.reject(w, r, c, contract.NewProblem(contract.CodeInvalidRequest, "method override is not allowed: "+name), "deny")
		return
	}

	// 3. Policy.
	action := contract.Action{
		Kind: contract.ActionHTTP, Service: service, Method: c.method,
		Path: rest, Query: r.URL.RawQuery,
	}
	dec := b.cfg.Policy.Decide(r.Context(), caller, action)
	c.ruleID = dec.RuleID
	switch dec.Effect {
	case contract.EffectAllow:
		c.decision = "allow"
	case contract.EffectNeedsApproval:
		c.decision = "needs_approval"
		body, preview, sum, n, err := peekBody(r)
		if err != nil {
			b.reject(w, r, c, contract.NewProblem(contract.CodeInvalidRequest, "cannot read request body"), "deny")
			return
		}
		r.Body = body
		action.BodyPreview = preview
		action.BodySHA256, action.BodyLen = sum, n
		ap, used, err := b.cfg.Approvals.Consume(r.Context(), caller, action, dec.RuleID)
		if err != nil {
			b.reject(w, r, c, err, "needs_approval")
			return
		}
		if !used {
			b.pending(w, r, c, caller, action, dec.RuleID)
			return
		}
		c.meta["approval_id"] = ap.ID
		c.decision = "allow"
	default: // deny and anything unrecognised: fail closed
		code := dec.Code
		if !code.Valid() || code == "" {
			code = contract.CodePathNotAllowed
		}
		p := contract.NewProblem(code, "")
		p.Service, p.Method, p.Path = service, c.method, rest
		p.Allowed = dec.Allowed
		p.RetryAfterS = dec.RetryAfterS
		c.decision = "deny"
		b.reject(w, r, c, p, "deny")
		return
	}

	b.forward(w, r, c, svc, secretID)
}

// splitPath turns "/b/github/repos/x" into ("github", "/repos/x").
func splitPath(esc string) (service, rest string, ok bool) {
	p, found := strings.CutPrefix(esc, Prefix)
	if !found || p == "" {
		return "", "", false
	}
	service, rest, _ = strings.Cut(p, "/")
	if service == "" {
		return "", "", false
	}
	return service, "/" + rest, true
}

// lookupService resolves the service from the active policy, falling back to
// stored service records. It also returns the secret record id, if known.
func (b *Broker) lookupService(ctx context.Context, name string) (contract.ServiceSpec, string, error) {
	if s, ok := b.cfg.Policy.Current().Services[name]; ok {
		s.Name = name
		return s, "", nil
	}
	rec, err := b.cfg.Store.GetServiceByName(ctx, name)
	if err != nil {
		if errors.Is(err, contract.ErrNotFound) {
			return contract.ServiceSpec{}, "", contract.NewProblem(contract.CodeServiceUnknown, "")
		}
		return contract.ServiceSpec{}, "", contract.NewProblem(contract.CodeInternal, "")
	}
	rec.Spec.Name = name
	return rec.Spec, rec.SecretID, nil
}

// Error classes recorded in the server log and the audit meta when a service's
// secret cannot be used. They never carry secret material.
const (
	secretClassMissing      = "secret_missing" // no secret exists at the configured path
	secretClassStoreError   = "store_error"    // the store failed
	secretClassDecryptError = "decrypt_failed" // ciphertext present but did not open
	secretClassUnconfigured = "not_configured" // service names no secret at all
)

// secretMissing is the documented problem for a service bound to a secret path
// that does not exist: the agent cannot fix it, an operator must. It reuses
// upstream_blocked (no new S0 code) with a precise detail and a next_action.
func secretMissing(service, path string) *contract.Problem {
	p := contract.NewProblem(contract.CodeUpstreamBlocked,
		fmt.Sprintf("service %q is bound to secret path %q but no secret exists there; the call cannot be served until an operator creates it", service, path))
	p.Service = service
	p.Retryable = false
	p.NextAction = &contract.NextAction{
		Kind:    "contact_operator",
		Message: fmt.Sprintf("Ask an operator to create the secret at path %q (console Secrets screen), then retry. Retrying before that fails the same way.", path),
		Body:    map[string]string{"secret_path": path},
	}
	return p
}

// loadSecret decrypts the service's current secret version. A failure is
// classified (missing / store error / decrypt failed), logged once with the
// service, secret path and class (never values) and recorded in the audit meta.
func (b *Broker) loadSecret(ctx context.Context, c *call, svc contract.ServiceSpec, secretID string) ([]byte, error) {
	fail := func(class, path string, err error) {
		c.meta["secret_error"] = class
		attrs := []any{"service", svc.Name, "secret_path", path, "class", class}
		if err != nil {
			attrs = append(attrs, "err", err.Error())
		}
		b.cfg.Log.Warn("broker: service secret unavailable", attrs...)
	}
	var (
		sec  contract.Secret
		err  error
		path = svc.Secret
	)
	switch {
	case svc.Secret != "":
		sec, err = b.cfg.Store.GetSecretByPath(ctx, svc.Secret)
	case secretID != "":
		path = "id:" + secretID
		sec, err = b.cfg.Store.GetSecret(ctx, secretID)
	default:
		fail(secretClassUnconfigured, "", nil)
		return nil, contract.NewProblem(contract.CodeInternal, "service has no secret configured")
	}
	if err != nil {
		if errors.Is(err, contract.ErrNotFound) {
			fail(secretClassMissing, path, nil)
			if svc.Secret == "" {
				return nil, contract.NewProblem(contract.CodeInternal, "service secret unavailable")
			}
			return nil, secretMissing(svc.Name, svc.Secret)
		}
		fail(secretClassStoreError, path, err)
		return nil, contract.NewProblem(contract.CodeInternal, "service secret unavailable")
	}
	if !sec.Usable() { // an agent-created secret still pending activation (S26)
		fail(secretClassMissing, sec.Path, nil)
		if svc.Secret == "" {
			return nil, contract.NewProblem(contract.CodeInternal, "service secret unavailable")
		}
		return nil, secretMissing(svc.Name, svc.Secret)
	}
	ver, err := b.cfg.Store.GetSecretVersion(ctx, sec.ID, sec.CurrentVersion)
	if err != nil {
		fail(secretClassStoreError, sec.Path, err)
		return nil, contract.NewProblem(contract.CodeInternal, "service secret unavailable")
	}
	pt, err := b.cfg.Keyring.Open(contract.VersionAAD(sec, ver), ver.Envelope)
	if err != nil {
		if contract.CodeOf(err) == contract.CodeSealed {
			return nil, err
		}
		fail(secretClassDecryptError, sec.Path, nil)
		return nil, contract.NewProblem(contract.CodeInternal, "service secret unavailable")
	}
	return pt, nil
}

// forward injects the credential, sends the request and streams the reply.
func (b *Broker) forward(w http.ResponseWriter, r *http.Request, c *call, svc contract.ServiceSpec, secretID string) {
	secret, err := b.loadSecret(r.Context(), c, svc, secretID)
	if err != nil {
		b.reject(w, r, c, err, "allow")
		return
	}
	defer func() {
		for i := range secret {
			secret[i] = 0
		}
	}()
	if len(secret) == 0 || strings.ContainsAny(string(secret), "\r\n\x00") {
		b.reject(w, r, c, contract.NewProblem(contract.CodeInternal, "service secret unusable"), "allow")
		return
	}
	red := NewRedactor(secret)
	injected := strings.ReplaceAll(svc.Inject.Format, contract.SecretPlaceholder, string(secret))
	if svc.Inject.Format == "" {
		injected = string(secret)
	}

	target, err := upstreamURL(svc, c.path, r.URL.RawQuery, svc.Inject.Query, injected)
	if err != nil {
		b.reject(w, r, c, contract.NewProblem(contract.CodeInvalidRequest, "bad request path"), "allow")
		return
	}

	out, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), r.Body)
	if err != nil {
		b.reject(w, r, c, contract.NewProblem(contract.CodeInvalidRequest, "bad request"), "allow")
		return
	}
	out.Host = target.Host
	out.ContentLength = r.ContentLength
	for k, vv := range r.Header {
		// CGI/WSGI/PHP/Rack map "_" and "-" to the same variable, so match on
		// the underscore-normalised name (Tailscale_User_Login == Tailscale-User-Login).
		ck := http.CanonicalHeaderKey(strings.ReplaceAll(k, "_", "-"))
		if dropRequest[ck] || dropRequestPrefix(ck) {
			continue
		}
		// anything the Connection header names is hop-by-hop too
		out.Header[ck] = append([]string(nil), vv...)
	}
	for _, f := range r.Header.Values("Connection") {
		for _, name := range strings.Split(f, ",") {
			out.Header.Del(strings.TrimSpace(name))
		}
	}
	if svc.Inject.Header != "" {
		out.Header.Set(svc.Inject.Header, injected)
	}

	if r.Method != http.MethodHead {
		// Asking explicitly stops Go's transport from undoing gzip on its own:
		// it reads only the first Content-Encoding line and then deletes them
		// all, which would hide a second coding from the check below.
		out.Header.Set("Accept-Encoding", "gzip")
	}

	resp, err := b.cfg.Upstream.Do(out, svc)
	if err != nil {
		p := contract.AsProblem(err)
		if p.Code == contract.CodeInternal {
			p = contract.NewProblem(contract.CodeUpstreamError, "upstream request failed")
		}
		p.Service = c.service
		b.reject(w, r, c, p, "allow")
		return
	}
	defer resp.Body.Close()

	// An encoded body would hide the secret from the redactor.
	gzipped, ok := contentCoding(resp.Header)
	if !ok {
		b.reject(w, r, c, contract.NewProblem(contract.CodeUpstreamError, "upstream sent an unsupported content-encoding"), "allow")
		return
	}

	hasBody := r.Method != http.MethodHead && resp.StatusCode != http.StatusNoContent &&
		resp.StatusCode != http.StatusNotModified && resp.StatusCode >= 200
	h := w.Header()
	for k, vv := range resp.Header {
		ck := http.CanonicalHeaderKey(k)
		if dropResponse[ck] && !(ck == "Content-Length" && !hasBody) {
			continue
		}
		for _, v := range vv {
			h.Add(ck, red.String(v))
		}
	}
	h.Del("Content-Encoding")

	// The audit id is only knowable after the body, so it is not sent here;
	// the event is written below with status, latency and bytes.
	w.WriteHeader(resp.StatusCode)
	var sent int64
	var copyErr error
	if hasBody {
		var src io.Reader = resp.Body
		if gzipped {
			src = &gunzipReader{src: resp.Body}
		}
		sent, copyErr = streamRedacted(w, src, red)
	}
	c.meta["upstream_status"] = resp.StatusCode
	status := resp.StatusCode
	if copyErr != nil {
		c.meta["stream_error"] = "aborted"
	}
	b.audit(r.Context(), c, status, sent)
	if copyErr != nil && !errors.Is(copyErr, context.Canceled) {
		// The client must not mistake a truncated body for a complete one.
		panic(http.ErrAbortHandler)
	}
}

// streamRedacted copies src to w through the redactor, flushing after every
// chunk so SSE events are delivered as they arrive.
func streamRedacted(w http.ResponseWriter, src io.Reader, red *Redactor) (int64, error) {
	rc := http.NewResponseController(w)
	// The servers set a ReadTimeout (INPUT-5). net/http lifts that deadline
	// itself once the request body is consumed, but a long-lived SSE response
	// must never inherit it, so clear it explicitly (no-op if already clear).
	_ = rc.SetReadDeadline(time.Time{})
	rw := red.NewWriter(flushWriter{w: w, rc: rc})
	buf := make([]byte, 32*1024)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if _, werr := rw.Write(buf[:n]); werr != nil {
				return rw.Written(), werr
			}
			_ = rc.Flush()
		}
		if rerr != nil {
			cerr := rw.Close()
			_ = rc.Flush()
			if rerr == io.EOF {
				return rw.Written(), cerr
			}
			return rw.Written(), rerr
		}
	}
}

type flushWriter struct {
	w  http.ResponseWriter
	rc *http.ResponseController
}

func (f flushWriter) Write(p []byte) (int, error) { return f.w.Write(p) }

// upstreamURL joins the service upstream with the escaped request path and
// builds the query, removing any inbound parameter that collides with the
// injected one.
func upstreamURL(svc contract.ServiceSpec, escPath, rawQuery, injectKey, injected string) (*url.URL, error) {
	base, err := url.Parse(svc.Upstream)
	if err != nil || base.Host == "" {
		return nil, errors.New("bad upstream")
	}
	escBase := strings.TrimRight(base.EscapedPath(), "/")
	full := escBase + escPath
	p, err := url.PathUnescape(full)
	if err != nil {
		return nil, err
	}
	u := &url.URL{Scheme: base.Scheme, Host: base.Host, Path: p, RawPath: full}
	var parts []string
	for part := range strings.SplitSeq(rawQuery, "&") {
		if part == "" {
			continue
		}
		if injectKey != "" {
			k, _, _ := strings.Cut(part, "=")
			if uk, err := url.QueryUnescape(k); err != nil || uk == injectKey {
				continue // drop colliding (or undecodable) key: it could shadow the injected one
			}
		}
		parts = append(parts, part)
	}
	if injectKey != "" {
		parts = append(parts, url.QueryEscape(injectKey)+"="+url.QueryEscape(injected))
	}
	u.RawQuery = strings.Join(parts, "&")
	return u, nil
}

// reject audits and writes err as a problem. decision is the audit decision.
func (b *Broker) reject(w http.ResponseWriter, r *http.Request, c *call, err error, decision string) {
	p := contract.AsProblem(err)
	if c.decision == "" {
		c.decision = decision
	}
	if p.Service == "" {
		p.Service = c.service
	}
	c.meta["code"] = string(p.Code)
	status := p.Status
	if status == 0 {
		status = p.Code.HTTPStatus()
	}
	if seq, aerr := b.appendAudit(r.Context(), c, status, 0); aerr == nil {
		p.AuditID = strconv.FormatInt(seq, 10)
	} else {
		b.cfg.Log.Error("broker audit append failed", "service", c.service, "decision", c.decision, "err", aerr)
	}
	contract.WriteProblem(w, p)
}

// pending records or reuses an approval request and answers 202.
func (b *Broker) pending(w http.ResponseWriter, r *http.Request, c *call, caller contract.Caller, a contract.Action, ruleID string) {
	var ap contract.Approval
	found := false
	if list, err := b.cfg.Approvals.List(r.Context(), contract.ApprovalFilter{Status: contract.ApprovalPending, AgentID: caller.AgentID, Limit: 100}); err == nil {
		for _, x := range list {
			if x.Kind == contract.ApprovalHTTP && x.Action == a && x.RuleID == ruleID {
				ap, found = x, true
				break
			}
		}
	}
	if !found {
		var err error
		ap, err = b.cfg.Approvals.Request(r.Context(), caller, a, ruleID, r.Header.Get(contract.HeaderReason))
		if err != nil {
			b.reject(w, r, c, err, "needs_approval")
			return
		}
	}
	c.meta["approval_id"] = ap.ID
	p := contract.NewProblem(contract.CodePendingApproval, "")
	p.ApprovalID, p.PollAfterS = ap.ID, b.cfg.PollAfterS
	b.reject(w, r, c, p, "needs_approval")
}

func (b *Broker) audit(ctx context.Context, c *call, status int, bytes int64) {
	if _, err := b.appendAudit(ctx, c, status, bytes); err != nil {
		b.cfg.Log.Error("broker audit append failed", "service", c.service, "err", err)
	}
}

func (b *Broker) appendAudit(ctx context.Context, c *call, status int, bytes int64) (int64, error) {
	ev := contract.Event{
		TS:        c.start,
		ActorType: contract.ActorNode,
		Action:    "broker.request",
		Target:    strings.TrimSpace(c.service + " " + c.method + " " + c.path),
		Decision:  c.decision,
		RuleID:    c.ruleID,
		Status:    status,
		LatencyMS: b.cfg.Clock.Now().Sub(c.start).Milliseconds(),
		Bytes:     bytes,
		Meta:      c.meta,
	}
	if c.haveCall {
		ev.NodeID = c.caller.NodeID
		if c.caller.AgentID != "" {
			ev.ActorType, ev.ActorID = contract.ActorAgent, c.caller.AgentID
		}
	}
	// A cancelled request must still leave its audit record.
	return b.cfg.Audit.Append(context.WithoutCancel(ctx), ev)
}

const previewMax = 512

var sensitiveJSON = regexp.MustCompile(`(?i)("(?:[^"\\]*(?:password|passwd|secret|token|api[_-]?key|authorization|credential)[^"\\]*)"\s*:\s*)"(?:[^"\\]|\\.)*"`)

// maxApprovalBody bounds the body buffered for hashing; it matches the agent
// authn limit (authn.DefaultMaxBody), so a legitimate request never hits it.
const maxApprovalBody = 10 << 20

// peekBody buffers the whole request body so a once-approval can be bound to
// its SHA-256 and length (AUTH-2). It returns a body that still yields the
// complete original content, a secret-masked preview of the first previewMax
// bytes for the approval card, the hex SHA-256 of the full body and its length.
func peekBody(r *http.Request) (io.ReadCloser, string, string, int, error) {
	if r.Body == nil || r.Body == http.NoBody {
		sum := sha256.Sum256(nil)
		return http.NoBody, "", hex.EncodeToString(sum[:]), 0, nil
	}
	all, err := io.ReadAll(io.LimitReader(r.Body, maxApprovalBody+1))
	if err != nil {
		return nil, "", "", 0, err
	}
	if len(all) > maxApprovalBody {
		return nil, "", "", 0, errors.New("body too large")
	}
	_ = r.Body.Close()
	sum := sha256.Sum256(all)
	body := io.NopCloser(bytes.NewReader(all))
	buf := all
	if len(buf) > previewMax {
		buf = buf[:previewMax]
	}
	n := len(buf)
	if !utf8.Valid(buf) {
		// A cut multi-byte rune at the boundary is fine; binary is not.
		trim := buf
		for i := 0; i < 3 && len(trim) > 0 && !utf8.Valid(trim); i++ {
			trim = trim[:len(trim)-1]
		}
		if !utf8.Valid(trim) {
			return body, "[binary body, " + strconv.Itoa(len(all)) + " bytes]", hex.EncodeToString(sum[:]), len(all), nil
		}
		buf = trim
	}
	pv := sensitiveJSON.ReplaceAllString(string(buf), `${1}"***"`)
	if len(all) > n {
		pv += "…"
	}
	return body, pv, hex.EncodeToString(sum[:]), len(all), nil
}

// methodOverrideHeaders are headers upstreams read as a replacement request
// method. Matching is on the underscore-normalised canonical name.
var methodOverrideHeaders = map[string]bool{
	"X-Http-Method-Override": true, "X-Http-Method": true, "X-Method-Override": true,
	"X-Method": true, "X-Http-Verb": true, "Http-Method-Override": true, "Method-Override": true,
}

// methodOverride returns the offending header or query parameter name when r
// tries to override its method, or "" when it does not. The query check uses
// the service's deny_query (default [_method]).
func methodOverride(r *http.Request, svc contract.ServiceSpec) string {
	for k := range r.Header {
		if methodOverrideHeaders[http.CanonicalHeaderKey(strings.ReplaceAll(k, "_", "-"))] {
			return k
		}
	}
	deny := svc.DenyQuery
	if len(deny) == 0 {
		deny = contract.DefaultDenyQuery
	}
	for part := range strings.FieldsFuncSeq(r.URL.RawQuery, func(c rune) bool { return c == '&' || c == ';' }) {
		k, _, _ := strings.Cut(part, "=")
		uk := phpQueryName(lenientQueryDecode(k))
		for _, d := range deny {
			if strings.EqualFold(uk, d) {
				return uk
			}
		}
	}
	return ""
}

// lenientQueryDecode mirrors php_url_decode: "+" is a space, a valid %XX is
// decoded, anything else is copied literally (never an error).
func lenientQueryDecode(s string) string {
	hex := func(c byte) int {
		switch {
		case c >= '0' && c <= '9':
			return int(c - '0')
		case c >= 'a' && c <= 'f':
			return int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			return int(c-'A') + 10
		}
		return -1
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '+':
			b = append(b, ' ')
		case c == '%' && i+2 < len(s) && hex(s[i+1]) >= 0 && hex(s[i+2]) >= 0:
			b = append(b, byte(hex(s[i+1])<<4|hex(s[i+2])))
			i += 2
		default:
			b = append(b, c)
		}
	}
	return string(b)
}

// phpQueryName mimics how PHP (Laravel, Symfony) derives a parameter name:
// leading spaces dropped, "." and " " mapped to "_", and the first "[" either
// starts an array suffix (name cut there, when a "]" follows) or becomes "_".
func phpQueryName(n string) string {
	// PHP truncates the name at the first NUL after url-decoding.
	if i := strings.IndexByte(n, 0); i >= 0 {
		n = n[:i]
	}
	n = strings.TrimLeft(n, " ")
	if i := strings.IndexByte(n, '['); i >= 0 {
		if strings.IndexByte(n[i:], ']') > 0 {
			n = n[:i]
		} else {
			n = n[:i] + "_" + n[i+1:]
		}
	}
	return strings.NewReplacer(".", "_", " ", "_").Replace(n)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}
