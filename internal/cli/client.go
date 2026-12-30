// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

type authMode int

const (
	authAgent    authMode = iota // session token + Ed25519 request signature
	authOperator                 // operator console cookie (no Authorization header)
	authNone                     // public routes
)

// Client talks to a Tailvault server as an agent, an operator or anonymously.
type Client struct {
	env    *Env
	base   string
	cfgDir string
	key    ed25519.PrivateKey
	fp     string
	cookie string
	cfg    Config
}

type request struct {
	method string
	target string // path + ?query, starting with "/"
	body   []byte
	header http.Header
	mode   authMode
}

// NewAgentClient loads config and key. A missing key is a not_enrolled
// problem that tells the caller which command fixes it.
func (e *Env) NewAgentClient(urlFlag string) (*Client, error) {
	cfg, err := e.LoadConfig()
	if err != nil {
		return nil, err
	}
	base, err := e.ServerURL(urlFlag, cfg)
	if err != nil {
		return nil, err
	}
	dir, err := e.ConfigDir()
	if err != nil {
		return nil, err
	}
	ks, err := e.OpenKeyStore(cfg.Keystore)
	if err != nil {
		return nil, err
	}
	key, err := ks.Load()
	if errors.Is(err, errNoKey) {
		p := contract.NewProblem(contract.CodeNotEnrolled, "no agent key on this machine")
		cmd := e.enrollCommand(base, cfg.Profile)
		p.NextAction = &contract.NextAction{Kind: "enroll", Command: cmd}
		return nil, p
	}
	if err != nil {
		return nil, err
	}
	return &Client{env: e, base: base, cfgDir: dir, key: key, fp: contract.KeyFingerprint(key.Public().(ed25519.PublicKey)), cfg: cfg}, nil
}

// NewOperatorClient authenticates with an operator console session cookie.
// A CLI cannot perform a passkey assertion itself; the operator signs in (and
// steps up where required) in the console, then hands the cookie to the CLI.
func (e *Env) NewOperatorClient(urlFlag, cookieFile string) (*Client, error) {
	cfg, err := e.LoadConfig()
	if err != nil {
		return nil, err
	}
	base, err := e.ServerURL(urlFlag, cfg)
	if err != nil {
		return nil, err
	}
	raw := e.getenv(EnvOperatorCookie)
	if cookieFile != "" {
		b, err := e.readInput(cookieFile)
		if err != nil {
			return nil, err
		}
		raw = string(b)
	}
	v, err := normalizeCookie(raw)
	if err != nil {
		return nil, err
	}
	if v == "" {
		p := contract.NewProblem(contract.CodeNotGranted, "this command needs an operator session")
		p.NextAction = &contract.NextAction{Kind: "operator_session",
			Command: "export " + EnvOperatorCookie + "=<" + contract.OperatorCookie + " cookie from the console> (or pass --cookie-file)"}
		return nil, p
	}
	return &Client{env: e, base: base, cookie: v, cfg: cfg}, nil
}

// NewPublicClient is for routes that need only tailnet identity.
func (e *Env) NewPublicClient(base string) *Client { return &Client{env: e, base: base} }

func normalizeCookie(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	v = strings.TrimPrefix(v, contract.OperatorCookie+"=")
	if strings.ContainsAny(v, " \t\r\n;,\"\\") {
		return "", usagef("operator cookie must be the bare %s value", contract.OperatorCookie)
	}
	return v, nil
}

func newNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// do sends rq. The caller owns resp.Body. For agent requests a 401 triggers
// one transparent session refresh and retry.
func (c *Client) do(ctx context.Context, rq request) (*http.Response, error) {
	resp, err := c.once(ctx, rq, false)
	if err != nil || rq.mode != authAgent || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if p := parseProblem(resp.Header, b, resp.StatusCode); p != nil && p.Code == contract.CodeSessionExpired {
		c.dropSession()
		return c.once(ctx, rq, true)
	}
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return resp, nil
}

func (c *Client) once(ctx context.Context, rq request, freshSession bool) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, rq.method, c.base+rq.target, bytes.NewReader(rq.body))
	if err != nil {
		return nil, localf("build request: %v", err)
	}
	for k, vs := range rq.header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if len(rq.body) == 0 {
		req.Body, req.ContentLength = http.NoBody, 0
	}
	switch rq.mode {
	case authAgent:
		tok, err := c.session(ctx, freshSession)
		if err != nil {
			return nil, err
		}
		ts, nonce := c.env.now().Unix(), newNonce()
		sig := ed25519.Sign(c.key, contract.RequestSigningString(rq.method, req.URL.RequestURI(), rq.body, tok, ts, nonce))
		req.Header.Set("Authorization", contract.AuthScheme+" "+tok)
		req.Header.Set(contract.HeaderSignature, contract.SignatureHeader{TS: ts, Nonce: nonce, Sig: sig}.Format())
	case authOperator:
		req.Header.Set("Cookie", contract.OperatorCookie+"="+c.cookie)
	}
	resp, err := c.env.httpClient().Do(req)
	if err != nil {
		return nil, &ExitError{Code: ExitLocal, Msg: fmt.Sprintf("request to %s failed: %v", c.base, redactURLErr(err)), Unreachable: true}
	}
	return resp, nil
}

// redactURLErr drops the URL from net/http errors (paths can carry query data).
func redactURLErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// ---- session ----

func (c *Client) sessionPath() string { return filepath.Join(c.cfgDir, sessionFile) }

func (c *Client) dropSession() { _ = os.Remove(c.sessionPath()) }

func (c *Client) session(ctx context.Context, fresh bool) (string, error) {
	if !fresh {
		if b, err := os.ReadFile(c.sessionPath()); err == nil {
			var cs cachedSession
			if json.Unmarshal(b, &cs) == nil && cs.URL == c.base && cs.KeyFP == c.fp && cs.Token != "" &&
				cs.ExpiresAt.After(c.env.now().Add(30*time.Second)) {
				return cs.Token, nil
			}
		}
	}
	ts, nonce := c.env.now().Unix(), newNonce()
	body, _ := json.Marshal(contract.SessionRequest{
		KeyFP: c.fp, TS: ts, Nonce: nonce,
		Signature: ed25519.Sign(c.key, contract.SessionSigningString(c.fp, ts, nonce)),
	})
	var sr contract.SessionResponse
	if err := c.json(ctx, request{method: http.MethodPost, target: "/v1/auth/session", body: body,
		header: http.Header{"Content-Type": {"application/json"}}, mode: authNone}, &sr); err != nil {
		return "", c.enrichSessionErr(err)
	}
	if sr.Token == "" {
		return "", contract.NewProblem(contract.CodeInternal, "server returned an empty session token")
	}
	if err := ensureDir(c.cfgDir); err == nil { // caching is best effort
		cs, _ := json.Marshal(cachedSession{URL: c.base, KeyFP: c.fp, Token: sr.Token, ExpiresAt: sr.ExpiresAt})
		_ = writeFile0600(c.sessionPath(), cs)
	}
	return sr.Token, nil
}

// enrichSessionErr adds the next step to the two states a fresh machine hits.
func (c *Client) enrichSessionErr(err error) error {
	var p *contract.Problem
	if errors.As(err, &p) && p.NextAction == nil {
		switch p.Code {
		case contract.CodeNotEnrolled:
			cmd := c.env.enrollCommand(c.base, c.cfg.Profile)
			p.NextAction = &contract.NextAction{Kind: "enroll", Command: cmd}
		case contract.CodeEnrollmentPending:
			p.NextAction = &contract.NextAction{Kind: "wait_for_operator",
				Command: "ask an operator to approve key " + c.fp + " in the console, then retry"}
		}
	}
	return err
}

// enrollCommand returns the exact enroll command for this node. With no local
// key the server is the source of truth (it knows which profile the tailnet
// identity was granted), so ask it via an unauthenticated GET /v1/whoami. If
// the server is unreachable or gives no hint, fall back to the configured
// profile, then to the one-request flow with this vault's URL.
func (e *Env) enrollCommand(base, cfgProfile string) string {
	if cmd := e.serverEnrollHint(base); cmd != "" {
		return cmd
	}
	if cfgProfile != "" {
		return contract.BinaryName + " enroll --profile " + cfgProfile
	}
	// No profile is known: point at the one-request flow, which needs no grant.
	return contract.BinaryName + " enroll " + base + " " + enrollNewAgentFlags
}

// enrollNewAgentFlags is what a new agent with no known profile should run after the vault URL.
const enrollNewAgentFlags = `--template builder-namespace-only --reason "..."`

func (e *Env) serverEnrollHint(base string) string {
	ctx, cancel := context.WithTimeout(e.ctx(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/whoami", http.NoBody)
	if err != nil {
		return ""
	}
	resp, err := e.httpClient().Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil || resp.StatusCode < 400 {
		return ""
	}
	p, ok := tryParseProblem(resp.Header, b)
	if !ok || p.Code != contract.CodeNotEnrolled || p.NextAction == nil || p.NextAction.Kind != "enroll" {
		return ""
	}
	cmd := strings.TrimSpace(p.NextAction.Command)
	if !strings.HasPrefix(cmd, contract.BinaryName+" enroll ") || strings.ContainsAny(cmd, "\n\r") || strings.Contains(cmd, "<profile>") || strings.Contains(cmd, "<vault-url>") {
		return ""
	}
	return cmd
}

// ---- response handling ----

const maxJSONResponse = 16 << 20

// json performs rq and decodes a 2xx JSON body into out (nil to discard).
func (c *Client) json(ctx context.Context, rq request, out any) error {
	b, _, err := c.bytes(ctx, rq)
	if err != nil {
		return err
	}
	if out == nil || len(b) == 0 {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return contract.NewProblem(contract.CodeInternal, "server sent an unreadable response")
	}
	return nil
}

// bytes performs rq and returns the body of a successful response.
func (c *Client) bytes(ctx context.Context, rq request) ([]byte, http.Header, error) {
	resp, err := c.do(ctx, rq)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONResponse+1))
	if err != nil {
		return nil, nil, localf("read response: %v", err)
	}
	if len(b) > maxJSONResponse {
		return nil, nil, localf("response too large")
	}
	if resp.StatusCode == http.StatusAccepted {
		if p := parsePending(b); p != nil {
			return nil, nil, p
		}
	}
	if resp.StatusCode >= 400 {
		return nil, nil, parseProblem(resp.Header, b, resp.StatusCode)
	}
	return b, resp.Header, nil
}

func isProblemCT(h http.Header) bool {
	mt, _, _ := mime.ParseMediaType(h.Get("Content-Type"))
	return mt == contract.ProblemContentType
}

// parsePending recognises the 202 wire shape (never a Problem document).
func parsePending(b []byte) *contract.Problem {
	var pa contract.PendingApproval
	if json.Unmarshal(b, &pa) != nil || pa.Status != string(contract.CodePendingApproval) || pa.ApprovalID == "" {
		return nil
	}
	p := contract.Problemf(contract.CodePendingApproval, "approval %s is pending an operator decision", pa.ApprovalID)
	p.ApprovalID, p.PollAfterS = pa.ApprovalID, pa.PollAfterS
	p.NextAction = &contract.NextAction{Kind: "poll_approval", Call: "GET /v1/approvals/" + pa.ApprovalID,
		Command: contract.BinaryName + " approve " + pa.ApprovalID}
	return p
}

// tryParseProblem decodes a genuine Tailvault problem document.
func tryParseProblem(h http.Header, b []byte) (*contract.Problem, bool) {
	var p contract.Problem
	if isProblemCT(h) && json.Unmarshal(b, &p) == nil && p.Code.Valid() {
		return &p, true
	}
	return nil, false
}

// parseProblem turns an error response into a *contract.Problem. Bodies that
// are not valid Tailvault problems (a proxy's 502 page) are mapped by status.
func parseProblem(h http.Header, b []byte, status int) *contract.Problem {
	if p, ok := tryParseProblem(h, b); ok {
		if p.Status == 0 {
			p.Status = status
		}
		return p
	}
	code := contract.CodeInternal
	switch status {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		code = contract.CodeUpstreamError
	case http.StatusNotFound:
		code = contract.CodeNotFound
	case http.StatusTooManyRequests:
		code = contract.CodeRateLimited
	}
	return contract.Problemf(code, "unexpected HTTP %d from server", status)
}

// ---- approval waiting ----

// awaitApproval polls GET /v1/approvals/{id} until it leaves pending.
// approved/consumed means the original call may be retried.
func (c *Client) awaitApproval(ctx context.Context, id string, pollAfter time.Duration, timeout time.Duration) error {
	if pollAfter < time.Second {
		pollAfter = time.Second
	}
	if pollAfter > 15*time.Second {
		pollAfter = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		c.env.sleep(ctx, pollAfter)
		if ctx.Err() != nil {
			p := contract.Problemf(contract.CodePendingApproval, "approval %s still pending after %s", id, timeout)
			p.ApprovalID = id
			return p
		}
		var ap contract.Approval
		if err := c.json(ctx, request{method: http.MethodGet, target: "/v1/approvals/" + url.PathEscape(id), mode: authAgent}, &ap); err != nil {
			if ctx.Err() != nil {
				continue
			}
			return err
		}
		switch ap.Status {
		case contract.ApprovalPending:
		case contract.ApprovalApproved, contract.ApprovalConsumed:
			return nil
		case contract.ApprovalDenied:
			return contract.Problemf(contract.CodeApprovalDenied, "approval %s was denied", id)
		default:
			return contract.Problemf(contract.CodePendingApproval, "approval %s is %s; request it again", id, ap.Status)
		}
	}
}

// retryAfterApproval runs fn; on pending_approval with wait set it polls the
// approval to a decision and runs fn once more.
func (c *Client) retryAfterApproval(wait bool, timeout time.Duration, fn func() error) error {
	err := fn()
	var p *contract.Problem
	if !wait || !errors.As(err, &p) || p.Code != contract.CodePendingApproval || p.ApprovalID == "" {
		return err
	}
	fmt.Fprintf(c.env.Stderr, "tailvault: waiting for approval %s (an operator must decide)\n", p.ApprovalID)
	if err := c.awaitApproval(c.env.ctx(), p.ApprovalID, time.Duration(p.PollAfterS)*time.Second, timeout); err != nil {
		return err
	}
	return fn()
}

func jsonBody(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

var jsonHeader = http.Header{"Content-Type": {"application/json"}}
