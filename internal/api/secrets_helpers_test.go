// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/approval"
	"github.com/ffl-labs/tailvault/internal/broker"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// spo are the knobs of the S26 test policy (builder profile).
type spo struct {
	createMode, rotateMode string // auto | approve
	rate                   string
	maxSecrets             int
	kinds                  string // yaml list, "" = default
}

// secretsPolicy is testPolicy plus a `secrets` block on the builder profile
// and a `gen` service bound to an agent-written secret.
func secretsPolicy(o spo) string {
	if o.createMode == "" {
		o.createMode = "auto"
	}
	if o.rotateMode == "" {
		o.rotateMode = "approve"
	}
	if o.rate == "" {
		o.rate = "1000/h"
	}
	block := "    secrets:\n" +
		"      create: { paths: [\"agents/builder/**\"], activate: " + o.createMode + " }\n" +
		"      rotate: { paths: [\"apps/**\", \"github/pat\", \"agents/builder/**\"], activate: " + o.rotateMode + " }\n" +
		"      use: { paths: [\"agents/builder/**\"] }\n" +
		"      rate: " + o.rate + "\n"
	if o.maxSecrets > 0 {
		block += "      max_secrets: " + strconv.Itoa(o.maxSecrets) + "\n"
	}
	if o.kinds != "" {
		block += "      kinds: " + o.kinds + "\n"
	}
	p := strings.Replace(testPolicy, "  revealer:\n", block+"  revealer:\n", 1)
	p = strings.Replace(p, "        rate: 1/h\n    leases:", "        rate: 1/h\n      gen:\n        allow: [{ methods: [GET], paths: [\"/**\"] }]\n    leases:", 1)
	p += "  gen:\n    upstream: https://example.org\n    inject: { header: X-Gen, format: \"{{secret}}\" }\n    secret: agents/builder/gen-key\n"
	return p
}

// capUpstream records the headers the broker sent upstream.
type capUpstream struct {
	mu   sync.Mutex
	hdrs []http.Header
}

func (c *capUpstream) Do(req *http.Request, _ contract.ServiceSpec) (*http.Response, error) {
	c.mu.Lock()
	c.hdrs = append(c.hdrs, req.Header.Clone())
	c.mu.Unlock()
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(`{"ok":true}`)), Request: req}, nil
}

func (c *capUpstream) last(name string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.hdrs) == 0 {
		return ""
	}
	return c.hdrs[len(c.hdrs)-1].Get(name)
}

// testClock is a settable clock.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// logBuf collects server logs so tests can scan them for canaries.
type logBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuf) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *logBuf) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type senv struct {
	*env
	a   *agent
	up  *capUpstream
	log *logBuf
	clk *testClock
}

// newSecretsEnv builds the API over the real components with a capturing
// upstream, a settable clock and the S26 policy applied.
func newSecretsEnv(t *testing.T, o spo, mutate ...func(*api.Config)) *senv {
	t.Helper()
	up := &capUpstream{}
	lb := &logBuf{}
	clk := &testClock{t: time.Now().Add(2 * time.Second)} // never before the stub operator's step-up stamp
	e := newEnv(t, append([]func(*api.Config){func(c *api.Config) {
		c.Clock = clk
		c.Approvals = &approval.Service{Store: c.Store, Clock: clk, Audit: c.Audit}
		c.Log = slog.New(slog.NewTextHandler(lb, &slog.HandlerOptions{Level: slog.LevelDebug}))
		c.Broker = broker.New(broker.Config{Auth: api.WithEnrollmentHints(c.Agents, c.Store, c.Identity), Policy: c.Policy, Approvals: c.Approvals,
			Audit: c.Audit, Store: c.Store, Keyring: c.Keyring, Upstream: up, Clock: contract.SystemClock{}, Log: c.Log})
	}}, mutate...)...)
	e.seed()
	rec := e.putPolicy(strings.NewReader(secretsPolicy(o)))
	if rec.Code != 200 {
		t.Fatalf("apply secrets policy: %d %s", rec.Code, rec.Body)
	}
	a := e.bootstrap(nodeBuilder, "builder")
	return &senv{env: e, a: a, up: up, log: lb, clk: clk}
}

func (e *senv) applyPolicy(o spo) {
	e.t.Helper()
	if rec := e.putPolicy(strings.NewReader(secretsPolicy(o))); rec.Code != 200 {
		e.t.Fatalf("apply policy: %d %s", rec.Code, rec.Body)
	}
}

func (e *senv) create(path string, body map[string]any) (int, contract.SecretWriteResponse, string) {
	e.t.Helper()
	if body["reason"] == nil {
		body["reason"] = "test"
	}
	body["path"] = path
	rec := e.a.do("POST", "/v1/agent/secrets", body)
	var out contract.SecretWriteResponse
	if rec.Code == 201 || rec.Code == 202 {
		out = decode[contract.SecretWriteResponse](e.t, rec)
	}
	return rec.Code, out, rec.Body.String()
}

func (e *senv) rotate(path string, body map[string]any) (int, contract.SecretWriteResponse, string) {
	e.t.Helper()
	if body["reason"] == nil {
		body["reason"] = "test"
	}
	rec := e.a.do("POST", "/v1/agent/secrets/"+path+"/versions", body)
	var out contract.SecretWriteResponse
	if rec.Code == 200 || rec.Code == 202 {
		out = decode[contract.SecretWriteResponse](e.t, rec)
	}
	return rec.Code, out, rec.Body.String()
}

// reveal fetches the current plaintext as an operator (tests only).
func (e *senv) reveal(id string) string {
	e.t.Helper()
	rec := e.do("POST", "/v1/secrets/"+id+"/reveal", nil, asOp("op-fresh"))
	if rec.Code != 200 {
		e.t.Fatalf("reveal: %d %s", rec.Code, rec.Body)
	}
	return decode[api.SecretValue](e.t, rec).Value
}

func (e *senv) decide(approvalID, verdict string) int {
	e.t.Helper()
	rec := e.do("POST", "/v1/approvals/"+approvalID+"/decide",
		jsonBody(contract.ApprovalDecision{Verdict: contract.Verdict(verdict), Scope: contract.Scope{Mode: contract.ScopeOnce}}), asOp("op-fresh"))
	return rec.Code
}

func (e *senv) secretByPath(path string) (contract.Secret, bool) {
	s, err := e.st.GetSecretByPath(context.Background(), path)
	return s, err == nil
}

// advance moves the server clock and keeps the stub operator's step-up fresh
// relative to it (the stub stamps real time).
func (e *senv) advance(d time.Duration) {
	e.clk.add(d)
	e.ops.mu.Lock()
	defer e.ops.mu.Unlock()
	c := e.ops.sessions["op-fresh"]
	c.StepUpAt = e.clk.Now().Unix()
	e.ops.sessions["op-fresh"] = c
}
