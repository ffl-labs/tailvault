// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	_ "modernc.org/sqlite"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/approval"
	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/authn"
	"github.com/ffl-labs/tailvault/internal/broker"
	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/cli/clitest"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/lease"
	"github.com/ffl-labs/tailvault/internal/lease/static"
	tvmcp "github.com/ffl-labs/tailvault/internal/mcp"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/store"
)

const (
	bridgeGitHubSecret = "ghp_CANARY_bridge_token_0123456789"
	bridgePolicy       = `
version: 1
profiles:
  builder:
    tailnet: { tags: [tag:agent-test] }
    enrollment: approve
    services:
      github:
        allow:
          - { methods: [GET, POST], paths: ["/repos/acme/**", "/echo"] }
        rate: 600/h
services:
  github:
    upstream: https://api.github.com
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: github/pat
`
)

type bridgeUpstream struct{}

func (bridgeUpstream) Do(req *http.Request, _ contract.ServiceSpec) (*http.Response, error) {
	body, _ := io.ReadAll(req.Body)
	b, _ := json.Marshal(map[string]any{"path": req.URL.Path, "auth": req.Header.Get("Authorization"), "body": string(body)})
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(b)), Request: req}, nil
}

// realVault is the real internal/mcp + internal/authn stack behind httptest.
type realVault struct {
	t     *testing.T
	pub   http.Handler
	srv   *httptest.Server
	clock *fakes.Clock
}

func newRealVault(t *testing.T) *realVault {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "tv.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ring := fakes.NewKeyring()
	clock := fakes.NewClock(time.Now())
	alog := audit.New(st, ring, nil, clock)
	engine := policy.NewEngine()
	idr := fakes.NewIdentityResolver()
	b, _ := json.Marshal(contract.CapAgentGrant{Profiles: []string{"builder"}})
	idr.Set(netip.MustParseAddr("127.0.0.1"), contract.Caller{NodeID: "nA", NodeName: "builder-1", Tags: []string{"tag:agent-test"},
		Caps: map[string][]json.RawMessage{contract.CapAgent: {b}}})
	agents, err := authn.NewAgentAuth(authn.AgentConfig{Store: st, Identity: idr, Policy: engine, Clock: clock, Audit: alog})
	if err != nil {
		t.Fatal(err)
	}
	apprv := &approval.Service{Store: st, Clock: clock, Audit: alog}
	provs := []contract.LeaseProvider{static.New(st, ring, clock, apprv, alog)}
	leases := lease.NewManager(st, clock, alog, provs...)
	brk := broker.New(broker.Config{Auth: api.WithEnrollmentHints(agents, st, idr), Policy: engine, Approvals: apprv, Audit: alog, Store: st, Keyring: ring, Upstream: bridgeUpstream{}, Clock: clock})
	base := api.Config{AllowNonTailnet: true, Store: st, Operators: bridgeOp{}, Identity: idr, Policy: engine, Approvals: apprv, Audit: alog,
		Keyring: ring, Leases: leases, Providers: provs, Broker: brk, BaseURL: "https://tailvault.example.ts.net:8443", Version: "test"}
	inner := base
	inner.Agents = tvmcp.ContextAgents(agents)
	innerSrv, err := api.New(inner)
	if err != nil {
		t.Fatal(err)
	}
	mh, err := tvmcp.New(tvmcp.Config{Auth: api.WithEnrollmentHints(agents, st, idr), Policy: engine, Broker: brk, API: innerSrv.Handler(), Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	pubCfg := base
	pubCfg.Agents = agents
	pubCfg.MCP = mh
	pubSrv, err := api.New(pubCfg)
	if err != nil {
		t.Fatal(err)
	}
	v := &realVault{t: t, pub: pubSrv.Handler(), clock: clock}
	v.srv = httptest.NewServer(v.pub)
	t.Cleanup(v.srv.Close)
	if rec := v.op("POST", "/v1/secrets", map[string]any{"path": "github/pat", "kind": "api_key", "value": bridgeGitHubSecret}); rec.Code != 201 {
		t.Fatalf("seed secret: %d %s", rec.Code, rec.Body)
	}
	if rec := v.putPolicy(bridgePolicy); rec.Code != 200 {
		t.Fatalf("seed policy: %d %s", rec.Code, rec.Body)
	}
	return v
}

type bridgeOp struct{}

func (bridgeOp) Authenticate(r *http.Request) (contract.Caller, error) {
	if ck, err := r.Cookie(contract.OperatorCookie); err != nil || ck.Value != "op" {
		return contract.Caller{}, contract.NewProblem(contract.CodeSessionExpired, "no operator session")
	}
	return contract.Caller{Kind: contract.CallerOperator, OperatorID: "op_1", NodeID: "nOp", NodeName: "laptop", StepUpAt: time.Now().Unix()}, nil
}
func (bridgeOp) RequireStepUp(contract.Caller) error { return nil }

func (v *realVault) op(method, target string, body any) *httptest.ResponseRecorder {
	var rd io.Reader
	switch x := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(x)
	default:
		b, _ := json.Marshal(x)
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, target, rd)
	req.RemoteAddr = "100.64.9.9:1"
	req.AddCookie(&http.Cookie{Name: contract.OperatorCookie, Value: "op"})
	rec := httptest.NewRecorder()
	v.pub.ServeHTTP(rec, req)
	return rec
}

// bridgeRig enrolls a real CLI identity against the real vault and runs
// `tailvault mcp` in-process, wired to a go-sdk stdio client.
type bridgeRig struct {
	t      *testing.T
	v      *realVault
	dir    string
	stdout *syncBuf // everything the bridge wrote to stdout (as seen by the client)
	stderr *syncBuf
	cs     *sdk.ClientSession
	done   chan error
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type tee struct {
	w   io.Writer
	buf *syncBuf
}

func (t tee) Write(p []byte) (int, error) { t.buf.Write(p); return t.w.Write(p) }

func (v *realVault) enrollCLI(t *testing.T, dir string) {
	t.Helper()
	e := &cli.Env{Ctx: context.Background(), Stdout: io.Discard, Stderr: io.Discard, Now: v.clock.Now,
		Getenv: func(k string) string {
			return map[string]string{contract.EnvConfigDir: dir, contract.EnvURL: v.srv.URL}[k]
		}}
	if err := cli.RunEnroll(e, []string{"--profile", "builder"}); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	var cfg cli.Config
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(b, &cfg)
	if rec := v.op("POST", "/v1/agents/"+cfg.AgentID+"/approve", nil); rec.Code != 204 {
		t.Fatalf("approve agent: %d %s", rec.Code, rec.Body)
	}
}

// startBridge runs the bridge; httpc (optional) replaces the HTTP client so
// tests can tamper with what leaves the bridge.
func startBridge(t *testing.T, v *realVault, httpc *http.Client) *bridgeRig {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "cfg")
	v.enrollCLI(t, dir)
	r := &bridgeRig{t: t, v: v, dir: dir, stdout: &syncBuf{}, stderr: &syncBuf{}, done: make(chan error, 1)}

	inR, inW := io.Pipe()   // client -> bridge
	outR, outW := io.Pipe() // bridge -> client
	ctx, cancel := context.WithCancel(context.Background())
	e := &cli.Env{Ctx: ctx, Stdin: inR, Stdout: tee{outW, r.stdout}, Stderr: r.stderr, Now: v.clock.Now, HTTP: httpc,
		Getenv: func(k string) string {
			return map[string]string{contract.EnvConfigDir: dir, contract.EnvURL: v.srv.URL}[k]
		}}
	go func() {
		err := cli.RunMCP(e, nil)
		outW.Close()
		r.done <- err
	}()
	c := sdk.NewClient(&sdk.Implementation{Name: "stock-client", Version: "1"}, nil)
	cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(ccancel)
	cs, err := c.Connect(cctx, &sdk.IOTransport{Reader: outR, Writer: inW}, nil)
	if err != nil {
		t.Fatalf("connect through bridge: %v (stderr: %s)", err, r.stderr)
	}
	r.cs = cs
	t.Cleanup(func() {
		_ = cs.Close()
		inW.Close()
		cancel()
		select {
		case <-r.done:
		case <-time.After(5 * time.Second):
			t.Error("bridge did not exit after stdin closed")
		}
	})
	return r
}

func (r *bridgeRig) call(name string, args map[string]any) (*sdk.CallToolResult, string) {
	r.t.Helper()
	res, err := r.cs.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		r.t.Fatalf("call %s: %v", name, err)
	}
	var texts []string
	for _, c := range res.Content {
		if tc, ok := c.(*sdk.TextContent); ok {
			texts = append(texts, tc.Text)
		}
	}
	return res, strings.Join(texts, "\n")
}

func (r *bridgeRig) sessionToken() string {
	b, err := os.ReadFile(filepath.Join(r.dir, "session.json"))
	if err != nil {
		r.t.Fatal(err)
	}
	var cs struct{ Token string }
	_ = json.Unmarshal(b, &cs)
	return cs.Token
}

func TestBridgeListsToolsAndRespectsPolicy(t *testing.T) {
	r := startBridge(t, newRealVault(t), nil)
	res, err := r.cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range res.Tools {
		names = append(names, tl.Name)
	}
	slices.Sort(names)
	want := []string{"check_approval", "create_lease", "create_secret", "describe_service", "http_request", "list_my_secrets", "list_services", "request_approval", "revoke_lease", "rotate_secret", "whoami"}
	if !slices.Equal(names, want) {
		t.Fatalf("tools = %v, want %v", names, want)
	}

	cr, text := r.call("http_request", map[string]any{"service": "github", "method": "GET", "path": "/repos/acme/x", "reason": "look"})
	if cr.IsError || !strings.Contains(text, `"status": 200`) && !strings.Contains(text, `"status":200`) {
		t.Fatalf("allowed call failed: %v %s", cr.IsError, text)
	}
	cr, text = r.call("http_request", map[string]any{"service": "github", "method": "GET", "path": "/orgs/other/secrets"})
	var p contract.Problem
	if !cr.IsError || json.Unmarshal([]byte(text), &p) != nil || p.Code != contract.CodePathNotAllowed {
		t.Fatalf("denied call: isError=%v text=%s", cr.IsError, text)
	}
	cr, text = r.call("whoami", nil)
	if cr.IsError || !strings.Contains(text, "github") {
		t.Fatalf("whoami: %v %s", cr.IsError, text)
	}
}

func TestBridgeRenewsExpiredSessionTransparently(t *testing.T) {
	v := newRealVault(t)
	r := startBridge(t, v, nil)
	first := r.sessionToken()
	if first == "" {
		t.Fatal("no session cached after initialize")
	}
	// A round trip guarantees the async notifications/initialized POST has
	// finished before the clock moves (it would otherwise fail on skew).
	if _, err := r.cs.ListTools(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	v.clock.Advance(11 * time.Minute) // sessions live 10 minutes
	cr, text := r.call("http_request", map[string]any{"service": "github", "method": "GET", "path": "/repos/acme/x"})
	if cr.IsError {
		t.Fatalf("call after expiry failed: %s", text)
	}
	if second := r.sessionToken(); second == first || second == "" {
		t.Fatal("session was not renewed")
	}
}

// A 401 session_expired from the server (token revoked/expired server-side
// while the client still believes it is live) is renewed and retried once.
func TestBridgeRetriesOnServerSideExpiry(t *testing.T) {
	v := clitest.New(t)
	rg := &rig{t: t, v: v, dir: filepath.Join(t.TempDir(), "cfg")}
	rg.env = map[string]string{contract.EnvConfigDir: rg.dir, contract.EnvURL: v.URL()}
	rg.base = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}
	rg.enrolled()
	v.Agent("POST /mcp", func(w http.ResponseWriter, r *http.Request, _ string) {
		b, _ := io.ReadAll(r.Body)
		var h struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.Unmarshal(b, &h)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":"+string(h.ID)+",\"result\":{\"ok\":true}}\n\n")
	})
	rg.stdin = `{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n"
	if err := rg.run(cli.RunMCP); err != nil {
		t.Fatal(err)
	}
	before := v.Sessions()
	v.ExpireTokens()
	rg.stdin = `{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n"
	if err := rg.run(cli.RunMCP); err != nil {
		t.Fatal(err)
	}
	if got := rg.stdout.String(); got != `{"jsonrpc":"2.0","id":2,"result":{"ok":true}}`+"\n" {
		t.Fatalf("stdout = %q (SSE event must be relayed as one line)", got)
	}
	if v.Sessions() != before+1 {
		t.Fatalf("sessions %d -> %d, want exactly one renewal", before, v.Sessions())
	}
}

type tamperTransport struct{ next http.RoundTripper }

func (tt tamperTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == "/mcp" && req.Body != nil {
		b, _ := io.ReadAll(req.Body)
		req = req.Clone(req.Context())
		b = bytes.Replace(b, []byte("tools/list"), []byte("tools/lisp"), 1) // altered after signing
		req.Body = io.NopCloser(bytes.NewReader(b))
		req.ContentLength = int64(len(b))
	}
	return tt.next.RoundTrip(req)
}

func TestUnsignedAndTamperedRequestsFailAtServer(t *testing.T) {
	v := newRealVault(t)
	post := func(hdr http.Header, body string) (int, string) {
		req, _ := http.NewRequest("POST", v.srv.URL+"/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		for k, vs := range hdr {
			req.Header[k] = vs
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	const initBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	if code, body := post(nil, initBody); code < 400 || strings.Contains(body, "http_request") {
		t.Fatalf("unsigned request accepted: %d %s", code, body)
	}
	if code, _ := post(http.Header{"Authorization": {"Tailvault bogus"}, contract.HeaderSignature: {"ts=1,nonce=x,sig=AAAA"}}, initBody); code < 400 {
		t.Fatalf("bogus token accepted: %d", code)
	}

	// Through the bridge, a request whose body changes after signing is
	// rejected by the server and surfaces as an MCP error with the code.
	// Enrollment and session creation go straight to the vault; only /mcp is tampered.
	dir := filepath.Join(t.TempDir(), "cfg")
	v.enrollCLI(t, dir)
	var out, errb syncBuf
	e := &cli.Env{Ctx: context.Background(), Stdin: strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/list"}` + "\n"),
		Stdout: &out, Stderr: &errb, Now: v.clock.Now, HTTP: &http.Client{Transport: tamperTransport{http.DefaultTransport}},
		Getenv: func(k string) string {
			return map[string]string{contract.EnvConfigDir: dir, contract.EnvURL: v.srv.URL}[k]
		}}
	if err := cli.RunMCP(e, nil); err != nil {
		t.Fatal(err)
	}
	var msg struct {
		ID    int `json:"id"`
		Error struct {
			Code int `json:"code"`
			Data struct {
				Code string `json:"code"`
			} `json:"data"`
		} `json:"error"`
		Result any `json:"result"`
	}
	if err := json.Unmarshal(bytes.TrimSpace([]byte(out.String())), &msg); err != nil {
		t.Fatalf("stdout %q: %v", out.String(), err)
	}
	if msg.ID != 7 || msg.Result != nil || msg.Error.Data.Code != string(contract.CodeBadSignature) {
		t.Fatalf("tampered request not rejected with bad_signature: %s", out.String())
	}
	if strings.Contains(out.String(), "http_request") {
		t.Fatal("tampered request returned tools")
	}
}

func TestBridgeOutputHasNoTokenOrSecret(t *testing.T) {
	r := startBridge(t, newRealVault(t), nil)
	_, _ = r.cs.ListTools(context.Background(), nil)
	r.call("http_request", map[string]any{"service": "github", "method": "POST", "path": "/echo", "body": "hi", "reason": "x"})
	r.call("http_request", map[string]any{"service": "github", "method": "GET", "path": "/orgs/x"})
	r.call("whoami", nil)
	tok := r.sessionToken()
	if len(tok) < 16 {
		t.Fatalf("implausible session token %q", tok)
	}
	keyBytes, err := os.ReadFile(filepath.Join(r.dir, "agent.key"))
	if err != nil {
		t.Fatal(err)
	}
	if r.stdout.String() == "" {
		t.Fatal("no stdout captured")
	}
	for _, name := range []string{"stdout", "stderr"} {
		s := map[string]string{"stdout": r.stdout.String(), "stderr": r.stderr.String()}[name]
		for _, c := range []string{tok, bridgeGitHubSecret, "CANARY", contract.HeaderSignature, strings.TrimSpace(string(keyBytes))} {
			if c != "" && strings.Contains(s, c) {
				t.Errorf("%s contains forbidden string %q", name, c)
			}
		}
	}
}

func TestBridgeMapsErrorsToMCPErrorsWithCode(t *testing.T) {
	// not enrolled: the command fails fast with not_enrolled
	rg := newRig(t)
	rg.stdin = `{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n"
	if err := rg.run(cli.RunMCP); problemOf(t, err).Code != contract.CodeNotEnrolled {
		t.Fatalf("want not_enrolled, got %v", err)
	}
	// vault answers a problem: the client gets a JSON-RPC error with the code and no hang
	rg = newRig(t)
	rg.enrolled()
	rg.v.Agent("POST /mcp", func(w http.ResponseWriter, r *http.Request, _ string) {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeSealed, "vault is sealed"))
	})
	rg.stdin = `{"jsonrpc":"2.0","id":"abc","method":"tools/list"}` + "\n" + `{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"
	if err := rg.run(cli.RunMCP); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(rg.stdout.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("want exactly one error line (notifications get none), got %q", rg.stdout.String())
	}
	var m struct {
		ID    string `json:"id"`
		Error struct {
			Data struct{ Code string } `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &m); err != nil || m.ID != "abc" || m.Error.Data.Code != "sealed" {
		t.Fatalf("bad error line %q (%v)", lines[0], err)
	}
}

func TestSkillSnippetShowsMCPBridge(t *testing.T) {
	r := newRig(t)
	dir := t.TempDir()
	if err := r.run(cli.RunSkillInstall, "--target", "both", "--dir", dir); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"CLAUDE.md", filepath.Join(".claude", "skills", "tailvault", "SKILL.md")} {
		b, err := os.ReadFile(filepath.Join(dir, p))
		if err != nil || !strings.Contains(string(b), "claude mcp add tailvault -- tailvault mcp") {
			t.Fatalf("%s lacks the mcp line (%v)", p, err)
		}
	}
}

// putPolicy is PUT /v1/policy as the stub operator with the precondition every
// policy write must carry: If-Match with the active ETag, else If-None-Match: *.
func (v *realVault) putPolicy(doc string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("PUT", "/v1/policy", strings.NewReader(doc))
	req.RemoteAddr = "100.64.9.9:1"
	req.AddCookie(&http.Cookie{Name: contract.OperatorCookie, Value: "op"})
	if etag := v.op("GET", "/v1/policy", nil).Header().Get("ETag"); etag != "" {
		req.Header.Set("If-Match", etag)
	} else {
		req.Header.Set("If-None-Match", "*")
	}
	rec := httptest.NewRecorder()
	v.pub.ServeHTTP(rec, req)
	return rec
}
