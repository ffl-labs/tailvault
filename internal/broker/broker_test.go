// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/egress"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/policy"
)

// A secret chosen so that every encoding differs from the raw form.
const testSecret = "sk-live/abc+def=ghi&x y~Z"

const policyYAML = `
version: 1
profiles:
  builder:
    tailnet: { tags: [tag:agent] }
    enrollment: approve
    services:
      api:
        allow:
          - { methods: [GET, POST], paths: ["/**"] }
        approve:
          - { methods: [DELETE], paths: ["/**"] }
      qapi:
        allow:
          - { methods: [GET], paths: ["/**"] }
      limited:
        allow:
          - { methods: [GET], paths: ["/**"] }
        rate: 2/h
      narrow:
        allow:
          - { methods: [GET], paths: ["/ok/*"] }
services:
  api:
    upstream: http://api.example.com
    internal: true
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: svc/key
  qapi:
    upstream: http://api.example.com/base
    internal: true
    inject: { query: key, format: "{{secret}}" }
    secret: svc/key
  limited:
    upstream: http://api.example.com
    internal: true
    inject: { header: X-Token, format: "{{secret}}" }
    secret: svc/key
  narrow:
    upstream: http://api.example.com
    internal: true
    inject: { header: X-Token, format: "{{secret}}" }
    secret: svc/key
`

type constResolver struct{}

func (constResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
}

type redirDialer struct{ target string }

func (d redirDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, d.target)
}

type env struct {
	b        *Broker
	srv      *httptest.Server // broker over real HTTP
	up       *httptest.Server
	audit    *fakes.AuditLog
	approval *fakes.Approvals
	hits     atomic.Int32
}

func newEnv(t testing.TB, upstream http.HandlerFunc) *env {
	t.Helper()
	e := &env{audit: &fakes.AuditLog{}, approval: &fakes.Approvals{}}
	e.up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.hits.Add(1)
		upstream(w, r)
	}))
	t.Cleanup(e.up.Close)

	kr := fakes.NewKeyring()
	st := fakes.NewStore()
	ctx := context.Background()
	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	sec := contract.Secret{ID: "sec_1", Path: "svc/key", Kind: contract.SecretAPIKey, CreatedAt: created}
	env, err := kr.Seal(contract.SecretAAD(sec.ID, 1, sec.Kind, created), []byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSecret(ctx, sec, contract.SecretVersion{SecretID: sec.ID, Version: 1, Envelope: env, CreatedAt: created}); err != nil {
		t.Fatal(err)
	}

	pe := policy.NewEngine()
	if _, err := pe.Load(ctx, []byte(policyYAML)); err != nil {
		t.Fatal(err)
	}
	auth := fakes.NewAuthenticator()
	auth.Add("tok", contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_1", Profile: "builder", NodeID: "n1", Tags: []string{"tag:agent"}})
	auth.Add("optok", contract.Caller{Kind: contract.CallerOperator, OperatorID: "op_1", NodeID: "n2"})

	guard := &egress.Guard{Resolver: constResolver{}, Dialer: redirDialer{target: strings.TrimPrefix(e.up.URL, "http://")}}
	e.b = New(Config{Auth: auth, Policy: pe, Approvals: e.approval, Audit: e.audit, Store: st, Keyring: kr, Upstream: guard})
	e.srv = httptest.NewServer(e.b)
	t.Cleanup(e.srv.Close)
	return e
}

func (e *env) do(t testing.TB, method, path string, hdr map[string]string, body string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, e.srv.URL+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Tailvault tok")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

// allEncodings returns every encoding of testSecret an upstream could echo.
func allEncodings() map[string]string {
	s := []byte(testSecret)
	m := map[string]string{
		"raw":       testSecret,
		"query":     url.QueryEscape(testSecret),
		"path":      url.PathEscape(testSecret),
		"hex":       hex.EncodeToString(s),
		"std":       base64.StdEncoding.EncodeToString(s),
		"rawstd":    base64.RawStdEncoding.EncodeToString(s),
		"url":       base64.URLEncoding.EncodeToString(s),
		"rawurl":    base64.RawURLEncoding.EncodeToString(s),
		"basic":     base64.StdEncoding.EncodeToString([]byte("user:" + testSecret)),
		"basic2":    base64.StdEncoding.EncodeToString([]byte("ab:" + testSecret)),
		"basic3":    base64.StdEncoding.EncodeToString([]byte("a:" + testSecret)),
		"bearerb64": base64.StdEncoding.EncodeToString([]byte("Bearer " + testSecret)),
		"jsonesc":   `sk-live\/abc+def=ghi\u0026x y~Z`,
	}
	return m
}

// leaks reports whether the core of any encoding of the secret occurs in b.
// For base64 forms embedded in larger blobs the check is on the aligned core
// (the characters fully determined by the secret).
func leaks(b []byte) []string {
	var out []string
	for name, enc := range allEncodings() {
		core := enc
		switch name {
		case "basic", "basic2", "basic3", "bearerb64":
			// strip chars influenced by the surrounding bytes
			core = enc[8 : len(enc)-4]
		}
		if bytes.Contains(b, []byte(core)) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func TestSecretNeverInResponseEvenIfUpstreamEchoes(t *testing.T) {
	enc := allEncodings()
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) {
		// echo the injected header, and every encoding, in body and headers
		w.Header().Set("X-Echo-Auth", r.Header.Get("Authorization"))
		w.Header().Set("X-Echo-B64", enc["std"])
		w.Header().Set("Location", "/x?token="+enc["query"])
		w.Header().Set("Content-Length", "99999") // upstream length must not survive redaction
		w.Header().Del("Content-Length")
		var sb strings.Builder
		sb.WriteString("auth=" + r.Header.Get("Authorization") + "\n")
		for _, k := range []string{"raw", "query", "path", "hex", "std", "rawstd", "url", "rawurl", "basic", "basic2", "basic3", "bearerb64", "jsonesc"} {
			sb.WriteString(k + "=" + enc[k] + "\n")
		}
		io.WriteString(w, sb.String())
	})
	resp, body := e.do(t, "GET", "/b/api/anything", nil, "")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if l := leaks(body); len(l) > 0 {
		t.Fatalf("secret leaked in body as %v:\n%s", l, body)
	}
	if !strings.Contains(string(body), Marker) {
		t.Fatalf("no redaction marker in body: %s", body)
	}
	for k, vv := range resp.Header {
		for _, v := range vv {
			if l := leaks([]byte(v)); len(l) > 0 {
				t.Fatalf("secret leaked in header %s as %v: %s", k, l, v)
			}
		}
	}
	if got := resp.Header.Get("X-Echo-Auth"); got != "Bearer "+Marker {
		t.Fatalf("X-Echo-Auth = %q", got)
	}
}

func TestSecretNeverInQueryInjectedEcho(t *testing.T) {
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "url="+r.URL.String()+" raw="+r.URL.RawQuery+" key="+r.URL.Query().Get("key"))
	})
	_, body := e.do(t, "GET", "/b/qapi/v1/items?a=1&key=evil&KEY=x", nil, "")
	if l := leaks(body); len(l) > 0 {
		t.Fatalf("leak %v: %s", l, body)
	}
	if strings.Contains(string(body), "evil") {
		t.Fatalf("inbound key param survived: %s", body)
	}
	if !strings.Contains(string(body), "/base/v1/items?a=1&") {
		t.Fatalf("upstream base path / other params lost: %s", body)
	}
}

func TestRedactorAcrossChunkBoundaries(t *testing.T) {
	r := NewRedactor([]byte(testSecret))
	for name, enc := range allEncodings() {
		if strings.HasPrefix(name, "basic") || name == "bearerb64" {
			continue
		}
		in := "xx<" + enc + ">yy " + enc
		whole := r.String(in)
		if strings.Count(whole, Marker) != 2 {
			t.Fatalf("%s: whole-buffer redaction failed: %q", name, whole)
		}
		for i := 0; i <= len(in); i++ {
			for j := i; j <= len(in); j += 3 { // three chunks
				var out bytes.Buffer
				w := r.NewWriter(&out)
				w.Write([]byte(in[:i]))
				w.Write([]byte(in[i:j]))
				w.Write([]byte(in[j:]))
				w.Close()
				if got := out.String(); got != whole {
					t.Fatalf("%s split %d/%d: got %q", name, i, j, got)
				}
			}
		}
	}
	// byte at a time
	in := "a" + testSecret + "b"
	var out bytes.Buffer
	w := r.NewWriter(&out)
	for i := range len(in) {
		w.Write([]byte{in[i]})
	}
	w.Close()
	if out.String() != "a"+Marker+"b" {
		t.Fatalf("byte-wise: %q", out.String())
	}
}

func TestRedactorBase64AlignmentsInsideBlob(t *testing.T) {
	r := NewRedactor([]byte(testSecret))
	for pre := 0; pre < 9; pre++ {
		for post := 0; post < 4; post++ {
			blob := strings.Repeat("A", pre) + testSecret + strings.Repeat("Z", post)
			for _, e := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
				s := e.EncodeToString([]byte(blob))
				if got := r.String(s); !strings.Contains(got, Marker) {
					t.Fatalf("pre=%d post=%d not redacted in %q", pre, post, s)
				}
			}
		}
	}
}

func TestRedactorPartialPrefixAtEOFIsEmitted(t *testing.T) {
	r := NewRedactor([]byte(testSecret))
	var out bytes.Buffer
	w := r.NewWriter(&out)
	w.Write([]byte("hello sk-live/ab"))
	if strings.Contains(out.String(), "sk-live") {
		t.Fatalf("held tail leaked early: %q", out.String())
	}
	w.Close()
	if out.String() != "hello sk-live/ab" {
		t.Fatalf("got %q", out.String())
	}
}

func TestSSEPassesThroughIncrementally(t *testing.T) {
	gate := make(chan struct{})
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		io.WriteString(w, "data: one\n\n")
		fl.Flush()
		<-gate // second event only after the client saw the first
		// secret split across two flushes
		io.WriteString(w, "data: key="+testSecret[:9])
		fl.Flush()
		time.Sleep(20 * time.Millisecond)
		io.WriteString(w, testSecret[9:]+"\n\n")
		fl.Flush()
		io.WriteString(w, "data: done\n\n")
	})
	req, _ := http.NewRequest("GET", e.srv.URL+"/b/api/stream", nil)
	req.Header.Set("Authorization", "Tailvault tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content-type %q", ct)
	}
	buf := make([]byte, 64)
	done := make(chan string, 1)
	go func() {
		n, _ := resp.Body.Read(buf)
		done <- string(buf[:n])
	}()
	select {
	case got := <-done:
		if got != "data: one\n\n" {
			t.Fatalf("first chunk %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first SSE event not delivered before upstream finished: stream is buffered")
	}
	close(gate)
	rest, _ := io.ReadAll(resp.Body)
	want := "data: key=" + Marker + "\n\ndata: done\n\n"
	if string(rest) != want {
		t.Fatalf("rest = %q, want %q", rest, want)
	}
}

func TestInboundCredentialsStripped(t *testing.T) {
	var mu sync.Mutex
	var got http.Header
	var gotHost string
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got, gotHost = r.Header.Clone(), r.Host
		mu.Unlock()
		w.WriteHeader(204)
	})
	resp, _ := e.do(t, "GET", "/b/api/v1/x", map[string]string{
		"Cookie":                "session=abc",
		"X-Api-Key":             "tailvault-placeholder",
		"Proxy-Authorization":   "Basic eHg6eHg=",
		"Tailvault-Signature":   "t=1,n=a,s=b",
		"X-Tailvault-Reason":    "because",
		"X-Forwarded-For":       "1.2.3.4",
		"Forwarded":             "for=1.2.3.4",
		"Accept-Encoding":       "br, gzip",
		"Connection":            "X-Hop",
		"X-Hop":                 "1",
		"X-Keep":                "yes",
		"Content-Type":          "application/json",
		"X-Tailvault-Anything":  "x",
		"Authorization-Backup":  "kept",
		"Tailvault-Fingerprint": "x",
	}, "")
	if resp.StatusCode != 204 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if a := got.Get("Authorization"); a != "Bearer "+testSecret {
		t.Fatalf("Authorization = %q, want injected credential only", a)
	}
	if len(got.Values("Authorization")) != 1 {
		t.Fatalf("multiple Authorization values: %v", got.Values("Authorization"))
	}
	for _, h := range []string{"Cookie", "X-Api-Key", "Proxy-Authorization", "Tailvault-Signature", "X-Tailvault-Reason", "X-Tailvault-Anything", "X-Forwarded-For", "Forwarded", "X-Hop"} {
		if v := got.Get(h); v != "" {
			t.Errorf("header %s leaked upstream: %q", h, v)
		}
	}
	for k, vv := range got {
		for _, v := range vv {
			if strings.Contains(v, "Tailvault tok") || strings.Contains(v, "tok") && strings.HasPrefix(strings.ToLower(v), "tailvault ") {
				t.Errorf("agent token forwarded in %s: %q", k, v)
			}
		}
	}
	if got.Get("X-Keep") != "yes" || got.Get("Content-Type") != "application/json" {
		t.Errorf("ordinary headers dropped: %v", got)
	}
	if gotHost != "api.example.com" {
		t.Errorf("Host = %q", gotHost)
	}
	// reason is audited, not forwarded
	ev := e.audit.Events
	if len(ev) != 1 || ev[0].Meta["reason"] != "because" {
		t.Errorf("audit meta: %+v", ev)
	}
}

func TestOneAuditEventPerCall(t *testing.T) {
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") })
	// allowed, denied (path), denied (unknown service), unauthenticated, operator, approval pending
	e.do(t, "GET", "/b/api/v1/x", nil, "")
	e.do(t, "GET", "/b/narrow/nope", nil, "")
	e.do(t, "GET", "/b/ghost/x", nil, "")
	e.do(t, "GET", "/b/api/x", map[string]string{"Authorization": "Tailvault bad"}, "")
	e.do(t, "GET", "/b/api/x", map[string]string{"Authorization": "Tailvault optok"}, "")
	e.do(t, "DELETE", "/b/api/x", nil, "")
	evs := e.audit.Events
	if len(evs) != 6 {
		t.Fatalf("want 6 audit events for 6 calls, got %d: %+v", len(evs), evs)
	}
	want := []struct {
		dec    string
		status int
	}{{"allow", 200}, {"deny", 403}, {"deny", 404}, {"deny", 401}, {"deny", 403}, {"needs_approval", 202}}
	for i, w := range want {
		if evs[i].Decision != w.dec || evs[i].Status != w.status || evs[i].Action != "broker.request" {
			t.Errorf("event %d = %s/%d %q, want %s/%d", i, evs[i].Decision, evs[i].Status, evs[i].Action, w.dec, w.status)
		}
	}
	if evs[0].RuleID != "builder/api/allow/0" || evs[0].Bytes != 5 || evs[0].ActorID != "agt_1" || evs[0].Target != "api GET /v1/x" {
		t.Errorf("allow event: %+v", evs[0])
	}
	if evs[1].RuleID != "" && evs[1].Meta["code"] != "path_not_allowed" {
		t.Errorf("deny event: %+v", evs[1])
	}
	for i, ev := range evs {
		if strings.Contains(strings.ToLower(ev.Target), "bad") || strings.Contains(toString(ev.Meta), testSecret) {
			t.Errorf("event %d leaks: %+v", i, ev)
		}
	}
}

func toString(m map[string]any) string {
	var sb strings.Builder
	for k, v := range m {
		sb.WriteString(k)
		if s, ok := v.(string); ok {
			sb.WriteString(s)
		}
	}
	return sb.String()
}

func TestDeniedRequestsNeverReachUpstream(t *testing.T) {
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) {})
	for _, tc := range []struct {
		method, path string
		hdr          map[string]string
		status       int
		code         string
	}{
		{"GET", "/b/narrow/other", nil, 403, "path_not_allowed"},
		{"PUT", "/b/narrow/ok/x", nil, 403, "method_not_allowed"},
		{"GET", "/b/narrow/ok/%2e%2e/secret", nil, 403, "path_not_allowed"},
		{"GET", "/b/narrow/ok/a%2Fb", nil, 403, "path_not_allowed"},
		{"GET", "/b/ghost/x", nil, 404, "service_unknown"},
		{"GET", "/b/", nil, 404, "service_unknown"},
		{"GET", "/b/api/x", map[string]string{"Authorization": "Tailvault nope"}, 401, "session_expired"},
		{"GET", "/b/api/x", map[string]string{"Authorization": "Tailvault optok"}, 403, "not_granted"},
	} {
		resp, body := e.do(t, tc.method, tc.path, tc.hdr, "")
		if resp.StatusCode != tc.status || !strings.Contains(string(body), `"code":"`+tc.code+`"`) {
			t.Errorf("%s %s: %d %s, want %d %s", tc.method, tc.path, resp.StatusCode, body, tc.status, tc.code)
		}
		if resp.Header.Get(contract.HeaderAuditID) == "" {
			t.Errorf("%s %s: no audit id header", tc.method, tc.path)
		}
	}
	if n := e.hits.Load(); n != 0 {
		t.Fatalf("upstream reached %d times by denied requests", n)
	}
}

func TestNeedsApprovalReturns202ThenForwardsAfterApproval(t *testing.T) {
	var gotBody atomic.Value
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody.Store(string(b))
		io.WriteString(w, "deleted")
	})
	body := `{"name":"x","password":"hunter2"}`
	hdr := map[string]string{contract.HeaderReason: "cleanup"}
	resp, b := e.do(t, "DELETE", "/b/api/v1/things/1?force=1", hdr, body)
	if resp.StatusCode != 202 {
		t.Fatalf("status %d: %s", resp.StatusCode, b)
	}
	if e.hits.Load() != 0 {
		t.Fatal("request forwarded before approval")
	}
	var pa contract.PendingApproval
	mustJSON(t, b, &pa)
	if pa.Status != "pending_approval" || !strings.HasPrefix(pa.ApprovalID, "apr_") || pa.PollAfterS <= 0 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("bad 202: %s hdr=%v", b, resp.Header)
	}
	aps, _ := e.approval.List(context.Background(), contract.ApprovalFilter{})
	if len(aps) != 1 || aps[0].Reason != "cleanup" || aps[0].RuleID != "builder/api/approve/0" || aps[0].Action.Method != "DELETE" {
		t.Fatalf("approval record: %+v", aps)
	}
	if pv := aps[0].Action.BodyPreview; strings.Contains(pv, "hunter2") || !strings.Contains(pv, `"x"`) {
		t.Fatalf("body preview not masked: %q", pv)
	}

	// retrying while pending reuses the approval
	_, b2 := e.do(t, "DELETE", "/b/api/v1/things/1?force=1", hdr, body)
	var pa2 contract.PendingApproval
	mustJSON(t, b2, &pa2)
	if pa2.ApprovalID != pa.ApprovalID {
		t.Fatalf("retry created a new approval: %s vs %s", pa2.ApprovalID, pa.ApprovalID)
	}

	op := contract.Caller{Kind: contract.CallerOperator, OperatorID: "op_1", StepUpAt: time.Now().Unix()}
	if err := e.approval.Decide(context.Background(), pa.ApprovalID, op, contract.VerdictApprove, contract.Scope{Mode: contract.ScopeOnce}); err != nil {
		t.Fatal(err)
	}
	resp, b = e.do(t, "DELETE", "/b/api/v1/things/1?force=1", hdr, body)
	if resp.StatusCode != 200 || string(b) != "deleted" {
		t.Fatalf("after approval: %d %s", resp.StatusCode, b)
	}
	if gotBody.Load() != body {
		t.Fatalf("body not forwarded intact: %v", gotBody.Load())
	}
	// once-scope: a second identical call needs a new approval
	resp, _ = e.do(t, "DELETE", "/b/api/v1/things/1?force=1", hdr, body)
	if resp.StatusCode != 202 {
		t.Fatalf("approval reused: %d", resp.StatusCode)
	}
}

func mustJSON(t testing.TB, b []byte, v any) {
	t.Helper()
	if err := jsonUnmarshal(b, v); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
}

func TestRateLimitReturns429WithRetryAfter(t *testing.T) {
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	for i := 0; i < 2; i++ {
		if resp, _ := e.do(t, "GET", "/b/limited/x", nil, ""); resp.StatusCode != 200 {
			t.Fatalf("call %d: %d", i, resp.StatusCode)
		}
	}
	resp, body := e.do(t, "GET", "/b/limited/x", nil, "")
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") == "" || !strings.Contains(string(body), "rate_limited") {
		t.Fatalf("third call: %d %v %s", resp.StatusCode, resp.Header, body)
	}
	if e.hits.Load() != 2 {
		t.Fatalf("upstream hits %d", e.hits.Load())
	}
}

func TestEncodedUpstreamBodyIsRefused(t *testing.T) {
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "br")
		io.WriteString(w, "opaque")
	})
	resp, body := e.do(t, "GET", "/b/api/x", nil, "")
	if resp.StatusCode != 502 || strings.Contains(string(body), "opaque") {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}

func TestGzipUpstreamIsDecodedAndRedacted(t *testing.T) {
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) {
		// Go's transport asks for gzip itself because the broker drops the
		// client's Accept-Encoding; honour it.
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			t.Errorf("transport did not negotiate gzip: %q", r.Header.Get("Accept-Encoding"))
		}
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzipWriter(w)
		io.WriteString(zw, "echo "+testSecret)
		zw.Close()
	})
	resp, body := e.do(t, "GET", "/b/api/x", map[string]string{"Accept-Encoding": "gzip"}, "")
	if resp.StatusCode != 200 || string(body) != "echo "+Marker {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

func TestUpstreamErrorsAreScrubbed(t *testing.T) {
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) {})
	e.up.Close() // connection refused
	resp, body := e.do(t, "GET", "/b/qapi/x", nil, "")
	if resp.StatusCode != 502 || strings.Contains(string(body), testSecret) || strings.Contains(string(body), url.QueryEscape(testSecret)) {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if ev := e.audit.Events; len(ev) != 1 || ev[0].Status != 502 {
		t.Fatalf("audit: %+v", ev)
	}
}

func TestSealedKeyringFailsClosed(t *testing.T) {
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) {})
	e.b.cfg.Keyring.(*fakes.Keyring).Lock()
	resp, _ := e.do(t, "GET", "/b/api/x", nil, "")
	if resp.StatusCode != 503 || e.hits.Load() != 0 {
		t.Fatalf("status %d hits %d", resp.StatusCode, e.hits.Load())
	}
}

func TestPlainListenerServesBroker(t *testing.T) {
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hi") })
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	done := make(chan error, 1)
	go func() { done <- e.b.ListenAndServe(ctx, addr) }()
	var resp *http.Response
	for i := 0; i < 50; i++ {
		req, _ := http.NewRequest("GET", "http://"+addr+"/b/api/x", nil)
		req.Header.Set("Authorization", "Tailvault tok")
		if resp, err = http.DefaultClient.Do(req); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "hi" {
		t.Fatalf("%q", b)
	}
	if r2, err := http.Get("http://" + addr + "/v1/anything"); err == nil {
		if r2.StatusCode != 404 {
			t.Fatalf("non-broker path served: %d", r2.StatusCode)
		}
		r2.Body.Close()
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if DefaultPlainListen != ":8080" {
		t.Fatal("default port")
	}
}

// TestOverheadP95 measures what the broker adds on top of a direct call to the
// same upstream: p95(broker) - p50(direct), including HTTP parsing, authn,
// policy, secret decryption, header rewrite, the guard and redaction.
func TestOverheadP95(t *testing.T) {
	if raceEnabled {
		t.Skip("race detector inflates latency; the timing gate runs without -race (go test ./internal/broker, make e2e-p95)")
	}
	payload := strings.Repeat("0123456789abcdef", 256) // 4 KiB
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, payload) })
	const n = 400
	measure := func(do func()) []time.Duration {
		for range 30 { // warm connections
			do()
		}
		ds := make([]time.Duration, n)
		for i := range ds {
			t0 := time.Now()
			do()
			ds[i] = time.Since(t0)
		}
		slices.Sort(ds)
		return ds
	}
	direct := measure(func() {
		resp, err := http.Get(e.up.URL + "/v1/x")
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	})
	brok := measure(func() {
		req, _ := http.NewRequest("GET", e.srv.URL+"/b/api/v1/x", nil)
		req.Header.Set("Authorization", "Tailvault tok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	})
	overhead := brok[n*95/100] - direct[n/2]
	t.Logf("direct p50=%v p95=%v; broker p50=%v p95=%v; overhead(p95)=%v", direct[n/2], direct[n*95/100], brok[n/2], brok[n*95/100], overhead)
	if overhead >= 15*time.Millisecond {
		t.Fatalf("p95 broker overhead %v >= 15ms", overhead)
	}
}

func BenchmarkBroker(b *testing.B) {
	e := newEnv(b, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	req, _ := http.NewRequest("GET", e.srv.URL+"/b/api/v1/x", nil)
	req.Header.Set("Authorization", "Tailvault tok")
	b.ResetTimer()
	for b.Loop() {
		resp, err := http.DefaultClient.Do(req.Clone(context.Background()))
		if err != nil {
			b.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}
