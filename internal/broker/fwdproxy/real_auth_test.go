// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package fwdproxy

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/authn"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

func grantProfiles(profiles ...string) map[string][]json.RawMessage {
	b, _ := json.Marshal(contract.CapAgentGrant{Profiles: profiles})
	return map[string][]json.RawMessage{contract.CapAgent: {b}}
}

// setupReal wires the PRODUCTION authn.AgentAuth (Ed25519 session, node
// binding, live agent checks) instead of the token-only fake: an enrolled
// active agent on node n1 (127.0.0.1) with a real session; node n2
// (127.0.0.2) is a different granted node.
func (e *env) setupReal(t *testing.T, st *fakes.Store, pe contract.PolicyEngine) {
	t.Helper()
	ctx := context.Background()
	id := fakes.NewIdentityResolver()
	id.Set(netip.MustParseAddr("127.0.0.1"), contract.Caller{NodeID: "n1", NodeName: "node-1", Tags: []string{"tag:agent"}, Caps: grantProfiles("builder")})
	id.Set(netip.MustParseAddr("127.0.0.2"), contract.Caller{NodeID: "n2", NodeName: "node-2", Tags: []string{"tag:agent"}, Caps: grantProfiles("builder")})
	aa, err := authn.NewAgentAuth(authn.AgentConfig{Store: st, Identity: id, Policy: pe})
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	fp := contract.KeyFingerprint(pub)
	if err := st.CreateAgent(ctx, contract.Agent{ID: "agt_real", Profile: "builder", Name: "real", NodeID: "n1", NodeName: "node-1",
		PubKeyEd25519: pub, Fingerprint: fp, Status: contract.AgentActive, EnrolledBy: "op_1", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix()
	nonce := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef"))
	sr, err := aa.CreateSession(ctx, netip.MustParseAddrPort("127.0.0.1:4000"), contract.SessionRequest{
		KeyFP: fp, TS: ts, Nonce: nonce, Signature: ed25519.Sign(priv, contract.SessionSigningString(fp, ts, nonce))})
	if err != nil {
		t.Fatal(err)
	}
	e.aa, e.st, e.token, e.agent = aa, st, sr.Token, "agt_real"
}

// tunnel opens a CONNECT tunnel from the given local address and returns the
// TLS client conn plus a reader, or the non-200 CONNECT response.
func (e *env) tunnel(t *testing.T, local, token, target string) (*tls.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	d := net.Dialer{Timeout: 5 * time.Second}
	if local != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(local)}
	}
	conn, err := d.Dial("tcp", strings.TrimPrefix(e.srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	auth := base64.StdEncoding.EncodeToString([]byte("agent:" + token))
	_, _ = io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\nProxy-Authorization: Basic "+auth+"\r\n\r\n")
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		return nil, nil, resp
	}
	host, _, _ := net.SplitHostPort(target)
	tc := tls.Client(conn, &tls.Config{RootCAs: e.pool, ServerName: host})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	return tc, bufio.NewReader(tc), nil
}

func (e *env) rt(t *testing.T, tc *tls.Conn, br *bufio.Reader, host, path string) (int, string) {
	t.Helper()
	_, _ = io.WriteString(tc, "GET "+path+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// The proxy must work with the production authenticator, which demands a
// Tailvault-Signature no curl/HTTPS_PROXY client can produce.
func TestRealAuthEndToEnd(t *testing.T) {
	e := newEnvOpts(t, true, true)
	resp, body := get(t, e.client(e.token, e.pool), "https://api.example.com/real?x=1")
	if resp.StatusCode != 200 || !strings.Contains(body, "hello /real?x=1") {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if got := e.up.reqs[0].Header.Get("Authorization"); got != "Bearer "+testSecret {
		t.Fatalf("injected = %q", got)
	}
	evs, _ := e.audit.Read(context.Background(), 0, 100)
	n := 0
	for _, ev := range evs {
		if ev.Action == "broker.request" && ev.Decision == "allow" && ev.ActorID == "agt_real" && ev.NodeID == "n1" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("attributed broker.request events = %d (%+v)", n, evs)
	}
}

func TestRealAuthCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl not installed")
	}
	e := newEnvOpts(t, true, true)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, e.p.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	ps := strings.TrimPrefix(e.srv.URL, "http://")
	out, err := exec.Command(curl, "-sS", "--max-time", "10", "--proxy", "http://agent:"+e.token+"@"+ps, "--cacert", ca, "https://api.example.com/curl?a=b").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "hello /curl?a=b") {
		t.Fatalf("curl: %v %q", err, out)
	}
	out, _ = exec.Command(curl, "-sS", "--max-time", "10", "--proxy", "http://agent:wrong@"+ps, "--cacert", ca, "https://api.example.com/").CombinedOutput()
	if strings.Contains(string(out), "hello") {
		t.Fatalf("bad token reached upstream: %q", out)
	}
}

// A valid token presented from another tailnet node is refused.
func TestRealAuthTokenFromOtherNodeRefused(t *testing.T) {
	e := newEnvOpts(t, true, true)
	_, _, resp := e.tunnel(t, "127.0.0.2", e.token, "api.example.com:443")
	if resp == nil || resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("CONNECT from another node: %+v", resp)
	}
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), "not_granted") {
		t.Fatalf("body = %s", b)
	}
	if e.up.count() != 0 {
		t.Fatal("upstream reached")
	}
	// and the home node still works
	tc, br, resp := e.tunnel(t, "127.0.0.1", e.token, "api.example.com:443")
	if resp != nil {
		t.Fatalf("home node refused: %d", resp.StatusCode)
	}
	if st, _ := e.rt(t, tc, br, "api.example.com", "/x"); st != 200 {
		t.Fatalf("status=%d", st)
	}
}

// Revoking the agent takes effect on the next request of an open tunnel.
func TestRealAuthRevokedMidTunnel(t *testing.T) {
	e := newEnvOpts(t, true, true)
	tc, br, resp := e.tunnel(t, "", e.token, "api.example.com:443")
	if resp != nil {
		t.Fatalf("connect: %d", resp.StatusCode)
	}
	if st, _ := e.rt(t, tc, br, "api.example.com", "/one"); st != 200 {
		t.Fatalf("first request: %d", st)
	}
	if err := e.st.UpdateAgentStatus(context.Background(), e.agent, contract.AgentRevoked, "op_1"); err != nil {
		t.Fatal(err)
	}
	hits := e.up.count()
	st, body := e.rt(t, tc, br, "api.example.com", "/two")
	if st != http.StatusProxyAuthRequired || e.up.count() != hits {
		t.Fatalf("after revoke: status=%d hits %d->%d body=%s", st, hits, e.up.count(), body)
	}
	// and a fresh CONNECT is refused too
	if _, _, r := e.tunnel(t, "", e.token, "api.example.com:443"); r == nil || r.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("CONNECT after revoke: %+v", r)
	}
}

// The caller identity cannot be supplied through a header: a gateway-style
// client sending forged identity headers through the tunnel gains nothing,
// and the broker's own ServeHTTP still demands a signature.
func TestRealAuthGatewayStillRequiresSignature(t *testing.T) {
	e := newEnvOpts(t, true, true)
	req, _ := http.NewRequest("GET", "http://x/b/api/x", nil)
	req.Header.Set("Authorization", contract.AuthScheme+" "+e.token)
	req.RemoteAddr = "127.0.0.1:5555"
	rec := &respRecorder{h: http.Header{}}
	e.gateway.ServeHTTP(rec, req)
	if rec.code < 400 || e.up.count() != 0 {
		t.Fatalf("gateway accepted an unsigned request: %d", rec.code)
	}
}

type respRecorder struct {
	h    http.Header
	code int
}

func (r *respRecorder) Header() http.Header         { return r.h }
func (r *respRecorder) Write(b []byte) (int, error) { return len(b), nil }
func (r *respRecorder) WriteHeader(c int)           { r.code = c }
