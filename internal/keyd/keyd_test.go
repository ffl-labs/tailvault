// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

var loopback = netip.MustParseAddr("127.0.0.1")

func caller(tags []string, caps map[string][]json.RawMessage) contract.Caller {
	return contract.Caller{Kind: contract.CallerServer, NodeID: "nodeid-1", NodeName: "vault", Tags: tags, Caps: caps}
}

func grant(unwrap bool) map[string][]json.RawMessage {
	return map[string][]json.RawMessage{contract.CapKeyd: {json.RawMessage(fmt.Sprintf(`{"unwrap":%v}`, unwrap))}}
}

type rig struct {
	srv   *Server
	hs    *httptest.Server
	id    *fakes.IdentityResolver
	clock *fakes.Clock
	cl    *Client
}

func newRig(t *testing.T, c *contract.Caller) *rig {
	t.Helper()
	kek := make([]byte, KEKSize)
	rand.Read(kek)
	id := fakes.NewIdentityResolver()
	if c != nil {
		id.Set(loopback, *c)
	}
	clock := fakes.NewClock(time.Time{})
	srv, err := New(Config{KEK: kek, Identity: id, Clock: clock,
		Checkpoint: filepath.Join(t.TempDir(), "cp.jsonl"),
		Log:        nopLog()})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv)
	t.Cleanup(hs.Close)
	return &rig{srv, hs, id, clock, NewClient(hs.URL, nil)}
}

func post(t *testing.T, url string, body any) (*http.Response, []byte) {
	t.Helper()
	b, _ := json.Marshal(body)
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp, out
}

func problemCode(t *testing.T, body []byte) contract.ErrorCode {
	t.Helper()
	var p contract.Problem
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("not a problem: %s", body)
	}
	return p.Code
}

// Acceptance: Unwrap denied for non-tag:tailvault.
func TestUnwrapDeniedForNonTagTailvault(t *testing.T) {
	good := caller([]string{contract.TagServer}, grant(true))
	r := newRig(t, &good)
	wrapped, err := r.cl.Wrap(context.Background(), []byte("master-key-material-0123456789ab"))
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string]contract.Caller{
		"untagged owner node":        caller(nil, grant(true)),
		"wrong tag (keyd's own tag)": caller([]string{contract.TagKeyd}, grant(true)),
		"agent tag, no cap":          caller([]string{contract.TagServer}, nil),
		"tag + cap but unwrap:false": caller([]string{contract.TagServer}, grant(false)),
		"cap for another service":    caller([]string{contract.TagServer}, map[string][]json.RawMessage{contract.CapAgent: {json.RawMessage(`{"profiles":["x"]}`)}}),
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r.id.Set(loopback, c)
			resp, body := post(t, r.hs.URL+"/v1/unwrap", blob{Data: wrapped})
			if resp.StatusCode != http.StatusForbidden || problemCode(t, body) != contract.CodeNotGranted {
				t.Fatalf("want 403 not_granted, got %d %s", resp.StatusCode, body)
			}
			if bytes.Contains(body, []byte("master-key")) {
				t.Fatal("denied response leaked plaintext")
			}
		})
	}
	t.Run("unknown peer", func(t *testing.T) {
		r.id.Set(loopback, contract.Caller{}) // replaced below by removing
		r.id.Default = nil
		r2 := newRig(t, nil) // resolver knows nobody
		resp, body := post(t, r2.hs.URL+"/v1/unwrap", blob{Data: wrapped})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("got %d %s", resp.StatusCode, body)
		}
	})
	t.Run("granted caller still works", func(t *testing.T) {
		r.id.Set(loopback, good)
		pt, err := r.cl.Unwrap(context.Background(), wrapped)
		if err != nil || string(pt) != "master-key-material-0123456789ab" {
			t.Fatalf("pt=%q err=%v", pt, err)
		}
	})
}

func TestGateAppliesToEveryRoute(t *testing.T) {
	r := newRig(t, new(contract.Caller)) // zero caller: no tag
	for _, rt := range []struct{ m, p string }{
		{"GET", "/v1/health"}, {"POST", "/v1/wrap"}, {"POST", "/v1/unwrap"}, {"POST", "/v1/checkpoint"},
	} {
		req, _ := http.NewRequest(rt.m, r.hs.URL+rt.p, bytes.NewReader([]byte(`{}`)))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s %s = %d, want 403", rt.m, rt.p, resp.StatusCode)
		}
	}
}

func TestWrapUnwrapRoundTripAndBinding(t *testing.T) {
	good := caller([]string{contract.TagServer}, grant(true))
	r := newRig(t, &good)
	ctx := context.Background()
	w1, err := r.cl.Wrap(ctx, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	w2, _ := r.cl.Wrap(ctx, []byte("secret"))
	if bytes.Equal(w1, w2) {
		t.Fatal("wrap is deterministic: nonce reused")
	}
	// Tampered blob and a blob from a different KEK must not unwrap.
	bad := bytes.Clone(w1)
	bad[len(bad)-1] ^= 1
	if _, err := r.cl.Unwrap(ctx, bad); contract.CodeOf(err) != contract.CodeInvalidRequest {
		t.Fatalf("tampered: %v", err)
	}
	other := newRig(t, &good)
	ow, _ := other.cl.Wrap(ctx, []byte("secret"))
	if _, err := r.cl.Unwrap(ctx, ow); contract.CodeOf(err) != contract.CodeInvalidRequest {
		t.Fatalf("foreign KEK: %v", err)
	}
	if _, err := r.cl.Unwrap(ctx, []byte("short")); contract.CodeOf(err) != contract.CodeInvalidRequest {
		t.Fatalf("short: %v", err)
	}
	if _, err := r.cl.Wrap(ctx, nil); contract.CodeOf(err) != contract.CodeInvalidRequest {
		t.Fatalf("empty wrap: %v", err)
	}
	if err := r.cl.Health(ctx); err != nil {
		t.Fatal(err)
	}
}

// Acceptance: 11th call/min -> 429.
func TestUnwrapRateLimit(t *testing.T) {
	good := caller([]string{contract.TagServer}, grant(true))
	r := newRig(t, &good)
	ctx := context.Background()
	wrapped, _ := r.cl.Wrap(ctx, []byte("mk"))
	for i := 1; i <= 10; i++ {
		if _, err := r.cl.Unwrap(ctx, wrapped); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	resp, body := post(t, r.hs.URL+"/v1/unwrap", blob{Data: wrapped})
	if resp.StatusCode != http.StatusTooManyRequests || problemCode(t, body) != contract.CodeRateLimited {
		t.Fatalf("11th call: %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("missing Retry-After")
	}
	// Via the client the problem passes through (not reported as sealed).
	if _, err := r.cl.Unwrap(ctx, wrapped); contract.CodeOf(err) != contract.CodeRateLimited {
		t.Fatalf("client err = %v", err)
	}
	// wrap/health/checkpoint are not consumed by the unwrap budget.
	if _, err := r.cl.Wrap(ctx, []byte("x")); err != nil {
		t.Fatal(err)
	}
	// Window slides.
	r.clock.Advance(61 * time.Second)
	if _, err := r.cl.Unwrap(ctx, wrapped); err != nil {
		t.Fatalf("after window: %v", err)
	}
}

func TestRateLimitIsPerNodeAndRejectedCallsAreFree(t *testing.T) {
	good := caller([]string{contract.TagServer}, grant(true))
	r := newRig(t, &good)
	ctx := context.Background()
	wrapped, _ := r.cl.Wrap(ctx, []byte("mk"))
	for i := 0; i < 10; i++ {
		r.cl.Unwrap(ctx, wrapped)
	}
	// A different node has its own budget.
	other := good
	other.NodeID = "nodeid-2"
	r.id.Set(loopback, other)
	// (CRYPTO-6: blobs are bound to the wrapping node, so it uses its own.)
	wrapped, _ = r.cl.Wrap(ctx, []byte("mk"))
	if _, err := r.cl.Unwrap(ctx, wrapped); err != nil {
		t.Fatalf("second node: %v", err)
	}
	// Denied (non-granted) callers must not burn the legitimate node's budget.
	r.id.Set(loopback, caller(nil, nil))
	for i := 0; i < 30; i++ {
		post(t, r.hs.URL+"/v1/unwrap", blob{Data: wrapped})
	}
	r.id.Set(loopback, other)
	r.clock.Advance(61 * time.Second)
	if _, err := r.cl.Unwrap(ctx, wrapped); err != nil {
		t.Fatalf("budget burned by denied callers: %v", err)
	}
}

func TestLimiterWindow(t *testing.T) {
	l := newLimiter(2, time.Minute)
	t0 := time.Unix(1000, 0)
	if ok, _ := l.allow("a", t0); !ok {
		t.Fatal()
	}
	if ok, _ := l.allow("a", t0.Add(10*time.Second)); !ok {
		t.Fatal()
	}
	ok, wait := l.allow("a", t0.Add(20*time.Second))
	if ok || wait != 40*time.Second {
		t.Fatalf("ok=%v wait=%v", ok, wait)
	}
	if ok, _ := l.allow("a", t0.Add(60*time.Second)); !ok {
		t.Fatal("slot should free exactly at window end")
	}
}

func TestCheckpointRetention(t *testing.T) {
	good := caller([]string{contract.TagServer}, grant(true))
	r := newRig(t, &good)
	ctx := context.Background()
	if err := r.cl.Checkpoint(ctx, contract.Checkpoint{Seq: 1, RootHash: []byte{1}, Signature: []byte{2}}); err != nil {
		t.Fatal(err)
	}
	if got := r.srv.Checkpoints(); len(got) != 1 || got[0].Seq != 1 {
		t.Fatalf("%v", got)
	}
	resp, body := post(t, r.hs.URL+"/v1/checkpoint", contract.Checkpoint{Seq: 0})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid checkpoint accepted: %d %s", resp.StatusCode, body)
	}

	// 10,001 entries keep the last 10,000 (memory only).
	l, _ := openCheckpointLog("", MaxCheckpoints)
	for i := 1; i <= MaxCheckpoints+1; i++ {
		l.add(contract.Checkpoint{Seq: int64(i), RootHash: []byte{1}, Signature: []byte{1}})
	}
	s := l.snapshot()
	if len(s) != MaxCheckpoints || s[0].Seq != 2 || s[len(s)-1].Seq != MaxCheckpoints+1 {
		t.Fatalf("len=%d first=%d last=%d", len(s), s[0].Seq, s[len(s)-1].Seq)
	}
}

func TestCheckpointMonotonicAndBounded(t *testing.T) {
	good := caller([]string{contract.TagServer}, grant(true))
	r := newRig(t, &good)
	url := r.hs.URL + "/v1/checkpoint"
	cp := func(seq int64, root byte, n int) contract.Checkpoint {
		return contract.Checkpoint{Seq: seq, RootHash: bytes.Repeat([]byte{root}, n), Signature: []byte{9}}
	}
	for _, tc := range []struct {
		name string
		cp   contract.Checkpoint
		want int
	}{
		{"first", cp(5000, 1, 32), http.StatusNoContent},
		{"exact duplicate idempotent", cp(5000, 1, 32), http.StatusNoContent},
		{"same seq fork", cp(5000, 2, 32), http.StatusBadRequest},
		{"same seq same root different signature", contract.Checkpoint{Seq: 5000, RootHash: bytes.Repeat([]byte{1}, 32), Signature: []byte{8}}, http.StatusBadRequest},
		{"regression", cp(3, 1, 32), http.StatusBadRequest},
		{"oversize root", cp(5001, 1, 40<<10), http.StatusBadRequest},
		{"oversize signature", contract.Checkpoint{Seq: 5001, RootHash: []byte{1}, Signature: make([]byte, 129)}, http.StatusBadRequest},
		{"advance", cp(5001, 1, 32), http.StatusNoContent},
		{"old exact duplicate idempotent", cp(5000, 1, 32), http.StatusNoContent},
	} {
		resp, body := post(t, url, tc.cp)
		if resp.StatusCode != tc.want {
			t.Fatalf("%s: %d %s", tc.name, resp.StatusCode, body)
		}
	}
	if got := r.srv.Checkpoints(); len(got) != 2 || got[0].Seq != 5000 || got[1].Seq != 5001 {
		t.Fatalf("retained %v", got)
	}
}

func TestCheckpointPersistenceAndCompaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cp.jsonl")
	l, err := openCheckpointLog(path, 5)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 23; i++ {
		if err := l.add(contract.Checkpoint{Seq: int64(i), RootHash: []byte{1}, Signature: []byte{1}}); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := os.ReadFile(path)
	if n := bytes.Count(raw, []byte("\n")); n > 11 {
		t.Fatalf("file not compacted: %d lines", n)
	}
	// Reload, including a torn trailing line.
	os.WriteFile(path, append(raw, []byte(`{"seq":99,"root`)...), 0o600)
	l2, err := openCheckpointLog(path, 5)
	if err != nil {
		t.Fatal(err)
	}
	s := l2.snapshot()
	if len(s) != 5 || s[4].Seq != 23 || s[0].Seq != 19 {
		t.Fatalf("%+v", s)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("perm %v", fi.Mode().Perm())
	}
}

func TestAgeFileStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "kek.age")
	s := &AgeFileStore{Path: path, Passphrase: []byte("correct horse"), WorkFactor: 10}
	if s.Exists() {
		t.Fatal("exists before provision")
	}
	if err := s.Provision(); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o400 {
		t.Fatalf("perm = %v, want 0400", fi.Mode().Perm())
	}
	raw, _ := os.ReadFile(path)
	k1, err := s.Load()
	if err != nil || len(k1) != KEKSize {
		t.Fatalf("load: %v", err)
	}
	if bytes.Contains(raw, k1) {
		t.Fatal("KEK stored in clear")
	}
	if err := s.Provision(); err == nil {
		t.Fatal("provision overwrote an existing KEK")
	}
	if k2, _ := s.Load(); !bytes.Equal(k1, k2) {
		t.Fatal("KEK not stable across loads")
	}
	bad := &AgeFileStore{Path: path, Passphrase: []byte("wrong")}
	if _, err := bad.Load(); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	os.Chmod(path, 0o440)
	if _, err := s.Load(); err == nil {
		t.Fatal("group-readable KEK file accepted")
	}
	os.Chmod(path, 0o400)
	// Truncated/garbage file.
	os.Chmod(path, 0o600)
	os.WriteFile(path, []byte("garbage"), 0o400)
	os.Chmod(path, 0o400)
	if _, err := s.Load(); err == nil {
		t.Fatal("garbage KEK file accepted")
	}
}

func TestAutoBackendSelection(t *testing.T) {
	o := Options{Backend: "auto", DataDir: t.TempDir(), TPMDevice: "/nonexistent/tpmrm0"}
	st, err := o.OpenStore(bytes.NewBufferString("pw\n"))
	if err != nil || st.Kind() != "age-file" {
		t.Fatalf("%v %v", st, err)
	}
	if _, err := (Options{Backend: "age", DataDir: t.TempDir()}).OpenStore(bytes.NewBufferString("\n")); err == nil {
		t.Fatal("empty passphrase accepted")
	}
	if _, err := (Options{Backend: "bogus"}).OpenStore(nil); err == nil {
		t.Fatal("bogus backend accepted")
	}
}

func TestLocalAPIResolver(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "ts.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var gotAddr string
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/localapi/v0/whois" {
			http.NotFound(w, r)
			return
		}
		gotAddr = r.URL.Query().Get("addr")
		if gotAddr == "100.64.0.9:1234" {
			w.Write([]byte(`{"Node":{"ID":7,"StableID":"nSTABLE","Name":"vault.tail.ts.net.","Tags":["tag:tailvault"]},
"UserProfile":{"LoginName":"tagged-devices"},
"CapMap":{"tailvault.local/cap/keyd":[{"unwrap":true}],"example.com/other":[{"x":1}]}}`))
			return
		}
		http.Error(w, "no", http.StatusNotFound)
	})}
	go hs.Serve(ln)
	defer hs.Close()

	res := NewLocalAPIResolver(sock)
	c, err := res.Resolve(context.Background(), netip.MustParseAddrPort("100.64.0.9:1234"))
	if err != nil {
		t.Fatal(err)
	}
	if c.NodeID != "nSTABLE" || c.NodeName != "vault.tail.ts.net" || !c.HasTag(contract.TagServer) || c.Kind != contract.CallerServer || c.Login != "" {
		t.Fatalf("%+v", c)
	}
	if _, ok := c.Caps["example.com/other"]; ok {
		t.Fatal("non-tailvault cap not filtered")
	}
	g, _ := contract.CapValues[contract.CapKeydGrant](c, contract.CapKeyd)
	if len(g) != 1 || !g[0].Unwrap {
		t.Fatalf("%v", g)
	}
	if _, err := res.Resolve(context.Background(), netip.MustParseAddrPort("100.64.0.10:1")); err == nil {
		t.Fatal("unknown peer resolved")
	}
	// tailscaled down => resolver error => keyd denies (fail closed).
	dead := NewLocalAPIResolver(filepath.Join(t.TempDir(), "none.sock"))
	srv, _ := New(Config{KEK: make([]byte, KEKSize), Identity: dead, Log: nopLog()})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/v1/unwrap", bytes.NewReader([]byte(`{}`)))
	req.RemoteAddr = "100.64.0.9:1"
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("whois down: %d", rec.Code)
	}
}

// Gated: needs a real TPM2 (/dev/tpmrm0). TAILVAULT_E2E_TPM=1 go test ./internal/keyd -run TPM
func TestTPMStoreRoundTrip(t *testing.T) {
	if os.Getenv("TAILVAULT_E2E_TPM") != "1" {
		t.Skip("set TAILVAULT_E2E_TPM=1 on a host with /dev/tpmrm0")
	}
	// TAILVAULT_TPM_DEVICE may be a /dev/tpmrm0-style node or an swtpm unix socket.
	s := &TPMStore{Path: filepath.Join(t.TempDir(), "kek.tpm.json"), Device: os.Getenv("TAILVAULT_TPM_DEVICE")}
	if err := s.Provision(); err != nil {
		t.Fatal(err)
	}
	k1, err := s.Load()
	if err != nil || len(k1) != KEKSize {
		t.Fatal(err)
	}
	k2, err := s.Load()
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatal("unstable KEK")
	}
	raw, _ := os.ReadFile(s.Path)
	if bytes.Contains(raw, k1) {
		t.Fatal("KEK in clear in blob")
	}
}

// Gated phased TPM test driven by e2e/tpm/swtpm-live.sh across swtpm restarts
// and a different TPM state. TAILVAULT_TPM_PHASE = seal | unseal | unseal-wrong.
// TAILVAULT_TPM_BLOB is the blob dir, TAILVAULT_TPM_DEVICE the TPM node/socket.
func TestTPMStorePhases(t *testing.T) {
	phase := os.Getenv("TAILVAULT_TPM_PHASE")
	if os.Getenv("TAILVAULT_E2E_TPM") != "1" || phase == "" {
		t.Skip("set TAILVAULT_E2E_TPM=1 and TAILVAULT_TPM_PHASE (see e2e/tpm/swtpm-live.sh)")
	}
	dir := os.Getenv("TAILVAULT_TPM_BLOB")
	dev := os.Getenv("TAILVAULT_TPM_DEVICE")
	o := Options{Backend: "auto", DataDir: dir, TPMDevice: dev}
	st, err := o.OpenStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	if st.Kind() != "tpm2" {
		t.Fatalf("auto backend picked %q, want tpm2", st.Kind())
	}
	ref := filepath.Join(dir, "kek.sha256")
	switch phase {
	case "seal":
		if err := st.Provision(); err != nil {
			t.Fatal(err)
		}
		k, err := st.Load()
		if err != nil {
			t.Fatal(err)
		}
		blob, err := os.ReadFile(filepath.Join(dir, "kek.tpm.json"))
		if err != nil {
			t.Fatal(err)
		}
		for name, needle := range map[string]string{"raw": string(k), "hex": hex.EncodeToString(k),
			"base64": base64.StdEncoding.EncodeToString(k), "base64url": base64.RawURLEncoding.EncodeToString(k)} {
			if bytes.Contains(blob, []byte(needle)) {
				t.Fatalf("sealed blob contains the KEK in the clear (%s)", name)
			}
		}
		sum := sha256.Sum256(k)
		if err := os.WriteFile(ref, []byte(hex.EncodeToString(sum[:])), 0o600); err != nil {
			t.Fatal(err)
		}
	case "unseal":
		k, err := st.Load()
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(k)
		want, _ := os.ReadFile(ref)
		if hex.EncodeToString(sum[:]) != string(want) {
			t.Fatal("unsealed KEK differs from sealed KEK")
		}
	case "unseal-wrong":
		k, err := st.Load()
		if err == nil {
			zero(k)
			t.Fatal("different TPM state unsealed the KEK")
		}
		// The wrong TPM must have answered and refused at the Load step;
		// dial/SRK failures (dead socket) are not a valid refusal.
		if !strings.Contains(err.Error(), "tpm load KEK") || strings.Contains(err.Error(), "create SRK") {
			t.Fatalf("not a TPM-side refusal of the blob: %v", err)
		}
		t.Logf("expected refusal: %v", err)
	default:
		t.Fatalf("bad phase %q", phase)
	}
}

func TestRunCLIInitThenRefuseWithoutKEK(t *testing.T) {
	dir := t.TempDir()
	args := []string{"--kek-backend", "age", "--data", dir}
	var out bytes.Buffer
	if err := RunCLI(append([]string{"init"}, args...), bytes.NewBufferString("pw\n"), &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "kek.age")); err != nil || fi.Mode().Perm() != 0o400 {
		t.Fatalf("%v %v", fi, err)
	}
	if err := RunCLI(append([]string{"init"}, args...), bytes.NewBufferString("pw\n"), &out, io.Discard); err == nil {
		t.Fatal("second init overwrote the KEK")
	}
	// Serving without a provisioned KEK is refused rather than auto-creating one.
	err := RunCLI([]string{"--kek-backend", "age", "--data", t.TempDir()}, bytes.NewBufferString("pw\n"), io.Discard, io.Discard)
	if contract.CodeOf(err) != contract.CodeInvalidRequest {
		t.Fatalf("%v", err)
	}
}
