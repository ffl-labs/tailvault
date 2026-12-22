// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package clitest is a signature-verifying fake Tailvault server for CLI
// tests. It authenticates agents with the same contract.* signing functions
// the real server (internal/authn) uses, so a CLI that signs wrongly fails
// here exactly as it would in production. Test-only: never imported by the
// binary.
package clitest

import (
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Req is one request the server saw.
type Req struct {
	Method string
	Target string // RequestURI
	Header http.Header
	Body   []byte
}

// Vault is the fake server.
type Vault struct {
	t      *testing.T
	Server *httptest.Server
	mux    *http.ServeMux

	// OperatorCookie is the value the operator routes accept ("" = none).
	OperatorCookie string
	// EnrollStatus is returned by POST /v1/enroll (default pending).
	EnrollStatus contract.AgentStatus
	// SessionLife is the token lifetime reported to clients (default 10m).
	SessionLife time.Duration

	mu       sync.Mutex
	pubs     map[string]ed25519.PublicKey // fingerprint → key
	tokens   map[string]token
	nonces   map[string]bool
	reqs     []Req
	sessions int
	seq      int
}

type token struct {
	fp  string
	exp time.Time
}

// New starts the server and registers /v1/enroll and /v1/auth/session.
func New(t *testing.T) *Vault {
	t.Helper()
	v := &Vault{t: t, mux: http.NewServeMux(), pubs: map[string]ed25519.PublicKey{}, tokens: map[string]token{},
		nonces: map[string]bool{}, EnrollStatus: contract.AgentPending, SessionLife: contract.SessionTTL}
	v.Server = httptest.NewServer(http.HandlerFunc(v.serve))
	t.Cleanup(v.Server.Close)
	v.mux.HandleFunc("POST /v1/enroll", v.enroll)
	v.mux.HandleFunc("POST /v1/auth/session", v.session)
	return v
}

// URL is the server base URL.
func (v *Vault) URL() string { return v.Server.URL }

// Requests returns a copy of the request log.
func (v *Vault) Requests() []Req {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]Req(nil), v.reqs...)
}

// Count returns how many logged requests match "METHOD path-prefix".
func (v *Vault) Count(method, prefix string) int {
	n := 0
	for _, r := range v.Requests() {
		if r.Method == method && strings.HasPrefix(r.Target, prefix) {
			n++
		}
	}
	return n
}

// Sessions is the number of sessions issued.
func (v *Vault) Sessions() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.sessions
}

// ExpireTokens invalidates every issued token server-side.
func (v *Vault) ExpireTokens() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.tokens = map[string]token{}
}

// RegisterKey makes a key known to the server (as if enrolled and approved).
func (v *Vault) RegisterKey(pub ed25519.PublicKey) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.pubs[contract.KeyFingerprint(pub)] = pub
}

func (v *Vault) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	v.mu.Lock()
	v.reqs = append(v.reqs, Req{Method: r.Method, Target: r.URL.RequestURI(), Header: r.Header.Clone(), Body: body})
	v.mu.Unlock()
	v.mux.ServeHTTP(w, r)
}

// Public registers a route needing no auth.
func (v *Vault) Public(pattern string, fn http.HandlerFunc) { v.mux.HandleFunc(pattern, fn) }

// Agent registers a route behind session+signature verification. fn receives
// the verified key fingerprint.
func (v *Vault) Agent(pattern string, fn func(w http.ResponseWriter, r *http.Request, fp string)) {
	v.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		fp, err := v.authenticate(r)
		if err != nil {
			contract.WriteProblem(w, err)
			return
		}
		fn(w, r, fp)
	})
}

// Operator registers a route that needs the operator cookie and refuses any
// Authorization header (as the real server does for agents).
func (v *Vault) Operator(pattern string, fn http.HandlerFunc) {
	v.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(contract.OperatorCookie)
		if r.Header.Get("Authorization") != "" || err != nil || v.OperatorCookie == "" || c.Value != v.OperatorCookie {
			contract.WriteProblem(w, contract.NewProblem(contract.CodeNotGranted, "this endpoint needs an operator session"))
			return
		}
		fn(w, r)
	})
}

// JSON writes v as a 200 JSON body.
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (v *Vault) enroll(w http.ResponseWriter, r *http.Request) {
	var req contract.EnrollRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.PublicKey) != ed25519.PublicKeySize {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeInvalidRequest, "bad body"))
		return
	}
	pub := ed25519.PublicKey(req.PublicKey)
	fp := contract.KeyFingerprint(pub)
	if !ed25519.Verify(pub, contract.EnrollSigningString(req.Profile, fp, req.TS), req.Signature) {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeBadSignature, "enroll signature invalid"))
		return
	}
	v.mu.Lock()
	if v.EnrollStatus == contract.AgentActive {
		v.pubs[fp] = pub
	}
	st := v.EnrollStatus
	v.mu.Unlock()
	JSON(w, 200, contract.EnrollResponse{AgentID: "agt_test", Fingerprint: fp, Status: st})
}

func (v *Vault) session(w http.ResponseWriter, r *http.Request) {
	var req contract.SessionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeInvalidRequest, "bad body"))
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	pub, ok := v.pubs[req.KeyFP]
	if !ok {
		code := contract.CodeNotEnrolled
		if v.EnrollStatus == contract.AgentPending {
			code = contract.CodeEnrollmentPending
		}
		contract.WriteProblem(w, contract.NewProblem(code, ""))
		return
	}
	if !ed25519.Verify(pub, contract.SessionSigningString(req.KeyFP, req.TS, req.Nonce), req.Signature) ||
		abs(time.Now().Unix()-req.TS) > int64(contract.SignatureMaxSkew/time.Second) {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeBadSignature, "session signature invalid"))
		return
	}
	v.seq++
	v.sessions++
	tok := "tok_" + strings.Repeat("x", 8) + string(rune('a'+v.seq%26)) + time.Now().Format("150405.000000")
	exp := time.Now().Add(v.SessionLife)
	v.tokens[tok] = token{fp: req.KeyFP, exp: exp}
	JSON(w, 200, contract.SessionResponse{Token: tok, ExpiresAt: exp})
}

func abs(n int64) int64 {
	if n < 0 {
		return -n
	}
	return n
}

// authenticate verifies Authorization + Tailvault-Signature exactly as
// internal/authn does: token known and live, signature over
// RequestSigningString by the key the token is bound to, ±60s skew, nonce
// never seen before.
func (v *Vault) authenticate(r *http.Request) (string, error) {
	tok, ok := contract.ParseAuthorization(r.Header.Get("Authorization"))
	if !ok {
		return "", contract.NewProblem(contract.CodeSessionExpired, "missing token")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	t, ok := v.tokens[tok]
	if !ok || time.Now().After(t.exp) {
		return "", contract.NewProblem(contract.CodeSessionExpired, "unknown or expired token")
	}
	sh, err := contract.ParseSignatureHeader(r.Header.Get(contract.HeaderSignature))
	if err != nil {
		return "", contract.NewProblem(contract.CodeBadSignature, err.Error())
	}
	if abs(time.Now().Unix()-sh.TS) > int64(contract.SignatureMaxSkew/time.Second) {
		return "", contract.NewProblem(contract.CodeBadSignature, "timestamp skew")
	}
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	msg := contract.RequestSigningString(r.Method, r.URL.RequestURI(), body, tok, sh.TS, sh.Nonce)
	if !ed25519.Verify(v.pubs[t.fp], msg, sh.Sig) {
		return "", contract.NewProblem(contract.CodeBadSignature, "signature does not match request")
	}
	nk := t.fp + "|" + sh.Nonce
	if v.nonces[nk] {
		return "", contract.NewProblem(contract.CodeBadSignature, "nonce replayed")
	}
	v.nonces[nk] = true
	return t.fp, nil
}
