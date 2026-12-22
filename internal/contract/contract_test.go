// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract_test

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

func TestErrorCodeSetIsClosedAndConsistent(t *testing.T) {
	spec := []string{"not_granted", "not_enrolled", "enrollment_pending", "session_expired", "bad_signature",
		"service_unknown", "method_not_allowed", "path_not_allowed", "rate_limited", "pending_approval",
		"approval_denied", "upstream_blocked", "upstream_error", "sealed", "lease_unavailable"}
	have := map[string]bool{}
	exits := map[int]bool{}
	for _, c := range contract.ErrorCodes() {
		have[string(c)] = true
		if !c.Valid() || c.HTTPStatus() == 0 || c.Title() == "" {
			t.Errorf("code %s incomplete", c)
		}
		if exits[c.ExitCode()] || c.ExitCode() < 10 {
			t.Errorf("code %s has bad/duplicate exit code %d", c, c.ExitCode())
		}
		exits[c.ExitCode()] = true
		if back, ok := contract.CodeForExit(c.ExitCode()); !ok || back != c {
			t.Errorf("CodeForExit(%d) = %s, want %s", c.ExitCode(), back, c)
		}
		if !strings.HasPrefix(c.TypeURI(), "https://tailvault/errors/") {
			t.Errorf("bad type URI %s", c.TypeURI())
		}
	}
	for _, s := range spec {
		if !have[s] {
			t.Errorf("spec code %s missing", s)
		}
	}
	if contract.ErrorCode("made_up").Valid() {
		t.Error("unknown code must be invalid")
	}
}

func TestProblemRendering(t *testing.T) {
	p := contract.NewProblem(contract.CodeRateLimited, "slow down")
	p.RetryAfterS = 7
	p.NextAction = &contract.NextAction{Kind: "retry"}
	rec := httptest.NewRecorder()
	contract.WriteProblem(rec, p)
	if rec.Code != 429 || rec.Header().Get("Content-Type") != contract.ProblemContentType || rec.Header().Get("Retry-After") != "7" {
		t.Fatalf("bad response: %d %v", rec.Code, rec.Header())
	}
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"type", "title", "status", "code", "retryable", "retry_after_s", "next_action"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing member %q", k)
		}
	}
}

func TestAsProblemDoesNotLeakForeignErrors(t *testing.T) {
	p := contract.AsProblem(errors.New("dsn=postgres://admin:hunter2@db"))
	if p.Code != contract.CodeInternal || strings.Contains(p.Error(), "hunter2") {
		t.Fatalf("leaked: %v", p)
	}
	wrapped := errors.Join(errors.New("ctx"), contract.NewProblem(contract.CodeSealed, ""))
	if contract.CodeOf(wrapped) != contract.CodeSealed || !errors.Is(wrapped, contract.NewProblem(contract.CodeSealed, "x")) {
		t.Fatal("wrapped problem not recognised")
	}
}

func TestSignatureHeaderRoundTrip(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	fp := contract.KeyFingerprint(pub)
	msg := contract.RequestSigningString("get", "/v1/whoami?x=1", nil, "tok", 1700000000, "nonce123")
	h := contract.SignatureHeader{TS: 1700000000, Nonce: "nonce123", Sig: ed25519.Sign(priv, msg)}
	got, err := contract.ParseSignatureHeader(h.Format())
	if err != nil || got.TS != h.TS || got.Nonce != h.Nonce || !ed25519.Verify(pub, msg, got.Sig) {
		t.Fatalf("round trip failed: %+v %v", got, err)
	}
	if !strings.HasPrefix(fp, "SHA256:") {
		t.Fatal(fp)
	}
	for _, bad := range []string{"", "t=1,n=a", "t=x,n=a,s=AAAA", "t=1,n=,s=" + h.Format()[len(h.Format())-86:]} {
		if _, err := contract.ParseSignatureHeader(bad); err == nil {
			t.Errorf("%q should not parse", bad)
		}
	}
	// signing string binds method, target, body and token
	base := string(contract.RequestSigningString("GET", "/a", []byte("b"), "t", 1, "n"))
	for name, other := range map[string][]byte{
		"method": contract.RequestSigningString("POST", "/a", []byte("b"), "t", 1, "n"),
		"target": contract.RequestSigningString("GET", "/b", []byte("b"), "t", 1, "n"),
		"body":   contract.RequestSigningString("GET", "/a", []byte("c"), "t", 1, "n"),
		"token":  contract.RequestSigningString("GET", "/a", []byte("b"), "u", 1, "n"),
		"ts":     contract.RequestSigningString("GET", "/a", []byte("b"), "t", 2, "n"),
		"nonce":  contract.RequestSigningString("GET", "/a", []byte("b"), "t", 1, "m"),
	} {
		if string(other) == base {
			t.Errorf("signing string does not bind %s", name)
		}
	}
}

func TestParseAuthorization(t *testing.T) {
	if tok, ok := contract.ParseAuthorization("Tailvault abc"); !ok || tok != "abc" {
		t.Fatal("valid header rejected")
	}
	for _, bad := range []string{"", "Bearer abc", "Tailvault", "Tailvault  ", "Latch abc"} {
		if _, ok := contract.ParseAuthorization(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSecretAADUnambiguous(t *testing.T) {
	ts := time.Unix(100, 5)
	a := contract.SecretAAD("ab", 1, "c", ts)
	b := contract.SecretAAD("a", 1, "bc", ts)
	if string(a) == string(b) {
		t.Fatal("AAD fields must be length-prefixed")
	}
	if string(a) == string(contract.SecretAAD("ab", 2, "c", ts)) || string(a) == string(contract.SecretAAD("ab", 1, "c", ts.Add(1))) {
		t.Fatal("AAD must bind version and created_at")
	}
}

func TestRateAndDurationParsing(t *testing.T) {
	r, err := contract.ParseRate("600/h")
	if err != nil || r.N != 600 || r.Per != time.Hour || r.String() != "600/h" {
		t.Fatalf("%+v %v", r, err)
	}
	for _, bad := range []string{"", "600", "0/h", "-1/h", "5/w", "x/h"} {
		if _, err := contract.ParseRate(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	var d contract.Duration
	if err := d.UnmarshalText([]byte("30m")); err != nil || d.D() != 30*time.Minute {
		t.Fatal("duration")
	}
}

func TestCallerGrantedProfilesAndMaterialZero(t *testing.T) {
	c := contract.Caller{Caps: map[string][]json.RawMessage{
		contract.CapAgent: {json.RawMessage(`{"profiles":["a","b"]}`), json.RawMessage(`{"profiles":["b","c"]}`)},
	}}
	if got := strings.Join(c.GrantedProfiles(), ","); got != "a,b,c" {
		t.Fatalf("got %s", got)
	}
	m := contract.Material{Env: map[string]string{"A": "b"}, Files: map[string][]byte{"f": []byte("xyz")}}
	f := m.Files["f"]
	m.Zero()
	if len(m.Env) != 0 || len(m.Files) != 0 || f[0] != 0 {
		t.Fatal("Zero did not clear material")
	}
}

func TestNoLatchNamingLeft(t *testing.T) {
	for _, s := range []string{contract.CapAgent, contract.CapKeyd, contract.TagServer, contract.TagKeyd, contract.AuthScheme,
		contract.HeaderSignature, contract.HeaderReason, contract.AuditKeyLabel, contract.PGRolePrefix, contract.ErrorTypeBase,
		contract.EnvData, contract.EnvKeydURL} {
		if strings.Contains(strings.ToLower(s), "latch") {
			t.Errorf("%q still uses Latch naming", s)
		}
	}
}
