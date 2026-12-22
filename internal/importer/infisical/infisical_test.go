// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package infisical_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/importer/infisical"
)

const (
	testCookie = "cookie-value-123"
	cid        = "client-id-1"
	csecret    = "client-secret-SHOULD-NEVER-PRINT"
	token      = "access-token-SHOULD-NEVER-PRINT"
)

type isecret struct {
	ID, Key, Value, Path, Type string
	Version                    int
	Hidden                     bool
}

// mockInfisical implements the two Infisical endpoints the importer uses.
type mockInfisical struct {
	mu      sync.Mutex
	secrets []isecret
	logins  int
	srv     *httptest.Server
}

func newMockInfisical(t *testing.T, s []isecret) *mockInfisical {
	m := &mockInfisical{secrets: s}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/auth/universal-auth/login", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			ClientID     string `json:"clientId"`
			ClientSecret string `json:"clientSecret"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b.ClientID != cid || b.ClientSecret != csecret {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"invalid credentials"}`))
			return
		}
		m.mu.Lock()
		m.logins++
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"accessToken": token, "expiresIn": 7200, "tokenType": "Bearer"})
	})
	mux.HandleFunc("/api/v3/secrets/raw", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"bad token"}`))
			return
		}
		q := r.URL.Query()
		if q.Get("workspaceId") != "proj1" || q.Get("environment") != "prod" || q.Get("recursive") != "true" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found"}`))
			return
		}
		if q.Get("expandSecretReferences") != "true" { // unexpanded ${...} templates must never be imported
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"message":"importer must request expandSecretReferences=true"}`))
			return
		}
		base := q.Get("secretPath")
		var out []map[string]any
		m.mu.Lock()
		for _, s := range m.secrets {
			if base != "/" && !strings.HasPrefix(s.Path, base) {
				continue
			}
			typ := s.Type
			if typ == "" {
				typ = "shared"
			}
			out = append(out, map[string]any{"id": s.ID, "version": s.Version, "type": typ, "secretKey": s.Key, "secretValue": s.Value, "secretPath": s.Path, "secretValueHidden": s.Hidden})
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"secrets": out, "imports": []any{}})
	})
	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

// fakeVault implements the operator secrets API in memory.
type fakeVault struct {
	mu      sync.Mutex
	secrets map[string]*vaultSecret
	creates int
	srv     *httptest.Server
}

type vaultSecret struct {
	contract.Secret
	value string
}

func newFakeVault(t *testing.T) *fakeVault {
	v := &fakeVault{secrets: map[string]*vaultSecret{}}
	problem := func(w http.ResponseWriter, code contract.ErrorCode, status int, detail string) {
		p := contract.NewProblem(code, detail)
		p.Status = status
		w.Header().Set("Content-Type", contract.ProblemContentType)
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(p)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(contract.OperatorCookie); err != nil || c.Value != testCookie {
			problem(w, contract.CodeNotGranted, 401, "no session")
			return
		}
		v.mu.Lock()
		defer v.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			out := []contract.Secret{}
			for p, s := range v.secrets {
				if strings.HasPrefix(p, r.URL.Query().Get("prefix")) {
					out = append(out, s.Secret)
				}
			}
			_ = json.NewEncoder(w).Encode(out)
		case http.MethodPost:
			var req struct {
				Path     string              `json:"path"`
				Kind     contract.SecretKind `json:"kind"`
				Value    string              `json:"value"`
				Metadata map[string]any      `json:"metadata"`
			}
			if json.NewDecoder(r.Body).Decode(&req) != nil || req.Value == "" {
				problem(w, contract.CodeInvalidRequest, 400, "bad body")
				return
			}
			if _, dup := v.secrets[req.Path]; dup {
				problem(w, contract.CodeInvalidRequest, 400, "a secret already exists at that path; rotate it instead")
				return
			}
			v.creates++
			s := &vaultSecret{Secret: contract.Secret{ID: "sec_" + req.Path, Path: req.Path, Kind: req.Kind, CurrentVersion: 1, Metadata: req.Metadata}, value: req.Value}
			v.secrets[req.Path] = s
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(s.Secret)
		}
	})
	v.srv = httptest.NewServer(mux)
	t.Cleanup(v.srv.Close)
	return v
}

func (v *fakeVault) paths() map[string]string {
	v.mu.Lock()
	defer v.mu.Unlock()
	m := map[string]string{}
	for p, s := range v.secrets {
		m[p] = s.value
	}
	return m
}

var baseSecrets = []isecret{
	{ID: "i1", Key: "DATABASE_URL", Value: "postgres://u:pw1@h/db", Path: "/", Version: 3},
	{ID: "i2", Key: "STRIPE_KEY", Value: "sk_live_abc", Path: "/payments", Version: 1},
	{ID: "i3", Key: "TOKEN", Value: "tok-deep", Path: "/a/b", Version: 7},
}

type harness struct {
	inf *mockInfisical
	v   *fakeVault
}

func (h harness) run(t *testing.T, extra ...string) (stdout, stderr string, err error) {
	t.Helper()
	var so, se bytes.Buffer
	env := map[string]string{
		infisical.EnvClientID: cid, infisical.EnvClientSecret: csecret,
		infisical.EnvSiteURL: h.inf.srv.URL, "TAILVAULT_OPERATOR_COOKIE": testCookie,
		contract.EnvURL: h.v.srv.URL, contract.EnvConfigDir: t.TempDir(),
	}
	c := infisical.CLI{Stdout: &so, Stderr: &se, Getenv: func(k string) string { return env[k] }}
	args := append([]string{"--project", "proj1", "--env", "prod"}, extra...)
	err = c.Run(context.Background(), args)
	return so.String(), se.String(), err
}

func newHarness(t *testing.T, s []isecret) harness {
	return harness{newMockInfisical(t, s), newFakeVault(t)}
}

func TestImportsProjectEnvPathToNames(t *testing.T) {
	h := newHarness(t, baseSecrets)
	out, _, err := h.run(t)
	if err != nil {
		t.Fatal(err)
	}
	got := h.v.paths()
	want := map[string]string{
		"proj1/prod/DATABASE_URL":        "postgres://u:pw1@h/db",
		"proj1/prod/payments/STRIPE_KEY": "sk_live_abc",
		"proj1/prod/a/b/TOKEN":           "tok-deep",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for p, val := range want {
		if got[p] != val {
			t.Errorf("%s = %q, want %q", p, got[p], val)
		}
	}
	md := h.v.secrets["proj1/prod/a/b/TOKEN"].Metadata
	if md["source"] != "infisical" || md["infisical_id"] != "i3" || md["infisical_version"] != float64(7) && md["infisical_version"] != 7 {
		t.Errorf("metadata %v", md)
	}
	if !strings.Contains(out, "3 created") {
		t.Errorf("summary missing: %q", out)
	}
	// --name and --path
	h2 := newHarness(t, baseSecrets)
	if _, _, err := h2.run(t, "--path", "/payments", "--name", "acme/billing", "--kind", "api_key"); err != nil {
		t.Fatal(err)
	}
	g := h2.v.paths()
	if len(g) != 1 || g["acme/billing/prod/payments/STRIPE_KEY"] != "sk_live_abc" {
		t.Fatalf("got %v", g)
	}
	if h2.v.secrets["acme/billing/prod/payments/STRIPE_KEY"].Kind != contract.SecretAPIKey {
		t.Error("kind not applied")
	}
}

func TestDryRunDiff(t *testing.T) {
	h := newHarness(t, baseSecrets)
	out, errOut, err := h.run(t, "--dry-run")
	if err != nil {
		t.Fatal(err)
	}
	if len(h.v.paths()) != 0 || h.v.creates != 0 {
		t.Fatal("dry run wrote to the vault")
	}
	for _, want := range []string{"+ proj1/prod/DATABASE_URL", "+ proj1/prod/payments/STRIPE_KEY", "+ proj1/prod/a/b/TOKEN", "3 would create"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	for _, leak := range leaks() {
		if strings.Contains(out+errOut, leak) {
			t.Errorf("output leaks %q", leak)
		}
	}
	// after a real import, the dry-run diff shows nothing left to do
	if _, _, err := h.run(t); err != nil {
		t.Fatal(err)
	}
	out, _, err = h.run(t, "--dry-run")
	if err != nil || strings.Contains(out, "+ ") || !strings.Contains(out, "3 unchanged") {
		t.Fatalf("diff after import: %v\n%s", err, out)
	}
}

func TestIdempotentRerun(t *testing.T) {
	h := newHarness(t, baseSecrets)
	if _, _, err := h.run(t); err != nil {
		t.Fatal(err)
	}
	before := h.v.paths()
	for i := 0; i < 2; i++ {
		out, _, err := h.run(t)
		if err != nil {
			t.Fatal(err)
		}
		if h.v.creates != 3 || !strings.Contains(out, "3 unchanged") || strings.Contains(out, "created") {
			t.Fatalf("run %d: creates=%d\n%s", i+2, h.v.creates, out)
		}
	}
	// A new upstream secret is the only thing a later run adds; a changed
	// upstream value is reported, never overwritten.
	h.inf.mu.Lock()
	h.inf.secrets = append(h.inf.secrets, isecret{ID: "i4", Key: "NEW", Value: "n", Path: "/", Version: 1})
	h.inf.secrets[0].Value, h.inf.secrets[0].Version = "changed", 4
	h.inf.mu.Unlock()
	out, _, err := h.run(t)
	if err != nil {
		t.Fatal(err)
	}
	after := h.v.paths()
	if h.v.creates != 4 || after["proj1/prod/NEW"] != "n" || after["proj1/prod/DATABASE_URL"] != before["proj1/prod/DATABASE_URL"] {
		t.Fatalf("creates=%d after=%v", h.v.creates, after)
	}
	if !strings.Contains(out, "version 4") {
		t.Errorf("upstream drift not reported:\n%s", out)
	}
}

func TestConflictNotOverwritten(t *testing.T) {
	h := newHarness(t, baseSecrets)
	h.v.secrets["proj1/prod/DATABASE_URL"] = &vaultSecret{Secret: contract.Secret{ID: "x", Path: "proj1/prod/DATABASE_URL"}, value: "mine"}
	// same path, imported from a different Infisical secret id
	h.v.secrets["proj1/prod/payments/STRIPE_KEY"] = &vaultSecret{Secret: contract.Secret{ID: "y", Path: "proj1/prod/payments/STRIPE_KEY",
		Metadata: map[string]any{"source": "infisical", "infisical_id": "other"}}, value: "theirs"}
	out, _, err := h.run(t)
	if err != nil {
		t.Fatal(err)
	}
	got := h.v.paths()
	if got["proj1/prod/DATABASE_URL"] != "mine" || got["proj1/prod/payments/STRIPE_KEY"] != "theirs" {
		t.Fatalf("overwritten: %v", got)
	}
	if got["proj1/prod/a/b/TOKEN"] != "tok-deep" || strings.Count(out, "(conflict:") != 2 {
		t.Fatalf("out:\n%s", out)
	}
}

func TestSkipsUnimportable(t *testing.T) {
	h := newHarness(t, []isecret{
		{ID: "a", Key: "OK", Value: "v", Path: "/"},
		{ID: "b", Key: "BAD NAME", Value: "v", Path: "/"},
		{ID: "c", Key: "EMPTY", Value: "", Path: "/"},
		{ID: "d", Key: "MINE", Value: "personal", Path: "/", Type: "personal"},
		{ID: "e", Key: "X", Value: "v", Path: "/we ird"},
		{ID: "f", Key: "..", Value: "v", Path: "/"},
		{ID: "g", Key: "HUGE", Value: strings.Repeat("x", 65537), Path: "/"},
		{ID: "h", Key: "HIDDEN", Value: "<hidden-mask-placeholder>", Path: "/", Hidden: true},
	})
	out, _, err := h.run(t)
	if err != nil {
		t.Fatal(err)
	}
	got := h.v.paths()
	if len(got) != 1 || got["proj1/prod/OK"] != "v" {
		t.Fatalf("got %v", got)
	}
	if strings.Count(out, "skip:") != 6 || strings.Contains(out, "personal") || !strings.Contains(out, "value hidden by Infisical") {
		t.Fatalf("out:\n%s", out)
	}
}

func TestJSONReport(t *testing.T) {
	h := newHarness(t, baseSecrets)
	var so, se bytes.Buffer
	env := map[string]string{infisical.EnvClientID: cid, infisical.EnvClientSecret: csecret, infisical.EnvSiteURL: h.inf.srv.URL,
		"TAILVAULT_OPERATOR_COOKIE": testCookie, contract.EnvURL: h.v.srv.URL, contract.EnvConfigDir: t.TempDir()}
	c := infisical.CLI{Stdout: &so, Stderr: &se, JSON: true, Getenv: func(k string) string { return env[k] }}
	if err := c.Run(context.Background(), []string{"--project", "proj1", "--env", "prod", "--dry-run"}); err != nil {
		t.Fatal(err)
	}
	var rep infisical.Report
	if err := json.Unmarshal(so.Bytes(), &rep); err != nil || !rep.DryRun || rep.Counts["create"] != 3 || len(rep.Items) != 3 {
		t.Fatalf("%v %s", err, so.String())
	}
	for _, leak := range leaks() {
		if strings.Contains(so.String()+se.String(), leak) {
			t.Errorf("json dry-run output leaks %q", leak)
		}
	}
	// and a real (non-dry) JSON run
	so.Reset()
	se.Reset()
	if err := c.Run(context.Background(), []string{"--project", "proj1", "--env", "prod"}); err != nil {
		t.Fatal(err)
	}
	for _, leak := range leaks() {
		if strings.Contains(so.String()+se.String(), leak) {
			t.Errorf("json real-run output leaks %q", leak)
		}
	}
}

// leaks lists every sensitive string that must never appear in output: all
// fixture secret values plus the credentials.
func leaks() []string {
	l := []string{csecret, token, testCookie}
	for _, s := range baseSecrets {
		l = append(l, s.Value)
	}
	return l
}

func TestErrorsNeverLeakCredentials(t *testing.T) {
	h := newHarness(t, baseSecrets)
	// wrong project -> Infisical 404
	var so, se bytes.Buffer
	env := map[string]string{infisical.EnvClientID: cid, infisical.EnvClientSecret: csecret, infisical.EnvSiteURL: h.inf.srv.URL,
		"TAILVAULT_OPERATOR_COOKIE": testCookie, contract.EnvURL: h.v.srv.URL, contract.EnvConfigDir: t.TempDir()}
	c := infisical.CLI{Stdout: &so, Stderr: &se, Getenv: func(k string) string { return env[k] }}
	err := c.Run(context.Background(), []string{"--project", "nope", "--env", "prod"})
	if err == nil {
		t.Fatal("want error")
	}
	for _, leak := range []string{csecret, token, testCookie} {
		if strings.Contains(err.Error()+so.String()+se.String(), leak) {
			t.Errorf("leaks %q", leak)
		}
	}
	// missing operator session
	env["TAILVAULT_OPERATOR_COOKIE"] = ""
	if err := c.Run(context.Background(), []string{"--project", "proj1", "--env", "prod"}); err == nil || contract.AsProblem(err).Code != contract.CodeNotGranted {
		t.Fatalf("got %v", err)
	}
	// wrong cookie -> vault rejects, nothing created
	env["TAILVAULT_OPERATOR_COOKIE"] = "wrong"
	if err := c.Run(context.Background(), []string{"--project", "proj1", "--env", "prod"}); err == nil {
		t.Fatal("want vault error")
	}
	if h.v.creates != 0 {
		t.Fatal("created with bad cookie")
	}
	// missing identity
	env[infisical.EnvClientSecret] = ""
	if err := c.Run(context.Background(), []string{"--project", "proj1", "--env", "prod"}); err == nil {
		t.Fatal("want missing identity error")
	}
}

func TestPlainHTTPToRemoteInfisicalRefused(t *testing.T) {
	if _, err := infisical.NewClient("http://infisical.example.com", cid, csecret, nil); err == nil {
		t.Fatal("http to a remote host must be refused")
	}
	if _, err := infisical.NewClient("https://infisical.example.com/", cid, csecret, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := infisical.NewClient("http://127.0.0.1:8080", cid, csecret, nil); err != nil {
		t.Fatal(err)
	}
}

func TestInfisicalRedirectNotFollowed(t *testing.T) {
	var hit bool
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer evil.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	c, err := infisical.NewClient(redir.URL, cid, csecret, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Fetch(context.Background(), "p", "prod", "/"); err == nil {
		t.Fatal("want error")
	}
	if hit {
		t.Fatal("followed redirect with credentials")
	}
}

func TestSecretTypesDoNotPrintValue(t *testing.T) {
	s := infisical.Secret{Key: "K", Value: "topsecret"}
	if strings.Contains(s.String()+strings.TrimSpace(strings.Repeat(" ", 0)), "topsecret") {
		t.Fatal("String leaks")
	}
	r := infisical.CreateRequest{Path: "p", Value: "topsecret"}
	if strings.Contains(r.String(), "topsecret") {
		t.Fatal("CreateRequest leaks")
	}
}

func TestUsageErrors(t *testing.T) {
	var so, se bytes.Buffer
	c := infisical.CLI{Stdout: &so, Stderr: &se, Getenv: func(string) string { return "" }}
	for _, args := range [][]string{{}, {"--project", "p"}, {"--env", "e"}, {"--project", "p", "--env", "e", "extra"}, {"--bogus"}} {
		if err := c.Run(context.Background(), args); err == nil {
			t.Errorf("%v: want usage error", args)
		}
	}
}
