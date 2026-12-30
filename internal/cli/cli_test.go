// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	apispec "github.com/ffl-labs/tailvault/api"
	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/cli/clitest"
	"github.com/ffl-labs/tailvault/internal/contract"
)

const (
	canary       = "lease-CANARY-pw-9f8e7d6c"
	operatorCook = "op-cookie-VALUE-123"
)

// rig is one CLI invocation environment against a fake vault.
type rig struct {
	t      *testing.T
	v      *clitest.Vault
	dir    string
	env    map[string]string
	base   []string
	stdout *bytes.Buffer
	stderr *bytes.Buffer
	stdin  string
	json   bool
	ctx    context.Context
	tweak  func(*cli.Env) // optional per-test Env adjustments
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, v: clitest.New(t), dir: filepath.Join(t.TempDir(), "cfg")}
	r.v.OperatorCookie = operatorCook
	r.env = map[string]string{contract.EnvConfigDir: r.dir, contract.EnvURL: r.v.URL()}
	r.base = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}
	return r
}

func (r *rig) run(fn func(*cli.Env, []string) error, args ...string) error {
	r.t.Helper()
	r.stdout, r.stderr = &bytes.Buffer{}, &bytes.Buffer{}
	e := &cli.Env{
		Ctx: r.ctxOr(), Stdin: strings.NewReader(r.stdin), Stdout: r.stdout, Stderr: r.stderr, JSON: r.json,
		Getenv:  func(k string) string { return r.env[k] },
		Environ: func() []string { return append(append([]string{}, r.base...), envList(r.env)...) },
		Sleep:   func(context.Context, time.Duration) {},
	}
	if r.tweak != nil {
		r.tweak(e)
	}
	return fn(e, args)
}

func envList(m map[string]string) []string {
	var out []string
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	return out
}

// enrolled enrolls through the CLI against an auto-approving server and
// returns the agent public key.
func (r *rig) enrolled() {
	r.t.Helper()
	r.v.EnrollStatus = contract.AgentActive
	if err := r.run(cli.RunEnroll, "--profile", "builder"); err != nil {
		r.t.Fatalf("enroll: %v", err)
	}
}

func problemOf(t *testing.T, err error) *contract.Problem {
	t.Helper()
	var p *contract.Problem
	if !errors.As(err, &p) {
		t.Fatalf("want *contract.Problem, got %T %v", err, err)
	}
	return p
}

// ---- OpenAPI schema validation ----

var (
	specOnce sync.Once
	specC    *jsonschema.Compiler
	specErr  error
)

const specURL = "https://tailvault.test/openapi.json"

func validate(t *testing.T, body []byte, schema string) {
	t.Helper()
	specOnce.Do(func() {
		var y any
		if specErr = yaml.Unmarshal(apispec.YAML, &y); specErr != nil {
			return
		}
		b, _ := json.Marshal(y)
		var doc map[string]any
		_ = json.Unmarshal(b, &doc)
		specC = jsonschema.NewCompiler()
		specC.AssertFormat()
		specErr = specC.AddResource(specURL, doc)
	})
	if specErr != nil {
		t.Fatal(specErr)
	}
	sc, err := specC.Compile(specURL + "#/components/schemas/" + schema)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, body)
	}
	if err := sc.Validate(v); err != nil {
		t.Errorf("output violates %s schema: %v\n%s", schema, err, body)
	}
}

func jsonLines(t *testing.T, b []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		if len(l) > 0 {
			out = append(out, l)
		}
	}
	return out
}

// ---- fixtures ----

func okLease(name string) contract.Lease {
	return contract.Lease{ID: "lse_1", AgentID: "agt_test", Name: name, Kind: contract.LeaseDynamic, Target: "db.internal/analytics",
		ExternalRef: "tv_abc", Status: contract.LeaseActive, IssuedAt: time.Now().UTC(), ExpiresAt: time.Now().Add(30 * time.Minute).UTC()}
}

func (r *rig) serveFixtures() {
	r.v.Agent("GET /v1/whoami", func(w http.ResponseWriter, _ *http.Request, _ string) {
		exp := time.Now().Add(10 * time.Minute).UTC()
		clitest.JSON(w, 200, contract.WhoAmI{Kind: contract.CallerAgent, Agent: "agt_test", Profile: "builder", Node: "node-1",
			Tags:     []string{"tag:agent-test"},
			Services: []contract.ServiceCapability{{Name: "github", BaseURL: "https://tailvault.test/b/github", Allowed: []string{"GET /repos/acme/**"}, NeedsApproval: []string{"DELETE /repos/**"}}},
			Leases: []contract.LeaseCapability{{Name: "pg-analytics", Mode: contract.LeaseDynamic, TTL: contract.Duration(30 * time.Minute), Approve: false,
				Command: "tailvault run --lease pg-analytics -- psql"}},
			SessionExpiresAt: &exp})
	})
	r.v.Agent("GET /v1/services", func(w http.ResponseWriter, _ *http.Request, _ string) {
		clitest.JSON(w, 200, []contract.ServiceCapability{{Name: "github", BaseURL: "https://tailvault.test/b/github", Allowed: []string{"GET /repos/acme/**"}, NeedsApproval: []string{}}})
	})
}

// ---- tests ----

func TestEnrollGeneratesKeyAndRegisters(t *testing.T) {
	r := newRig(t)
	r.json = true
	if err := r.run(cli.RunEnroll, "--profile", "builder", "--name", "laptop"); err != nil {
		t.Fatal(err)
	}
	validate(t, r.stdout.Bytes(), "EnrollResponse")
	var res cli.EnrollResult
	_ = json.Unmarshal(r.stdout.Bytes(), &res)
	if res.Status != "pending" || !res.NewKey || res.Keystore != "file" || !strings.HasPrefix(res.Fingerprint, "SHA256:") {
		t.Fatalf("result %+v", res)
	}
	if !strings.Contains(res.Next, res.Fingerprint) {
		t.Errorf("pending enrollment must tell the user which fingerprint to approve: %q", res.Next)
	}
	for _, f := range []string{"agent.key", "config.json"} {
		st, err := os.Stat(filepath.Join(r.dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v, want 0600", f, st.Mode().Perm())
		}
	}
	if st, _ := os.Stat(r.dir); st.Mode().Perm() != 0o700 {
		t.Errorf("config dir mode %v, want 0700", st.Mode().Perm())
	}
	// Re-enrolling reuses the key (same fingerprint) unless --new-key.
	if err := r.run(cli.RunEnroll, "--profile", "builder"); err != nil {
		t.Fatal(err)
	}
	var again cli.EnrollResult
	_ = json.Unmarshal(r.stdout.Bytes(), &again)
	if again.Fingerprint != res.Fingerprint || again.NewKey {
		t.Errorf("key was not reused: %+v", again)
	}
	if err := r.run(cli.RunEnroll, "--profile", "builder", "--new-key"); err != nil {
		t.Fatal(err)
	}
	var fresh cli.EnrollResult
	_ = json.Unmarshal(r.stdout.Bytes(), &fresh)
	if fresh.Fingerprint == res.Fingerprint || !fresh.NewKey {
		t.Errorf("--new-key kept the old key")
	}
	// The private key is never sent.
	for _, q := range r.v.Requests() {
		if len(q.Body) > 0 && bytes.Contains(q.Body, []byte("private")) {
			t.Error("request body mentions a private key")
		}
	}
}

func TestPendingEnrollmentGivesNextAction(t *testing.T) {
	r := newRig(t) // server leaves the enrollment pending
	if err := r.run(cli.RunEnroll, "--profile", "builder"); err != nil {
		t.Fatal(err)
	}
	err := r.run(cli.RunWhoami)
	p := problemOf(t, err)
	if p.Code != contract.CodeEnrollmentPending || p.NextAction == nil || !strings.Contains(p.NextAction.Command, "SHA256:") {
		t.Fatalf("got %+v", p)
	}
	if p.Code.ExitCode() != 12 {
		t.Errorf("exit %d", p.Code.ExitCode())
	}
}

func TestNotEnrolledWithoutKey(t *testing.T) {
	r := newRig(t)
	p := problemOf(t, r.run(cli.RunWhoami))
	if p.Code != contract.CodeNotEnrolled || p.NextAction == nil || p.NextAction.Kind != "enroll" {
		t.Fatalf("got %+v", p)
	}
	if r.v.Count("POST", "/v1/auth/session") != 0 {
		t.Error("contacted the server without a key")
	}
}

func TestNotEnrolledWithoutKeyUsesServerCommand(t *testing.T) {
	r := newRig(t)
	r.v.Public("GET /v1/whoami", func(w http.ResponseWriter, _ *http.Request) {
		p := contract.NewProblem(contract.CodeNotEnrolled, "this node has no enrolled agent key")
		p.NextAction = &contract.NextAction{Kind: "enroll", Command: "tailvault enroll --profile claude-code-builder"}
		w.Header().Set("Content-Type", contract.ProblemContentType)
		w.WriteHeader(401)
		_ = json.NewEncoder(w).Encode(p)
	})
	p := problemOf(t, r.run(cli.RunWhoami))
	if p.Code != contract.CodeNotEnrolled || p.NextAction == nil || p.NextAction.Command != "tailvault enroll --profile claude-code-builder" {
		t.Fatalf("got %+v", p)
	}
}

func TestNotEnrolledServerPlaceholderKeepsConfiguredProfile(t *testing.T) {
	r := newRig(t)
	if err := os.MkdirAll(r.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.dir, "config.json"), []byte(`{"profile":"revealer"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.v.Public("GET /v1/whoami", func(w http.ResponseWriter, _ *http.Request) {
		p := contract.NewProblem(contract.CodeNotEnrolled, "this node has no enrolled agent key")
		p.NextAction = &contract.NextAction{Kind: "enroll", Command: "tailvault enroll --profile <profile>"}
		w.Header().Set("Content-Type", contract.ProblemContentType)
		w.WriteHeader(401)
		_ = json.NewEncoder(w).Encode(p)
	})
	p := problemOf(t, r.run(cli.RunWhoami))
	if p.NextAction == nil || p.NextAction.Command != "tailvault enroll --profile revealer" {
		t.Fatalf("got %+v", p)
	}
}

func TestNotEnrolledWithoutKeyServerDownFallsBackToPlaceholder(t *testing.T) {
	r := newRig(t)
	r.env[contract.EnvURL] = "http://127.0.0.1:1"
	p := problemOf(t, r.run(cli.RunWhoami))
	want := `tailvault enroll http://127.0.0.1:1 --template builder-namespace-only --reason "..."`
	if p.NextAction == nil || p.NextAction.Command != want {
		t.Fatalf("got %+v, want %s", p, want)
	}
}

// A server that only has the placeholder (no granted profile) and a CLI with no configured profile
// give the one-request command with this vault's URL, never the legacy `--profile <profile>`.
func TestNotEnrolledServerPlaceholderWithoutProfileUsesOneRequestFlow(t *testing.T) {
	r := newRig(t)
	r.v.Public("GET /v1/whoami", func(w http.ResponseWriter, _ *http.Request) {
		p := contract.NewProblem(contract.CodeNotEnrolled, "this node has no enrolled agent key")
		p.NextAction = &contract.NextAction{Kind: "enroll", Command: `tailvault enroll <vault-url> --template builder-namespace-only --reason "..."`}
		w.Header().Set("Content-Type", contract.ProblemContentType)
		w.WriteHeader(401)
		_ = json.NewEncoder(w).Encode(p)
	})
	p := problemOf(t, r.run(cli.RunWhoami))
	want := "tailvault enroll " + r.v.URL() + ` --template builder-namespace-only --reason "..."`
	if p.NextAction == nil || p.NextAction.Command != want {
		t.Fatalf("got %+v, want %s", p, want)
	}
}

func TestRequestsAreSignedAndSessionIsReused(t *testing.T) {
	r := newRig(t)
	r.serveFixtures()
	r.enrolled()
	for i := 0; i < 3; i++ { // the fake server verifies every signature and rejects nonce replays
		if err := r.run(cli.RunWhoami); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if n := r.v.Sessions(); n != 1 {
		t.Errorf("%d sessions for 3 calls, want 1 (cached)", n)
	}
	// Token expired server-side: one transparent refresh, then success.
	r.v.ExpireTokens()
	if err := r.run(cli.RunWhoami); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
	if n := r.v.Sessions(); n != 2 {
		t.Errorf("%d sessions after expiry, want 2", n)
	}
	// Session cache is 0600.
	st, err := os.Stat(filepath.Join(r.dir, "session.json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("session cache: %v %v", st, err)
	}
	// Every authenticated request carried scheme + signature, never the key.
	for _, q := range r.v.Requests() {
		if q.Target == "/v1/whoami" {
			if !strings.HasPrefix(q.Header.Get("Authorization"), "Tailvault ") || q.Header.Get(contract.HeaderSignature) == "" {
				t.Errorf("unsigned whoami: %v", q.Header)
			}
		}
	}
}

func TestStolenSignatureCannotBeReplayedOnAnotherRequest(t *testing.T) {
	r := newRig(t)
	r.serveFixtures()
	r.enrolled()
	if err := r.run(cli.RunWhoami); err != nil {
		t.Fatal(err)
	}
	var captured clitest.Req
	for _, q := range r.v.Requests() {
		if q.Target == "/v1/whoami" {
			captured = q
		}
	}
	replay := func(method, target string) int {
		req, _ := http.NewRequest(method, r.v.URL()+target, nil)
		req.Header = captured.Header.Clone()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := replay("GET", "/v1/whoami"); c != http.StatusUnauthorized {
		t.Errorf("exact replay (same nonce) got %d, want 401", c)
	}
	if c := replay("GET", "/v1/services"); c != http.StatusUnauthorized {
		t.Errorf("signature reused on another path got %d, want 401", c)
	}
}

func TestKeyFileWithLoosePermissionsIsRefused(t *testing.T) {
	r := newRig(t)
	r.serveFixtures()
	r.enrolled()
	if err := os.Chmod(filepath.Join(r.dir, "agent.key"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := r.run(cli.RunWhoami)
	var xe *cli.ExitError
	if !errors.As(err, &xe) || !strings.Contains(xe.Msg, "chmod 600") {
		t.Fatalf("got %v", err)
	}
}

func TestKeychainBackendKeepsSeedOffArgv(t *testing.T) {
	r := newRig(t)
	r.v.EnrollStatus = contract.AgentActive
	var store []byte
	var argvs [][]string
	e := &cli.Env{Ctx: context.Background(), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, JSON: true,
		Getenv: func(k string) string { return r.env[k] },
		RunCmd: func(name string, stdin []byte, args ...string) ([]byte, error) {
			argvs = append(argvs, append([]string{name}, args...))
			if args[0] == "store" {
				store = append([]byte(nil), stdin...)
				return nil, nil
			}
			if store == nil {
				return nil, noMatch()
			}
			return store, nil
		}}
	if err := cli.RunEnroll(e, []string{"--profile", "builder", "--keystore", "keychain"}); err != nil {
		t.Fatal(err)
	}
	if len(store) == 0 {
		t.Fatal("key never reached the keychain")
	}
	if _, err := os.Stat(filepath.Join(r.dir, "agent.key")); err == nil {
		t.Error("key also written to a file")
	}
	for _, a := range argvs {
		if strings.Contains(strings.Join(a, " "), strings.TrimSpace(string(store))) {
			t.Fatalf("seed leaked into argv: %v", a)
		}
	}
	// The saved config remembers the keystore, so a later call loads from it.
	r.serveFixtures()
	e.Stdout = &bytes.Buffer{}
	if err := cli.RunWhoami(e, nil); err != nil {
		t.Fatalf("whoami via keychain key: %v", err)
	}
}

// noMatch is what secret-tool's lookup does when nothing is stored: exit 1.
func noMatch() error { return exec.Command("sh", "-c", "exit 1").Run() }

// ctxOr returns the test-supplied command context (for interrupt tests), or Background.
func (r *rig) ctxOr() context.Context {
	if r.ctx != nil {
		return r.ctx
	}
	return context.Background()
}
