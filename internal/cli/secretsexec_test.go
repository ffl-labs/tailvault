// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/cli/clitest"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// MIG-2 review fix #3: with only secrets (no leases) run replaces itself with
// the child, so a supervisor's MainPID is the real service. The hook stands in
// for execve(2); the values are in the exec'd environment and nowhere else.
func TestRunSecretsOnlyExecsChild(t *testing.T) {
	r := newRig(t)
	ss := &secretServer{}
	r.serveSecrets(ss)
	r.enrolled()
	var gotPath string
	var gotArgv, gotEnv []string
	r.tweak = func(e *cli.Env) {
		e.Exec = func(path string, argv, env []string) error {
			gotPath, gotArgv, gotEnv = path, argv, env
			return errors.New("exec stub")
		}
	}
	m := writeMapping(t, "API_TOKEN=shared/prod/dns/API_TOKEN\n")
	err := r.run(cli.RunRun, "--secrets-from", m, "--", "sh", "-c", "true")
	if ee, ok := err.(*cli.ExitError); !ok || ee.Code != 126 {
		t.Fatalf("exec failure must exit 126, got %#v", err)
	}
	if !strings.HasSuffix(gotPath, "/sh") || len(gotArgv) != 3 || gotArgv[0] != "sh" || gotArgv[2] != "true" {
		t.Fatalf("exec %q %q", gotPath, gotArgv)
	}
	found := false
	for _, kv := range gotEnv {
		if kv == "API_TOKEN="+secretCanary {
			found = true
		}
		if strings.HasPrefix(kv, cli.EnvOperatorCookie+"=") {
			t.Error("operator cookie reached the child")
		}
	}
	if !found {
		t.Fatal("value not in the exec'd environment")
	}
	for _, a := range gotArgv {
		if strings.Contains(a, secretCanary) {
			t.Fatal("value in argv")
		}
	}
	if strings.Contains(r.stdout.String()+r.stderr.String()+err.Error(), secretCanary) {
		t.Fatal("value leaked to output")
	}
}

// --json keeps the spawn path (the metadata line is printed after the fetch and
// the child must keep a clean stdout), so exec is not used.
func TestRunJSONSpawnsInsteadOfExec(t *testing.T) {
	r := newRig(t)
	r.serveSecrets(&secretServer{})
	r.enrolled()
	r.json = true
	r.tweak = func(e *cli.Env) {
		e.Exec = func(string, []string, []string) error { t.Error("exec used with --json"); return nil }
	}
	m := writeMapping(t, "API_TOKEN=shared/prod/dns/API_TOKEN\n")
	if err := r.run(cli.RunRun, "--secrets-from", m, "--", "sh", "-c", "echo $API_TOKEN"); err != nil {
		t.Fatal(err)
	}
	if r.stdout.String() != secretCanary+"\n" {
		t.Fatalf("child output %q", r.stdout.String())
	}
}

// A fake clock: Sleep advances it, so retry deadlines are reached without waiting.
type fakeClock struct {
	sleeps []time.Duration
}

func (f *fakeClock) tweak(e *cli.Env) {
	e.Sleep = func(_ context.Context, d time.Duration) { f.sleeps = append(f.sleeps, d) }
}

func serveEnvAfter(r *rig, failures int, fail *contract.Problem, calls *int) {
	r.v.Agent("POST /v1/agent/secret-env", func(w http.ResponseWriter, req *http.Request, _ string) {
		*calls++
		if *calls <= failures {
			contract.WriteProblem(w, fail)
			return
		}
		var er contract.SecretEnvRequest
		_ = json.NewDecoder(req.Body).Decode(&er)
		env := map[string]string{}
		for _, it := range er.Items {
			env[it.Env] = secretCanary
		}
		clitest.JSON(w, 200, contract.SecretEnvResponse{Material: contract.Material{Env: env}})
	})
}

// A sealed vault is waited out with backoff (2s doubling to 30s); the child
// starts once, with every value, after the vault answers. Progress lines carry no value.
func TestRunRetryForWaitsOutSealedVault(t *testing.T) {
	r := newRig(t)
	calls := 0
	serveEnvAfter(r, 6, contract.NewProblem(contract.CodeSealed, ""), &calls)
	r.enrolled()
	fc := &fakeClock{}
	r.tweak = fc.tweak
	m := writeMapping(t, "API_TOKEN=shared/prod/dns/API_TOKEN\n")
	if err := r.run(cli.RunRun, "--secrets-from", m, "--retry-for", "10m", "--", "sh", "-c", "echo $API_TOKEN"); err != nil {
		t.Fatal(err)
	}
	if calls != 7 || r.stdout.String() != secretCanary+"\n" {
		t.Fatalf("calls=%d stdout=%q", calls, r.stdout.String())
	}
	want := []time.Duration{2, 4, 8, 16, 30, 30}
	if len(fc.sleeps) != len(want) {
		t.Fatalf("sleeps %v", fc.sleeps)
	}
	for i, w := range want {
		if fc.sleeps[i] != w*time.Second {
			t.Errorf("sleep %d = %v, want %vs", i, fc.sleeps[i], w)
		}
	}
	if !strings.Contains(r.stderr.String(), "vault unavailable (sealed)") || strings.Contains(r.stderr.String(), secretCanary) {
		t.Fatalf("stderr %q", r.stderr.String())
	}
}

// Past --retry-for the sealed error is returned (exit 23) and the child never starts.
func TestRunRetryForGivesUpFailClosed(t *testing.T) {
	r := newRig(t)
	calls := 0
	serveEnvAfter(r, 1<<30, contract.NewProblem(contract.CodeSealed, ""), &calls)
	r.enrolled()
	fc := &fakeClock{}
	r.tweak = fc.tweak
	marker := filepath.Join(t.TempDir(), "child-ran")
	m := writeMapping(t, "API_TOKEN=shared/prod/dns/API_TOKEN\n")
	err := r.run(cli.RunRun, "--secrets-from", m, "--retry-for", "1m", "--", "sh", "-c", "touch "+marker)
	if contract.CodeOf(err) != contract.CodeSealed {
		t.Fatalf("want sealed, got %#v", err)
	}
	if _, serr := os.Stat(marker); serr == nil {
		t.Fatal("child ran without its secrets")
	}
	var total time.Duration
	for _, s := range fc.sleeps {
		total += s
	}
	if total > time.Minute || calls < 3 {
		t.Fatalf("waited %v over %d calls", total, calls)
	}
}

// Errors that will not fix themselves are final at once, even with --retry-for.
func TestRunRetryForDoesNotRetryDenials(t *testing.T) {
	for _, code := range []contract.ErrorCode{contract.CodeNotFound, contract.CodePathNotAllowed, contract.CodeNotGranted} {
		r := newRig(t)
		calls := 0
		serveEnvAfter(r, 1<<30, contract.NewProblem(code, "x"), &calls)
		r.enrolled()
		fc := &fakeClock{}
		r.tweak = fc.tweak
		m := writeMapping(t, "API_TOKEN=shared/prod/dns/API_TOKEN\n")
		err := r.run(cli.RunRun, "--secrets-from", m, "--retry-for", "10m", "--", "true")
		if contract.CodeOf(err) != code || calls != 1 || len(fc.sleeps) != 0 {
			t.Errorf("%s: err=%v calls=%d sleeps=%v", code, err, calls, fc.sleeps)
		}
	}
}

// An unreachable vault is retried; without --retry-for it fails at once.
func TestRunRetryForUnreachable(t *testing.T) {
	r := newRig(t)
	r.serveSecrets(&secretServer{})
	r.enrolled()
	r.v.Server.Close()
	fc := &fakeClock{}
	r.tweak = fc.tweak
	m := writeMapping(t, "API_TOKEN=shared/prod/dns/API_TOKEN\n")
	if err := r.run(cli.RunRun, "--secrets-from", m, "--", "true"); err == nil || len(fc.sleeps) != 0 {
		t.Fatalf("no --retry-for: err=%v sleeps=%v", err, fc.sleeps)
	}
	err := r.run(cli.RunRun, "--secrets-from", m, "--retry-for", "30s", "--", "true")
	if err == nil || len(fc.sleeps) == 0 || !strings.Contains(r.stderr.String(), "unreachable") {
		t.Fatalf("err=%v sleeps=%v stderr=%q", err, fc.sleeps, r.stderr.String())
	}
}

// The real execve: the exec'd process keeps the caller's PID and receives the
// values in its environment only.
func TestExecProcessKeepsPID(t *testing.T) {
	if cli.ExecProcess == nil {
		t.Skip("no execve on this platform")
	}
	if os.Getenv("TV_EXEC_HELPER") == "1" {
		err := cli.ExecProcess("/bin/sh", []string{"sh", "-c", `echo "pid=$$ v=$CANARY_V"`}, append(os.Environ(), "CANARY_V=secret-x"))
		os.Stderr.WriteString("exec failed: " + err.Error())
		os.Exit(3)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestExecProcessKeepsPID$")
	cmd.Env = append(os.Environ(), "TV_EXEC_HELPER=1")
	var out strings.Builder
	cmd.Stdout = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if want := "pid=" + itoaInt(pid) + " v=secret-x\n"; out.String() != want {
		t.Fatalf("got %q want %q", out.String(), want)
	}
}

func itoaInt(i int) string { b, _ := json.Marshal(i); return string(b) }
