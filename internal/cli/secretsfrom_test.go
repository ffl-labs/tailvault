// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/contract"
)

func writeMapping(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "gateway.map")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// ACCEPTANCE (MIG-2): --secrets-from sends names and paths only and the values
// land in the child's environment only.
func TestRunSecretsFromInjectsIntoChildOnly(t *testing.T) {
	r := newRig(t)
	ss := &secretServer{}
	r.serveSecrets(ss)
	r.enrolled()
	r.json = true
	m := writeMapping(t, "# hermes\n\nAPI_TOKEN=shared/prod/dns/API_TOKEN\n  OTHER = hermes/prod/OTHER  \n")
	if err := r.run(cli.RunRun, "--secrets-from", m, "--secret", "agents/me/tok=THIRD", "--reason", "gateway start", "--",
		"sh", "-c", `echo "n=$API_TOKEN,$OTHER,$THIRD"`); err != nil {
		t.Fatal(err)
	}
	if want := "n=" + secretCanary + "," + secretCanary + "," + secretCanary + "\n"; r.stdout.String() != want {
		t.Fatalf("child output %q", r.stdout.String())
	}
	if strings.Contains(r.stderr.String(), secretCanary) {
		t.Fatalf("stderr leaked: %s", r.stderr.String())
	}
	if len(ss.envReqs) != 1 || len(ss.envReqs[0].Items) != 3 {
		t.Fatalf("want one batched request of 3 items: %+v", ss.envReqs)
	}
	got := map[string]string{}
	for _, it := range ss.envReqs[0].Items {
		got[it.Env] = it.Path
	}
	if got["API_TOKEN"] != "shared/prod/dns/API_TOKEN" || got["OTHER"] != "hermes/prod/OTHER" || got["THIRD"] != "agents/me/tok" {
		t.Fatalf("items %+v", got)
	}
}

// A missing/denied path fails the whole run closed: the child never starts.
func TestRunSecretsFromMissingPathFailsClosed(t *testing.T) {
	r := newRig(t)
	r.v.Agent("POST /v1/agent/secret-env", func(w http.ResponseWriter, req *http.Request, _ string) {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeNotFound, "no usable secret at shared/prod/dns/GONE that this profile may use"))
	})
	r.enrolled()
	marker := filepath.Join(t.TempDir(), "child-ran")
	m := writeMapping(t, "GONE=shared/prod/dns/GONE\n")
	err := r.run(cli.RunRun, "--secrets-from", m, "--", "sh", "-c", "touch "+marker)
	p, ok := err.(*contract.Problem)
	if !ok || p.Code != contract.CodeNotFound || !strings.Contains(p.Error(), "shared/prod/dns/GONE") {
		t.Fatalf("want a not_found problem naming the path, got %#v", err)
	}
	if _, serr := os.Stat(marker); serr == nil {
		t.Fatal("child ran although a secret could not be loaded")
	}
}

// Bad mappings are usage errors (exit 2), never reach the server, never start
// the child, and never echo a line (it could be a KEY=VALUE env file).
func TestRunSecretsFromRejectsBadMappings(t *testing.T) {
	r := newRig(t)
	ss := &secretServer{}
	r.serveSecrets(ss)
	r.enrolled()
	const leaky = "VALUE-LEAK-9f2c"
	for name, body := range map[string]string{
		"env-file":      "API_KEY=" + leaky + " with spaces\n",
		"env-file-b64":  "API_KEY=" + leaky + "==\n",
		"no-equals":     "JUSTANAME\n",
		"bad-env":       "A-B=shared/prod/x/y\n",
		"blocked-env":   "LD_PRELOAD=shared/prod/x/y\n",
		"dotdot":        "A=shared/../etc\n",
		"leading-slash": "A=/shared/prod/x\n",
		"dup-env":       "A=shared/prod/x\nA=shared/prod/y\n",
		"empty":         "# nothing\n\n",
		"empty-value":   "A=\n",
		"too-long-line": "A=" + strings.Repeat("x", 5000) + "\n",
	} {
		m := writeMapping(t, body)
		err := r.run(cli.RunRun, "--secrets-from", m, "--", "true")
		ee, ok := err.(*cli.ExitError)
		if !ok || ee.Code != cli.ExitUsage {
			t.Errorf("%s: want exit 2 usage error, got %#v", name, err)
			continue
		}
		if strings.Contains(err.Error(), leaky) || strings.Contains(err.Error(), "shared/prod/x") {
			t.Errorf("%s: error echoed the mapping line: %v", name, err)
		}
	}
	if err := r.run(cli.RunRun, "--secrets-from", filepath.Join(t.TempDir(), "absent"), "--", "true"); err == nil {
		t.Error("missing mapping file accepted")
	} else if ee, ok := err.(*cli.ExitError); !ok || ee.Code != cli.ExitLocal {
		t.Errorf("missing file: %#v", err)
	}
	if err := r.run(cli.RunRun, "--secrets-from", "-", "--", "true"); err == nil {
		t.Error("stdin mapping accepted")
	}
	if len(ss.envReqs) != 0 {
		t.Fatal("a bad mapping must not reach the server")
	}
}

// --secrets-from alone satisfies the "something to inject" requirement; a
// conflict with --secret on one env name is refused.
func TestRunSecretsFromConflictWithSecretFlag(t *testing.T) {
	r := newRig(t)
	ss := &secretServer{}
	r.serveSecrets(ss)
	r.enrolled()
	m := writeMapping(t, "A=shared/prod/x/A\n")
	if err := r.run(cli.RunRun, "--secrets-from", m, "--secret", "agents/me/tok=A", "--", "true"); err == nil {
		t.Fatal("duplicate env name across --secrets-from and --secret accepted")
	}
}

// A supervisor reload (systemd ExecReload=kill -USR1 $MAINPID) must reach the
// child; it must not terminate the wrapper (which would orphan the child).
func TestRunForwardsUSR1ToChild(t *testing.T) {
	r := newRig(t)
	r.serveSecrets(&secretServer{})
	r.enrolled()
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	script := `trap 'echo got-usr1; exit 0' USR1; touch ` + ready + `; while :; do sleep 0.05; done`
	done := make(chan error, 1)
	go func() {
		done <- r.run(cli.RunRun, "--secret", "agents/me/tok=API_TOKEN", "--", "sh", "-c", script)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child never became ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("child did not receive USR1")
	}
	if !strings.Contains(r.stdout.String(), "got-usr1") {
		t.Fatalf("child output %q", r.stdout.String())
	}
}
