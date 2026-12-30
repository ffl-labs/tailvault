// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ffl-labs/tailvault/internal/cli/clitest"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// ACCEPTANCE: exit code per error code, end to end through Main: a server
// answering with each code of the closed set makes the process exit with that
// code's documented status, and --json output carries the same code.
func TestExitCodePerErrorCode(t *testing.T) {
	v := clitest.New(t)
	t.Setenv(contract.EnvConfigDir, t.TempDir()+"/cfg")
	t.Setenv(contract.EnvURL, v.URL())
	v.EnrollStatus = contract.AgentActive
	if code, _, errb := run("enroll", "--profile", "builder"); code != 0 {
		t.Fatalf("enroll: %d %s", code, errb)
	}
	var current atomic.Value
	current.Store(contract.CodeInternal)
	v.Agent("GET /v1/whoami", func(w http.ResponseWriter, r *http.Request, _ string) {
		p := contract.NewProblem(current.Load().(contract.ErrorCode), "boom")
		switch p.Code {
		case contract.CodeRateLimited:
			p.RetryAfterS = 7
		case contract.CodePendingApproval:
			p.ApprovalID, p.PollAfterS = "apr_1", 3
		}
		contract.WriteProblem(w, p)
	})

	seen := map[int]contract.ErrorCode{}
	for _, c := range contract.ErrorCodes() {
		current.Store(c)
		code, out, errb := run("whoami")
		if code != c.ExitCode() {
			t.Errorf("%s: exit %d, want %d (stderr %q)", c, code, c.ExitCode(), errb)
		}
		if out != "" {
			t.Errorf("%s: failed command wrote to stdout: %q", c, out)
		}
		if !strings.Contains(errb, "error:") {
			t.Errorf("%s: stderr %q", c, errb)
		}
		if prev, dup := seen[code]; dup {
			t.Errorf("exit %d used by both %s and %s", code, prev, c)
		}
		seen[code] = c
		if code < 10 {
			t.Errorf("%s exits %d, which collides with the CLI's own statuses", c, code)
		}

		jcode, jout, _ := run("whoami", "--json")
		var p contract.Problem
		if err := json.Unmarshal([]byte(jout), &p); err != nil || p.Code != c || jcode != c.ExitCode() {
			t.Errorf("%s --json: exit %d out %q err %v", c, jcode, jout, err)
		}
		if c == contract.CodeRateLimited && (p.RetryAfterS != 7 || !strings.Contains(errb, "retry after: 7s")) {
			t.Errorf("rate_limited lost retry_after_s: %+v / %q", p, errb)
		}
		if c == contract.CodePendingApproval && p.ApprovalID != "apr_1" {
			t.Errorf("pending_approval lost approval_id: %+v", p)
		}
	}
	if len(seen) != len(contract.ErrorCodes()) {
		t.Errorf("covered %d codes, contract has %d", len(seen), len(contract.ErrorCodes()))
	}
}

func TestExitStatusForNonProblemFailures(t *testing.T) {
	v := clitest.New(t)
	t.Setenv(contract.EnvConfigDir, t.TempDir()+"/cfg")
	t.Setenv(contract.EnvURL, v.URL())
	v.EnrollStatus = contract.AgentActive
	if code, _, errb := run("enroll", "--profile", "builder"); code != 0 {
		t.Fatalf("enroll: %d %s", code, errb)
	}
	// A proxy's HTML 502 is upstream_error, not a crash or a bare 1.
	v.Agent("GET /v1/whoami", func(w http.ResponseWriter, r *http.Request, _ string) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(502)
		w.Write([]byte("<html>Bad Gateway</html>"))
	})
	if code, _, errb := run("whoami"); code != contract.CodeUpstreamError.ExitCode() {
		t.Errorf("502 html: exit %d %q", code, errb)
	}
	// Usage errors are 2, with a hint and, under --json, a machine error.
	code, out, _ := run("curl", "--json")
	if code != 2 || !strings.Contains(out, `"error"`) {
		t.Errorf("usage: %d %q", code, out)
	}
	// Unreachable server: local failure (1), and the message does not echo request data.
	v.Server.Close()
	if code, _, errb := run("whoami"); code != 1 || !strings.Contains(errb, "error:") {
		t.Errorf("unreachable: %d %q", code, errb)
	}
	// Not enrolled on a fresh machine: exit 11 with the enroll command.
	t.Setenv(contract.EnvConfigDir, t.TempDir()+"/fresh")
	code, _, errb := run("whoami")
	if code != contract.CodeNotEnrolled.ExitCode() || !strings.Contains(errb, "--template builder-namespace-only") {
		t.Errorf("fresh machine: %d %q", code, errb)
	}
}

func TestRunChildStatusPassesThroughMain(t *testing.T) {
	v := clitest.New(t)
	t.Setenv(contract.EnvConfigDir, t.TempDir()+"/cfg")
	t.Setenv(contract.EnvURL, v.URL())
	v.EnrollStatus = contract.AgentActive
	if code, _, _ := run("enroll", "--profile", "builder"); code != 0 {
		t.Fatal("enroll")
	}
	v.Agent("POST /v1/leases", func(w http.ResponseWriter, r *http.Request, _ string) {
		clitest.JSON(w, 200, contract.LeaseResponse{Lease: contract.Lease{ID: "lse_1", Name: "x"}, Material: &contract.Material{Env: map[string]string{"SECRET_CANARY": "s3cr3t-canary"}}})
	})
	v.Agent("DELETE /v1/leases/{id}", func(w http.ResponseWriter, r *http.Request, _ string) { w.WriteHeader(204) })
	code, out, errb := run("run", "--lease", "x", "--", "sh", "-c", "test \"$SECRET_CANARY\" = s3cr3t-canary; exit $(( $? + 40 ))")
	if code != 40 { // the child saw the value (test succeeded -> 0 + 40) and its status is ours
		t.Errorf("exit %d, want 40; out %q err %q", code, out, errb)
	}
	if strings.Contains(out+errb, "s3cr3t-canary") {
		t.Error("value leaked into CLI output")
	}
	if strings.Contains(errb, "error:") {
		t.Errorf("child status was reported as a CLI error: %q", errb)
	}
}

func TestEveryS16CommandHasHelpWithExample(t *testing.T) {
	var walk func(path []string, cmds []command)
	walk = func(path []string, cmds []command) {
		for _, c := range cmds {
			p := append(append([]string{}, path...), c.Name)
			if c.Slice == "S16" {
				if c.Run == nil && len(c.Sub) == 0 {
					t.Errorf("%v: S16 command still a stub", p)
				}
				code, out, _ := run(append(append([]string{}, p...), "--help")...)
				if code != 0 || !strings.Contains(out, "Example:") || !strings.Contains(out, c.Example) {
					t.Errorf("%v --help: %d %q", p, code, out)
				}
			}
			walk(p, c.Sub)
		}
	}
	walk(nil, commands())
}

func TestS16ParentCommandsWithoutSubcommandPrintUsage(t *testing.T) {
	for _, p := range []string{"policy", "audit"} {
		code, _, errOut := run(p)
		if code != exitUsage || strings.Contains(errOut, "not implemented") || !strings.Contains(errOut, "needs a subcommand") {
			t.Errorf("%s: code=%d stderr=%q", p, code, errOut)
		}
	}
	_, _, errOut := run("audit")
	if !strings.Contains(errOut, "tail") || !strings.Contains(errOut, "verify") {
		t.Errorf("subcommands not listed: %q", errOut)
	}
}
