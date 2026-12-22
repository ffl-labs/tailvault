// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli_test

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/cli/clitest"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// MIG-4: `run --secret PATH` (no =ENV) names the variable after the last path segment.
func TestRunSecretDefaultsEnvToLastSegment(t *testing.T) {
	r := newRig(t)
	ss := &secretServer{}
	r.serveSecrets(ss)
	r.enrolled()
	r.json = true // keeps the spawn path so the child's stdout is observable
	err := r.run(cli.RunRun, "--secret", "shared/prod/mesh/TS_API_KEY", "--secret", "shared/prod/dns/TOKEN=CF_TOKEN",
		"--reason", "adhoc", "--", "sh", "-c", `echo "a=$TS_API_KEY b=$CF_TOKEN"`)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := r.stdout.String(), "a="+secretCanary+" b="+secretCanary+"\n"; got != want {
		t.Fatalf("child output %q", got)
	}
	if len(ss.envReqs) != 1 || len(ss.envReqs[0].Items) != 2 ||
		ss.envReqs[0].Items[0] != (contract.SecretEnvItem{Path: "shared/prod/mesh/TS_API_KEY", Env: "TS_API_KEY"}) ||
		ss.envReqs[0].Items[1] != (contract.SecretEnvItem{Path: "shared/prod/dns/TOKEN", Env: "CF_TOKEN"}) {
		t.Fatalf("env request %+v", ss.envReqs)
	}
	if strings.Contains(r.stderr.String(), secretCanary) {
		t.Fatal("stderr leaked the value")
	}
}

// A last segment that is no variable name is a usage error naming the fix; nothing reaches the server.
func TestRunSecretDefaultEnvRefusesBadSegments(t *testing.T) {
	r := newRig(t)
	ss := &secretServer{}
	r.serveSecrets(ss)
	r.enrolled()
	for _, spec := range []string{"shared/prod/dns/my-token", "shared/prod/dns/LD_PRELOAD", "shared/prod/../x/TOK", "shared/prod/dns/TOK=", "/abs/TOK", "a b/TOK"} {
		err := r.run(cli.RunRun, "--secret", spec, "--", "true")
		if err == nil {
			t.Errorf("%q accepted", spec)
			continue
		}
		if strings.Contains(err.Error(), secretCanary) {
			t.Errorf("%q: error leaks: %v", spec, err)
		}
	}
	err := r.run(cli.RunRun, "--secret", "shared/prod/dns/my-token", "--", "true")
	if err == nil || !strings.Contains(err.Error(), "shared/prod/dns/my-token=ENV_NAME") {
		t.Errorf("error should name the fix: %v", err)
	}
	if len(ss.envReqs) != 0 {
		t.Fatal("a bad spec must not reach the server")
	}
}

// A high-tier path answers 202: the child is NOT started, nothing prints a value, exit 19.
func TestRunSecretPendingApprovalDoesNotStartChild(t *testing.T) {
	r := newRig(t)
	r.v.Agent("POST /v1/agent/secret-env", func(w http.ResponseWriter, req *http.Request, _ string) {
		clitest.JSON(w, 202, contract.PendingApproval{Status: "pending_approval", ApprovalID: "apr_77", PollAfterS: 3})
	})
	r.enrolled()
	marker := t.TempDir() + "/child-ran"
	err := r.run(cli.RunRun, "--secret", "shared/prod/proxmox/ROOT_PASSWORD", "--reason", "adhoc", "--", "sh", "-c", "touch "+marker)
	p := contract.AsProblem(err)
	if p == nil || p.Code != contract.CodePendingApproval || p.ApprovalID != "apr_77" {
		t.Fatalf("want pending_approval, got %#v", err)
	}
	if ee, ok := err.(*cli.ExitError); ok && ee.Code != 19 {
		t.Fatalf("exit code %d", ee.Code)
	}
	if _, serr := os.Stat(marker); serr == nil {
		t.Fatal("child ran without the secret")
	}
	if strings.Contains(r.stdout.String()+r.stderr.String(), secretCanary) {
		t.Fatal("value leaked")
	}
}

// With --wait the CLI polls the approval and, once approved, re-asks and injects.
func TestRunSecretWaitsForApproval(t *testing.T) {
	r := newRig(t)
	calls := 0
	r.v.Agent("POST /v1/agent/secret-env", func(w http.ResponseWriter, req *http.Request, _ string) {
		calls++
		if calls == 1 {
			clitest.JSON(w, 202, contract.PendingApproval{Status: "pending_approval", ApprovalID: "apr_77", PollAfterS: 1})
			return
		}
		var er contract.SecretEnvRequest
		_ = json.NewDecoder(req.Body).Decode(&er)
		clitest.JSON(w, 200, contract.SecretEnvResponse{Material: contract.Material{Env: map[string]string{er.Items[0].Env: secretCanary}}})
	})
	r.v.Agent("GET /v1/approvals/{id}", func(w http.ResponseWriter, req *http.Request, _ string) {
		clitest.JSON(w, 200, contract.Approval{ID: req.PathValue("id"), Status: contract.ApprovalApproved})
	})
	r.enrolled()
	fc := &fakeClock{}
	r.tweak = fc.tweak
	r.json = true
	if err := r.run(cli.RunRun, "--secret", "shared/prod/proxmox/ROOT_PASSWORD", "--reason", "adhoc", "--wait", "--", "sh", "-c", `echo "$ROOT_PASSWORD"`); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || r.stdout.String() != secretCanary+"\n" {
		t.Fatalf("calls=%d stdout=%q", calls, r.stdout.String())
	}
	if !strings.Contains(r.stderr.String(), "apr_77") || strings.Contains(r.stderr.String(), secretCanary) {
		t.Fatalf("stderr %q", r.stderr.String())
	}
}

func serveListing(r *rig) {
	r.v.Agent("GET /v1/agent/secrets", func(w http.ResponseWriter, _ *http.Request, _ string) {
		clitest.JSON(w, 200, []contract.AgentSecret{
			{ID: "1", Path: "shared/prod/dns/TOKEN", Kind: "api_key", Origin: "operator", CurrentVersion: 3, Fingerprint: "aa", CanUse: true},
			{ID: "2", Path: "shared/prod/dnsx/OTHER", Kind: "api_key", Origin: "operator", CurrentVersion: 1, Fingerprint: "bb", CanUse: true},
			{ID: "3", Path: "shared/prod/proxmox/ROOT", Kind: "password", Origin: "operator", CurrentVersion: 1, Fingerprint: "cc", CanUse: true, UseNeedsApproval: true},
		})
	})
}

// `secret ls PREFIX` keeps whole segments only and prints metadata, never a value.
func TestSecretLsPrefix(t *testing.T) {
	r := newRig(t)
	serveListing(r)
	r.enrolled()
	if err := r.run(cli.RunSecretList, "shared/prod/dns/"); err != nil {
		t.Fatal(err)
	}
	out := r.stdout.String()
	if !strings.Contains(out, "shared/prod/dns/TOKEN") || strings.Contains(out, "dnsx") || strings.Contains(out, "proxmox") {
		t.Fatalf("prefix filter: %q", out)
	}
	r2 := newRig(t)
	serveListing(r2)
	r2.enrolled()
	r2.json = true
	if err := r2.run(cli.RunSecretList, "shared/prod"); err != nil {
		t.Fatal(err)
	}
	var rows []contract.AgentSecret
	if err := json.Unmarshal(r2.stdout.Bytes(), &rows); err != nil || len(rows) != 3 {
		t.Fatalf("%q %v", r2.stdout.String(), err)
	}
	r3 := newRig(t)
	serveListing(r3)
	r3.enrolled()
	if err := r3.run(cli.RunSecretList, "shared/prod/proxmox"); err != nil || !strings.Contains(r3.stdout.String(), "approval") {
		t.Fatalf("approval column: %q %v", r3.stdout.String(), err)
	}
	if err := r3.run(cli.RunSecretList, "../x"); err == nil {
		t.Fatal("bad prefix accepted")
	}
	if err := r3.run(cli.RunSecretList, "a", "b"); err == nil {
		t.Fatal("two prefixes accepted")
	}
}
