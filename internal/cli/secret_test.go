// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/cli/clitest"
	"github.com/ffl-labs/tailvault/internal/contract"
)

const secretCanary = "SECRET-WRITE-CANARY-3b1d77"

type secretServer struct {
	reqs    []contract.SecretWriteRequest
	targets []string
	pending bool
	envReqs []contract.SecretEnvRequest
}

func (r *rig) serveSecrets(ss *secretServer) {
	write := func(w http.ResponseWriter, req *http.Request, path string) {
		var wr contract.SecretWriteRequest
		_ = json.NewDecoder(req.Body).Decode(&wr)
		ss.reqs, ss.targets = append(ss.reqs, wr), append(ss.targets, req.URL.EscapedPath())
		resp := contract.SecretWriteResponse{Status: "active", ID: "sec_1", Path: path, Kind: contract.SecretKind("api_key"), Version: 2,
			VersionStatus: contract.VersionActive, Fingerprint: "ab12cd34ef56ab12", Origin: "agent"}
		code := 200
		if ss.pending {
			resp.Status, resp.VersionStatus, resp.ApprovalID, code = string(contract.CodePendingApproval), contract.VersionPending, "apr_9", 202
		}
		clitest.JSON(w, code, resp)
	}
	r.v.Agent("POST /v1/agent/secrets", func(w http.ResponseWriter, req *http.Request, _ string) {
		var wr contract.SecretWriteRequest
		b := http.MaxBytesReader(w, req.Body, 1<<20)
		_ = json.NewDecoder(b).Decode(&wr)
		ss.reqs, ss.targets = append(ss.reqs, wr), append(ss.targets, req.URL.EscapedPath())
		resp := contract.SecretWriteResponse{Status: "active", ID: "sec_1", Path: wr.Path, Kind: wr.Kind, Version: 1,
			VersionStatus: contract.VersionActive, Fingerprint: "ab12cd34ef56ab12", Origin: "agent"}
		code := 201
		if ss.pending {
			resp.Status, resp.VersionStatus, resp.ApprovalID, code = string(contract.CodePendingApproval), contract.VersionPending, "apr_9", 202
		}
		clitest.JSON(w, code, resp)
	})
	r.v.Agent("POST /v1/agent/secrets/{path...}", func(w http.ResponseWriter, req *http.Request, _ string) {
		p := strings.TrimSuffix(req.PathValue("path"), "/versions")
		write(w, req, p)
	})
	r.v.Agent("GET /v1/agent/secrets", func(w http.ResponseWriter, _ *http.Request, _ string) {
		clitest.JSON(w, 200, []contract.AgentSecret{{ID: "sec_1", Path: "agents/me/tok", Kind: "api_key", Origin: "agent", CurrentVersion: 1, Fingerprint: "ab12cd34ef56ab12"}})
	})
	r.v.Agent("POST /v1/agent/secret-env", func(w http.ResponseWriter, req *http.Request, _ string) {
		var er contract.SecretEnvRequest
		_ = json.NewDecoder(req.Body).Decode(&er)
		ss.envReqs = append(ss.envReqs, er)
		env := map[string]string{}
		for _, it := range er.Items {
			env[it.Env] = secretCanary
		}
		clitest.JSON(w, 200, contract.SecretEnvResponse{Material: contract.Material{Env: env}})
	})
}

// ACCEPTANCE (S26 #3/#4): value comes from stdin/file/generate, never argv;
// output is metadata only.
func TestSecretCreateFromStdinPrintsMetadataOnly(t *testing.T) {
	r := newRig(t)
	ss := &secretServer{}
	r.serveSecrets(ss)
	r.enrolled()
	r.json = true
	r.stdin = secretCanary + "\n"
	if err := r.run(cli.RunSecretCreate, "agents/me/tok", "--from-stdin", "--reason", "why", "--kind", "token"); err != nil {
		t.Fatal(err)
	}
	if len(ss.reqs) != 1 || ss.reqs[0].Value != secretCanary || ss.reqs[0].Generate != nil || ss.reqs[0].Reason != "why" {
		t.Fatalf("request %+v (trailing newline must be trimmed)", ss.reqs)
	}
	if strings.Contains(r.stdout.String()+r.stderr.String(), secretCanary) {
		t.Fatalf("value echoed: %s %s", r.stdout.String(), r.stderr.String())
	}
	var out contract.SecretWriteResponse
	if err := json.Unmarshal(r.stdout.Bytes(), &out); err != nil || out.Fingerprint == "" || out.Path != "agents/me/tok" {
		t.Fatalf("json output %q: %v", r.stdout.String(), err)
	}
}

func TestSecretCreateGenerateSendsSpecNotValue(t *testing.T) {
	r := newRig(t)
	ss := &secretServer{}
	r.serveSecrets(ss)
	r.enrolled()
	if err := r.run(cli.RunSecretCreate, "agents/me/pw", "--generate", "--length", "40", "--charset", "hex"); err != nil {
		t.Fatal(err)
	}
	g := ss.reqs[0].Generate
	if ss.reqs[0].Value != "" || g == nil || g.Length != 40 || g.Charset != "hex" {
		t.Fatalf("request %+v", ss.reqs[0])
	}
}

func TestSecretValueSourceRules(t *testing.T) {
	r := newRig(t)
	ss := &secretServer{}
	r.serveSecrets(ss)
	r.enrolled()
	for name, args := range map[string][]string{
		"none":       {"agents/me/x"},
		"two":        {"agents/me/x", "--generate", "--from-stdin"},
		"len-only":   {"agents/me/x", "--from-stdin", "--length", "20"},
		"argv-value": {"agents/me/x", "--value", "nope"},
		"newline":    {"agents/me/x", "--generate", "--reason", "a\nb"},
	} {
		r.stdin = "v"
		if err := r.run(cli.RunSecretCreate, args...); err == nil {
			t.Errorf("%s: expected a usage error", name)
		}
	}
	if len(ss.reqs) != 0 {
		t.Fatalf("nothing should have been sent: %+v", ss.reqs)
	}
}

func TestSecretRotateEscapesPathAndReportsPending(t *testing.T) {
	r := newRig(t)
	ss := &secretServer{pending: true}
	r.serveSecrets(ss)
	r.enrolled()
	r.stdin = secretCanary
	err := r.run(cli.RunSecretRotate, "apps/my app/key", "--from-stdin")
	p, ok := err.(*contract.Problem)
	if !ok || p.Code != contract.CodePendingApproval || p.ApprovalID != "apr_9" {
		t.Fatalf("want pending_approval problem, got %v", err)
	}
	if ss.targets[0] != "/v1/agent/secrets/apps/my%20app/key/versions" {
		t.Errorf("target %q", ss.targets[0])
	}
	if strings.Contains(r.stdout.String(), secretCanary) || !strings.Contains(r.stdout.String(), "apr_9") {
		t.Errorf("stdout %q", r.stdout.String())
	}
}

func TestSecretList(t *testing.T) {
	r := newRig(t)
	r.serveSecrets(&secretServer{})
	r.enrolled()
	r.json = true
	if err := r.run(cli.RunSecretList); err != nil {
		t.Fatal(err)
	}
	var out []contract.AgentSecret
	if err := json.Unmarshal(r.stdout.Bytes(), &out); err != nil || len(out) != 1 || out[0].Path != "agents/me/tok" {
		t.Fatalf("%q %v", r.stdout.String(), err)
	}
}

// ACCEPTANCE (S26 #4): `run --secret` injects into the child only.
func TestRunSecretInjectsIntoChildOnly(t *testing.T) {
	r := newRig(t)
	ss := &secretServer{}
	r.serveSecrets(ss)
	r.enrolled()
	r.json = true
	if err := r.run(cli.RunRun, "--secret", "agents/me/tok=API_TOKEN", "--reason", "migrate", "--", "sh", "-c", `echo "t=$API_TOKEN"`); err != nil {
		t.Fatal(err)
	}
	if r.stdout.String() != "t="+secretCanary+"\n" {
		t.Fatalf("child output %q", r.stdout.String())
	}
	if strings.Contains(r.stderr.String(), secretCanary) {
		t.Fatalf("stderr leaked: %s", r.stderr.String())
	}
	if len(ss.envReqs) != 1 || ss.envReqs[0].Items[0].Path != "agents/me/tok" || ss.envReqs[0].Items[0].Env != "API_TOKEN" {
		t.Fatalf("env request %+v", ss.envReqs)
	}
}

func TestRunSecretRefusesBadSpecs(t *testing.T) {
	r := newRig(t)
	ss := &secretServer{}
	r.serveSecrets(ss)
	r.enrolled()
	for _, spec := range []string{"agents/x=lower-case", "agents/x=LD_PRELOAD", "agents/x=TAILVAULT_X", "=ENV"} {
		if err := r.run(cli.RunRun, "--secret", spec, "--", "true"); err == nil {
			t.Errorf("%q accepted", spec)
		}
	}
	if len(ss.envReqs) != 0 {
		t.Fatal("a bad spec must not reach the server")
	}
}

func TestWhoamiPrintsWritableNamespaces(t *testing.T) {
	r := newRig(t)
	r.v.Agent("GET /v1/whoami", func(w http.ResponseWriter, _ *http.Request, _ string) {
		clitest.JSON(w, 200, contract.WhoAmI{Kind: contract.CallerAgent, Agent: "agt_test", Profile: "builder",
			Secrets: &contract.SecretCapabilities{Namespaces: []string{"agents/builder/**"}, CreateMode: "auto", RotateMode: "approve"}})
	})
	r.enrolled()
	if err := r.run(cli.RunWhoami); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.stdout.String(), "agents/builder/**") {
		t.Fatalf("namespaces missing: %s", r.stdout.String())
	}
}
