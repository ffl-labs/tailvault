// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/cli/clitest"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// leaseServer serves POST/GET/DELETE /v1/leases and records what it saw.
type leaseServer struct {
	mu       sync.Mutex
	reqs     []contract.LeaseRequest
	hdrs     []http.Header
	revoked  []string
	material *contract.Material
	deny     contract.ErrorCode
	delFail  bool
}

func (r *rig) serveLeases(ls *leaseServer) {
	r.v.Agent("POST /v1/leases", func(w http.ResponseWriter, req *http.Request, _ string) {
		var lr contract.LeaseRequest
		_ = json.NewDecoder(req.Body).Decode(&lr)
		ls.mu.Lock()
		ls.reqs, ls.hdrs = append(ls.reqs, lr), append(ls.hdrs, req.Header.Clone())
		ls.mu.Unlock()
		if ls.deny != "" {
			contract.WriteProblem(w, contract.NewProblem(ls.deny, ""))
			return
		}
		resp := contract.LeaseResponse{Lease: okLease(lr.Lease), Command: "tailvault run --lease " + lr.Lease + " -- <cmd>"}
		// A server must only send material when asked; a misbehaving one
		// sends it always, to prove the CLI never prints it unasked.
		resp.Material = ls.material
		clitest.JSON(w, 200, resp)
	})
	r.v.Agent("GET /v1/leases", func(w http.ResponseWriter, _ *http.Request, _ string) {
		clitest.JSON(w, 200, []contract.Lease{okLease("pg-analytics")})
	})
	r.v.Agent("DELETE /v1/leases/{id}", func(w http.ResponseWriter, req *http.Request, _ string) {
		if ls.delFail {
			contract.WriteProblem(w, contract.NewProblem(contract.CodeInternal, ""))
			return
		}
		ls.mu.Lock()
		ls.revoked = append(ls.revoked, req.PathValue("id"))
		ls.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
}

func pgMaterial() *contract.Material {
	return &contract.Material{Env: map[string]string{"PGHOST": "db.internal", "PGUSER": "tv_abc", "PGPASSWORD": canary}}
}

// ACCEPTANCE: `tailvault run` env visible only to the child.
func TestRunEnvVisibleOnlyToChild(t *testing.T) {
	r := newRig(t)
	ls := &leaseServer{material: pgMaterial()}
	r.serveLeases(ls)
	r.enrolled()
	r.env[cli.EnvOperatorCookie] = operatorCook
	r.json = true // exercise the --json path too: it must not echo values

	if err := r.run(cli.RunRun, "--lease", "pg-analytics", "--reason", "report", "--", "sh", "-c",
		`echo "pw=$PGPASSWORD host=$PGHOST cookie=[$TAILVAULT_OPERATOR_COOKIE]"`); err != nil {
		t.Fatal(err)
	}
	// 1. The child saw the credential (its own stdout proves it) ...
	if got := r.stdout.String(); got != "pw="+canary+" host=db.internal cookie=[]\n" {
		t.Fatalf("child output %q (also: the operator cookie must not reach the child)", got)
	}
	// 2. ... and nothing else did: not our process env, our stderr, nor the files we keep.
	if os.Getenv("PGPASSWORD") != "" {
		t.Error("lease value leaked into the CLI process environment")
	}
	if strings.Contains(r.stderr.String(), canary) {
		t.Errorf("lease value on stderr: %s", r.stderr.String())
	}
	if !strings.Contains(r.stderr.String(), `"leases"`) {
		t.Errorf("--json run should print lease metadata on stderr, got %q", r.stderr.String())
	}
	filepath.Walk(r.dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), canary) {
				t.Errorf("lease value persisted in %s", p)
			}
		}
		return nil
	})
	// 3. The request asked for material delivery, not reveal, and carried the reason.
	if len(ls.reqs) != 1 || ls.reqs[0].Deliver != "material" || ls.reqs[0].Reveal {
		t.Fatalf("lease request %+v", ls.reqs)
	}
	if ls.hdrs[0].Get(contract.HeaderReason) != "report" {
		t.Errorf("reason header %q", ls.hdrs[0].Get(contract.HeaderReason))
	}
	// 4. The lease is revoked when the child exits.
	if len(ls.revoked) != 1 || ls.revoked[0] != "lse_1" {
		t.Errorf("revoked %v", ls.revoked)
	}
}

func TestRunPropagatesChildExitStatusAndKeepFlag(t *testing.T) {
	r := newRig(t)
	ls := &leaseServer{material: pgMaterial()}
	r.serveLeases(ls)
	r.enrolled()
	err := r.run(cli.RunRun, "--lease", "pg-analytics", "--keep", "--", "sh", "-c", "exit 7")
	var xe *cli.ExitError
	if !errors.As(err, &xe) || xe.Code != 7 || !xe.Silent {
		t.Fatalf("got %v", err)
	}
	if len(ls.revoked) != 0 {
		t.Error("--keep still revoked")
	}
	err = r.run(cli.RunRun, "--lease", "pg-analytics", "--", "sh", "-c", "kill -TERM $$")
	if !errors.As(err, &xe) || xe.Code != 128+15 {
		t.Fatalf("signal exit: %v", err)
	}
	if err := r.run(cli.RunRun, "--lease", "pg-analytics", "--", "definitely-not-a-command-xyz"); !errors.As(err, &xe) || xe.Code != 127 {
		t.Fatalf("missing command: %v", err)
	}
}

func TestRunWritesLeaseFilesPrivatelyAndRemovesThem(t *testing.T) {
	r := newRig(t)
	ls := &leaseServer{material: &contract.Material{Files: map[string][]byte{"id_ed25519-cert.pub": []byte("CERT-CANARY")}}}
	r.serveLeases(ls)
	r.enrolled()
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	if err := r.run(cli.RunRun, "--lease", "ssh-prod", "--", "sh", "-c",
		`ls -ld "$TAILVAULT_LEASE_DIR" | cut -c1-10; ls -l "$TAILVAULT_LEASE_DIR/id_ed25519-cert.pub" | cut -c1-10; cat "$TAILVAULT_LEASE_DIR/id_ed25519-cert.pub"`); err != nil {
		t.Fatal(err)
	}
	if got := r.stdout.String(); got != "drwx------\n-rw-------\nCERT-CANARY" {
		t.Fatalf("modes/content %q", got)
	}
	if ents, _ := os.ReadDir(tmp); len(ents) != 0 {
		t.Errorf("lease dir not removed: %v", ents)
	}
}

func TestRunRefusesDangerousMaterialAndNeverStartsChild(t *testing.T) {
	for _, k := range []string{"LD_PRELOAD", "PATH", "BASH_ENV", "TAILVAULT_OPERATOR_COOKIE", "DYLD_INSERT_LIBRARIES", "BAD=NAME", "1X"} {
		t.Run(k, func(t *testing.T) {
			r := newRig(t)
			ls := &leaseServer{material: &contract.Material{Env: map[string]string{k: "x"}}}
			r.serveLeases(ls)
			r.enrolled()
			marker := filepath.Join(t.TempDir(), "ran")
			err := r.run(cli.RunRun, "--lease", "x", "--", "sh", "-c", "touch "+marker)
			var xe *cli.ExitError
			if !errors.As(err, &xe) || !strings.Contains(xe.Msg, "forbidden") {
				t.Fatalf("got %v", err)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Error("child ran despite forbidden variable")
			}
			if len(ls.revoked) != 1 {
				t.Errorf("lease not revoked after refusal: %v", ls.revoked)
			}
		})
	}
	t.Run("unsafe file name", func(t *testing.T) {
		r := newRig(t)
		ls := &leaseServer{material: &contract.Material{Files: map[string][]byte{"../escape": []byte("x")}}}
		r.serveLeases(ls)
		r.enrolled()
		if err := r.run(cli.RunRun, "--lease", "x", "--", "true"); err == nil {
			t.Fatal("accepted a path-traversing file name")
		}
	})
}

func TestRunWaitsForApprovalThenRetries(t *testing.T) {
	r := newRig(t)
	r.enrolled()
	var posts, gets int
	r.v.Agent("POST /v1/leases", func(w http.ResponseWriter, req *http.Request, _ string) {
		posts++
		if posts == 1 {
			clitest.JSON(w, 202, contract.PendingApproval{Status: "pending_approval", ApprovalID: "apr_9", PollAfterS: 1})
			return
		}
		clitest.JSON(w, 200, contract.LeaseResponse{Lease: okLease("pg"), Material: pgMaterial()})
	})
	r.v.Agent("GET /v1/approvals/{id}", func(w http.ResponseWriter, req *http.Request, _ string) {
		gets++
		st := contract.ApprovalPending
		if gets >= 2 {
			st = contract.ApprovalApproved
		}
		clitest.JSON(w, 200, contract.Approval{ID: req.PathValue("id"), Status: st})
	})
	r.v.Agent("DELETE /v1/leases/{id}", func(w http.ResponseWriter, _ *http.Request, _ string) { w.WriteHeader(204) })

	// Without --wait: exit status of pending_approval, and the child never runs.
	err := r.run(cli.RunRun, "--lease", "pg", "--", "true")
	if p := problemOf(t, err); p.Code != contract.CodePendingApproval || p.ApprovalID != "apr_9" || p.Code.ExitCode() != 19 {
		t.Fatalf("got %+v", p)
	}
	posts, gets = 0, 0
	if err := r.run(cli.RunRun, "--lease", "pg", "--wait", "--", "sh", "-c", "echo $PGUSER"); err != nil {
		t.Fatal(err)
	}
	if r.stdout.String() != "tv_abc\n" || posts != 2 || gets != 2 {
		t.Errorf("out %q posts %d gets %d", r.stdout.String(), posts, gets)
	}
}

func TestRunUsageErrors(t *testing.T) {
	r := newRig(t)
	for _, args := range [][]string{
		{"--lease", "x"},                // no command
		{"--", "true"},                  // no lease
		{"--lease", "x", "stray", "--"}, // positional before --
	} {
		var xe *cli.ExitError
		if err := r.run(cli.RunRun, args...); !errors.As(err, &xe) || xe.Code != cli.ExitUsage {
			t.Errorf("%v: got %v", args, err)
		}
	}
}

// ACCEPTANCE (reveal gate): --reveal is the only way a value is printed, and
// the server (allow_reveal) decides.
func TestLeaseRevealIsGatedAndMetadataNeverPrintsMaterial(t *testing.T) {
	r := newRig(t)
	ls := &leaseServer{material: pgMaterial()} // misbehaving server: always sends material
	r.serveLeases(ls)
	r.enrolled()

	// Plain lease: metadata only, deliver=metadata, even when the server leaks material.
	for _, js := range []bool{false, true} {
		r.json = js
		if err := r.run(cli.RunLease, "pg-analytics", "--ttl", "30m"); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(r.stdout.String(), canary) || strings.Contains(r.stderr.String(), canary) {
			t.Fatalf("metadata lease printed the value (json=%v): %s", js, r.stdout.String())
		}
	}
	last := ls.reqs[len(ls.reqs)-1]
	if last.Deliver != "metadata" || last.Reveal || last.TTL.D() != 30*time.Minute {
		t.Errorf("request %+v", last)
	}

	// Reveal denied by the profile: exit 10 (not_granted), nothing printed.
	ls.deny = contract.CodeNotGranted
	r.json = false
	err := r.run(cli.RunLease, "pg-analytics", "--reveal")
	if p := problemOf(t, err); p.Code != contract.CodeNotGranted || p.Code.ExitCode() != 10 {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(r.stdout.String(), canary) {
		t.Error("denied reveal still printed material")
	}
	if rq := ls.reqs[len(ls.reqs)-1]; !rq.Reveal || rq.Deliver != "material" {
		t.Errorf("reveal request %+v", rq)
	}

	// Reveal allowed: value printed, with a warning on stderr; JSON carries material.
	ls.deny = ""
	if err := r.run(cli.RunLease, "pg-analytics", "--reveal"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.stdout.String(), "PGPASSWORD="+canary) || !strings.Contains(r.stderr.String(), "raw credential") {
		t.Errorf("out %q err %q", r.stdout.String(), r.stderr.String())
	}
	r.json = true
	if err := r.run(cli.RunLease, "pg-analytics", "--reveal"); err != nil {
		t.Fatal(err)
	}
	validate(t, r.stdout.Bytes(), "LeaseResponse")
	if !strings.Contains(r.stdout.String(), canary) {
		t.Error("--reveal --json lost the material")
	}
}

func TestLeaseListAndRevoke(t *testing.T) {
	r := newRig(t)
	ls := &leaseServer{}
	r.serveLeases(ls)
	r.enrolled()
	r.json = true
	if err := r.run(cli.RunLeaseList, "--status", "active"); err != nil {
		t.Fatal(err)
	}
	if err := r.run(cli.RunLeaseRevoke, "lse_1"); err != nil {
		t.Fatal(err)
	}
	if len(ls.revoked) != 1 || ls.revoked[0] != "lse_1" {
		t.Errorf("revoked %v", ls.revoked)
	}
	if r.v.Count("GET", "/v1/leases?status=active") != 1 {
		t.Error("status filter not sent")
	}
}

// ---- curl ----

func TestCurlBrokersWithSignedBodyAndReason(t *testing.T) {
	r := newRig(t)
	r.enrolled()
	var gotBody, gotReason, gotCT, gotX string
	r.v.Agent("POST /b/github/{path...}", func(w http.ResponseWriter, req *http.Request, _ string) {
		b, _ := io.ReadAll(req.Body)
		gotBody, gotReason, gotCT, gotX = string(b), req.Header.Get(contract.HeaderReason), req.Header.Get("Content-Type"), req.Header.Get("X-Custom")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
		io.WriteString(w, `{"ok":true}`)
	})
	// The server verifies the signature over the exact body and request target.
	if err := r.run(cli.RunCurl, "github", "/repos/acme/x/pulls?state=open", "-d", `{"title":"t"}`, "-H", "X-Custom: 1", "--reason", "open a PR"); err != nil {
		t.Fatal(err)
	}
	if r.stdout.String() != `{"ok":true}` {
		t.Errorf("body %q", r.stdout.String())
	}
	if gotBody != `{"title":"t"}` || gotReason != "open a PR" || gotCT != "application/json" || gotX != "1" {
		t.Errorf("body %q reason %q ct %q x %q", gotBody, gotReason, gotCT, gotX)
	}
	if r.v.Count("POST", "/b/github/repos/acme/x/pulls?state=open") != 1 {
		t.Errorf("target wrong: %+v", r.v.Requests())
	}
	// -d @- reads stdin; --json wraps the response.
	r.stdin, r.json = `{"from":"stdin"}`, true
	if err := r.run(cli.RunCurl, "github", "x", "-d", "@-"); err != nil {
		t.Fatal(err)
	}
	if gotBody != `{"from":"stdin"}` {
		t.Errorf("stdin body %q", gotBody)
	}
	var res cli.CurlResult
	if err := json.Unmarshal(r.stdout.Bytes(), &res); err != nil || res.Status != 201 || res.Body != `{"ok":true}` {
		t.Errorf("json result %+v %v", res, err)
	}
}

func TestCurlRejectsHeadersThatBreakAuth(t *testing.T) {
	r := newRig(t)
	r.enrolled()
	for _, h := range []string{"Authorization: Bearer x", "authorization:x", "Cookie: a=b", "Tailvault-Signature: x", "X-Tailvault-Reason: x", "Host: evil", "Content-Length: 1", "Bad\nName: x"} {
		var xe *cli.ExitError
		if err := r.run(cli.RunCurl, "github", "/x", "-H", h); !errors.As(err, &xe) || xe.Code != cli.ExitUsage {
			t.Errorf("%q accepted: %v", h, err)
		}
	}
	for _, args := range [][]string{{"git/hub", "/x"}, {"..", "/x"}, {"github", "/a b"}, {"github"}, {"github", "/x", "-X", "TRACE"}} {
		var xe *cli.ExitError
		if err := r.run(cli.RunCurl, args...); !errors.As(err, &xe) || xe.Code != cli.ExitUsage {
			t.Errorf("%v accepted: %v", args, err)
		}
	}
}

func TestCurlMapsBrokerProblemsAndPassesUpstreamErrorsThrough(t *testing.T) {
	r := newRig(t)
	r.enrolled()
	r.v.Agent("GET /b/github/{path...}", func(w http.ResponseWriter, req *http.Request, _ string) {
		switch req.PathValue("path") {
		case "denied":
			p := contract.NewProblem(contract.CodePathNotAllowed, "nope")
			p.Allowed = []string{"GET /repos/acme/**"}
			p.NextAction = &contract.NextAction{Kind: "request_approval", Call: "POST /v1/approvals"}
			contract.WriteProblem(w, p)
		case "upstream404": // the upstream's own 404: not a Tailvault problem
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(404)
			io.WriteString(w, `{"message":"Not Found"}`)
		case "upstream-fake-problem": // upstream claims problem+json but with no valid code
			w.Header().Set("Content-Type", contract.ProblemContentType)
			w.WriteHeader(400)
			io.WriteString(w, `{"title":"theirs"}`)
		case "pending":
			clitest.JSON(w, 202, contract.PendingApproval{Status: "pending_approval", ApprovalID: "apr_5", PollAfterS: 2})
		case "accepted": // an upstream 202 that is not ours
			w.WriteHeader(202)
			io.WriteString(w, "queued")
		}
	})
	p := problemOf(t, r.run(cli.RunCurl, "github", "denied"))
	if p.Code != contract.CodePathNotAllowed || p.Code.ExitCode() != 17 || len(p.Allowed) != 1 || p.NextAction == nil {
		t.Errorf("got %+v", p)
	}
	if err := r.run(cli.RunCurl, "github", "upstream404"); err != nil || r.stdout.String() != `{"message":"Not Found"}` {
		t.Errorf("upstream 404: %v %q", err, r.stdout.String())
	}
	var xe *cli.ExitError
	if err := r.run(cli.RunCurl, "github", "upstream404", "--fail"); !errors.As(err, &xe) || xe.Code != 1 {
		t.Errorf("--fail: %v", err)
	}
	if err := r.run(cli.RunCurl, "github", "upstream-fake-problem"); err != nil || !strings.Contains(r.stdout.String(), "theirs") {
		t.Errorf("foreign problem+json was swallowed: %v %q", err, r.stdout.String())
	}
	if err := r.run(cli.RunCurl, "github", "accepted"); err != nil || r.stdout.String() != "queued" {
		t.Errorf("upstream 202: %v %q", err, r.stdout.String())
	}
	if p := problemOf(t, r.run(cli.RunCurl, "github", "pending")); p.Code != contract.CodePendingApproval || p.PollAfterS != 2 || p.ApprovalID != "apr_5" {
		t.Errorf("pending: %+v", p)
	}
}

func TestCurlWaitRetriesAfterApproval(t *testing.T) {
	r := newRig(t)
	r.enrolled()
	var calls int
	r.v.Agent("DELETE /b/github/{path...}", func(w http.ResponseWriter, _ *http.Request, _ string) {
		calls++
		if calls == 1 {
			clitest.JSON(w, 202, contract.PendingApproval{Status: "pending_approval", ApprovalID: "apr_7", PollAfterS: 1})
			return
		}
		io.WriteString(w, "deleted")
	})
	r.v.Agent("GET /v1/approvals/apr_7", func(w http.ResponseWriter, _ *http.Request, _ string) {
		clitest.JSON(w, 200, contract.Approval{ID: "apr_7", Status: contract.ApprovalDenied})
	})
	p := problemOf(t, r.run(cli.RunCurl, "github", "repos/acme/x", "-X", "DELETE", "--wait"))
	if p.Code != contract.CodeApprovalDenied || p.Code.ExitCode() != 20 || calls != 1 {
		t.Errorf("denied approval: %+v calls %d", p, calls)
	}
}

func TestCurlDoesNotFollowRedirects(t *testing.T) {
	var hits int
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { hits++ }))
	defer evil.Close()
	r := newRig(t)
	r.enrolled()
	r.v.Agent("GET /b/github/{path...}", func(w http.ResponseWriter, req *http.Request, _ string) {
		http.Redirect(w, req, evil.URL+"/steal", http.StatusFound)
	})
	if err := r.run(cli.RunCurl, "github", "x", "-i"); err != nil {
		t.Fatal(err)
	}
	if hits != 0 {
		t.Fatal("redirect was followed: Authorization/Tailvault-Signature would have been sent to the Location")
	}
	if !strings.HasPrefix(r.stdout.String(), "HTTP 302") {
		t.Errorf("got %q", r.stdout.String())
	}
}

// ---- operator commands ----

func TestOperatorCommandsNeedAndUseTheCookie(t *testing.T) {
	r := newRig(t)
	var decided contract.ApprovalDecision
	var sawAuth, sawCookie string
	r.v.Operator("POST /v1/approvals/{id}/decide", func(w http.ResponseWriter, req *http.Request) {
		sawAuth = req.Header.Get("Authorization")
		c, _ := req.Cookie(contract.OperatorCookie)
		sawCookie = c.Value
		_ = json.NewDecoder(req.Body).Decode(&decided)
		w.WriteHeader(204)
	})
	r.v.Operator("POST /v1/agents/{id}/approve", func(w http.ResponseWriter, req *http.Request) { w.WriteHeader(204) })

	// No cookie: not_granted with the fix spelled out, and no request sent.
	p := problemOf(t, r.run(cli.RunApprove, "apr_1", "--once"))
	if p.Code != contract.CodeNotGranted || p.NextAction == nil || !strings.Contains(p.NextAction.Command, cli.EnvOperatorCookie) {
		t.Fatalf("got %+v", p)
	}
	if r.v.Count("POST", "/v1/approvals/") != 0 {
		t.Error("sent a decision without credentials")
	}
	// Wrong cookie: the server refuses -> exit 10.
	r.env[cli.EnvOperatorCookie] = "wrong"
	if p := problemOf(t, r.run(cli.RunApprove, "apr_1", "--once")); p.Code.ExitCode() != 10 {
		t.Errorf("wrong cookie: %+v", p)
	}
	// Right cookie, name=value form accepted; only the cookie authenticates.
	r.env[cli.EnvOperatorCookie] = contract.OperatorCookie + "=" + operatorCook
	if err := r.run(cli.RunApprove, "apr_1", "--window", "15m"); err != nil {
		t.Fatal(err)
	}
	if decided.Verdict != contract.VerdictApprove || decided.Scope.Mode != contract.ScopeWindow || decided.Scope.Duration.D() != 15*time.Minute {
		t.Errorf("decision %+v", decided)
	}
	if sawAuth != "" || sawCookie != operatorCook {
		t.Errorf("auth %q cookie %q", sawAuth, sawCookie)
	}
	if err := r.run(cli.RunApprove, "apr_1", "--deny"); err != nil || decided.Verdict != contract.VerdictDeny {
		t.Errorf("deny: %v %+v", err, decided)
	}
	if err := r.run(cli.RunApprove, "--agent", "agt_9"); err != nil {
		t.Errorf("agent approve: %v", err)
	}
	// Flag conflicts are usage errors.
	var xe *cli.ExitError
	if err := r.run(cli.RunApprove, "apr_1", "--once", "--deny"); !errors.As(err, &xe) || xe.Code != cli.ExitUsage {
		t.Errorf("conflicting flags: %v", err)
	}
	// A cookie file works too and rejects junk.
	cf := filepath.Join(t.TempDir(), "cookie")
	os.WriteFile(cf, []byte(operatorCook+"\n"), 0o600)
	delete(r.env, cli.EnvOperatorCookie)
	if err := r.run(cli.RunApprove, "apr_1", "--once", "--cookie-file", cf); err != nil {
		t.Errorf("cookie file: %v", err)
	}
	r.env[cli.EnvOperatorCookie] = "a; b=c"
	if err := r.run(cli.RunApprove, "apr_1", "--once"); !errors.As(err, &xe) || xe.Code != cli.ExitUsage {
		t.Errorf("junk cookie: %v", err)
	}
}

func TestApproveListSanitizesTerminalEscapes(t *testing.T) {
	r := newRig(t)
	r.enrolled()
	r.v.Agent("GET /v1/approvals", func(w http.ResponseWriter, req *http.Request, _ string) {
		clitest.JSON(w, 200, []contract.Approval{{ID: "apr_1", AgentID: "agt_test", Kind: contract.ApprovalHTTP,
			Action: contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "DELETE", Path: "/repos/acme/x"},
			Reason: "\x1b[2J\x1b]0;pwned\x07 please", Status: contract.ApprovalPending, Scope: contract.Scope{Mode: contract.ScopeOnce},
			CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().Add(15 * time.Minute).UTC()}})
	})
	if err := r.run(cli.RunApprove); err != nil { // lists as the agent (no operator cookie)
		t.Fatal(err)
	}
	if strings.ContainsAny(r.stdout.String(), "\x1b\x07") || !strings.Contains(r.stdout.String(), "DELETE /repos/acme/x") {
		t.Errorf("unsafe or missing output: %q", r.stdout.String())
	}
}

func TestPolicyApplyAndDiff(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	var applied, diffed string
	var query string
	result := `{"version":7,"sha256":"abc","changes":[{"scope":"profile","kind":"grant_added","direction":"widened","profile":"builder","summary":"builder may now POST /repos/**"}]}`
	r.v.Operator("PUT /v1/policy", func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		applied, query = string(b), req.URL.RawQuery
		if ct := req.Header.Get("Content-Type"); ct != "application/yaml" {
			t.Errorf("content-type %q", ct)
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, result)
	})
	r.v.Operator("POST /v1/policy/diff", func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		diffed = string(b)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"version":0,"sha256":"abc","changes":[]}`)
	})
	f := filepath.Join(t.TempDir(), "policy.yaml")
	doc := "version: 1\nprofiles: {}\n"
	os.WriteFile(f, []byte(doc), 0o600)

	if err := r.run(cli.RunPolicyApply, "-f", f, "--dry-run"); err != nil {
		t.Fatal(err)
	}
	if applied != doc || query != "dry_run=true" || !strings.Contains(r.stdout.String(), "dry run") || !strings.Contains(r.stdout.String(), "+ widened") {
		t.Errorf("dry run: %q q=%q out=%q", applied, query, r.stdout.String())
	}
	r.json = true
	if err := r.run(cli.RunPolicyApply, "-f", f); err != nil || query != "" {
		t.Fatalf("apply: %v q=%q", err, query)
	}
	validate(t, r.stdout.Bytes(), "PolicyApplyResult")
	r.stdin = "version: 1\nprofiles: {a: {}}\n"
	if err := r.run(cli.RunPolicyDiff, "-f", "-"); err != nil || diffed != r.stdin {
		t.Fatalf("diff: %v %q", err, diffed)
	}
	validate(t, r.stdout.Bytes(), "PolicyApplyResult")
	var xe *cli.ExitError
	if err := r.run(cli.RunPolicyDiff, "-f", f, "--dry-run"); !errors.As(err, &xe) || xe.Code != cli.ExitUsage {
		t.Errorf("--dry-run on diff: %v", err)
	}
	if err := r.run(cli.RunPolicyApply); !errors.As(err, &xe) || xe.Code != cli.ExitUsage {
		t.Errorf("missing -f: %v", err)
	}
}

// `policy export` prints the stored document; --expand asks the server for the
// sets-inlined form (valid for a build without sets) and nothing else.
func TestPolicyExport(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	var query []string
	r.v.Operator("GET /v1/policy", func(w http.ResponseWriter, req *http.Request) {
		query = append(query, req.URL.RawQuery)
		w.Header().Set("Content-Type", "application/yaml")
		if req.URL.Query().Get("expand") == "1" {
			io.WriteString(w, "version: 1\n# expanded\n")
			return
		}
		io.WriteString(w, "version: 1\nsecret_sets: {}\n")
	})
	if err := r.run(cli.RunPolicyExport); err != nil || r.stdout.String() != "version: 1\nsecret_sets: {}\n" {
		t.Fatalf("export: %v %q", err, r.stdout.String())
	}
	r.stdout.Reset()
	if err := r.run(cli.RunPolicyExport, "--expand"); err != nil || r.stdout.String() != "version: 1\n# expanded\n" {
		t.Fatalf("export --expand: %v %q", err, r.stdout.String())
	}
	if !slices.Equal(query, []string{"", "expand=1"}) {
		t.Errorf("queries: %q", query)
	}
	var xe *cli.ExitError
	if err := r.run(cli.RunPolicyExport, "extra"); !errors.As(err, &xe) || xe.Code != cli.ExitUsage {
		t.Errorf("positional argument: %v", err)
	}
}

func TestAuditTailPagesToTheEndAndVerifyExitCode(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	const total = 1203
	r.v.Operator("GET /v1/audit", func(w http.ResponseWriter, req *http.Request) {
		from, _ := strconv.ParseInt(req.URL.Query().Get("from"), 10, 64)
		limit, _ := strconv.Atoi(req.URL.Query().Get("limit"))
		evs := []contract.Event{}
		for s := max(from, 1); s <= total && len(evs) < limit; s++ {
			evs = append(evs, contract.Event{Seq: s, TS: time.Now().UTC(), ActorType: contract.ActorAgent, ActorID: "agt_test", Action: "broker.request", Target: "github GET /x", Decision: "allow", Status: 200})
		}
		clitest.JSON(w, 200, evs)
	})
	broken := false
	r.v.Operator("POST /v1/audit/verify", func(w http.ResponseWriter, _ *http.Request) {
		if broken {
			clitest.JSON(w, 200, map[string]any{"ok": false, "head_seq": total, "broken_at": 77, "reason": "hash mismatch"})
			return
		}
		clitest.JSON(w, 200, map[string]any{"ok": true, "head_seq": total})
	})
	r.json = true
	if err := r.run(cli.RunAuditTail, "-n", "3"); err != nil {
		t.Fatal(err)
	}
	lines := jsonLines(t, r.stdout.Bytes())
	if len(lines) != 3 {
		t.Fatalf("%d events", len(lines))
	}
	for i, l := range lines {
		validate(t, l, "Event")
		var ev contract.Event
		_ = json.Unmarshal(l, &ev)
		if ev.Seq != int64(total-2+i) {
			t.Errorf("event %d has seq %d", i, ev.Seq)
		}
	}
	r.json = false
	if err := r.run(cli.RunAuditVerify); err != nil || !strings.Contains(r.stdout.String(), "ok") {
		t.Errorf("verify ok: %v %q", err, r.stdout.String())
	}
	broken = true
	err := r.run(cli.RunAuditVerify)
	var xe *cli.ExitError
	if !errors.As(err, &xe) || xe.Code != cli.ExitVerifyFailed || !strings.Contains(r.stdout.String(), "BROKEN at seq 77") {
		t.Errorf("verify broken: %v %q", err, r.stdout.String())
	}
	r.json = true
	_ = r.run(cli.RunAuditVerify)
	validate(t, r.stdout.Bytes(), "VerifyResult")
}

// ACCEPTANCE: --json schemas validated.
func TestJSONOutputsValidateAgainstOpenAPI(t *testing.T) {
	r := newRig(t)
	r.serveFixtures()
	ls := &leaseServer{}
	r.serveLeases(ls)
	r.v.Agent("GET /v1/approvals", func(w http.ResponseWriter, _ *http.Request, _ string) {
		clitest.JSON(w, 200, []contract.Approval{{ID: "apr_1", AgentID: "agt_test", Kind: contract.ApprovalHTTP,
			Action: contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "GET", Path: "/x"}, Status: contract.ApprovalPending,
			Scope: contract.Scope{Mode: contract.ScopeOnce}, CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Minute).UTC()}})
	})
	r.v.Agent("GET /v1/approvals/apr_1", func(w http.ResponseWriter, _ *http.Request, _ string) {
		clitest.JSON(w, 200, contract.Approval{ID: "apr_1", AgentID: "agt_test", Kind: contract.ApprovalHTTP,
			Action: contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "GET", Path: "/x"}, Status: contract.ApprovalPending,
			Scope: contract.Scope{Mode: contract.ScopeOnce}, CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Minute).UTC()})
	})
	r.v.Agent("GET /v1/approvals/gone", func(w http.ResponseWriter, _ *http.Request, _ string) {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeNotFound, "approval not found"))
	})
	r.enrolled()
	r.json = true

	cases := []struct {
		name   string
		fn     func(*cli.Env, []string) error
		args   []string
		schema string
		lines  bool
	}{
		{"whoami", cli.RunWhoami, nil, "WhoAmI", false},
		{"services", cli.RunServices, nil, "Services", false},
		{"lease", cli.RunLease, []string{"pg-analytics"}, "LeaseResponse", false},
		{"lease list", cli.RunLeaseList, nil, "Leases", false},
		{"approve list", cli.RunApprove, nil, "Approvals", false},
		{"approve show", cli.RunApprove, []string{"apr_1"}, "Approval", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := r.run(c.fn, c.args...); err != nil {
				t.Fatal(err)
			}
			body := r.stdout.Bytes()
			if len(jsonLines(t, body)) != 1 {
				t.Fatalf("want exactly one JSON document on stdout, got %q", body)
			}
			switch c.schema {
			case "Services":
				var items []json.RawMessage
				if err := json.Unmarshal(body, &items); err != nil || len(items) == 0 {
					t.Fatalf("not a non-empty array: %s", body)
				}
				for _, it := range items {
					validate(t, it, "ServiceCapability")
				}
			case "Leases":
				var items []json.RawMessage
				if err := json.Unmarshal(body, &items); err != nil || len(items) == 0 {
					t.Fatalf("not a non-empty array: %s", body)
				}
				for _, it := range items {
					validate(t, it, "Lease")
				}
			case "Approvals":
				var items []json.RawMessage
				if err := json.Unmarshal(body, &items); err != nil || len(items) == 0 {
					t.Fatalf("not a non-empty array: %s", body)
				}
				for _, it := range items {
					validate(t, it, "Approval")
				}
			default:
				validate(t, body, c.schema)
			}
		})
	}
	t.Run("empty collections are [] not null", func(t *testing.T) {
		r2 := newRig(t)
		r2.v.Agent("GET /v1/services", func(w http.ResponseWriter, _ *http.Request, _ string) { clitest.JSON(w, 200, nil) })
		r2.v.Agent("GET /v1/leases", func(w http.ResponseWriter, _ *http.Request, _ string) { clitest.JSON(w, 200, nil) })
		r2.enrolled()
		r2.json = true
		for _, fn := range []func(*cli.Env, []string) error{cli.RunServices, cli.RunLeaseList} {
			if err := r2.run(fn); err != nil || strings.TrimSpace(r2.stdout.String()) != "[]" {
				t.Errorf("got %q %v", r2.stdout.String(), err)
			}
		}
	})
	t.Run("errors render as Problem", func(t *testing.T) {
		// RunApprove show on a missing id: the problem is returned for main to render.
		err := r.run(cli.RunApprove, "gone")
		p := problemOf(t, err)
		b, _ := json.Marshal(p)
		validate(t, b, "Problem")
		if p.Code != contract.CodeNotFound {
			t.Errorf("code %s", p.Code)
		}
	})
	t.Run("skill install", func(t *testing.T) {
		dir := t.TempDir()
		if err := r.run(cli.RunSkillInstall, "--dir", dir, "--target", "both"); err != nil {
			t.Fatal(err)
		}
		var res cli.SkillInstallResult
		if err := json.Unmarshal(r.stdout.Bytes(), &res); err != nil || len(res.Written) != 2 {
			t.Errorf("got %s", r.stdout.String())
		}
	})
}

// ---- skill ----

func TestSkillInstallWritesSkillAndIsIdempotentInClaudeMD(t *testing.T) {
	r := newRig(t)
	dir := t.TempDir()
	if err := r.run(cli.RunSkillInstall, "--dir", dir); err != nil {
		t.Fatal(err)
	}
	skill, err := os.ReadFile(filepath.Join(dir, ".claude", "skills", "tailvault", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"name: tailvault", "tailvault curl", "tailvault run --lease", "never print"} {
		if !strings.Contains(strings.ToLower(string(skill)), strings.ToLower(want)) {
			t.Errorf("SKILL.md lacks %q", want)
		}
	}
	if strings.Contains(strings.ToLower(string(skill)), "latch") {
		t.Error("SKILL.md still says Latch")
	}
	// Exit codes in the skill are the contract's, not invented.
	for _, c := range contract.ErrorCodes() {
		if c == contract.CodeStepUpRequired || c == contract.CodeInternal {
			continue // operator-only / server-side; agents don't act on them
		}
		if !strings.Contains(string(skill), strconv.Itoa(c.ExitCode())+" "+string(c)) {
			t.Errorf("skill omits exit code %d %s", c.ExitCode(), c)
		}
	}
	md := filepath.Join(dir, "CLAUDE.md")
	existing := "# My project\n\nKeep this.\n"
	os.WriteFile(md, []byte(existing), 0o644)
	for i := 0; i < 3; i++ {
		if err := r.run(cli.RunSkillInstall, "--dir", dir, "--target", "claude-md"); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(md)
	if !strings.HasPrefix(string(b), existing) || strings.Count(string(b), "tailvault:begin") != 1 || strings.Count(string(b), "tailvault:end") != 1 {
		t.Errorf("CLAUDE.md not idempotent / clobbered:\n%s", b)
	}
	os.WriteFile(md, []byte("x\n<!-- tailvault:begin -->\nhalf"), 0o644)
	var xe *cli.ExitError
	if err := r.run(cli.RunSkillInstall, "--dir", dir, "--target", "claude-md"); !errors.As(err, &xe) {
		t.Errorf("unbalanced marker accepted: %v", err)
	}
}

// Ctrl-C / SIGTERM cancels the command context; the lease must still be revoked.
func TestRunRevokesLeaseWhenContextCancelledMidChild(t *testing.T) {
	r := newRig(t)
	ls := &leaseServer{material: pgMaterial()}
	r.serveLeases(ls)
	r.enrolled()
	ctx, cancel := context.WithCancel(context.Background())
	r.ctx = ctx
	time.AfterFunc(300*time.Millisecond, cancel)
	_ = r.run(cli.RunRun, "--lease", "pg-analytics", "--", "sh", "-c", "sleep 1")
	ls.mu.Lock()
	defer ls.mu.Unlock()
	if len(ls.revoked) != 1 || ls.revoked[0] != "lse_1" {
		t.Fatalf("lease not revoked after cancelled ctx: %v", ls.revoked)
	}
}

func TestRunWarnsWithLeaseIDWhenRevokeFails(t *testing.T) {
	r := newRig(t)
	ls := &leaseServer{material: pgMaterial(), delFail: true}
	r.serveLeases(ls)
	r.enrolled()
	_ = r.run(cli.RunRun, "--lease", "pg-analytics", "--", "true")
	if !strings.Contains(r.stderr.String(), "lse_1") || !strings.Contains(r.stderr.String(), "could not revoke") {
		t.Fatalf("stderr %q", r.stderr.String())
	}
}

// `policy apply` diffs first and applies against the ETag the diff returned
// ("you applied what you were shown"); --base binds to the file's authoring
// base, --force overwrites, and with no active policy the first apply is
// create-only. A refused apply still shows the diff.
func TestPolicyApplyPreconditions(t *testing.T) {
	const etag = `"` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `"`
	const base = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	diffBody := `{"version":0,"sha256":"abc","changes":[{"scope":"profile","kind":"grant_added","direction":"widened","profile":"builder","summary":"builder may now POST /repos/**"}]}`
	cases := []struct {
		name       string
		serverTag  string
		args       []string
		wantIfM    string
		wantIfNone string
	}{
		{"default: the diff's ETag", etag, nil, etag, ""},
		{"--base: the file's base", etag, []string{"--base", base}, `"` + base + `"`, ""},
		{"--force: overwrite", etag, []string{"--force"}, "*", ""},
		{"no active policy: create-only", "", nil, "", "*"},
		{"--base with no ETag from the diff: still asserted", "", []string{"--base", base}, `"` + base + `"`, ""},
		{"--force with no active policy: create-only", "", []string{"--force"}, "", "*"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.env[cli.EnvOperatorCookie] = operatorCook
			var gotIfM, gotIfNone string
			var puts, diffs int
			r.v.Operator("POST /v1/policy/diff", func(w http.ResponseWriter, _ *http.Request) {
				diffs++
				if c.serverTag != "" {
					w.Header().Set("ETag", c.serverTag)
				}
				clitest.JSON(w, 200, json.RawMessage(diffBody))
			})
			r.v.Operator("PUT /v1/policy", func(w http.ResponseWriter, req *http.Request) {
				puts++
				gotIfM, gotIfNone = req.Header.Get("If-Match"), req.Header.Get("If-None-Match")
				clitest.JSON(w, 200, json.RawMessage(`{"version":8,"sha256":"abc","changes":[]}`))
			})
			f := filepath.Join(t.TempDir(), "policy.yaml")
			os.WriteFile(f, []byte("version: 1\nprofiles: {}\n"), 0o600)
			if err := r.run(cli.RunPolicyApply, append([]string{"-f", f}, c.args...)...); err != nil {
				t.Fatal(err)
			}
			if diffs != 1 || puts != 1 || gotIfM != c.wantIfM || gotIfNone != c.wantIfNone {
				t.Fatalf("diffs=%d puts=%d If-Match=%q If-None-Match=%q, want If-Match=%q If-None-Match=%q", diffs, puts, gotIfM, gotIfNone, c.wantIfM, c.wantIfNone)
			}
			out := r.stdout.String()
			if !strings.Contains(out, "+ widened") || !strings.Contains(out, "applied policy version 8") || strings.Index(out, "+ widened") > strings.Index(out, "applied policy version 8") {
				t.Errorf("want the diff, then the result: %q", out)
			}
		})
	}

	t.Run("a policy that moved since the diff is a conflict, and the diff is still shown", func(t *testing.T) {
		r := newRig(t)
		r.env[cli.EnvOperatorCookie] = operatorCook
		r.v.Operator("POST /v1/policy/diff", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("ETag", etag)
			clitest.JSON(w, 200, json.RawMessage(diffBody))
		})
		r.v.Operator("PUT /v1/policy", func(w http.ResponseWriter, _ *http.Request) {
			contract.WriteProblem(w, contract.NewProblem(contract.CodeConflict, "policy changed since it was read; reload and retry"))
		})
		f := filepath.Join(t.TempDir(), "policy.yaml")
		os.WriteFile(f, []byte("version: 1\nprofiles: {}\n"), 0o600)
		err := r.run(cli.RunPolicyApply, "-f", f)
		var pe *contract.Problem
		if !errors.As(err, &pe) || pe.Code != contract.CodeConflict {
			t.Fatalf("err = %v, want conflict", err)
		}
		if !strings.Contains(r.stdout.String(), "+ widened") {
			t.Errorf("the diff was not shown: %q", r.stdout.String())
		}
	})

	t.Run("dry run sends no precondition and skips the diff call", func(t *testing.T) {
		r := newRig(t)
		r.env[cli.EnvOperatorCookie] = operatorCook
		var hdr http.Header
		r.v.Operator("PUT /v1/policy", func(w http.ResponseWriter, req *http.Request) {
			hdr = req.Header.Clone()
			clitest.JSON(w, 200, json.RawMessage(diffBody))
		})
		f := filepath.Join(t.TempDir(), "policy.yaml")
		os.WriteFile(f, []byte("version: 1\nprofiles: {}\n"), 0o600)
		if err := r.run(cli.RunPolicyApply, "-f", f, "--dry-run"); err != nil {
			t.Fatal(err)
		}
		if hdr.Get("If-Match") != "" || hdr.Get("If-None-Match") != "" {
			t.Errorf("dry run sent a precondition: %v", hdr)
		}
	})

	t.Run("usage errors", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "policy.yaml")
		os.WriteFile(f, []byte("version: 1\nprofiles: {}\n"), 0o600)
		for _, args := range [][]string{
			{"-f", f, "--base", base, "--force"},
			{"-f", f, "--base", "7"},
			{"-f", f, "--base", base, "--dry-run"},
			{"-f", f, "--force", "--dry-run"},
		} {
			r := newRig(t)
			r.env[cli.EnvOperatorCookie] = operatorCook
			var xe *cli.ExitError
			if err := r.run(cli.RunPolicyApply, args...); !errors.As(err, &xe) || xe.Code != cli.ExitUsage {
				t.Errorf("%v: err = %v, want usage", args, err)
			}
		}
	})
}
