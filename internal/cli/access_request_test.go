// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/cli/clitest"
	"github.com/ffl-labs/tailvault/internal/contract"
)

type accessServer struct {
	filed   []contract.AccessRequestCreate
	reasons []string
	polls   int
	// decide returns the status served for poll n (1-based).
	decide func(n int) contract.AccessRequestStatus
}

func (r *rig) serveAccess(as *accessServer) {
	exp := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	r.v.Agent("POST /v1/agent/access-requests", func(w http.ResponseWriter, req *http.Request, _ string) {
		var in contract.AccessRequestCreate
		_ = json.NewDecoder(req.Body).Decode(&in)
		as.filed, as.reasons = append(as.filed, in), append(as.reasons, req.Header.Get(contract.HeaderReason))
		clitest.JSON(w, 202, contract.AccessRequest{ID: "acr_1", Status: contract.EnrollPending, PollAfterS: 3, ExpiresAt: exp})
	})
	r.v.Agent("GET /v1/agent/access-requests/{id}", func(w http.ResponseWriter, req *http.Request, _ string) {
		as.polls++
		st := contract.EnrollPending
		if as.decide != nil {
			st = as.decide(as.polls)
		}
		clitest.JSON(w, 200, contract.AccessRequest{ID: req.PathValue("id"), Status: st, ExpiresAt: exp})
	})
}

func TestAccessRequestFilesAndTellsTheOperator(t *testing.T) {
	r := newRig(t)
	as := &accessServer{}
	r.serveAccess(as)
	r.enrolled()
	err := r.run(cli.RunAccessRequest, "shared/prod/dns/TOKEN", "shared/prod/tailscale/", "--reason", "update the DNS record for the demo")
	if err != nil {
		t.Fatal(err)
	}
	if len(as.filed) != 1 || as.polls != 0 {
		t.Fatalf("filed %d polls %d", len(as.filed), as.polls)
	}
	got := as.filed[0]
	if got.Reason != "update the DNS record for the demo" || len(got.Paths) != 2 ||
		got.Paths[0] != (contract.AccessRequestPath{Path: "shared/prod/dns/TOKEN"}) ||
		got.Paths[1] != (contract.AccessRequestPath{Folder: "shared/prod/tailscale"}) {
		t.Fatalf("body %+v", got)
	}
	out := r.stdout.String()
	for _, want := range []string{"acr_1", "Tell the operator:", "Approvals", "shared/prod/tailscale/"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}
}

func TestAccessRequestJSON(t *testing.T) {
	r := newRig(t)
	as := &accessServer{}
	r.serveAccess(as)
	r.enrolled()
	r.json = true
	if err := r.run(cli.RunAccessRequest, "shared/prod/dns/TOKEN", "--reason", "update the DNS record"); err != nil {
		t.Fatal(err)
	}
	var res cli.AccessRequestResult
	if err := json.Unmarshal(r.stdout.Bytes(), &res); err != nil || res.ID != "acr_1" || res.Status != "pending" || !strings.Contains(res.TellOperator, "acr_1") {
		t.Fatalf("json %q: %v", r.stdout.String(), err)
	}
}

func TestAccessRequestWaitOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name string
		st   contract.AccessRequestStatus
		code contract.ErrorCode // "" = success
	}{
		{"approved", contract.EnrollApproved, ""},
		{"rejected", contract.EnrollRejected, contract.CodeApprovalDenied},
		{"expired", contract.EnrollExpired, contract.CodePendingApproval},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			as := &accessServer{decide: func(n int) contract.AccessRequestStatus {
				if n < 3 {
					return contract.EnrollPending
				}
				return tc.st
			}}
			r.serveAccess(as)
			r.enrolled()
			err := r.run(cli.RunAccessRequest, "shared/prod/dns/TOKEN", "--reason", "update the DNS record", "--wait")
			if tc.code == "" {
				if err != nil || !strings.Contains(r.stdout.String(), "approved") {
					t.Fatalf("err %v out %q", err, r.stdout.String())
				}
			} else if p := problemOf(t, err); p.Code != tc.code {
				t.Fatalf("code %s want %s", p.Code, tc.code)
			} else if tc.code == contract.CodeApprovalDenied && p.Code.ExitCode() != 20 {
				t.Fatalf("exit %d", p.Code.ExitCode())
			}
			if as.polls != 3 {
				t.Fatalf("polls %d", as.polls)
			}
			if len(as.filed) != 1 {
				t.Fatalf("filed %d", len(as.filed))
			}
		})
	}
}

func TestAccessRequestWaitTimeoutIsPendingApproval(t *testing.T) {
	r := newRig(t)
	as := &accessServer{}
	r.serveAccess(as)
	r.enrolled()
	r.tweak = func(e *cli.Env) {
		e.Sleep = func(ctx2 context.Context, _ time.Duration) { time.Sleep(15 * time.Millisecond) }
	}
	err := r.run(cli.RunAccessRequest, "shared/prod/dns/TOKEN", "--reason", "update the DNS record", "--wait", "--wait-timeout", "50ms")
	if p := problemOf(t, err); p.Code != contract.CodePendingApproval || p.Code.ExitCode() != 19 {
		t.Fatalf("got %v", err)
	}
}

func TestAccessRequestUsageErrorsReachNoServer(t *testing.T) {
	r := newRig(t)
	as := &accessServer{}
	r.serveAccess(as)
	r.enrolled()
	for name, args := range map[string][]string{
		"no-path":      {"--reason", "update the DNS record"},
		"no-reason":    {"shared/prod/dns/TOKEN"},
		"short-reason": {"shared/prod/dns/TOKEN", "--reason", "dns"},
		"glob":         {"shared/prod/dns/*", "--reason", "update the DNS record"},
		"newline":      {"shared/prod/dns/TOKEN", "--reason", "update\nthe DNS record"},
		"eleven":       {"a/1", "a/2", "a/3", "a/4", "a/5", "a/6", "a/7", "a/8", "a/9", "a/10", "a/11", "--reason", "update the DNS record"},
	} {
		err := r.run(cli.RunAccessRequest, args...)
		var ee *cli.ExitError
		if !errors.As(err, &ee) || ee.Code != cli.ExitUsage {
			t.Errorf("%s: want usage error, got %v", name, err)
		}
	}
	if len(as.filed) != 0 {
		t.Fatalf("usage errors reached the server: %+v", as.filed)
	}
}

func TestAccessRequestServerRefusalKeepsItsExitCode(t *testing.T) {
	r := newRig(t)
	r.v.Agent("POST /v1/agent/access-requests", func(w http.ResponseWriter, _ *http.Request, _ string) {
		contract.WriteProblem(w, contract.Problemf(contract.CodeRateLimited, "too many pending requests"))
	})
	r.enrolled()
	err := r.run(cli.RunAccessRequest, "shared/prod/dns/TOKEN", "--reason", "update the DNS record")
	if p := problemOf(t, err); p.Code != contract.CodeRateLimited || p.Code.ExitCode() != 18 {
		t.Fatalf("got %v", err)
	}
}

func TestAccessRequestWriteFolder(t *testing.T) {
	r := newRig(t)
	as := &accessServer{}
	r.serveAccess(as)
	r.enrolled()
	// a write folder alone is a whole request; the folder is sent without a tier or an activation
	if err := r.run(cli.RunAccessRequest, "--write-folder", "team/builds/", "--reason", "keep build tokens in one place"); err != nil {
		t.Fatal(err)
	}
	if len(as.filed) != 1 || as.filed[0].WriteFolder != "team/builds" || len(as.filed[0].Paths) != 0 {
		t.Fatalf("filed %+v", as.filed)
	}
	for _, want := range []string{"acr_1", "write access to team/builds/", "Tell the operator:"} {
		if !strings.Contains(r.stdout.String(), want) {
			t.Errorf("stdout lacks %q:\n%s", want, r.stdout.String())
		}
	}
	// paths and a folder together
	r2 := newRig(t)
	as2 := &accessServer{}
	r2.serveAccess(as2)
	r2.enrolled()
	if err := r2.run(cli.RunAccessRequest, "shared/prod/dns/TOKEN", "--write-folder", "team/builds", "--reason", "keep build tokens in one place"); err != nil {
		t.Fatal(err)
	}
	if got := as2.filed[0]; got.WriteFolder != "team/builds" || len(got.Paths) != 1 {
		t.Fatalf("filed %+v", got)
	}
}

func TestAccessRequestWriteFolderRefusesWildcardsAndCountsTowardTheCap(t *testing.T) {
	r := newRig(t)
	as := &accessServer{}
	r.serveAccess(as)
	r.enrolled()
	if err := r.run(cli.RunAccessRequest, "--write-folder", "team/*", "--reason", "keep build tokens in one place"); err == nil || !strings.Contains(err.Error(), "wildcard") {
		t.Fatalf("wildcard: %v", err)
	}
	var many []string
	for i := 0; i < contract.AccessRequestMaxPaths; i++ {
		many = append(many, "shared/prod/p/S"+string(rune('a'+i)))
	}
	args := append(many, "--write-folder", "team/builds", "--reason", "keep build tokens in one place")
	if err := r.run(cli.RunAccessRequest, args...); err == nil {
		t.Fatal("ten paths and a folder are eleven entries")
	}
	if len(as.filed) != 0 {
		t.Fatalf("filed %d", len(as.filed))
	}
}

func TestAccessRequestWriteFolderOnAnOlderServer(t *testing.T) {
	r := newRig(t)
	// an older server decodes strictly: the new field is a 400, not ignored
	r.v.Agent("POST /v1/agent/access-requests", func(w http.ResponseWriter, req *http.Request, _ string) {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeInvalidRequest, "malformed JSON body: json: unknown field \"write_folder\""))
	})
	r.enrolled()
	err := r.run(cli.RunAccessRequest, "--write-folder", "team/builds", "--reason", "keep build tokens in one place")
	if err == nil || !strings.Contains(err.Error(), "too old") {
		t.Fatalf("got %v", err)
	}
}
