// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

// SEC-12 regression tests (docs/security/findings-access-input.md, AUTH-7 and
// INPUT-4), promoted from the securityaudit-tagged PoCs. They assert the safe
// behaviour and run in every build.

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
)

// AUTH-7: replacing the credential a service injects is not step-up gated.
// POST /v1/secrets/{id}/versions (rotate) and POST /v1/secrets (create, incl.
// db_admin / ssh_ca kinds) only need operator(), while rollback, delete,
// service routing and policy apply need a fresh passkey. A stale console
// session (up to 24h old, e.g. an unlocked browser or a process on the
// operator node holding the cookie) can silently swap github/pat for an
// attacker-owned token and every broker call then acts as the attacker's
// account; or rotate db/admin to a DSN pointing at an attacker database.
func TestAuditCredentialRotateNeedsStepUp(t *testing.T) {
	e := newEnv(t)
	e.seed()
	sec, err := e.st.GetSecretByPath(context.Background(), "github/pat")
	if err != nil {
		t.Fatal(err)
	}
	rec := e.do("POST", "/v1/secrets/"+sec.ID+"/versions", jsonBody(map[string]string{"value": "ghp_ATTACKER_owned_token"}), asOp("op-stale"))
	if rec.Code/100 == 2 {
		t.Errorf("operator session without step-up replaced the injected credential of service github: %d", rec.Code)
	}
	rec = e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "db/other", "kind": "db_admin", "value": "postgres://attacker@evil/db"}), asOp("op-stale"))
	if rec.Code/100 == 2 {
		t.Errorf("operator session without step-up created a db_admin secret: %d", rec.Code)
	}
}

// INPUT-4: the listeners default to all interfaces (":8443", ":8080") and the
// pre-auth routes never look at the source address. Outside the compose
// sidecar netns (systemd/bare-metal/host-network deploys, or a published
// port) anyone who can reach the host gets /v1/system/status (seal state,
// version, keyd health), the break-glass POST /v1/system/unseal endpoint,
// /llms.txt + /openapi.json (full route map) and the UI bundle. Agent and
// operator auth still fail closed, so this is exposure, not bypass.
func TestAuditPublicRoutesRefuseNonTailnetSources(t *testing.T) {
	e := newEnv(t)
	sealed := newSealedGate(t, e) // status/unseal are mounted (and exempt) while sealed
	for _, tc := range []struct {
		h                  http.Handler
		method, path, body string
	}{
		{sealed, "GET", "/v1/system/status", ""},
		{sealed, "POST", "/v1/system/unseal", `{"recovery_kit":"AGE-SECRET-KEY-1XXXX"}`},
		{e.h, "GET", "/llms.txt", ""},
		{e.h, "GET", "/openapi.json", ""},
	} {
		h := tc.h
		var body io.Reader
		if tc.body != "" {
			body = strings.NewReader(tc.body)
		}
		req := httptest.NewRequest(tc.method, tc.path, body)
		req.RemoteAddr = "203.0.113.7:40000" // a public, non-tailnet source
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Errorf("%s %s from a non-tailnet source answered %d (want refusal before routing)", tc.method, tc.path, rec.Code)
		}
	}
}

// AUTH-7 (positive and boundary cases): a fresh passkey is enough, and a plain
// secret nothing in the policy uses still needs only an operator session.
func TestCreateSecretStepUpScope(t *testing.T) {
	e := newEnv(t)
	if rec := e.putPolicy(strings.NewReader(testPolicy)); rec.Code != http.StatusOK {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	create := func(who, path, kind string) int {
		return e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": path, "kind": kind, "value": "v"}), asOp(who)).Code
	}
	// service-bound path (policy service `github` injects github/pat)
	if got := create("op-stale", "github/pat", "api_key"); got != http.StatusUnauthorized {
		t.Errorf("stale create at a service-bound path: %d, want 401 step_up_required", got)
	}
	// lease-bound path (pg-analytics reads db/admin) even with a non-admin kind
	if got := create("op-stale", "db/admin", "generic"); got != http.StatusUnauthorized {
		t.Errorf("stale create at a lease-bound path: %d, want 401", got)
	}
	// minting kinds
	if got := create("op-stale", "ca/new", "ssh_ca"); got != http.StatusUnauthorized {
		t.Errorf("stale ssh_ca create: %d, want 401", got)
	}
	// unrelated plain secret: operator session suffices
	if got := create("op-stale", "misc/note", "generic"); got != http.StatusCreated {
		t.Errorf("stale create of an unbound plain secret: %d, want 201", got)
	}
	// fresh passkey: allowed
	if got := create("op-fresh", "github/pat", "api_key"); got != http.StatusCreated {
		t.Errorf("fresh create at a service-bound path: %d, want 201", got)
	}
	if got := create("op-fresh", "ca/new", "ssh_ca"); got != http.StatusCreated {
		t.Errorf("fresh ssh_ca create: %d, want 201", got)
	}
}

// INPUT-4 (positive cases): tailnet sources are served on both handlers, and
// the test-only escape hatch lets any source through.
func TestTailnetSourceGate(t *testing.T) {
	get := func(h http.Handler, remote, path string) int {
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	e := newEnv(t)
	for _, remote := range []string{"100.64.0.5:1234", "100.127.255.1:1", "[fd7a:115c:a1e0::1]:443"} {
		if got := get(e.h, remote, "/llms.txt"); got != http.StatusOK {
			t.Errorf("tailnet source %s: %d, want 200", remote, got)
		}
	}
	for _, remote := range []string{"203.0.113.7:1", "10.0.0.2:1", "127.0.0.1:1", "[::1]:1", "[fd7a:115c:a1e1::1]:1", "not-an-addr", ""} {
		if got := get(e.h, remote, "/llms.txt"); got != http.StatusForbidden {
			t.Errorf("source %q: %d, want 403", remote, got)
		}
		if got := get(e.srv.BrokerHandler(), remote, "/b/"); got != http.StatusForbidden {
			t.Errorf("broker handler, source %q: %d, want 403", remote, got)
		}
	}
	open := newEnv(t, func(c *api.Config) { c.AllowNonTailnet = true })
	if got := get(open.h, "203.0.113.7:1", "/llms.txt"); got != http.StatusOK {
		t.Errorf("AllowNonTailnet: %d, want 200", got)
	}
}
