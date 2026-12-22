// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/policy"
)

const missingPolicy = `
version: 1
profiles:
  builder:
    tailnet: { tags: [tag:agent] }
    enrollment: approve
    services:
      demo:
        allow:
          - { methods: [GET], paths: ["/**"] }
services:
  demo:
    upstream: http://api.example.com
    internal: true
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: demo/hermes-dummy
`

// The operator stored the credential under a different path than the policy
// names (the production repro). The broker must say so, once in the log and
// once in the audit chain, without any secret material.
func TestMissingServiceSecretIsDocumentedLoggedAndAudited(t *testing.T) {
	ctx := context.Background()
	kr := fakes.NewKeyring()
	st := fakes.NewStore()
	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	sec := contract.Secret{ID: "sec_1", Path: "test-cred-api-key", Kind: contract.SecretAPIKey, CreatedAt: created}
	env, err := kr.Seal(contract.SecretAAD(sec.ID, 1, sec.Kind, created), []byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSecret(ctx, sec, contract.SecretVersion{SecretID: sec.ID, Version: 1, Envelope: env, CreatedAt: created}); err != nil {
		t.Fatal(err)
	}
	pe := policy.NewEngine()
	if _, err := pe.Load(ctx, []byte(missingPolicy)); err != nil {
		t.Fatal(err)
	}
	auth := fakes.NewAuthenticator()
	auth.Add("tok", contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_1", Profile: "builder", NodeID: "n1", Tags: []string{"tag:agent"}})
	var logs bytes.Buffer
	audit := &fakes.AuditLog{}
	hits := 0
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer up.Close()
	b := New(Config{Auth: auth, Policy: pe, Approvals: &fakes.Approvals{}, Audit: audit, Store: st, Keyring: kr,
		Upstream: failUpstream{}, Log: slog.New(slog.NewTextHandler(&logs, nil))})
	srv := httptest.NewServer(b)
	defer srv.Close()

	req, _ := http.NewRequest("GET", srv.URL+"/b/demo/anything/x", nil)
	req.Header.Set("Authorization", "Tailvault tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var p contract.Problem
	body := new(bytes.Buffer)
	_, _ = body.ReadFrom(resp.Body)
	resp.Body.Close()
	mustJSON(t, body.Bytes(), &p)

	if p.Code != contract.CodeUpstreamBlocked || p.Retryable || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("problem = %+v status %d", p, resp.StatusCode)
	}
	if !strings.Contains(p.Detail, "demo/hermes-dummy") || p.Service != "demo" {
		t.Errorf("detail should name the service and path: %+v", p)
	}
	if p.NextAction == nil || p.NextAction.Kind != "contact_operator" || !strings.Contains(p.NextAction.Message, "demo/hermes-dummy") {
		t.Errorf("next_action = %+v", p.NextAction)
	}
	if hits != 0 {
		t.Errorf("upstream reached %d times", hits)
	}

	if len(audit.Events) != 1 {
		t.Fatalf("want exactly one audit event, got %d: %+v", len(audit.Events), audit.Events)
	}
	ev := audit.Events[0]
	if ev.Action != "broker.request" || ev.Status != http.StatusForbidden || ev.Meta["code"] != "upstream_blocked" || ev.Meta["secret_error"] != "secret_missing" {
		t.Errorf("audit event = %+v", ev)
	}

	out := logs.String()
	if n := strings.Count(out, "service secret unavailable"); n != 1 {
		t.Fatalf("want exactly one log line, got %d:\n%s", n, out)
	}
	for _, want := range []string{"service=demo", "secret_path=demo/hermes-dummy", "class=secret_missing"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
	everything := out + body.String() + toString(ev.Meta) + ev.Target
	for name, enc := range allEncodings() {
		if strings.Contains(everything, enc) {
			t.Errorf("secret material (%s) leaked into response/log/audit", name)
		}
	}
}

type failUpstream struct{}

func (failUpstream) Do(*http.Request, contract.ServiceSpec) (*http.Response, error) {
	return nil, contract.NewProblem(contract.CodeUpstreamError, "must not be called")
}
