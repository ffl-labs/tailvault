// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"bytes"
	"context"
	"errors"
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

type failAudit struct{ fakes.AuditLog }

func (*failAudit) Append(context.Context, contract.Event) (int64, error) {
	return 0, errors.New("disk full")
}

// AUTH-9: when the audit append fails after the request was handled, the
// broker must say so at error level (the line is now visible by default).
func TestAuditAppendFailureLogsAtError(t *testing.T) {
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
	b := New(Config{Auth: auth, Policy: pe, Approvals: &fakes.Approvals{}, Audit: &failAudit{}, Store: st, Keyring: kr,
		Upstream: failUpstream{}, Log: slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelError}))})
	srv := httptest.NewServer(b)
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/b/demo/anything/x", nil)
	req.Header.Set("Authorization", "Tailvault tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	out := logs.String()
	if !strings.Contains(out, `"level":"ERROR"`) || !strings.Contains(out, "broker audit append failed") || !strings.Contains(out, "disk full") {
		t.Fatalf("audit failure not logged at error level:\n%s", out)
	}
}
