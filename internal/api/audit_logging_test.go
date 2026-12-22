// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

// Security audit regression test (docs/security/findings-access-input.md,
// AUTH-9). Fails on main @ a828709:
//
//	go test -tags securityaudit -run TestAuditServerLogs -count=1 ./internal/api/

import (
	"context"
	"log/slog"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
)

// AUTH-9: `tailvault server` (cmd/tailvault/server.go) never sets
// api.Options.Log, and api.Wire/New fall back to slog.New(io.Discard). The
// documented TAILVAULT_LOG_LEVEL (contract.EnvLogLevel) is read nowhere. In
// production every security-relevant log line is therefore dropped:
// "vault unsealed via recovery kit (break-glass)", "break-glass unseal
// rejected", "broker audit append failed" (the upstream call already
// happened), "stored policy does not compile; running deny-all", audit
// checkpoint and notifier errors, and "could not revoke unrecorded lease".
// Break-glass unseal also writes no audit event, so it leaves no trace at all.
func TestAuditServerLogsByDefault(t *testing.T) {
	t.Setenv("TAILVAULT_LOG_LEVEL", "warn")
	o := api.OptionsFromEnv(api.Options{})
	if o.Log == nil {
		t.Fatal("OptionsFromEnv leaves Log nil: `tailvault server` discards every log line (break-glass unseal, audit-append failures, deny-all fallback)")
	}
	if !o.Log.Enabled(context.Background(), slog.LevelWarn) || o.Log.Enabled(context.Background(), slog.LevelInfo) {
		t.Error("TAILVAULT_LOG_LEVEL=warn is not honoured")
	}
}
