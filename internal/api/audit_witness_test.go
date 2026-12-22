// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

// POST /v1/audit/verify with keyd unreachable is a typed, retryable
// upstream_error that names keyd, not an opaque 500 internal.
func TestVerifyAuditWitnessUnavailableIsTypedProblem(t *testing.T) {
	ks := fakes.NewKeyService()
	e := newEnv(t, func(c *api.Config) {
		c.Audit = audit.New(c.Store, c.Keyring.(contract.KeyDeriver), ks, contract.SystemClock{})
	})
	e.seed()
	ks.Down = true
	p := wantCode(t, e.do("POST", "/v1/audit/verify", nil, asOp("op-stale")), contract.CodeUpstreamError)
	if !strings.Contains(p.Detail, "keyd") {
		t.Fatalf("detail does not name keyd: %q", p.Detail)
	}
}
