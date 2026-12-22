// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// AUTH-3 (SEC-5): revoking an agent must also revoke the leases it already
// holds (dynamic Postgres roles keep working until their TTL otherwise),
// per SPEC §6 "revokes and drops the role on expiry or revocation".
func TestAuditAgentRevokeRevokesLeases(t *testing.T) {
	e := newEnv(t)
	e.seed()
	a := e.bootstrap(nodeBuilder, "builder")
	rec := a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "pg-analytics", TTL: contract.Duration(4 * 3600e9)})
	if rec.Code != http.StatusOK {
		t.Fatalf("lease: %d %s", rec.Code, rec.Body)
	}
	l := decode[contract.LeaseResponse](t, rec).Lease

	if rec := e.do("POST", "/v1/agents/"+a.id+"/revoke", nil, asOp("op-fresh")); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke agent: %d %s", rec.Code, rec.Body)
	}
	got, err := e.st.GetLease(context.Background(), l.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.dyn.mu.Lock()
	revoked := append([]string(nil), e.dyn.revoked...)
	e.dyn.mu.Unlock()
	if got.Status == contract.LeaseActive || len(revoked) == 0 {
		t.Errorf("agent %s revoked, but its lease %s is still %s until %s and the provider was never asked to drop the role (provider revokes: %v)",
			a.id, l.ID, got.Status, got.ExpiresAt.Format("15:04:05"), revoked)
	}
}
