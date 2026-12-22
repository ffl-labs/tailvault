// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

// Security audit regression test (docs/security/findings-access-input.md,
// AUTH-5). Fails on main @ a828709:
//
//	go test -tags securityaudit -run TestAudit -count=1 ./internal/authn/human/

import (
	"net/http"
	"testing"
)

// AUTH-5: ceremony state is one process-wide map capped at maxChallenges
// (1024) with a 5-minute TTL and no per-node/per-login quota. Begin endpoints
// are callable without a session by any operator node (register/begin during
// the setup window, login/begin always), so one operator login, or any
// process on one of its devices, can lock every other operator out of login
// and step-up for 5 minutes at a time, indefinitely.
func TestAuditCeremonyCapIsPerNode(t *testing.T) {
	e := newEnv(t)
	k1, _, uid := e.setup() // alice is fully set up

	// bob has no passkeys yet, so register/begin needs no session.
	for i := 0; i < maxChallenges; i++ {
		w := e.do("/v1/auth/passkey/register/begin", bobAddr, map[string]string{"name": "k"}, nil)
		if w.Code/100 != 2 {
			t.Fatalf("bob begin %d: %d %s", i, w.Code, w.Body)
		}
	}
	w := e.do("/v1/auth/passkey/login/begin", aliceAddr, struct{}{}, nil)
	if w.Code != http.StatusOK {
		t.Errorf("alice cannot start a login after another operator node opened %d ceremonies: %d %s", maxChallenges, w.Code, w.Body)
		return
	}
	_ = k1
	_ = uid
}
