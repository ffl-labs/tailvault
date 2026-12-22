// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package authn

// Security audit regression test (docs/security/findings-access-input.md,
// AUTH-4). Fails on main @ a828709:
//
//	go test -tags securityaudit -run TestAudit -count=1 ./internal/authn/

import (
	"fmt"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// AUTH-4: AgentAuth keeps ONE replay cache (MaxNonces = 200k live entries,
// 121 s TTL) for every agent and for both session challenges and request
// signatures, and refuses new entries with rate_limited when it is full. A
// single enrolled agent that signs ~1,650 requests/s therefore locks every
// other agent (and every new session) out of the vault.
func TestAuditNonceCacheIsPerAgent(t *testing.T) {
	a, err := NewAgentAuth(AgentConfig{Store: nopStore{}, Identity: nopIdentity{}, Policy: nopPolicy{}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ttl := 2*contract.SignatureMaxSkew + time.Second
	for i := range MaxNonces {
		if err := a.nonces.add(fmt.Sprintf("r|agt_noisy|%022d", i), now, ttl); err != nil {
			t.Fatalf("noisy agent request %d refused early: %v", i, err)
		}
	}
	if err := a.nonces.add("r|agt_victim|AAAAAAAAAAAAAAAAAAAAAA", now.Add(time.Second), ttl); err != nil {
		t.Errorf("an unrelated agent is refused because another agent filled the shared replay cache: %v", err)
	}
	if err := a.nonces.add("s|agt_victim|BBBBBBBBBBBBBBBBBBBBBB", now.Add(time.Second), ttl); err != nil {
		t.Errorf("an unrelated agent cannot even open a session: %v", err)
	}
}

type nopStore struct{ contract.Store }
type nopIdentity struct{ contract.IdentityResolver }
type nopPolicy struct{}

func (nopPolicy) Current() contract.Policy { return contract.Policy{} }
