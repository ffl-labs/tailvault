// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package authn

import (
	"fmt"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// AUTH-4: an agent over its quota is refused alone, entries free the quota
// when they expire, and the global cap is only a backstop.
func TestNonceQuotaIsPerAgent(t *testing.T) {
	n := newNonceCache(3, 5)
	now := time.Now()
	ttl := time.Minute
	for i := range 3 {
		if err := n.add(fmt.Sprintf("r|agt_a|n%d", i), now, ttl); err != nil {
			t.Fatalf("within quota: %v", err)
		}
	}
	if err := n.add("r|agt_a|n3", now, ttl); contract.CodeOf(err) != contract.CodeRateLimited {
		t.Fatalf("over quota: %v, want rate_limited", err)
	}
	if err := n.add("r|agt_a|n0", now, ttl); contract.CodeOf(err) != contract.CodeBadSignature {
		t.Fatalf("replay inside quota: %v, want bad_signature", err)
	}
	if err := n.add("s|agt_b|n0", now, ttl); err != nil {
		t.Fatalf("another agent refused: %v", err)
	}
	// quota frees when the entries expire
	if err := n.add("r|agt_a|n9", now.Add(2*ttl), ttl); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
	if n.count["agt_a"] != 1 {
		t.Fatalf("count not swept: %v", n.count)
	}
	// global backstop: 5 live entries in total
	m := newNonceCache(100, 5)
	for i := range 5 {
		if err := m.add(fmt.Sprintf("r|agt_%d|n", i), now, ttl); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.add("r|agt_new|n", now, ttl); contract.CodeOf(err) != contract.CodeRateLimited {
		t.Fatalf("global cap: %v", err)
	}
}

// AUTH-4: refusing an agent that is over its quota (or hitting the global
// backstop) must not sweep the whole cache under the shared lock while no
// entry can have expired; that O(N) pass would slow every other agent.
func TestNonceOverQuotaRefusalDoesNotSweep(t *testing.T) {
	now := time.Now()
	ttl := time.Minute
	n := newNonceCache(50, 80)
	for i := range 50 {
		if err := n.add(fmt.Sprintf("r|agt_a|n%d", i), now, ttl); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 20 {
		if err := n.add(fmt.Sprintf("r|agt_b|n%d", i), now, ttl); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 200 {
		later := now.Add(time.Duration(i) * time.Millisecond)
		if err := n.add(fmt.Sprintf("r|agt_a|x%d", i), later, ttl); contract.CodeOf(err) != contract.CodeRateLimited {
			t.Fatalf("over quota: %v", err)
		}
	}
	for i := range 200 { // 70 of 80 live: fill the backstop, then refuse
		later := now.Add(time.Duration(i) * time.Millisecond)
		_ = n.add(fmt.Sprintf("r|agt_c|y%d", i), later, ttl)
	}
	if n.sweeps != 0 {
		t.Fatalf("%d sweeps while nothing could expire; want 0", n.sweeps)
	}
	// once entries can expire, one sweep frees the quota
	if err := n.add("r|agt_a|late", now.Add(2*ttl), ttl); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
	if n.sweeps != 1 {
		t.Fatalf("sweeps after expiry = %d, want 1", n.sweeps)
	}
}
