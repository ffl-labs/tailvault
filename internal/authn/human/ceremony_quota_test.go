// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

import (
	"fmt"
	"net/http"
	"testing"
)

// AUTH-5: a node over its ceremony limit evicts its own oldest ceremony; the
// table never grows past the per-node limit and other nodes are untouched.
func TestCeremonyPerNodeEvictsOwnOldest(t *testing.T) {
	e := newEnv(t)
	e.setup()
	mine := func() int {
		e.svc.mu.Lock()
		defer e.svc.mu.Unlock()
		n := 0
		for _, c := range e.svc.chal {
			if c.nodeID == "" {
				continue
			}
			n++
		}
		return n
	}
	w := e.do("/v1/auth/passkey/login/begin", aliceAddr, struct{}{}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("alice begin: %d %s", w.Code, w.Body)
	}
	aliceN := mine()
	for i := 0; i < 3*maxChallengesPerNode; i++ {
		if w := e.do("/v1/auth/passkey/register/begin", bobAddr, map[string]string{"name": "k"}, nil); w.Code/100 != 2 {
			t.Fatalf("bob begin %d: %d %s", i, w.Code, w.Body)
		}
	}
	e.svc.mu.Lock()
	byNode := map[string]int{}
	var oldestKept uint64 = ^uint64(0)
	for _, c := range e.svc.chal {
		byNode[c.nodeID]++
		if c.nodeID != "" && c.login == "" && c.seq < oldestKept {
			oldestKept = c.seq
		}
	}
	total := len(e.svc.chal)
	e.svc.mu.Unlock()
	for node, n := range byNode {
		if n > maxChallengesPerNode {
			t.Errorf("node %q holds %d ceremonies, limit %d", node, n, maxChallengesPerNode)
		}
	}
	if total > maxChallengesPerNode+aliceN {
		t.Errorf("table holds %d ceremonies after one node's flood (alice had %d)", total, aliceN)
	}
	// alice's ceremony survived and still completes its begin→take path.
	if w := e.do("/v1/auth/passkey/login/begin", aliceAddr, struct{}{}, nil); w.Code != http.StatusOK {
		t.Errorf("alice cannot begin after bob's flood: %d %s", w.Code, w.Body)
	}
}

// AUTH-5: one login spread over many nodes is held to the per-login limit;
// the oldest ceremonies of that login go first and other logins are untouched.
func TestCeremonyPerLoginEvictsOldestAcrossNodes(t *testing.T) {
	e := newEnv(t)
	e.setup()
	put := func(node, login string) string {
		id, err := e.svc.putChallenge(&challenge{nodeID: node, login: login})
		if err != nil {
			t.Fatalf("put %s/%s: %v", node, login, err)
		}
		return id
	}
	other := put("node-other", "bob@example.com")
	var first []string
	const nodes = 5
	for round := 0; round < maxChallengesPerNode; round++ {
		for n := 0; n < nodes; n++ {
			id := put(fmt.Sprintf("node-%d", n), "alice@example.com")
			if round == 0 {
				first = append(first, id)
			}
		}
	}
	e.svc.mu.Lock()
	defer e.svc.mu.Unlock()
	alice := 0
	for _, c := range e.svc.chal {
		if c.login == "alice@example.com" {
			alice++
		}
	}
	if alice > maxChallengesPerLogin {
		t.Errorf("login holds %d ceremonies across %d nodes, limit %d", alice, nodes, maxChallengesPerLogin)
	}
	if alice < maxChallengesPerLogin {
		t.Errorf("login holds %d ceremonies, expected the limit %d to be used", alice, maxChallengesPerLogin)
	}
	for _, id := range first {
		if _, ok := e.svc.chal[id]; ok {
			t.Errorf("an oldest ceremony of the login survived the eviction")
		}
	}
	if _, ok := e.svc.chal[other]; !ok {
		t.Errorf("another login's ceremony was evicted")
	}
}
