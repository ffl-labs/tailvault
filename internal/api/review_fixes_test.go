// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// Racing applies must leave the enforced policy equal to the stored latest.
func TestConcurrentPolicyAppliesEngineMatchesLatest(t *testing.T) {
	wide := strings.Replace(testPolicy, `paths: ["/repos/acme/**", "/boom", "/blocked"]`, `paths: ["/**"]`, 1)
	for round := 0; round < 15; round++ {
		e := newEnv(t, func(c *api.Config) { c.Policy = slowLoad{c.Policy} })
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			doc := testPolicy
			if i%2 == 0 {
				doc = wide
			}
			wg.Add(1)
			go func(delay time.Duration) {
				defer wg.Done()
				time.Sleep(delay) // stagger so later applies start while earlier ones are activating
				// conflicts are acceptable; divergence is not
				e.putPolicy(strings.NewReader(doc))
			}(time.Duration(i) * 4 * time.Millisecond)
		}
		wg.Wait()
		latest, err := e.st.LatestPolicyDoc(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got := e.engine.Current().SHA256; got != latest.SHA256 {
			t.Fatalf("round %d: engine enforces %s but latest stored v%d is %s", round, got, latest.Version, latest.SHA256)
		}
	}
}

// slowLoad delays activation of the wide document so an unserialised apply
// reliably lets an older version activate after a newer one.
type slowLoad struct{ contract.PolicyEngine }

func (s slowLoad) Load(ctx context.Context, doc []byte) (contract.Policy, error) {
	if strings.Count(string(doc), `["/**"]`) > 1 { // the wide document
		time.Sleep(20 * time.Millisecond)
	}
	return s.PolicyEngine.Load(ctx, doc)
}

type failRecord struct{ api.LeaseManager }

func (failRecord) Record(context.Context, contract.Lease) error { return errors.New("db down") }

// A lease that cannot be recorded must be revoked at the provider and its
// material never returned.
func TestLeaseRecordFailureRevokesAndReturnsNoMaterial(t *testing.T) {
	e := newEnv(t, func(c *api.Config) { c.Leases = failRecord{c.Leases} })
	e.seed()
	a := e.bootstrap(nodeBuilder, "builder")
	rec := a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "pg-analytics", Deliver: "material"})
	wantCode(t, rec, contract.CodeLeaseUnavailable)
	if strings.Contains(rec.Body.String(), secretLease) {
		t.Fatalf("material returned: %s", rec.Body)
	}
	if len(e.dyn.issued) != 1 || len(e.dyn.revoked) != 1 || e.dyn.revoked[0] != e.dyn.issued[0].ID {
		t.Fatalf("issued=%d revoked=%v", len(e.dyn.issued), e.dyn.revoked)
	}
}

// An agent calling an operator route is told it needs an operator session,
// not to refresh its (agent) session.
func TestAgentOnOperatorRouteIsNotGranted(t *testing.T) {
	e := newEnv(t)
	e.seed()
	a := e.bootstrap(nodeBuilder, "builder")
	for _, rt := range [][2]string{{"GET", "/v1/secrets"}, {"POST", "/v1/approvals/apr_x/decide"}, {"GET", "/v1/policy"}} {
		rec := a.do(rt[0], rt[1], nil)
		p := wantCode(t, rec, contract.CodeNotGranted)
		if p.NextAction != nil && p.NextAction.Kind == "refresh_session" {
			t.Fatalf("%s %s: agent told to refresh_session: %s", rt[0], rt[1], rec.Body)
		}
	}
}
