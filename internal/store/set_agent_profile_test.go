// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package store

import (
	"context"
	"errors"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

// TestSetAgentProfile runs the same contract against the SQLite store and the fake:
// compare-and-set on the old profile name, enrollment-origin rows only, and the
// move rolls back with its transaction.
func TestSetAgentProfile(t *testing.T) {
	ctx := context.Background()
	impls := map[string]func(t *testing.T) contract.Store{
		"sqlite": func(t *testing.T) contract.Store { s, _ := openTest(t); return s },
		"fake":   func(t *testing.T) contract.Store { return fakes.NewStore() },
	}
	for name, open := range impls {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			for i, n := range []string{"dev", "solo", "other"} {
				must(s.UpsertProfile(ctx, contract.Profile{ID: "prf_" + n, Name: n, PolicyVersion: 1 + i}))
			}
			mk := func(id, fp string, origin contract.AgentOrigin) {
				must(s.CreateAgent(ctx, contract.Agent{ID: id, ProfileID: "prf_dev", Profile: "dev", Name: id, PubKeyEd25519: []byte{9}, Fingerprint: fp,
					Status: contract.AgentActive, Origin: origin, CreatedAt: t0}))
			}
			mk("agt_e", "fp-e", contract.AgentOriginEnrollment)
			mk("agt_l", "fp-l", contract.AgentOriginLegacy)
			prof := func(id string) string {
				t.Helper()
				a, err := s.GetAgent(ctx, id)
				must(err)
				return a.Profile
			}

			// legacy rows are refused (invalid_request), and nothing moves
			err := s.SetAgentProfile(ctx, "agt_l", "dev", "solo")
			if p := contract.AsProblem(err); p == nil || p.Code != contract.CodeInvalidRequest {
				t.Fatalf("legacy: %v", err)
			}
			if prof("agt_l") != "dev" {
				t.Fatal("legacy agent moved")
			}
			// not found
			if err := s.SetAgentProfile(ctx, "agt_nope", "dev", "solo"); !errors.Is(err, contract.ErrNotFound) {
				t.Fatalf("missing agent: %v", err)
			}
			// compare-and-set: the agent is not on "other"
			if err := s.SetAgentProfile(ctx, "agt_e", "other", "solo"); !errors.Is(err, contract.ErrConflict) {
				t.Fatalf("stale from: %v", err)
			}
			// the target profile row must exist
			if err := s.SetAgentProfile(ctx, "agt_e", "dev", "ghost"); !errors.Is(err, contract.ErrConflict) {
				t.Fatalf("missing target: %v", err)
			}
			if prof("agt_e") != "dev" {
				t.Fatal("a refused move changed the agent")
			}
			// rolled back with its transaction
			boom := errors.New("boom")
			err = s.Tx(ctx, func(tx contract.Store) error {
				must(tx.SetAgentProfile(ctx, "agt_e", "dev", "solo"))
				return boom
			})
			if !errors.Is(err, boom) || prof("agt_e") != "dev" {
				t.Fatalf("rollback: %v, profile %s", err, prof("agt_e"))
			}
			// the move; the row, its profile id and the denormalised name agree
			must(s.SetAgentProfile(ctx, "agt_e", "dev", "solo"))
			a, err := s.GetAgent(ctx, "agt_e")
			must(err)
			if a.Profile != "solo" || a.ProfileID != "prf_solo" {
				t.Fatalf("after move: %+v", a)
			}
			if got, _ := s.ListAgents(ctx, contract.AgentFilter{ProfileID: "prf_dev"}); len(got) != 1 || got[0].ID != "agt_l" {
				t.Fatalf("dev agents: %+v", got)
			}
			// a second identical call is a compare-and-set miss, not a silent success
			if err := s.SetAgentProfile(ctx, "agt_e", "dev", "solo"); !errors.Is(err, contract.ErrConflict) {
				t.Fatalf("repeat: %v", err)
			}
		})
	}
}
