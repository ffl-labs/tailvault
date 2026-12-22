// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package store

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

func enrollRec(id, node, fp, sig string, at time.Time) contract.EnrollmentRecord {
	return contract.EnrollmentRecord{ID: id, Status: contract.EnrollPending, Requester: contract.EnrollmentRequester{NodeID: node, NodeName: "devbox", Tags: []string{"tag:t"}},
		Name: "n-" + id, Host: "devbox", Reason: "because", Access: contract.EnrollmentAccess{Kind: "template", Name: "ci", Params: &contract.EnrollmentParams{Services: []string{"github"}}},
		PublicKey: []byte{1, 2, 3}, Fingerprint: fp, SigHash: sig, CreatedAt: at, ExpiresAt: at.Add(15 * time.Minute), UpdatedAt: at}
}

func TestEnrollmentRoundTripAndFilters(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	now := time.Now().UTC().Truncate(time.Second)
	a, b := enrollRec("enr_a", "nA", "SHA256:a", "sa", now), enrollRec("enr_b", "nB", "SHA256:b", "sb", now.Add(time.Minute))
	for _, r := range []contract.EnrollmentRecord{a, b} {
		if err := s.CreateEnrollment(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.GetEnrollment(ctx, "enr_a")
	if err != nil {
		t.Fatal(err)
	}
	if got.Access.Params == nil || got.Access.Params.Services[0] != "github" || got.Requester.Tags[0] != "tag:t" || string(got.PublicKey) != "\x01\x02\x03" ||
		!got.ExpiresAt.Equal(a.ExpiresAt) || got.Status != contract.EnrollPending {
		t.Fatalf("round trip: %+v", got)
	}
	if _, err := s.GetEnrollment(ctx, "enr_missing"); !errors.Is(err, contract.ErrNotFound) {
		t.Fatalf("%v", err)
	}
	list := func(f contract.EnrollmentFilter) []string {
		rs, err := s.ListEnrollments(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, r := range rs {
			ids = append(ids, r.ID)
		}
		return ids
	}
	for _, tc := range []struct {
		f    contract.EnrollmentFilter
		want []string
	}{
		{contract.EnrollmentFilter{}, []string{"enr_a", "enr_b"}},
		{contract.EnrollmentFilter{NodeID: "nB"}, []string{"enr_b"}},
		{contract.EnrollmentFilter{Fingerprint: "SHA256:a"}, []string{"enr_a"}},
		{contract.EnrollmentFilter{SigHash: "sb"}, []string{"enr_b"}},
		{contract.EnrollmentFilter{Status: contract.EnrollApproved}, nil},
		{contract.EnrollmentFilter{CreatedFrom: now.Add(30 * time.Second)}, []string{"enr_b"}},
		{contract.EnrollmentFilter{Limit: 1}, []string{"enr_a"}},
	} {
		if got := list(tc.f); len(got) != len(tc.want) || (len(got) > 0 && got[0] != tc.want[0]) {
			t.Errorf("%+v: got %v want %v", tc.f, got, tc.want)
		}
	}
}

func TestEnrollmentConstraints(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	now := time.Now().UTC()
	if err := s.CreateEnrollment(ctx, enrollRec("enr_a", "nA", "SHA256:a", "sig", now)); err != nil {
		t.Fatal(err)
	}
	// A signature value is accepted once; ids are unique.
	if err := s.CreateEnrollment(ctx, enrollRec("enr_b", "nB", "SHA256:b", "sig", now)); !errors.Is(err, contract.ErrConflict) {
		t.Fatalf("duplicate signature hash: %v", err)
	}
	if err := s.CreateEnrollment(ctx, enrollRec("enr_a", "nB", "SHA256:b", "other", now)); !errors.Is(err, contract.ErrConflict) {
		t.Fatalf("duplicate id: %v", err)
	}
	bad := enrollRec("enr_c", "nC", "SHA256:c", "sc", now)
	bad.Status = "bogus"
	if err := s.CreateEnrollment(ctx, bad); err == nil {
		t.Fatal("unknown status accepted")
	}
}

func TestEnrollmentCompareAndSet(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	now := time.Now().UTC()
	r := enrollRec("enr_a", "nA", "SHA256:a", "s", now)
	if err := s.CreateEnrollment(ctx, r); err != nil {
		t.Fatal(err)
	}
	approved := r
	approved.Status, approved.DecidedBy, approved.AgentID = contract.EnrollApproved, "op_1", "agt_1"
	// A wrong expected status loses; a missing row is not_found.
	if err := s.UpdateEnrollment(ctx, approved, contract.EnrollRejected); !errors.Is(err, contract.ErrConflict) {
		t.Fatalf("%v", err)
	}
	missing := approved
	missing.ID = "enr_nope"
	if err := s.UpdateEnrollment(ctx, missing, contract.EnrollPending); !errors.Is(err, contract.ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if err := s.UpdateEnrollment(ctx, approved, contract.EnrollPending); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetEnrollment(ctx, "enr_a")
	if got.Status != contract.EnrollApproved || got.DecidedBy != "op_1" || got.AgentID != "agt_1" {
		t.Fatalf("%+v", got)
	}
	// Once decided, a second decision loses.
	rejected := r
	rejected.Status = contract.EnrollRejected
	if err := s.UpdateEnrollment(ctx, rejected, contract.EnrollPending); !errors.Is(err, contract.ErrConflict) {
		t.Fatalf("%v", err)
	}
}

// T6 at the storage layer: of many concurrent decisions exactly one wins.
func TestEnrollmentConcurrentDecisionsOneWinner(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	if err := s.CreateEnrollment(ctx, enrollRec("enr_a", "nA", "SHA256:a", "s", time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var wins atomic.Int32
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, _ := s.GetEnrollment(ctx, "enr_a")
			r.Status = contract.EnrollApproved
			if i%2 == 0 {
				r.Status = contract.EnrollRejected
			}
			if err := s.UpdateEnrollment(ctx, r, contract.EnrollPending); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d winners", wins.Load())
	}
}

func TestDeleteEnrollmentsBefore(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	old := time.Now().UTC().Add(-10 * 24 * time.Hour)
	mk := func(id string, st contract.EnrollmentStatus, at time.Time) {
		r := enrollRec(id, "n"+id, "SHA256:"+id, "s"+id, at)
		r.Status = st
		if err := s.CreateEnrollment(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	mk("rej_old", contract.EnrollRejected, old)
	mk("exp_old", contract.EnrollExpired, old)
	mk("appr_old", contract.EnrollApproved, old)
	mk("pend_old", contract.EnrollPending, old)
	mk("rej_new", contract.EnrollRejected, time.Now().UTC())
	n, err := s.DeleteEnrollmentsBefore(ctx, time.Now().UTC().Add(-7*24*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("deleted %d, %v", n, err)
	}
	rest, _ := s.ListEnrollments(ctx, contract.EnrollmentFilter{})
	if len(rest) != 3 {
		t.Fatalf("%d rows left", len(rest))
	}
}

func TestEnrollmentRollsBackWithItsTransaction(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	now := time.Now().UTC()
	err := s.Tx(ctx, func(tx contract.Store) error {
		if err := tx.CreateEnrollment(ctx, enrollRec("enr_a", "nA", "SHA256:a", "s", now)); err != nil {
			return err
		}
		return errors.New("boom")
	})
	if err == nil {
		t.Fatal("tx should fail")
	}
	if _, err := s.GetEnrollment(ctx, "enr_a"); !errors.Is(err, contract.ErrNotFound) {
		t.Fatalf("row survived the rollback: %v", err)
	}
}

func TestAgentOriginAndBindUntil(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	now := time.Now().UTC()
	bu := now.Add(time.Hour)
	legacy := contract.Agent{ID: "agt_l", Name: "l", NodeID: "nA", PubKeyEd25519: []byte{1}, Fingerprint: "SHA256:l", Status: contract.AgentActive, CreatedAt: now}
	enr := contract.Agent{ID: "agt_e", Name: "e", NodeID: "nB", PubKeyEd25519: []byte{2}, Fingerprint: "SHA256:e", Status: contract.AgentActive, CreatedAt: now,
		Origin: contract.AgentOriginEnrollment, BindUntil: &bu}
	for _, a := range []contract.Agent{legacy, enr} {
		if err := s.CreateAgent(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	gl, _ := s.GetAgent(ctx, "agt_l")
	ge, _ := s.GetAgentByFingerprint(ctx, "SHA256:e")
	if gl.Origin != contract.AgentOriginLegacy || gl.BindUntil != nil || ge.Origin != contract.AgentOriginEnrollment || ge.BindUntil == nil || !ge.BindUntil.Equal(bu) {
		t.Fatalf("legacy %+v enrollment %+v", gl, ge)
	}
	all, _ := s.ListAgents(ctx, contract.AgentFilter{})
	for _, a := range all {
		if a.Origin == "" {
			t.Fatalf("list returned an agent with no origin: %+v", a)
		}
	}
}

// M2: one node, one enrollment agent, in any status. Legacy rows are not affected.
func TestEnrollmentNodeIsUnique(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	now := time.Now().UTC()
	mk := func(id, node string, origin contract.AgentOrigin, st contract.AgentStatus) contract.Agent {
		return contract.Agent{ID: id, Name: id, NodeID: node, PubKeyEd25519: []byte{1}, Fingerprint: "SHA256:" + id, Status: st, CreatedAt: now, Origin: origin}
	}
	if err := s.CreateAgent(ctx, mk("a1", "nA", contract.AgentOriginEnrollment, contract.AgentRevoked)); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateAgent(ctx, mk("a2", "nA", contract.AgentOriginEnrollment, contract.AgentActive)); !errors.Is(err, contract.ErrConflict) {
		t.Fatalf("a revoked enrollment agent still burns its node: %v", err)
	}
	// Legacy agents may share a node, and node-less enrollment agents (path B, before bind) may coexist.
	for _, a := range []contract.Agent{mk("l1", "nA", contract.AgentOriginLegacy, contract.AgentActive), mk("l2", "nA", contract.AgentOriginLegacy, contract.AgentActive),
		mk("p1", "", contract.AgentOriginEnrollment, contract.AgentActive), mk("p2", "", contract.AgentOriginEnrollment, contract.AgentActive)} {
		if err := s.CreateAgent(ctx, a); err != nil {
			t.Fatalf("%s: %v", a.ID, err)
		}
	}
}
