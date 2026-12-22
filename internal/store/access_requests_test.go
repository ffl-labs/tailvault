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

func accessReqRec(id, agent string, at time.Time, paths ...string) contract.AccessRequestRecord {
	var ps []contract.AccessRequestPath
	for _, p := range paths {
		ps = append(ps, contract.AccessRequestPath{Path: p})
	}
	ps, key := contract.CanonicalAccessPaths(ps)
	return contract.AccessRequestRecord{ID: id, Status: contract.EnrollPending, AgentID: agent, AgentName: "n-" + agent, Profile: "builder", Paths: ps, PathsKey: key,
		Reason: "needed for the deploy", CreatedAt: at, ExpiresAt: at.Add(contract.AccessRequestTTL), UpdatedAt: at}
}

func TestAccessRequestRoundTripAndFilters(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	now := time.Now().UTC().Truncate(time.Second)
	a := accessReqRec("acr_a", "agt_1", now, "shared/x/A")
	b := accessReqRec("acr_b", "agt_2", now.Add(time.Minute), "shared/x/B", "shared/x/A")
	for _, r := range []contract.AccessRequestRecord{a, b} {
		if err := s.CreateAccessRequest(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.GetAccessRequest(ctx, "acr_b")
	if err != nil || got.AgentID != "agt_2" || got.PathsKey != b.PathsKey || len(got.Paths) != 2 || got.Paths[0].Path != "shared/x/A" || !got.ExpiresAt.Equal(b.ExpiresAt) {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	if _, err := s.GetAccessRequest(ctx, "acr_missing"); !errors.Is(err, contract.ErrNotFound) {
		t.Fatalf("%v", err)
	}
	list := func(f contract.AccessRequestFilter) []string {
		rs, err := s.ListAccessRequests(ctx, f)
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
		f    contract.AccessRequestFilter
		want []string
	}{
		{contract.AccessRequestFilter{}, []string{"acr_b", "acr_a"}}, // newest first
		{contract.AccessRequestFilter{AgentID: "agt_1"}, []string{"acr_a"}},
		{contract.AccessRequestFilter{Status: contract.EnrollApproved}, nil},
		{contract.AccessRequestFilter{CreatedFrom: now.Add(30 * time.Second)}, []string{"acr_b"}},
		{contract.AccessRequestFilter{Limit: 1}, []string{"acr_b"}},
	} {
		if got := list(tc.f); len(got) != len(tc.want) || (len(got) > 0 && got[0] != tc.want[0]) {
			t.Errorf("%+v: got %v want %v", tc.f, got, tc.want)
		}
	}
}

func TestAccessRequestConstraints(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	now := time.Now().UTC()
	if err := s.CreateAccessRequest(ctx, accessReqRec("acr_a", "agt_1", now, "a/b")); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateAccessRequest(ctx, accessReqRec("acr_a", "agt_2", now, "a/c")); !errors.Is(err, contract.ErrConflict) {
		t.Fatalf("duplicate id: %v", err)
	}
	bad := accessReqRec("acr_c", "agt_1", now, "a/b")
	bad.Status = "bogus"
	if err := s.CreateAccessRequest(ctx, bad); err == nil {
		t.Fatal("unknown status accepted")
	}
	noAgent := accessReqRec("acr_d", "", now, "a/b")
	if err := s.CreateAccessRequest(ctx, noAgent); err == nil {
		t.Fatal("request without an agent accepted")
	}
}

func TestAccessRequestCompareAndSetAndRetention(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	now := time.Now().UTC()
	r := accessReqRec("acr_a", "agt_1", now, "a/b")
	if err := s.CreateAccessRequest(ctx, r); err != nil {
		t.Fatal(err)
	}
	done := r
	done.Status, done.DecidedBy, done.Granted, done.UpdatedAt = contract.EnrollApproved, "op_1", []string{"a/b"}, now.Add(time.Second)
	if err := s.UpdateAccessRequest(ctx, done, contract.EnrollRejected); !errors.Is(err, contract.ErrConflict) {
		t.Fatalf("%v", err)
	}
	missing := done
	missing.ID = "acr_nope"
	if err := s.UpdateAccessRequest(ctx, missing, contract.EnrollPending); !errors.Is(err, contract.ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if err := s.UpdateAccessRequest(ctx, done, contract.EnrollPending); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetAccessRequest(ctx, "acr_a")
	if got.Status != contract.EnrollApproved || got.DecidedBy != "op_1" || len(got.Granted) != 1 {
		t.Fatalf("%+v", got)
	}
	rej := r
	rej.Status = contract.EnrollRejected
	if err := s.UpdateAccessRequest(ctx, rej, contract.EnrollPending); !errors.Is(err, contract.ErrConflict) {
		t.Fatalf("second decision: %v", err)
	}
	// retention deletes decided rows only, and only old ones
	pend := accessReqRec("acr_p", "agt_1", now.Add(-30*24*time.Hour), "a/p")
	if err := s.CreateAccessRequest(ctx, pend); err != nil {
		t.Fatal(err)
	}
	if n, err := s.DeleteAccessRequestsBefore(ctx, now.Add(time.Hour)); err != nil || n != 1 {
		t.Fatalf("deleted %d %v", n, err)
	}
	if _, err := s.GetAccessRequest(ctx, "acr_p"); err != nil {
		t.Fatalf("pending row deleted: %v", err)
	}
	if _, err := s.GetAccessRequest(ctx, "acr_a"); !errors.Is(err, contract.ErrNotFound) {
		t.Fatalf("decided row kept: %v", err)
	}
}

func TestAccessRequestConcurrentDecisionsOneWinner(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	r := accessReqRec("acr_a", "agt_1", time.Now().UTC(), "a/b")
	if err := s.CreateAccessRequest(ctx, r); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var wins atomic.Int32
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := r
			d.Status = contract.EnrollApproved
			if s.UpdateAccessRequest(ctx, d, contract.EnrollPending) == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d winners", wins.Load())
	}
}
