// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/store/sqlcgen"
)

func accessRequestRow(r sqlcgen.AccessRequest) (contract.AccessRequestRecord, error) {
	var a contract.AccessRequestRecord
	if err := json.Unmarshal([]byte(r.DataJson), &a); err != nil {
		return a, err
	}
	// The columns are authoritative for what is queried and compared-and-set.
	a.ID, a.Status, a.AgentID, a.PathsKey = r.ID, contract.AccessRequestStatus(r.Status), r.AgentID, r.PathsKey
	a.ExpiresAt, a.UpdatedAt = fromTS(r.ExpiresAt), fromTS(r.UpdatedAt)
	return a, nil
}

func accessRequestCheck(a contract.AccessRequestRecord) error {
	if err := needID(a.ID); err != nil {
		return err
	}
	if a.AgentID == "" {
		return contract.NewProblem(contract.CodeInvalidRequest, "access request needs an agent")
	}
	if err := okTimes(a.CreatedAt, a.ExpiresAt, a.UpdatedAt, a.DecidedAt); err != nil {
		return err
	}
	if !a.Status.Valid() {
		return contract.NewProblem(contract.CodeInvalidRequest, "invalid access request status")
	}
	return nil
}

func (s *Store) CreateAccessRequest(ctx context.Context, a contract.AccessRequestRecord) error {
	if err := accessRequestCheck(a); err != nil {
		return err
	}
	data, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return mapErr(s.wq.CreateAccessRequest(ctx, sqlcgen.CreateAccessRequestParams{ID: a.ID, Status: string(a.Status), AgentID: a.AgentID,
		PathsKey: a.PathsKey, CreatedAt: ts(a.CreatedAt), ExpiresAt: ts(a.ExpiresAt), UpdatedAt: ts(a.UpdatedAt), DataJson: string(data)}))
}

func (s *Store) GetAccessRequest(ctx context.Context, id string) (contract.AccessRequestRecord, error) {
	r, err := s.rq.GetAccessRequest(ctx, id)
	if err != nil {
		return contract.AccessRequestRecord{}, mapErr(err)
	}
	return accessRequestRow(r)
}

func (s *Store) ListAccessRequests(ctx context.Context, f contract.AccessRequestFilter) ([]contract.AccessRequestRecord, error) {
	if err := okTimes(f.CreatedFrom); err != nil {
		return nil, err
	}
	rs, err := s.rq.ListAccessRequests(ctx, sqlcgen.ListAccessRequestsParams{Status: string(f.Status), AgentID: f.AgentID,
		CreatedFrom: ts(f.CreatedFrom), RowLimit: limitOf(f.Limit)})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]contract.AccessRequestRecord, 0, len(rs))
	for _, r := range rs {
		a, err := accessRequestRow(r)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

func (s *Store) UpdateAccessRequest(ctx context.Context, a contract.AccessRequestRecord, from contract.AccessRequestStatus) error {
	if err := accessRequestCheck(a); err != nil {
		return err
	}
	data, err := json.Marshal(a)
	if err != nil {
		return err
	}
	n, err := s.wq.UpdateAccessRequest(ctx, sqlcgen.UpdateAccessRequestParams{ID: a.ID, Status: string(a.Status), FromStatus: string(from),
		UpdatedAt: ts(a.UpdatedAt), DataJson: string(data)})
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		// Distinguish a lost compare-and-set from a missing row.
		if _, gerr := s.wq.GetAccessRequest(ctx, a.ID); gerr != nil {
			return mapErr(gerr)
		}
		return contract.ErrConflict
	}
	return nil
}

func (s *Store) DeleteAccessRequestsBefore(ctx context.Context, cutoff time.Time) (int, error) {
	if err := okTimes(cutoff); err != nil {
		return 0, err
	}
	n, err := s.wq.DeleteAccessRequestsBefore(ctx, ts(cutoff))
	return int(n), mapErr(err)
}
