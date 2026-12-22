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

func originOrLegacy(o contract.AgentOrigin) string {
	if o == "" {
		return string(contract.AgentOriginLegacy)
	}
	return string(o)
}

func enrollRow(r sqlcgen.EnrollmentRequest) (contract.EnrollmentRecord, error) {
	var e contract.EnrollmentRecord
	if err := json.Unmarshal([]byte(r.DataJson), &e); err != nil {
		return e, err
	}
	// The columns are authoritative for what is queried and compared-and-set.
	e.ID, e.Status = r.ID, contract.EnrollmentStatus(r.Status)
	e.ExpiresAt, e.UpdatedAt = fromTS(r.ExpiresAt), fromTS(r.UpdatedAt)
	return e, nil
}

func enrollCheck(e contract.EnrollmentRecord) error {
	if err := needID(e.ID); err != nil {
		return err
	}
	if err := okTimes(e.CreatedAt, e.ExpiresAt, e.UpdatedAt, e.DecidedAt, e.JoinClaimedAt, e.BoundAt); err != nil {
		return err
	}
	if !e.Status.Valid() {
		return contract.NewProblem(contract.CodeInvalidRequest, "invalid enrollment status")
	}
	return nil
}

func (s *Store) CreateEnrollment(ctx context.Context, e contract.EnrollmentRecord) error {
	if err := enrollCheck(e); err != nil {
		return err
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return mapErr(s.wq.CreateEnrollment(ctx, sqlcgen.CreateEnrollmentParams{ID: e.ID, Status: string(e.Status),
		RequesterNodeID: e.Requester.NodeID, Fingerprint: e.Fingerprint, SigHash: e.SigHash,
		CreatedAt: ts(e.CreatedAt), ExpiresAt: ts(e.ExpiresAt), UpdatedAt: ts(e.UpdatedAt), DataJson: string(data)}))
}

func (s *Store) GetEnrollment(ctx context.Context, id string) (contract.EnrollmentRecord, error) {
	r, err := s.rq.GetEnrollment(ctx, id)
	if err != nil {
		return contract.EnrollmentRecord{}, mapErr(err)
	}
	return enrollRow(r)
}

func (s *Store) ListEnrollments(ctx context.Context, f contract.EnrollmentFilter) ([]contract.EnrollmentRecord, error) {
	if err := okTimes(f.CreatedFrom); err != nil {
		return nil, err
	}
	rs, err := s.rq.ListEnrollments(ctx, sqlcgen.ListEnrollmentsParams{Status: string(f.Status), NodeID: f.NodeID,
		Fingerprint: f.Fingerprint, SigHash: f.SigHash, CreatedFrom: ts(f.CreatedFrom), RowLimit: limitOf(f.Limit)})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]contract.EnrollmentRecord, 0, len(rs))
	for _, r := range rs {
		e, err := enrollRow(r)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

func (s *Store) UpdateEnrollment(ctx context.Context, e contract.EnrollmentRecord, from contract.EnrollmentStatus) error {
	if err := enrollCheck(e); err != nil {
		return err
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	n, err := s.wq.UpdateEnrollment(ctx, sqlcgen.UpdateEnrollmentParams{ID: e.ID, Status: string(e.Status), FromStatus: string(from),
		ExpiresAt: ts(e.ExpiresAt), UpdatedAt: ts(e.UpdatedAt), DataJson: string(data)})
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		// Distinguish a lost compare-and-set from a missing row.
		if _, gerr := s.wq.GetEnrollment(ctx, e.ID); gerr != nil {
			return mapErr(gerr)
		}
		return contract.ErrConflict
	}
	return nil
}

func (s *Store) DeleteEnrollmentsBefore(ctx context.Context, cutoff time.Time) (int, error) {
	if err := okTimes(cutoff); err != nil {
		return 0, err
	}
	n, err := s.wq.DeleteEnrollmentsBefore(ctx, ts(cutoff))
	return int(n), mapErr(err)
}
