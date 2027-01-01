// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package store

import (
	"context"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/store/sqlcgen"
)

// Trash: two tables that mirror secrets and secret_versions (migration 0008).
// Live readers never see them. A delete copies the rows over and removes the
// live ones; a restore copies them back under the same id; a destroy removes
// the copy and truncates the write-ahead log.

// TrashSecret moves a secret, with its versions, into the trash.
func (s *Store) TrashSecret(ctx context.Context, id string, info contract.TrashInfo) error {
	if err := needID(id); err != nil {
		return err
	}
	if err := okTimes(info.At); err != nil {
		return err
	}
	removed := info.RemovedEntries
	if removed == "" {
		removed = "[]"
	}
	n, err := s.wq.TrashCopySecret(ctx, sqlcgen.TrashCopySecretParams{ID: id, DeletedAt: ts(info.At), DeletedBy: info.By, RemovedEntriesJson: removed})
	if err := rowsOrNotFound(n, err); err != nil {
		return err
	}
	if err := s.wq.TrashCopyVersions(ctx, id); err != nil {
		return mapErr(err)
	}
	// ON DELETE CASCADE removes the versions and the grace aliases. The sealed
	// values stay in the trash, so there is nothing to scrub from the log here.
	return rowsOrNotFound(s.wq.DeleteSecret(ctx, id))
}

func trashFrom(r sqlcgen.TrashSecret) (contract.TrashedSecret, error) {
	sec, err := secFrom(sqlcgen.Secret{ID: r.ID, Path: r.Path, Kind: r.Kind, CurrentVersion: r.CurrentVersion, RotatedAt: r.RotatedAt,
		CreatedAt: r.CreatedAt, MetadataJson: r.MetadataJson, Origin: r.Origin, CreatedBy: r.CreatedBy})
	if err != nil {
		return contract.TrashedSecret{}, err
	}
	out := contract.TrashedSecret{Secret: sec, DeletedAt: fromTS(r.DeletedAt), DeletedBy: r.DeletedBy}
	if r.RemovedEntriesJson != "[]" {
		out.RemovedEntries = r.RemovedEntriesJson
	}
	return out, nil
}

func (s *Store) ListTrashedSecrets(ctx context.Context) ([]contract.TrashedSecret, error) {
	rs, err := s.rq.ListTrashSecrets(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]contract.TrashedSecret, 0, len(rs))
	for _, r := range rs {
		t, err := trashFrom(r)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

func (s *Store) GetTrashedSecret(ctx context.Context, id string) (contract.TrashedSecret, error) {
	r, err := s.rq.GetTrashSecret(ctx, id)
	if err != nil {
		return contract.TrashedSecret{}, mapErr(err)
	}
	return trashFrom(r)
}

func (s *Store) ListTrashedSecretVersions(ctx context.Context, id string) ([]contract.SecretVersion, error) {
	rs, err := s.rq.ListTrashSecretVersions(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]contract.SecretVersion, 0, len(rs))
	for _, r := range rs {
		out = append(out, verFrom(sqlcgen.SecretVersion(r)))
	}
	return out, nil
}

// RestoreTrashedSecret copies a trashed secret back. A live secret at the same
// path makes the insert fail on UNIQUE(path): ErrConflict, nothing changes.
func (s *Store) RestoreTrashedSecret(ctx context.Context, id string) error {
	if err := needID(id); err != nil {
		return err
	}
	if s.inTx {
		return s.restoreTrashed(ctx, id)
	}
	return s.Tx(ctx, func(tx contract.Store) error { return tx.RestoreTrashedSecret(ctx, id) })
}

func (s *Store) restoreTrashed(ctx context.Context, id string) error {
	n, err := s.wq.RestoreCopySecret(ctx, id)
	if err := rowsOrNotFound(n, err); err != nil {
		return err
	}
	if err := s.wq.RestoreCopyVersions(ctx, id); err != nil {
		return mapErr(err)
	}
	if err := s.wq.DeleteTrashVersions(ctx, id); err != nil {
		return mapErr(err)
	}
	return rowsOrNotFound(s.wq.DeleteTrashSecret(ctx, id))
}

// DestroyTrashedSecret deletes one trash entry for good and truncates the WAL.
func (s *Store) DestroyTrashedSecret(ctx context.Context, id string) error {
	if err := needID(id); err != nil {
		return err
	}
	if !s.inTx {
		return s.Tx(ctx, func(tx contract.Store) error { return tx.DestroyTrashedSecret(ctx, id) })
	}
	if err := s.wq.DeleteTrashVersions(ctx, id); err != nil {
		return mapErr(err)
	}
	if err := rowsOrNotFound(s.wq.DeleteTrashSecret(ctx, id)); err != nil {
		return err
	}
	s.scrubWAL()
	return nil
}

// PurgeTrash destroys the entries deleted before cutoff in one transaction.
func (s *Store) PurgeTrash(ctx context.Context, cutoff time.Time) (int, error) {
	if err := okTimes(cutoff); err != nil {
		return 0, err
	}
	n := 0
	err := s.Tx(ctx, func(tx contract.Store) error {
		n = 0
		ids, err := tx.(*Store).wq.ListExpiredTrashIDs(ctx, ts(cutoff))
		if err != nil {
			return mapErr(err)
		}
		for _, id := range ids {
			if err := tx.DestroyTrashedSecret(ctx, id); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// ReplaceTrashedEnvelope overwrites the envelope and fingerprint of one trashed
// version (MK rotation). Nothing else about the row changes.
func (s *Store) ReplaceTrashedEnvelope(ctx context.Context, secretID string, version int, env contract.Envelope, fingerprint string) error {
	return rowsOrNotFound(s.wq.ReplaceTrashEnvelope(ctx, sqlcgen.ReplaceTrashEnvelopeParams{
		EnvVersion: int64(env.Version), KeyID: env.KeyID, DekWrapped: nz(env.WrappedDEK), Nonce: nz(env.Nonce),
		Ciphertext: nz(env.Ciphertext), Fingerprint: fingerprint, SecretID: secretID, Version: int64(version)}))
}
