// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package secretmove

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/policy"
)

// ApplyOptions parameterise Apply.
type ApplyOptions struct {
	Now     time.Time
	Grace   time.Duration // 0 = no alias is kept
	MovedBy string        // operator id, recorded on the alias
	// AfterEach, when set, runs after each secret is moved and before the next.
	// Tests use it to fail midway; a non-nil error aborts (and so rolls back) the
	// transaction the caller runs Apply in.
	AfterEach func(i int) error
}

// Preflight opens every path-bound version of every planned secret and drops the
// plaintext again. A dry run calls it so an unreadable version (wrong key, a
// hand-edited row) is reported before anything is attempted. It reads nothing
// it does not need and keeps no value.
func Preflight(ctx context.Context, st contract.Store, ring contract.Keyring, pl *Plan) error {
	for _, it := range pl.Items {
		sec, err := st.GetSecret(ctx, it.SecretID)
		if err != nil {
			return err
		}
		vs, err := st.ListSecretVersions(ctx, sec.ID)
		if err != nil {
			return err
		}
		for _, v := range vs {
			if v.AADVersion < contract.SecretAADVersion2 {
				continue
			}
			pt, err := ring.Open(contract.VersionAAD(sec, v), v.Envelope)
			if err != nil {
				return openProblem(err, sec.ID, v.Version)
			}
			crypto.Zero(pt)
		}
	}
	return nil
}

func openProblem(err error, id string, version int) error {
	var p *contract.Problem
	if errors.As(err, &p) && p.Code == contract.CodeSealed {
		return p
	}
	return contract.Problemf(contract.CodeConflict, "secret %s version %d does not open under the current master key; nothing was changed", id, version)
}

// Apply performs the move inside tx: for each planned secret it re-seals every
// version whose AAD binds the path (SecretAADv2: id, kind, creation time, path,
// origin, author, writer profile) under the new path, renames the row, and
// leaves a grace alias at the old path. Then it rewrites the stored service
// records and the protected-paths list, and drops aliases the batch made real
// again. The secret id, every version row (number, status, writer, creation
// time, fingerprint), rotation state and audit history are untouched; legacy v1
// versions do not bind the path and are not re-sealed.
//
// Apply must run inside one Store.Tx together with the policy write; any error
// rolls all of it back. The value is held in memory only between Open and Seal
// and zeroed after.
func Apply(ctx context.Context, tx contract.Store, ring contract.Keyring, pl *Plan, opt ApplyOptions) error {
	if !pl.OK() {
		return contract.NewProblem(contract.CodeConflict, "the move plan has problems; nothing was changed")
	}
	for i, it := range pl.Items {
		sec, err := tx.GetSecret(ctx, it.SecretID)
		if err != nil {
			return err
		}
		if sec.Path != it.From {
			return contract.Problemf(contract.CodeConflict, "the secret at %s changed since the preview; preview again", it.From)
		}
		if _, err := tx.GetSecretByPath(ctx, it.To); err == nil {
			return contract.Problemf(contract.CodeConflict, "a secret appeared at %s since the preview; preview again", it.To)
		} else if !errors.Is(err, contract.ErrNotFound) {
			return err
		}
		moved := sec
		moved.Path = it.To
		vs, err := tx.ListSecretVersions(ctx, sec.ID)
		if err != nil {
			return err
		}
		for _, v := range vs {
			if v.Status == contract.VersionPending {
				return contract.Problemf(contract.CodeConflict, "the secret at %s has a version waiting for activation; preview again", it.From)
			}
			if v.AADVersion < contract.SecretAADVersion2 {
				continue
			}
			pt, err := ring.Open(contract.VersionAAD(sec, v), v.Envelope)
			if err != nil {
				return openProblem(err, sec.ID, v.Version)
			}
			aad := contract.VersionAAD(moved, v)
			env, err := ring.Seal(aad, pt)
			crypto.Zero(pt)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(aad)
			if err := tx.ReplaceSecretEnvelopeAAD(ctx, sec.ID, v.Version, env, v.Fingerprint, sum[:]); err != nil {
				return err
			}
		}
		if err := tx.MoveSecret(ctx, sec.ID, it.To); err != nil {
			return err
		}
		if opt.Grace > 0 {
			if err := tx.PutSecretAlias(ctx, contract.SecretAlias{OldPath: it.From, SecretID: sec.ID, MovedBy: opt.MovedBy,
				CreatedAt: opt.Now, ExpiresAt: opt.Now.Add(opt.Grace)}); err != nil {
				return err
			}
		}
		if opt.AfterEach != nil {
			if err := opt.AfterEach(i); err != nil {
				return err
			}
		}
	}
	for _, p := range pl.DropAliases {
		if err := tx.DeleteSecretAlias(ctx, p); err != nil && !errors.Is(err, contract.ErrNotFound) {
			return err
		}
	}
	for _, rec := range pl.Services {
		if err := tx.UpsertService(ctx, rec); err != nil {
			return err
		}
	}
	if raw, err := policy.LoadProtectedPaths(ctx, tx); err != nil {
		return err
	} else if len(raw) > 0 {
		if _, err := policy.SaveProtectedPaths(ctx, tx, pl.Protected); err != nil {
			return err
		}
	}
	return nil
}
