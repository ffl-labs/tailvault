// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package fakes

import (
	"context"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

func (s *Store) TrashSecret(_ context.Context, id string, info contract.TrashInfo) error {
	defer s.lock()()
	sec, err := get(s.st.secrets, id)
	if err != nil {
		return err
	}
	s.st.trash[id] = dc(contract.TrashedSecret{Secret: sec, DeletedAt: info.At, DeletedBy: info.By, RemovedEntries: info.RemovedEntries})
	delete(s.st.secrets, id)
	for k, a := range s.st.aliases {
		if a.SecretID == id {
			delete(s.st.aliases, k)
		}
	}
	for k, v := range s.st.versions {
		if v.SecretID == id {
			s.st.trashVers[k] = v
			delete(s.st.versions, k)
		}
	}
	return nil
}

func (s *Store) ListTrashedSecrets(_ context.Context) ([]contract.TrashedSecret, error) {
	defer s.lock()()
	return sortedValues(s.st.trash, func(contract.TrashedSecret) bool { return true }, func(a, b contract.TrashedSecret) int {
		if c := b.DeletedAt.Compare(a.DeletedAt); c != 0 {
			return c
		}
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	}), nil
}

func (s *Store) GetTrashedSecret(_ context.Context, id string) (contract.TrashedSecret, error) {
	defer s.lock()()
	return get(s.st.trash, id)
}

func (s *Store) ListTrashedSecretVersions(_ context.Context, id string) ([]contract.SecretVersion, error) {
	defer s.lock()()
	return sortedValues(s.st.trashVers, func(v contract.SecretVersion) bool { return v.SecretID == id },
		func(a, b contract.SecretVersion) int { return a.Version - b.Version }), nil
}

func (s *Store) RestoreTrashedSecret(_ context.Context, id string) error {
	defer s.lock()()
	t, err := get(s.st.trash, id)
	if err != nil {
		return err
	}
	for _, e := range s.st.secrets {
		if e.Path == t.Path || e.ID == id {
			return contract.ErrConflict
		}
	}
	s.st.secrets[id] = dc(t.Secret)
	delete(s.st.trash, id)
	for k, v := range s.st.trashVers {
		if v.SecretID == id {
			s.st.versions[k] = v
			delete(s.st.trashVers, k)
		}
	}
	return nil
}

func (s *Store) destroyTrashed(id string) {
	delete(s.st.trash, id)
	for k, v := range s.st.trashVers {
		if v.SecretID == id {
			delete(s.st.trashVers, k)
		}
	}
}

func (s *Store) DestroyTrashedSecret(_ context.Context, id string) error {
	defer s.lock()()
	if _, err := get(s.st.trash, id); err != nil {
		return err
	}
	s.destroyTrashed(id)
	return nil
}

func (s *Store) PurgeTrash(_ context.Context, cutoff time.Time) (int, error) {
	defer s.lock()()
	n := 0
	for id, t := range s.st.trash {
		if t.DeletedAt.Before(cutoff) {
			s.destroyTrashed(id)
			n++
		}
	}
	return n, nil
}

func (s *Store) ReplaceTrashedEnvelope(_ context.Context, id string, version int, env contract.Envelope, fp string) error {
	defer s.lock()()
	k := verKey(id, version)
	v, err := get(s.st.trashVers, k)
	if err != nil {
		return err
	}
	v.Envelope, v.Fingerprint = dc(env), fp
	s.st.trashVers[k] = v
	return nil
}
