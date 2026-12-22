// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
)

// system-table keys holding the wrapped MK copies (SPEC §8). Duplicated from
// internal/unseal on purpose: backup must not import the server state machine.
const (
	SysMKWrappedKeyd     = "mk_wrapped_keyd"
	SysMKWrappedRecovery = "mk_wrapped_recovery"
)

// Defaults from SPEC §14.
const (
	DefaultInterval  = time.Hour
	DefaultRetention = 30 * 24 * time.Hour
)

// Config for a Backuper.
type Config struct {
	Store     contract.Store
	Deriver   contract.KeyDeriver // unsealed keyring (Derive(BackupKeyLabel))
	Target    Target
	Clock     contract.Clock
	Interval  time.Duration // default DefaultInterval
	Retention time.Duration // default DefaultRetention
	Keep      int           // if > 0, also keep at most this many newest snapshots
	TempDir   string        // default os.TempDir(); plaintext snapshot is briefly written here (0700)
	Log       *slog.Logger
}

// Backuper takes encrypted snapshots and prunes old ones.
type Backuper struct {
	c Config
}

// New validates cfg and returns a Backuper.
func New(cfg Config) (*Backuper, error) {
	if cfg.Store == nil || cfg.Deriver == nil || cfg.Target == nil {
		return nil, errors.New("backup: Store, Deriver and Target are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = contract.SystemClock{}
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.Retention <= 0 {
		cfg.Retention = DefaultRetention
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Backuper{c: cfg}, nil
}

// Snapshot takes one VACUUM INTO snapshot, encrypts it and uploads it. It
// fails with the `sealed` problem while the keyring is sealed, and refuses to
// back up an uninitialised vault (no wrapped MK copies would mean an
// unrecoverable backup).
func (b *Backuper) Snapshot(ctx context.Context) (Object, error) {
	// Fail fast (and before touching disk) when sealed.
	if k, err := b.c.Deriver.Derive(BackupKeyLabel, 32); err != nil {
		return Object{}, err
	} else {
		clear(k)
	}
	// A keyring that predates an MK rotation would encrypt the body under the
	// retired key while the header carries the new wrapped copies: an
	// unrestorable snapshot that the old kit could still open. Refuse it.
	if chk, err := b.c.Store.GetSystem(ctx, "mk_check"); err == nil && len(chk) > 0 {
		if err := crypto.CheckDeriver(b.c.Deriver, chk); err != nil {
			return Object{}, errors.New("backup: the unsealed key does not match this database's master key (rotated since unseal?); restart the process and unseal again")
		}
	}
	tmpDir, err := os.MkdirTemp(b.c.TempDir, "tailvault-backup-*")
	if err != nil {
		return Object{}, err
	}
	defer os.RemoveAll(tmpDir)
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		return Object{}, err
	}
	// Read the wrapped keys inside the same instant as the snapshot as far as
	// possible; both are written only at init / rotate.
	wk, err := b.c.Store.GetSystem(ctx, SysMKWrappedKeyd)
	if err != nil || len(wk) == 0 {
		return Object{}, errors.New("backup: vault not initialised (no mk_wrapped_keyd)")
	}
	wr, err := b.c.Store.GetSystem(ctx, SysMKWrappedRecovery)
	if err != nil || len(wr) == 0 {
		return Object{}, errors.New("backup: vault has no recovery copy (no mk_wrapped_recovery)")
	}
	plain := filepath.Join(tmpDir, "snapshot.db")
	if err := b.c.Store.Backup(ctx, plain); err != nil {
		return Object{}, err
	}
	pf, err := os.Open(plain)
	if err != nil {
		return Object{}, err
	}
	defer pf.Close()
	encPath := filepath.Join(tmpDir, "snapshot.tvbk")
	ef, err := os.OpenFile(encPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return Object{}, err
	}
	defer ef.Close()
	now := b.c.Clock.Now().UTC()
	if err := Encrypt(ef, pf, b.c.Deriver, Header{CreatedAt: now, MKWrappedKeyd: wk, MKWrappedRecovery: wr}); err != nil {
		return Object{}, err
	}
	if err := ef.Sync(); err != nil {
		return Object{}, err
	}
	if _, err := ef.Seek(0, io.SeekStart); err != nil {
		return Object{}, err
	}
	name := SnapshotName(now)
	if err := b.c.Target.Put(ctx, name, ef); err != nil {
		return Object{}, fmt.Errorf("backup: upload %s: %w", name, err)
	}
	return Object{Name: name, ModTime: now}, nil
}

// Prune deletes snapshots older than the retention window, always keeping the
// newest snapshot even if it is itself older (a stalled backup must never
// delete the last good copy). Objects not named like our snapshots are never
// touched. It returns the deleted names.
func (b *Backuper) Prune(ctx context.Context) ([]string, error) {
	objs, err := b.c.Target.List(ctx)
	if err != nil {
		return nil, err
	}
	cutoff := b.c.Clock.Now().Add(-b.c.Retention)
	var newest string
	var newestT time.Time
	for _, o := range objs {
		if t, ok := ParseName(o.Name); ok && (newest == "" || t.After(newestT)) {
			newest, newestT = o.Name, t
		}
	}
	// Count-based retention: everything except the Keep newest is excess.
	excess := map[string]bool{}
	if b.c.Keep > 0 {
		var names []string
		for _, o := range objs {
			if _, ok := ParseName(o.Name); ok {
				names = append(names, o.Name)
			}
		}
		sort.Strings(names) // names embed a fixed-width UTC time, so lexical == chronological
		if len(names) > b.c.Keep {
			for _, n := range names[:len(names)-b.c.Keep] {
				excess[n] = true
			}
		}
	}
	var deleted []string
	for _, o := range objs {
		t, ok := ParseName(o.Name)
		if !ok || o.Name == newest || !(t.Before(cutoff) || excess[o.Name]) {
			continue
		}
		if err := b.c.Target.Delete(ctx, o.Name); err != nil {
			return deleted, err
		}
		deleted = append(deleted, o.Name)
	}
	return deleted, nil
}

// Run snapshots immediately and then every Interval until ctx ends. A sealed
// vault is skipped (retried next tick); other errors are logged. Pruning
// only runs after a successful snapshot.
func (b *Backuper) Run(ctx context.Context) {
	t := time.NewTicker(b.c.Interval)
	defer t.Stop()
	for {
		b.once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (b *Backuper) once(ctx context.Context) {
	o, err := b.Snapshot(ctx)
	if err != nil {
		if contract.CodeOf(err) == contract.CodeSealed {
			b.c.Log.Warn("backup skipped: vault is sealed")
		} else {
			b.c.Log.Error("backup failed", "err", err)
		}
		return
	}
	b.c.Log.Info("backup uploaded", "name", o.Name)
	if del, err := b.Prune(ctx); err != nil {
		b.c.Log.Error("backup prune failed", "err", err)
	} else if len(del) > 0 {
		b.c.Log.Info("backup pruned", "deleted", len(del))
	}
}
