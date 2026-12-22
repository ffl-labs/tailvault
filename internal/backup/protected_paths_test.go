// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup_test

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ffl-labs/tailvault/internal/backup"
	"github.com/ffl-labs/tailvault/internal/policy"
)

// The operator's protected-path list lives in the `system` table
// (docs/design/policy-ux.md §7.1), so it must ride in a backup and come back
// byte for byte after a restore.
func TestProtectedPathsSurviveBackupRestore(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	want, err := policy.SaveProtectedPaths(ctx, v.st, []string{"shared/prod/billing/*", "shared/prod/example-app/EXAMPLE_API_TOKEN"})
	if err != nil {
		t.Fatal(err)
	}
	tg := backup.DirTarget{Dir: t.TempDir()}
	obj, err := v.backuper(t, tg).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "vault.db")
	if _, err := backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, obj.Name), DBPath: db, Kit: v.kit.Text()}); err != nil {
		t.Fatal(err)
	}
	st := mustStore(t, db)
	defer st.Close()
	got, err := policy.LoadProtectedPaths(ctx, st)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("restored protected list %v (err %v), want %v", got, err, want)
	}
}
