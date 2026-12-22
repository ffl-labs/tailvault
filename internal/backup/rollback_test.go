// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/backup"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/keyd"
	"github.com/ffl-labs/tailvault/internal/store"
)

func (v *vault) events(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		v.clk.Advance(time.Second)
		if _, err := v.alog.Append(context.Background(), contract.Event{ActorType: contract.ActorAgent, ActorID: "a1", Action: "broker.request"}); err != nil {
			t.Fatal(err)
		}
	}
}

// STORE-5: restoring a snapshot older than keyd's witnessed audit head is
// refused unless --accept-rollback is given, and the result lists what
// reverts.
func TestRestoreOlderSnapshotNeedsAcceptRollback(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(v.st.UpsertProfile(ctx, contract.Profile{ID: "prf_1", Name: "dev", PolicyVersion: 1}))
	must(v.st.CreateAgent(ctx, contract.Agent{ID: "agt_old", ProfileID: "prf_1", Name: "build-bot", PubKeyEd25519: []byte{9}, Fingerprint: "fp-old",
		Status: contract.AgentActive, CreatedAt: v.clk.Now()}))
	tg := backup.DirTarget{Dir: t.TempDir()}
	older, err := v.backuper(t, tg).Snapshot(ctx) // head seq 20, witnessed
	must(err)

	// After the snapshot: the agent is revoked and more history is witnessed.
	v.clk.Advance(time.Minute)
	must(v.st.UpdateAgentStatus(ctx, "agt_old", contract.AgentRevoked, "op_1"))
	v.events(t, 10)
	must(v.alog.Checkpoint(ctx)) // witnessed head seq 30
	v.clk.Advance(time.Minute)
	newer, err := v.backuper(t, tg).Snapshot(ctx)
	must(err)

	// The current snapshot restores without ceremony and reports no rollback.
	res, err := backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, newer.Name), DBPath: filepath.Join(t.TempDir(), "n.db"), Keyd: v.keyd})
	if err != nil || res.Rollback != nil {
		t.Fatalf("current snapshot: %v %+v", err, res)
	}

	// The older one is refused and nothing is published.
	dst := filepath.Join(t.TempDir(), "o.db")
	_, err = backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, older.Name), DBPath: dst, Keyd: v.keyd, CurrentDB: v.path})
	var rb *backup.RollbackError
	if !errors.As(err, &rb) {
		t.Fatalf("older snapshot restored without --accept-rollback: %v", err)
	}
	if rb.Report.SnapshotSeq != 20 || rb.Report.WitnessedSeq != 30 || rb.Report.LostEvents != 10 {
		t.Fatalf("report = %+v", rb.Report)
	}
	if !strings.Contains(err.Error(), "--accept-rollback") || !strings.Contains(err.Error(), "agt_old") {
		t.Fatalf("message must name the flag and the reverting agent: %v", err)
	}
	if _, err := backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, older.Name), DBPath: dst, Keyd: v.keyd}); !errors.As(err, &rb) {
		t.Fatalf("still refused without --current-db: %v", err)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("refused restore published a database")
	}

	// With the flag it succeeds and lists the reverted state.
	res, err = backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, older.Name), DBPath: dst, Keyd: v.keyd, CurrentDB: v.path, AcceptRollback: true})
	must(err)
	if res.Rollback == nil || !res.Rollback.Accepted || res.Rollback.LostEvents != 10 {
		t.Fatalf("rollback report = %+v", res.Rollback)
	}
	var found bool
	for _, c := range res.Rollback.Reverted {
		if c.Kind == "agent" && c.ID == "agt_old" && c.Current == "revoked" && c.Snapshot == "active" && c.Basis == "live-db" {
			found = true
		}
	}
	if !found {
		t.Fatalf("revoked agent not listed as reverting: %+v", res.Rollback.Reverted)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "ROLLBACK ACCEPTED") {
		t.Fatalf("no rollback warning: %v", res.Warnings)
	}
}

// Without --current-db the report still names the snapshot's live-capable
// agents so the operator knows what may come back.
func TestRollbackReportWithoutCurrentDBListsSnapshotAgents(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	if err := v.st.UpsertProfile(ctx, contract.Profile{ID: "prf_1", Name: "dev", PolicyVersion: 1}); err != nil {
		t.Fatal(err)
	}
	if err := v.st.CreateAgent(ctx, contract.Agent{ID: "agt_x", ProfileID: "prf_1", Name: "x", PubKeyEd25519: []byte{9}, Fingerprint: "fp-x",
		Status: contract.AgentActive, CreatedAt: v.clk.Now()}); err != nil {
		t.Fatal(err)
	}
	tg := backup.DirTarget{Dir: t.TempDir()}
	obj, err := v.backuper(t, tg).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v.events(t, 5)
	if err := v.alog.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	_, err = backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, obj.Name), DBPath: filepath.Join(t.TempDir(), "r.db"), Keyd: v.keyd})
	if err == nil || !strings.Contains(err.Error(), "agt_x") {
		t.Fatalf("want refusal naming agt_x, got %v", err)
	}
}

// A kit-only restore with no keyd cannot compare freshness; it succeeds with
// an explicit warning rather than pretending.
func TestRestoreWithoutKeydWarnsFreshnessUnchecked(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	tg := backup.DirTarget{Dir: t.TempDir()}
	obj, err := v.backuper(t, tg).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	res, err := backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, obj.Name), DBPath: filepath.Join(t.TempDir(), "r.db"), Kit: v.kit.Text()})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "freshness was NOT compared") {
		t.Fatalf("warnings = %v", res.Warnings)
	}
}

// An accepted rollback re-baselines keyd's witness: the restored vault keeps
// witnessing (no permanently refused checkpoint, no push-error storm) and
// audit verify is clean, while the head the operator gave up is gone from the
// witness. The re-baseline is a signed record, so it is only possible with
// the audit key.
func TestAcceptedRollbackRebaselinesWitness(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	tg := backup.DirTarget{Dir: t.TempDir()}
	older, err := v.backuper(t, tg).Snapshot(ctx) // head seq 20
	if err != nil {
		t.Fatal(err)
	}
	v.events(t, 10)
	if err := v.alog.Checkpoint(ctx); err != nil { // witnessed head seq 30
		t.Fatal(err)
	}
	if h, err := v.keyd.LatestCheckpoint(ctx); err != nil || h.Seq != 30 {
		t.Fatalf("setup: witnessed head %d, %v", h.Seq, err)
	}
	dst := filepath.Join(t.TempDir(), "r.db")
	res, err := backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, older.Name), DBPath: dst, Keyd: v.keyd, AcceptRollback: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "re-baselined from seq 30 to seq 20") {
		t.Fatalf("no re-baseline reported: %v", res.Warnings)
	}
	if h, err := v.keyd.LatestCheckpoint(ctx); err != nil || h.Seq != 20 {
		t.Fatalf("witnessed head after rebase = %d, %v; want 20", h.Seq, err)
	}

	// The restored vault runs on, checkpoints and verifies.
	st2, err := store.Open(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	var pushErrs int
	al := audit.New(st2, v.ring, v.keyd, v.clk)
	al.Every = 10
	al.OnError = func(error) { pushErrs++ }
	for i := 0; i < 25; i++ {
		v.clk.Advance(time.Second)
		if _, err := al.Append(ctx, contract.Event{ActorType: contract.ActorAgent, ActorID: "a1", Action: "broker.request", Meta: map[string]any{"post": i}}); err != nil {
			t.Fatal(err)
		}
	}
	if pushErrs != 0 {
		t.Fatalf("%d checkpoint push errors after an accepted rollback", pushErrs)
	}
	if err := al.Verify(ctx, 0, 0); err != nil {
		t.Fatalf("verify after accepted rollback: %v", err)
	}
	if h, _ := v.keyd.LatestCheckpoint(ctx); h.Seq != 40 {
		t.Fatalf("witnessed head = %d, want 40 on the restored history", h.Seq)
	}
}

// A database swap without restore --accept-rollback cannot move the witness:
// the swapped-in older history keeps failing verify even after it checkpoints
// past the witnessed seq.
func TestDBSwapRollbackNotLaundered(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	tg := backup.DirTarget{Dir: t.TempDir()}
	older, err := v.backuper(t, tg).Snapshot(ctx) // head seq 20
	if err != nil {
		t.Fatal(err)
	}
	v.events(t, 10)
	if err := v.alog.Checkpoint(ctx); err != nil { // witnessed 30
		t.Fatal(err)
	}
	// Attacker: the old snapshot placed as the live database (restored here
	// through the kit, which does not touch keyd).
	dst := filepath.Join(t.TempDir(), "swap.db")
	_, err = backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, older.Name), DBPath: dst, Kit: v.kit.Text()})
	if err != nil {
		t.Fatal(err)
	}
	st2, err := store.Open(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	al := audit.New(st2, v.ring, v.keyd, v.clk)
	al.Every = 10
	for i := 0; i < 25; i++ {
		v.clk.Advance(time.Second)
		if _, err := al.Append(ctx, contract.Event{ActorType: contract.ActorAgent, ActorID: "a1", Action: "broker.request", Meta: map[string]any{"fork": i}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := al.Verify(ctx, 0, 0); err == nil {
		t.Fatal("swapped-in older database verifies after checkpointing past the witnessed seq")
	}
	if h, _ := v.keyd.LatestCheckpoint(ctx); h.Seq != 30 {
		t.Fatalf("witnessed head moved to %d by the forked history", h.Seq)
	}
}

// refusingRebase is a keyd client whose re-baseline is refused.
type refusingRebase struct{ *keyd.Client }

func (refusingRebase) RebaseCheckpoint(context.Context, contract.RebaseRecord) error {
	return contract.NewProblem(contract.CodeNotGranted, "node not pinned")
}

// unreadableWitness is a keyd client whose witnessed head cannot be read.
type unreadableWitness struct{ *keyd.Client }

func (unreadableWitness) LatestCheckpoint(context.Context) (contract.Checkpoint, error) {
	return contract.Checkpoint{}, errors.New("keyd unreachable")
}

// If keyd refuses the re-baseline, restore fails and leaves no database
// behind; the witnessed head is unchanged.
func TestRestoreRemovesDBWhenKeydRefusesRebase(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	tg := backup.DirTarget{Dir: t.TempDir()}
	older, err := v.backuper(t, tg).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v.events(t, 10)
	if err := v.alog.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "r.db")
	_, err = backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, older.Name), DBPath: dst, Keyd: refusingRebase{v.keyd}, AcceptRollback: true})
	if err == nil {
		t.Fatal("restore succeeded although keyd refused the re-baseline")
	}
	if _, serr := os.Stat(dst); !os.IsNotExist(serr) {
		t.Fatalf("restored database left behind: %v", serr)
	}
	if h, _ := v.keyd.LatestCheckpoint(ctx); h.Seq != 30 {
		t.Fatalf("witnessed head = %d, want 30", h.Seq)
	}
}

// --accept-rollback does not bypass an unreadable witness: no re-baseline
// could be built, so the restored vault would never witness again.
func TestAcceptRollbackRefusedWhenKeydUnreachable(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	tg := backup.DirTarget{Dir: t.TempDir()}
	older, err := v.backuper(t, tg).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "r.db")
	_, err = backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, older.Name), DBPath: dst, Keyd: unreadableWitness{v.keyd}, AcceptRollback: true})
	if err == nil {
		t.Fatal("restore with an unreadable witness and --accept-rollback succeeded")
	}
	if _, serr := os.Stat(dst); !os.IsNotExist(serr) {
		t.Fatalf("database published: %v", serr)
	}
}
