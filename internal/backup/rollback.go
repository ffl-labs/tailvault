// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// StateChange is one agent or approval whose state differs between the
// snapshot being restored and the state it replaces.
type StateChange struct {
	Kind     string `json:"kind"` // agent | approval
	ID       string `json:"id"`
	Name     string `json:"name,omitempty"`
	Snapshot string `json:"snapshot_status"`
	Current  string `json:"current_status"` // "" = absent
	// Basis says how Current was obtained: "live-db" (--current-db) or
	// "unknown" (only the snapshot side is known).
	Basis string `json:"basis"`
}

// RollbackReport describes a snapshot that is behind (or diverges from)
// keyd's witnessed audit head (STORE-5).
type RollbackReport struct {
	WitnessedSeq int64 `json:"witnessed_seq"`
	SnapshotSeq  int64 `json:"snapshot_seq"`
	// LostEvents is the number of witnessed audit events the snapshot lacks.
	LostEvents int64 `json:"lost_events"`
	// Diverged: the snapshot's chain does not even contain the witnessed
	// head (a different history), not just an older prefix of it.
	Diverged bool `json:"diverged,omitempty"`
	Accepted bool `json:"accepted"`
	// Reverted lists what comes back or changes. With --current-db it is the
	// exact diff; without it, the snapshot's live-capable agents and
	// open approvals (which may have been revoked or decided since).
	Reverted []StateChange `json:"reverted,omitempty"`
}

func (r *RollbackReport) summary() string {
	var b strings.Builder
	if r.Diverged {
		fmt.Fprintf(&b, "snapshot audit chain (head seq %d) does not contain keyd's witnessed checkpoint at seq %d: different history", r.SnapshotSeq, r.WitnessedSeq)
	} else {
		fmt.Fprintf(&b, "snapshot is behind keyd's witnessed audit head (snapshot seq %d, witnessed seq %d): %d audit events and every state change after the snapshot would be lost", r.SnapshotSeq, r.WitnessedSeq, r.LostEvents)
	}
	basis := "state in the snapshot that may since have been revoked or decided"
	if len(r.Reverted) > 0 && r.Reverted[0].Basis == "live-db" {
		basis = "differences against --current-db"
	}
	if len(r.Reverted) > 0 {
		fmt.Fprintf(&b, "; %s:", basis)
		for _, c := range r.Reverted {
			cur := c.Current
			if cur == "" {
				cur = "absent"
			}
			name := ""
			if c.Name != "" {
				name = " (" + c.Name + ")"
			}
			if c.Basis == "live-db" {
				fmt.Fprintf(&b, "\n  %s %s%s: %s -> %s", c.Kind, c.ID, name, cur, c.Snapshot)
			} else {
				fmt.Fprintf(&b, "\n  %s %s%s: %s in snapshot", c.Kind, c.ID, name, c.Snapshot)
			}
		}
	}
	return b.String()
}

// RollbackError is returned by Restore when the snapshot is behind the
// witnessed head and AcceptRollback is not set.
type RollbackError struct{ Report RollbackReport }

func (e *RollbackError) Error() string {
	return "restore refused: " + e.Report.summary() + "\nre-run with --accept-rollback to restore this snapshot anyway"
}

// checkFreshness compares the snapshot's audit head with keyd's witnessed
// head. A nil report means the snapshot is current (or nothing was witnessed).
func checkFreshness(ctx context.Context, st contract.Store, wit *audit.Log, o RestoreOptions) (*RollbackReport, []string, error) {
	w, err := wit.CheckWitness(ctx)
	if err != nil {
		// Even with --accept-rollback: without a readable witness no rebase
		// record can be built, and the restored vault would refuse to
		// checkpoint for good once keyd is back.
		return nil, nil, contract.NewProblem(contract.CodeInvalidRequest,
			"restore refused: cannot read keyd's witnessed audit head ("+err.Error()+"); an accepted rollback needs keyd reachable to re-baseline the witness, so fix keyd access and re-run (or omit --keyd to restore without freshness checking)")
	}
	if w.OK() {
		return nil, nil, nil
	}
	rep := &RollbackReport{WitnessedSeq: w.Head.Seq, SnapshotSeq: w.LocalHeadSeq, Diverged: w.Diverged, Accepted: o.AcceptRollback}
	if w.Behind {
		rep.LostEvents = w.Head.Seq - w.LocalHeadSeq
	}
	rep.Reverted, err = revertedState(ctx, st, o.CurrentDB)
	if err != nil {
		return nil, nil, err
	}
	if !o.AcceptRollback {
		return nil, nil, &RollbackError{Report: *rep}
	}
	return rep, []string{"ROLLBACK ACCEPTED: " + rep.summary()}, nil
}

// revertedState lists agents and approvals that the restore changes. With
// currentDB it diffs against that (read-only) database; otherwise it lists the
// snapshot's live-capable state.
func revertedState(ctx context.Context, st contract.Store, currentDB string) ([]StateChange, error) {
	agents, err := st.ListAgents(ctx, contract.AgentFilter{})
	if err != nil {
		return nil, err
	}
	approvals, err := st.ListApprovals(ctx, contract.ApprovalFilter{})
	if err != nil {
		return nil, err
	}
	snapA, snapP := map[string][2]string{}, map[string][2]string{}
	for _, a := range agents {
		snapA[a.ID] = [2]string{a.Name, string(a.Status)}
	}
	for _, p := range approvals {
		snapP[p.ID] = [2]string{p.AgentID, string(p.Status)}
	}
	var out []StateChange
	if currentDB == "" {
		for id, v := range snapA {
			if v[1] == string(contract.AgentActive) {
				out = append(out, StateChange{Kind: "agent", ID: id, Name: v[0], Snapshot: v[1], Basis: "unknown"})
			}
		}
		for id, v := range snapP {
			if v[1] == string(contract.ApprovalPending) || v[1] == string(contract.ApprovalApproved) {
				out = append(out, StateChange{Kind: "approval", ID: id, Name: "agent " + v[0], Snapshot: v[1], Basis: "unknown"})
			}
		}
		sortChanges(out)
		return out, nil
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(currentDB)+"?mode=ro&_pragma=query_only(1)")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	diff := func(kind, q string, snap map[string][2]string, nameCol bool) error {
		rows, err := db.QueryContext(ctx, q)
		if err != nil {
			return fmt.Errorf("restore: read --current-db: %w", err)
		}
		defer rows.Close()
		seen := map[string]bool{}
		for rows.Next() {
			var id, name, status string
			if err := rows.Scan(&id, &name, &status); err != nil {
				return err
			}
			seen[id] = true
			s, ok := snap[id]
			if !nameCol {
				name = "agent " + name
			}
			switch {
			case !ok:
				out = append(out, StateChange{Kind: kind, ID: id, Name: name, Snapshot: "", Current: status, Basis: "live-db"})
			case s[1] != status:
				out = append(out, StateChange{Kind: kind, ID: id, Name: name, Snapshot: s[1], Current: status, Basis: "live-db"})
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for id, s := range snap {
			if !seen[id] {
				n := s[0]
				if !nameCol {
					n = "agent " + n
				}
				out = append(out, StateChange{Kind: kind, ID: id, Name: n, Snapshot: s[1], Current: "", Basis: "live-db"})
			}
		}
		return nil
	}
	if err := diff("agent", `SELECT id, name, status FROM agents`, snapA, true); err != nil {
		return nil, err
	}
	if err := diff("approval", `SELECT id, agent_id, status FROM approvals`, snapP, false); err != nil {
		return nil, err
	}
	sortChanges(out)
	return out, nil
}

func sortChanges(c []StateChange) {
	sort.Slice(c, func(i, j int) bool {
		if c[i].Kind != c[j].Kind {
			return c[i].Kind < c[j].Kind
		}
		return c[i].ID < c[j].ID
	})
}
