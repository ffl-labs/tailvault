// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretdelete"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// Trash. A delete moves the secret, with all its versions, into the trash
// tables (internal/store, migration 0008) unless the request asks to destroy it
// or the server runs with trash retention 0. The sealed values stay as they
// were: nothing is opened on the way in or out.
//
//	GET  /v1/secrets/trash           operator session: names and metadata only
//	POST /v1/secrets/trash/restore   passkey; dry_run=true previews; the apply needs the preview's plan_digest
//	POST /v1/secrets/trash/destroy   passkey; removes entries for good and truncates the write-ahead log
//
// Restore returns a secret to its original id and path only, with every
// version, and never overwrites: a live secret at the path refuses it. Policy
// entries removed with the secret are listed, never re-added. Agents cannot see
// the trash: a trashed path answers not_found like an absent one.

// DefaultTrashRetention is how long a deleted secret waits in the trash.
const DefaultTrashRetention = 7 * 24 * time.Hour

const (
	maxTrashBatch = 1000
	// trashReapTick is how often expired trash entries are purged.
	trashReapTick = time.Hour
)

func (s *Server) trashOn() bool { return s.cfg.TrashRetention > 0 }

// RemovedEntry is one policy entry that was removed together with a deleted
// secret, as kept on the trash record.
type RemovedEntry struct {
	List          string `json:"list"`
	Entry         string `json:"entry"`
	Tier          string `json:"tier,omitempty"`
	Profile       string `json:"profile,omitempty"`
	Set           string `json:"set,omitempty"`
	PolicyVersion int    `json:"policy_version,omitempty"`
}

// removedEntriesJSON lists the entries of es that named path, for the trash record.
func removedEntriesJSON(es []secretdelete.Entry, path string, policyVersion int) string {
	out := []RemovedEntry{}
	for _, e := range es {
		if !slices.Contains(e.Paths, path) {
			continue
		}
		out = append(out, RemovedEntry{List: e.List, Entry: e.Entry, Tier: e.Tier, Profile: e.Profile, Set: e.Set, PolicyVersion: policyVersion})
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func parseRemoved(raw string) []RemovedEntry {
	out := []RemovedEntry{}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

// TrashItem is one trashed secret: metadata only.
type TrashItem struct {
	ID             string         `json:"id"`
	Path           string         `json:"path"`
	Kind           string         `json:"kind"`
	Origin         string         `json:"origin"`
	CreatedAt      time.Time      `json:"created_at"`
	DeletedAt      time.Time      `json:"deleted_at"`
	DeletedBy      string         `json:"deleted_by,omitempty"`
	ExpiresAt      time.Time      `json:"expires_at"`
	Versions       int            `json:"versions"`
	CurrentVersion int            `json:"current_version"`
	RemovedEntries []RemovedEntry `json:"removed_entries"`
}

// TrashList is the GET /v1/secrets/trash body.
type TrashList struct {
	Enabled        bool        `json:"enabled"`
	RetentionHours int         `json:"retention_hours"`
	Items          []TrashItem `json:"items"`
}

func (s *Server) trashItem(ctx context.Context, store contract.Store, t contract.TrashedSecret) (TrashItem, error) {
	vs, err := store.ListTrashedSecretVersions(ctx, t.ID)
	if err != nil {
		return TrashItem{}, storeErr(err, "trash")
	}
	origin := string(t.Origin)
	if origin == "" {
		origin = string(contract.OriginOperator)
	}
	return TrashItem{ID: t.ID, Path: t.Path, Kind: string(t.Kind), Origin: origin, CreatedAt: t.CreatedAt, DeletedAt: t.DeletedAt,
		DeletedBy: t.DeletedBy, ExpiresAt: t.DeletedAt.Add(s.cfg.TrashRetention), Versions: len(vs), CurrentVersion: t.CurrentVersion,
		RemovedEntries: parseRemoved(t.RemovedEntries)}, nil
}

func (s *Server) listTrash(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	ts, err := s.cfg.Store.ListTrashedSecrets(r.Context())
	if err != nil {
		fail(w, storeErr(err, "trash"))
		return
	}
	out := TrashList{Enabled: s.trashOn(), RetentionHours: int(s.cfg.TrashRetention / time.Hour), Items: make([]TrashItem, 0, len(ts))}
	for _, t := range ts {
		it, err := s.trashItem(r.Context(), s.cfg.Store, t)
		if err != nil {
			fail(w, err)
			return
		}
		out.Items = append(out.Items, it)
	}
	writeJSON(w, http.StatusOK, out)
}

// TrashSelect picks trash entries: by id, by exact path or by folder prefix
// (ends with "/").
type TrashSelect struct {
	IDs      []string `json:"ids,omitempty"`
	Paths    []string `json:"paths,omitempty"`
	Prefixes []string `json:"prefixes,omitempty"`
}

func (q TrashSelect) count() int { return len(q.IDs) + len(q.Paths) + len(q.Prefixes) }

func (q TrashSelect) check() error {
	switch {
	case q.count() == 0:
		return badField("ids", "give ids, paths or prefixes")
	case q.count() > maxTrashBatch:
		return badField("ids", "at most 1000 selectors per batch")
	}
	for _, pre := range q.Prefixes {
		if pre == "" || !strings.HasSuffix(pre, "/") {
			return badField("prefixes", "a prefix names a folder and must end with /")
		}
	}
	return nil
}

// resolveTrash picks the entries q names. allCopies keeps every trashed copy of
// a path (destroy); otherwise a path or folder selects the newest copy of each
// path (restore). Problems name what matched nothing.
func resolveTrash(ctx context.Context, store contract.Store, q TrashSelect, allCopies bool) ([]contract.TrashedSecret, []BulkDeleteProblem, error) {
	all, err := store.ListTrashedSecrets(ctx) // newest first
	if err != nil {
		return nil, nil, storeErr(err, "trash")
	}
	var picked []contract.TrashedSecret
	var probs []BulkDeleteProblem
	seen := map[string]bool{}
	add := func(t contract.TrashedSecret) {
		if !seen[t.ID] {
			seen[t.ID] = true
			picked = append(picked, t)
		}
	}
	byID := make(map[string]contract.TrashedSecret, len(all))
	for _, t := range all {
		byID[t.ID] = t
	}
	for _, id := range q.IDs {
		t, ok := byID[id]
		if !ok {
			probs = append(probs, BulkDeleteProblem{ID: id, Code: string(contract.CodeNotFound), Detail: "nothing in the trash with this id"})
			continue
		}
		add(t)
	}
	pick := func(match func(string) bool) int {
		n := 0
		newest := map[string]bool{}
		for _, t := range all {
			if !match(t.Path) {
				continue
			}
			if !allCopies && newest[t.Path] {
				continue
			}
			newest[t.Path] = true
			add(t)
			n++
		}
		return n
	}
	for _, p := range q.Paths {
		if pick(func(x string) bool { return x == p }) == 0 {
			probs = append(probs, BulkDeleteProblem{Path: p, Code: string(contract.CodeNotFound), Detail: "nothing in the trash at this path"})
		}
	}
	for _, pre := range q.Prefixes {
		if pick(func(x string) bool { return strings.HasPrefix(x, pre) }) == 0 {
			probs = append(probs, BulkDeleteProblem{Path: pre, Code: string(contract.CodeNotFound), Detail: "nothing in the trash under this folder"})
		}
	}
	slices.SortFunc(picked, func(a, b contract.TrashedSecret) int {
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return picked, probs, nil
}

// ---- restore ----

// TrashRestoreRequest is the POST /v1/secrets/trash/restore body.
type TrashRestoreRequest struct {
	TrashSelect
	// PlanDigest is the digest of the preview; the apply needs it.
	PlanDigest string `json:"plan_digest,omitempty"`
}

// TrashRestoreItem is one secret a restore brings back.
type TrashRestoreItem struct {
	ID        string    `json:"id"`
	Path      string    `json:"path"`
	Kind      string    `json:"kind"`
	Origin    string    `json:"origin"`
	DeletedAt time.Time `json:"deleted_at"`
	Versions  int       `json:"versions"`
	// Profiles can use the secret as soon as it is back (policy entries that
	// still cover its path). Warnings are plain-words sentences; none blocks.
	Profiles       []string       `json:"profiles"`
	Warnings       []string       `json:"warnings"`
	RemovedEntries []RemovedEntry `json:"removed_entries"`
}

// TrashRestoreResult is the restore plan (dry run) or outcome.
type TrashRestoreResult struct {
	DryRun     bool                `json:"dry_run"`
	OK         bool                `json:"ok"`
	Secrets    []TrashRestoreItem  `json:"secrets"`
	Problems   []BulkDeleteProblem `json:"problems"`
	PlanDigest string              `json:"plan_digest,omitempty"`
	Notes      []string            `json:"notes"`
	// Restored lists, after an apply, the secrets that are live again (a
	// secret whose activation had lapsed can be settled away on restore).
	Restored []string `json:"restored,omitempty"`
}

// planRestore resolves the selection and checks it against store and the
// current policy. It reads the policy outside store; pass the transaction as
// store when planning again at apply time.
func (s *Server) planRestore(ctx context.Context, store contract.Store, q TrashSelect) (TrashRestoreResult, error) {
	res := TrashRestoreResult{Secrets: []TrashRestoreItem{}, Problems: []BulkDeleteProblem{}, Notes: []string{}}
	picked, probs, err := resolveTrash(ctx, store, q, false)
	if err != nil {
		return res, err
	}
	res.Problems = append(res.Problems, probs...)
	if len(picked) == 0 && len(res.Problems) == 0 {
		return res, badField("ids", "select at least one trashed secret")
	}
	snap, err := s.accessSnapshot(ctx, false)
	if err != nil {
		return res, err
	}
	paths := map[string]string{}
	for _, t := range picked {
		if other, dup := paths[t.Path]; dup && other != t.ID {
			res.Problems = append(res.Problems, BulkDeleteProblem{ID: t.ID, Path: t.Path, Code: string(contract.CodeConflict),
				Detail: "two trashed copies of this path are selected; restore one of them"})
			continue
		}
		paths[t.Path] = t.ID
		if live, err := store.GetSecretByPath(ctx, t.Path); err == nil {
			_ = live
			res.Problems = append(res.Problems, BulkDeleteProblem{ID: t.ID, Path: t.Path, Code: string(contract.CodeConflict),
				Detail: "a secret already exists at this path; a restore never overwrites. Move or delete the live secret first"})
			continue
		} else if !isNotFound(err) {
			return res, storeErr(err, "secret")
		}
		vs, err := store.ListTrashedSecretVersions(ctx, t.ID)
		if err != nil {
			return res, storeErr(err, "trash")
		}
		var cur contract.SecretVersion
		pending := false
		for _, v := range vs {
			if v.Version == t.CurrentVersion && t.Usable() {
				cur = v
			}
			if v.Status == contract.VersionPending {
				pending = true
			}
		}
		origin := string(t.Origin)
		if origin == "" {
			origin = string(contract.OriginOperator)
		}
		it := TrashRestoreItem{ID: t.ID, Path: t.Path, Kind: string(t.Kind), Origin: origin, DeletedAt: t.DeletedAt, Versions: len(vs),
			Profiles: []string{}, Warnings: []string{}, RemovedEntries: parseRemoved(t.RemovedEntries)}
		for _, name := range slices.Sorted(mapKeysOf(snap.pol.Profiles)) {
			if len(policy.Reach(snap.sp, profileCaller(name, ""), []secretwrite.SecretMeta{secretwrite.MetaOf(t.Secret, cur)})) > 0 {
				it.Profiles = append(it.Profiles, name)
			}
		}
		for _, p := range it.Profiles {
			it.Warnings = append(it.Warnings, "profile "+p+" can use it as soon as it is back")
		}
		// An operator-owned secret put back into a folder an agent can write to
		// could be replaced by that agent: the same check as create and import.
		if t.Origin != contract.OriginAgent {
			if detail := policy.OperatorLanding(snap.pol, t.Path); detail != "" {
				it.Warnings = append(it.Warnings, detail)
			}
		}
		if pending {
			it.Warnings = append(it.Warnings, "it has a version waiting for approval; the approval is checked again on restore, and a version whose approval lapsed is rejected")
		}
		if t.CurrentVersion == 0 {
			it.Warnings = append(it.Warnings, "it never had an active version; if its approval has lapsed, restoring removes it again")
		}
		if n := len(it.RemovedEntries); n > 0 {
			it.Warnings = append(it.Warnings, itoa(n)+" policy entries were removed with it and are not put back; grant access again from the access page if it is needed")
		}
		res.Secrets = append(res.Secrets, it)
	}
	if len(res.Secrets) > maxTrashBatch {
		return res, badField("ids", "at most 1000 secrets per batch")
	}
	res.OK = len(res.Problems) == 0
	res.Notes = append(res.Notes, "Policy entries that still cover a path apply to the restored secret as they would to a new one there.")
	if res.OK {
		res.PlanDigest = restoreDigest(res, snap.src)
	}
	return res, nil
}

func isNotFound(err error) bool {
	return errors.Is(err, contract.ErrNotFound) || contract.CodeOf(err) == contract.CodeNotFound
}

// restoreDigest binds the apply to what the operator saw: the secrets, who can
// use them and the warnings, under the policy it was computed against.
func restoreDigest(res TrashRestoreResult, pol contract.Policy) string {
	h := sha256.New()
	b, _ := json.Marshal(struct {
		S []TrashRestoreItem
		P contract.Policy
	}{res.Secrets, pol})
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Server) restoreTrash(w http.ResponseWriter, r *http.Request) {
	dryRun, err := parseDryRun(r)
	if err != nil {
		fail(w, err)
		return
	}
	var op contract.Caller
	if dryRun {
		op, err = s.operator(r)
	} else {
		op, err = s.stepUp(r)
	}
	if err != nil {
		fail(w, err)
		return
	}
	var req TrashRestoreRequest
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	if err := req.check(); err != nil {
		fail(w, err)
		return
	}
	if !dryRun {
		if len(req.PlanDigest) != 64 {
			fail(w, badField("plan_digest", "plan_digest is required: preview the restore first (dry_run=true) and send its plan_digest"))
			return
		}
		// A policy apply must not slip in between the plan and the write.
		s.policyMu.Lock()
		defer s.policyMu.Unlock()
	}
	res, err := s.planRestore(r.Context(), s.cfg.Store, req.TrashSelect)
	if err != nil {
		fail(w, err)
		return
	}
	res.DryRun = dryRun
	if dryRun {
		writeJSON(w, http.StatusOK, res)
		return
	}
	if !res.OK {
		fail(w, contract.NewProblem(contract.CodeConflict, "restore refused: "+res.Problems[0].Detail+"; nothing was restored"))
		return
	}
	if res.PlanDigest != req.PlanDigest {
		fail(w, contract.NewProblem(contract.CodeConflict, "the plan is stale: the trash, the secrets or the policy changed since the preview; preview again"))
		return
	}
	// Audit first, fail closed: no log, no restore.
	evs := make([]contract.Event, 0, len(res.Secrets))
	for _, it := range res.Secrets {
		ev := contract.Event{TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
			Action: "secret.restore", Target: "secret " + it.Path, Decision: "allow",
			Meta: map[string]any{"secret_id": it.ID, "versions": it.Versions, "profiles": it.Profiles, "warnings": len(it.Warnings)}}
		if len(res.Secrets) > 1 {
			ev.Meta["bulk"], ev.Meta["batch_size"] = true, len(res.Secrets)
		}
		if _, err := s.cfg.Audit.Append(r.Context(), ev); err != nil {
			s.auditFailed(r, evs, "secret.restore.failed", err)
			fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable; nothing was restored"))
			return
		}
		evs = append(evs, ev)
	}
	err = s.cfg.Store.Tx(r.Context(), func(tx contract.Store) error {
		// Plan AGAIN from reads made inside this transaction: a secret created
		// at a path, or a change to the trash, since the preview must not slip by.
		p2, err := s.planRestore(r.Context(), tx, req.TrashSelect)
		if err != nil {
			return err
		}
		if !p2.OK {
			return contract.NewProblem(contract.CodeConflict, "the restore can no longer be applied ("+p2.Problems[0].Detail+"); nothing was restored")
		}
		if p2.PlanDigest != res.PlanDigest {
			return contract.NewProblem(contract.CodeConflict, "the trash, the secrets or the policy changed since the preview; preview again")
		}
		for _, it := range p2.Secrets {
			if err := tx.RestoreTrashedSecret(r.Context(), it.ID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		s.auditFailed(r, evs, "secret.restore.failed", err)
		fail(w, storeErr(err, "secret"))
		return
	}
	// The secret is live again. Settle a pending version from its approval now
	// (an expired or missing approval is rejected) instead of leaving it to the
	// next list or sweep. Activation only ever follows an operator's approval.
	res.Restored = []string{}
	for _, it := range res.Secrets {
		sec, err := s.cfg.Store.GetSecret(r.Context(), it.ID)
		if err != nil {
			continue
		}
		if s.secrets != nil {
			s.secrets.ReconcileSecret(r.Context(), sec)
			if _, err := s.cfg.Store.GetSecret(r.Context(), it.ID); err != nil {
				continue // settled away: it never had an active version
			}
		}
		res.Restored = append(res.Restored, it.Path)
	}
	writeJSON(w, http.StatusOK, res)
}

func (q TrashRestoreRequest) check() error { return q.TrashSelect.check() }

// auditFailed records that the operations announced by evs did not happen
// (best effort: the operation already failed).
func (s *Server) auditFailed(r *http.Request, evs []contract.Event, action string, cause error) {
	for _, ev := range evs {
		meta := map[string]any{"code": string(contract.CodeOf(cause))}
		for k, v := range ev.Meta {
			meta[k] = v
		}
		ev.Action, ev.Decision, ev.TS, ev.Meta = action, "error", s.clock.Now().UTC(), meta
		if _, err := s.cfg.Audit.Append(context.WithoutCancel(r.Context()), ev); err != nil {
			s.log.Error("api: audit append failed", "action", ev.Action, "err", err)
		}
	}
}

// ---- destroy ----

// TrashDestroyRequest is the POST /v1/secrets/trash/destroy body.
type TrashDestroyRequest struct {
	TrashSelect
}

// TrashDestroyResult lists the trash entries destroyed (dry run: to be destroyed).
type TrashDestroyResult struct {
	DryRun   bool                `json:"dry_run"`
	OK       bool                `json:"ok"`
	Secrets  []TrashItem         `json:"secrets"`
	Problems []BulkDeleteProblem `json:"problems"`
}

func (s *Server) destroyTrash(w http.ResponseWriter, r *http.Request) {
	dryRun, err := parseDryRun(r)
	if err != nil {
		fail(w, err)
		return
	}
	var op contract.Caller
	if dryRun {
		op, err = s.operator(r)
	} else {
		op, err = s.stepUp(r)
	}
	if err != nil {
		fail(w, err)
		return
	}
	var req TrashDestroyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	if err := req.check(); err != nil {
		fail(w, err)
		return
	}
	picked, probs, err := resolveTrash(r.Context(), s.cfg.Store, req.TrashSelect, true)
	if err != nil {
		fail(w, err)
		return
	}
	res := TrashDestroyResult{DryRun: dryRun, Secrets: []TrashItem{}, Problems: append([]BulkDeleteProblem{}, probs...)}
	for _, t := range picked {
		it, err := s.trashItem(r.Context(), s.cfg.Store, t)
		if err != nil {
			fail(w, err)
			return
		}
		res.Secrets = append(res.Secrets, it)
	}
	res.OK = len(res.Problems) == 0 && len(res.Secrets) > 0
	if dryRun {
		writeJSON(w, http.StatusOK, res)
		return
	}
	if !res.OK {
		detail := "nothing to destroy"
		if len(res.Problems) > 0 {
			detail = res.Problems[0].Detail
		}
		fail(w, contract.NewProblem(contract.CodeConflict, "destroy refused: "+detail+"; nothing was destroyed"))
		return
	}
	evs := make([]contract.Event, 0, len(res.Secrets))
	for _, it := range res.Secrets {
		ev := contract.Event{TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
			Action: "secret.destroy", Target: "secret " + it.Path, Decision: "allow", Meta: map[string]any{"secret_id": it.ID, "versions": it.Versions}}
		if len(res.Secrets) > 1 {
			ev.Meta["bulk"], ev.Meta["batch_size"] = true, len(res.Secrets)
		}
		if _, err := s.cfg.Audit.Append(r.Context(), ev); err != nil {
			s.auditFailed(r, evs, "secret.destroy.failed", err)
			fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable; nothing was destroyed"))
			return
		}
		evs = append(evs, ev)
	}
	// One transaction; the write-ahead log is truncated once, after the commit.
	err = s.cfg.Store.Tx(r.Context(), func(tx contract.Store) error {
		for _, it := range res.Secrets {
			if err := tx.DestroyTrashedSecret(r.Context(), it.ID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		s.auditFailed(r, evs, "secret.destroy.failed", err)
		fail(w, storeErr(err, "trash"))
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// ---- retention ----

// PurgeTrash destroys the trash entries older than the retention and returns
// how many it removed. With retention 0 (trash off) it empties the trash. The
// purge is audited first, with a count only, and skipped when the log is down.
func (s *Server) PurgeTrash(ctx context.Context) int {
	now := s.clock.Now().UTC()
	cutoff := now.Add(-s.cfg.TrashRetention)
	if !s.trashOn() {
		cutoff = now.Add(time.Second)
	}
	ts, err := s.cfg.Store.ListTrashedSecrets(ctx)
	if err != nil {
		s.log.Error("api: list trash failed", "err", err)
		return 0
	}
	due := 0
	for _, t := range ts {
		if t.DeletedAt.Before(cutoff) {
			due++
		}
	}
	if due == 0 {
		return 0
	}
	if _, err := s.cfg.Audit.Append(ctx, contract.Event{TS: now, ActorType: contract.ActorSystem, ActorID: "trash-reaper",
		Action: "secret.trash.purge", Target: "trash", Decision: "allow", Meta: map[string]any{"count": due, "retention_hours": int(s.cfg.TrashRetention / time.Hour)}}); err != nil {
		s.log.Error("api: audit unavailable; trash not purged", "err", err)
		return 0
	}
	n, err := s.cfg.Store.PurgeTrash(ctx, cutoff)
	if err != nil {
		s.log.Error("api: purge trash failed", "err", err)
		return 0
	}
	s.log.Info("purged trash", "count", n)
	return n
}

// RunTrashReaper purges expired trash every interval until ctx ends.
func (s *Server) RunTrashReaper(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	s.PurgeTrash(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.PurgeTrash(ctx)
		}
	}
}
