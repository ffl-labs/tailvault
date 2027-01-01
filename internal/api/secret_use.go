// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// Real use of each secret, derived from the audit log. GET /v1/secrets/use is
// operator-only and read-only: nothing is stored and nothing is written on the
// use path.
//
// What counts as use:
//   - secret.use with decision "allow" (a released `tailvault run`). The same
//     action is also written with needs_approval when a request is only filed;
//     that is not use.
//   - secret.reveal (an operator read the value), labelled as such.
//
// secret.alias_use is not counted: it is always followed by a secret.use under
// the current path, so counting it would count one release twice.
//
// secret.use records paths, not ids, so a path is mapped to the secret that
// owned it at that moment: a secret's path history is rebuilt from the from/to
// pairs of secret.move events (aliases are not needed, and are dropped when the
// grace period is 0), and events older than the secret's created_at are
// ignored, so a secret recreated at an old path does not inherit its
// predecessor's history. Newer secret.use events carry secret_ids, which are
// used directly.
//
// Broker services and leases name a secret in the policy, but the audit log
// only records the service or lease. A secret that a service or lease
// references is therefore never reported as idle; it is labelled as referenced.

const (
	useWindowDays = 90
	maxIdleDays   = 3650
	useRecentDays = 30
	useScanPage   = 5000
	revealActor   = "operator"
)

// SecretUse is the use summary of one secret.
type SecretUse struct {
	ID          string     `json:"id"`
	Path        string     `json:"path"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	LastUsedBy  string     `json:"last_used_by,omitempty"`  // agent name, or "operator" for a reveal
	LastUsedVia string     `json:"last_used_via,omitempty"` // run | reveal
	Uses90d     int        `json:"uses_90d"`
	// ReferencedBy names the services and leases that reference the secret. Their
	// use is not attributed to the secret, so such a secret is never idle.
	ReferencedBy []string `json:"referenced_by"`
	// Idle: no counted use within IdleDays, not referenced, and older than IdleDays.
	Idle bool `json:"idle"`
}

// SecretUseReport is the GET /v1/secrets/use response.
type SecretUseReport struct {
	// AuditSince is the time of the oldest audit event still kept; nothing earlier
	// can be known. Empty when the log is empty.
	AuditSince *time.Time `json:"audit_since,omitempty"`
	IdleDays   int        `json:"idle_days"`
	// CoversIdleWindow is false when the audit log is younger than IdleDays, so an
	// idle result only means "no use recorded since AuditSince".
	CoversIdleWindow bool        `json:"covers_idle_window"`
	Secrets          []SecretUse `json:"secrets"`
}

// useIndex is the audit-derived use of every current secret.
type useIndex struct {
	byID       map[string]*SecretUse
	times      map[string][]time.Time // counted use times per secret id, ascending
	auditSince *time.Time
}

func (s *Server) listSecretUse(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	idleDays, onlyIdle := useWindowDays, false
	if v := r.URL.Query().Get("idle_days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxIdleDays {
			fail(w, badField("idle_days", "must be a whole number of days from 1 to "+strconv.Itoa(maxIdleDays)))
			return
		}
		idleDays, onlyIdle = n, true
	}
	now := s.clock.Now().UTC()
	idx, secs, err := s.buildUseIndex(r, now, idleDays)
	if err != nil {
		fail(w, err)
		return
	}
	rep := SecretUseReport{AuditSince: idx.auditSince, IdleDays: idleDays, Secrets: []SecretUse{}}
	rep.CoversIdleWindow = idx.auditSince != nil && !idx.auditSince.After(now.AddDate(0, 0, -idleDays))
	for _, sec := range secs {
		u := idx.byID[sec.ID]
		if u == nil {
			continue
		}
		u.Idle = len(u.ReferencedBy) == 0 && !sec.CreatedAt.After(now.AddDate(0, 0, -idleDays)) &&
			!usedSince(idx.times[sec.ID], now.AddDate(0, 0, -idleDays))
		if onlyIdle && !u.Idle {
			continue
		}
		rep.Secrets = append(rep.Secrets, *u)
	}
	writeJSON(w, http.StatusOK, rep)
}

func usedSince(ts []time.Time, since time.Time) bool {
	return len(ts) > 0 && !ts[len(ts)-1].Before(since)
}

type pathSpan struct {
	id       string
	from, to time.Time // to is zero while the path is current
}

// buildUseIndex scans the audit log once per action. keepDays is the longest
// look-back the caller needs; it is raised to the 90-day window.
func (s *Server) buildUseIndex(r *http.Request, now time.Time, keepDays int) (*useIndex, []contract.Secret, error) {
	ctx := r.Context()
	secs, err := s.cfg.Store.ListSecrets(ctx, "")
	if err != nil {
		return nil, nil, storeErr(err, "secret")
	}
	agents, err := s.cfg.Store.ListAgents(ctx, contract.AgentFilter{})
	if err != nil {
		return nil, nil, storeErr(err, "agent")
	}
	agentName := make(map[string]string, len(agents))
	for _, a := range agents {
		agentName[a.ID] = a.Name
	}
	look := keepDays
	if look < useWindowDays {
		look = useWindowDays
	}
	since := now.AddDate(0, 0, -look)
	refs, err := s.secretReferences(r, secs, since)
	if err != nil {
		return nil, nil, err
	}
	idx := &useIndex{byID: make(map[string]*SecretUse, len(secs)), times: map[string][]time.Time{}}
	byID := make(map[string]contract.Secret, len(secs))
	for _, sec := range secs {
		byID[sec.ID] = sec
		idx.byID[sec.ID] = &SecretUse{ID: sec.ID, Path: sec.Path, ReferencedBy: nonNil(refs[sec.Path])}
	}
	if first, err := s.cfg.Store.ListAuditEvents(ctx, contract.AuditFilter{Limit: 1}); err != nil {
		return nil, nil, storeErr(err, "audit")
	} else if len(first) == 1 {
		t := first[0].TS.UTC()
		idx.auditSince = &t
	}

	// Path history from secret.move (all time: a move can predate the window).
	// A secret.move is written before the change; a secret.move.failed with the
	// same plan_digest follows when nothing changed, and that move is skipped.
	type move struct {
		ts       time.Time
		from, to string
	}
	type moveEv struct {
		seq    int64
		digest string
		ts     time.Time
		moves  []map[string]any
	}
	var attempts []moveEv
	err = scanAudit(ctx, s.cfg.Store, "secret.move", time.Time{}, func(ev contract.Event) {
		d, _ := ev.Meta["plan_digest"].(string)
		attempts = append(attempts, moveEv{ev.Seq, d, ev.TS, mapsOf(ev.Meta["moves"])})
	})
	if err != nil {
		return nil, nil, err
	}
	failedMove := map[int64]bool{}
	err = scanAudit(ctx, s.cfg.Store, "secret.move.failed", time.Time{}, func(ev contract.Event) {
		d, _ := ev.Meta["plan_digest"].(string)
		best := int64(-1)
		for _, a := range attempts {
			if a.digest == d && a.seq < ev.Seq && !failedMove[a.seq] && a.seq > best {
				best = a.seq
			}
		}
		if best >= 0 {
			failedMove[best] = true
		}
	})
	if err != nil {
		return nil, nil, err
	}
	moves := map[string][]move{}
	for _, a := range attempts {
		if failedMove[a.seq] {
			continue
		}
		for _, m := range a.moves {
			id, _ := m["secret_id"].(string)
			from, _ := m["from"].(string)
			to, _ := m["to"].(string)
			if id != "" && from != "" && to != "" {
				moves[id] = append(moves[id], move{a.ts, from, to})
			}
		}
	}
	spans := map[string][]pathSpan{} // path -> who owned it, and when
	for _, sec := range secs {
		ms := moves[sec.ID]
		sort.SliceStable(ms, func(i, j int) bool { return ms[i].ts.Before(ms[j].ts) })
		start, path := sec.CreatedAt, sec.Path
		if len(ms) > 0 {
			path = ms[0].from
		}
		for _, m := range ms {
			spans[path] = append(spans[path], pathSpan{sec.ID, start, m.ts})
			start, path = m.ts, m.to
		}
		path = sec.Path // the last span always ends at the current path
		spans[path] = append(spans[path], pathSpan{sec.ID, start, time.Time{}})
	}
	owner := func(path string, ts time.Time) string {
		for _, sp := range spans[path] {
			if !ts.Before(sp.from) && (sp.to.IsZero() || ts.Before(sp.to)) {
				return sp.id
			}
		}
		return ""
	}

	win := now.AddDate(0, 0, -useWindowDays)
	count := func(id, by, via string, ts time.Time) {
		sec, ok := byID[id]
		if !ok || ts.Before(sec.CreatedAt) {
			return // unknown, or older than this secret
		}
		u := idx.byID[id]
		idx.times[id] = append(idx.times[id], ts)
		if !ts.Before(win) {
			u.Uses90d++
		}
		if u.LastUsedAt == nil || !ts.Before(*u.LastUsedAt) {
			t := ts.UTC()
			u.LastUsedAt, u.LastUsedBy, u.LastUsedVia = &t, by, via
		}
	}
	err = scanAudit(ctx, s.cfg.Store, "secret.use", since, func(ev contract.Event) {
		if ev.Decision != "allow" {
			return
		}
		by := ev.ActorID
		if n, ok := agentName[ev.ActorID]; ok {
			by = n
		}
		if by == "" {
			by = "unknown"
		}
		if ids := stringsOf(ev.Meta["secret_ids"]); len(ids) > 0 {
			for _, id := range ids {
				count(id, by, "run", ev.TS)
			}
			return
		}
		for _, p := range stringsOf(ev.Meta["paths"]) {
			if id := owner(p, ev.TS); id != "" {
				count(id, by, "run", ev.TS)
			}
		}
	})
	if err != nil {
		return nil, nil, err
	}
	err = scanAudit(ctx, s.cfg.Store, "secret.reveal", since, func(ev contract.Event) {
		if ev.Decision != "allow" {
			return
		}
		if id, _ := ev.Meta["secret_id"].(string); id != "" {
			count(id, revealActor, "reveal", ev.TS)
		}
	})
	if err != nil {
		return nil, nil, err
	}
	for id := range idx.times {
		slices.SortFunc(idx.times[id], func(a, b time.Time) int { return a.Compare(b) })
	}
	sort.Slice(secs, func(i, j int) bool { return secs[i].Path < secs[j].Path })
	return idx, secs, nil
}

// scanAudit pages through the events of one action, oldest first.
func scanAudit(ctx context.Context, st contract.Store, action string, since time.Time, fn func(contract.Event)) error {
	from := int64(0)
	for {
		evs, err := st.ListAuditEvents(ctx, contract.AuditFilter{FromSeq: from, Action: action, Since: since, Limit: useScanPage})
		if err != nil {
			return storeErr(err, "audit")
		}
		for _, ev := range evs {
			fn(ev)
		}
		if len(evs) < useScanPage {
			return nil
		}
		from = evs[len(evs)-1].Seq + 1
	}
}

func stringsOf(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func mapsOf(v any) []map[string]any {
	switch t := v.(type) {
	case []map[string]any:
		return t
	case []map[string]string:
		out := make([]map[string]any, 0, len(t))
		for _, m := range t {
			o := map[string]any{}
			for k, x := range m {
				o[k] = x
			}
			out = append(out, o)
		}
		return out
	case []any:
		out := make([]map[string]any, 0, len(t))
		for _, x := range t {
			if m, ok := x.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

// secretReferences maps a secret path to every service and lease that names it
// now, or named it at any time since `since`: the active policy, stored
// services, earlier policy versions applied in the window (and the one in
// effect when it began), and stored services changed or removed in the window
// (recorded in the service.upsert and service.delete audit events). A stored
// service removed before those events carried the secret cannot be known. An
// error is returned rather than a partial answer, because a missing reference
// would make a secret look idle.
func (s *Server) secretReferences(r *http.Request, secs []contract.Secret, since time.Time) (map[string][]string, error) {
	ctx := r.Context()
	out := map[string][]string{}
	add := func(path, what string) {
		if path != "" && !slices.Contains(out[path], what) {
			out[path] = append(out[path], what)
		}
	}
	addPolicy := func(pol contract.Policy, suffix string) {
		addOnce := func(path, what string) {
			if suffix == "" || !slices.Contains(out[path], what) {
				add(path, what+suffix) // an earlier version adds nothing the current one already names
			}
		}
		for name, svc := range pol.Services {
			addOnce(svc.Secret, "service "+name)
		}
		for pn, prof := range pol.Profiles {
			for ln, l := range prof.Leases {
				addOnce(l.Secret, "lease "+ln+" of profile "+pn)
			}
		}
	}
	addPolicy(s.cfg.Policy.Current(), "")
	recs, err := s.cfg.Store.ListServices(ctx)
	if err != nil {
		return nil, storeErr(err, "service")
	}
	for _, rec := range recs {
		add(rec.Spec.Secret, "service "+rec.Name)
	}
	docs, err := s.cfg.Store.ListPolicyDocs(ctx, 1000) // newest first
	if err != nil {
		return nil, storeErr(err, "policy")
	}
	for _, d := range docs {
		pol, _, errs := policy.ParseStored(d.YAML)
		if len(errs) > 0 {
			return nil, contract.NewProblem(contract.CodeInternal, "a stored policy version could not be read")
		}
		addPolicy(pol, " (earlier policy)")
		if d.AppliedAt.Before(since) {
			break // this one was in effect when the window began; older ones were not
		}
	}
	pathOf := make(map[string]string, len(secs))
	for _, sec := range secs {
		pathOf[sec.ID] = sec.Path
	}
	for _, action := range []string{"service.upsert", "service.delete"} {
		err := scanAudit(ctx, s.cfg.Store, action, since, func(ev contract.Event) {
			name := strings.TrimPrefix(ev.Target, "service ")
			path, _ := ev.Meta["secret_path"].(string)
			if id, _ := ev.Meta["secret_id"].(string); pathOf[id] != "" {
				path = pathOf[id] // follows a move
			}
			if path == "" {
				path, _ = ev.Meta["secret"].(string) // older upsert events
			}
			add(path, "service "+name+" (changed or removed in the window)")
		})
		if err != nil {
			return nil, err
		}
	}
	for p := range out {
		slices.Sort(out[p])
	}
	return out, nil
}

// annotateDeleteUse adds last use, the profiles that can reach each secret and
// the warnings to a delete preview. Warnings never block; the console asks the
// operator to confirm them.
func (s *Server) annotateDeleteUse(r *http.Request, items []BulkDeleteItem) error {
	if len(items) == 0 {
		return nil
	}
	now := s.clock.Now().UTC()
	idx, _, err := s.buildUseIndex(r, now, useWindowDays)
	if err != nil {
		return err
	}
	snap, err := s.accessSnapshot(r.Context(), true)
	if err != nil {
		return err
	}
	metas := make([]secretwrite.SecretMeta, 0, len(items))
	for _, it := range items {
		if m, ok := snap.metas[it.Path]; ok {
			metas = append(metas, m)
		}
	}
	reach := map[string][]string{}
	for _, name := range slices.Sorted(mapKeysOf(snap.pol.Profiles)) {
		for _, rc := range policy.Reach(snap.sp, profileCaller(name, ""), metas) {
			reach[rc.Path] = append(reach[rc.Path], name)
		}
	}
	recent := now.AddDate(0, 0, -useRecentDays)
	for i := range items {
		it := &items[i]
		it.Profiles, it.Warnings = nonNil(reach[it.Path]), []string{}
		if u := idx.byID[it.ID]; u != nil && u.LastUsedAt != nil {
			it.LastUsedAt, it.LastUsedBy, it.LastUsedVia = u.LastUsedAt, u.LastUsedBy, u.LastUsedVia
		}
		for _, p := range it.Profiles {
			it.Warnings = append(it.Warnings, "profile "+p+" can use it")
		}
		if it.LastUsedAt != nil && !it.LastUsedAt.Before(recent) {
			it.Warnings = append(it.Warnings, fmt.Sprintf("used in the last %d days (by %s, %s)", useRecentDays, it.LastUsedBy, it.LastUsedVia))
		}
	}
	return nil
}
