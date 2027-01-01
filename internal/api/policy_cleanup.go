// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretdelete"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// POST /v1/policy/cleanup removes policy entries that point at no secret.
//
// Secrets deleted before deleting cleaned up the policy leave literal entries
// behind, and a secret later created or moved to such a path would be granted
// again. The preview lists every literal entry of the five path lists (and of
// the secret sets) that matches no live secret. Wildcard entries are never
// listed. Entries whose path never appeared as a secret in the audit history
// are not ticked by default: they may be staged on purpose. create.paths
// entries are not ticked by default either.
//
// The real run is one passkey, needs the policy ETag (If-Match) and the
// plan_digest of the preview, and plans again inside the transaction.

// PolicyCleanupRequest is the body.
type PolicyCleanupRequest struct {
	// Remove are the entries to remove (from the preview's list). A preview
	// without it answers with the default ticks; an apply needs it.
	Remove     []secretdelete.Ref `json:"remove"`
	PlanDigest string             `json:"plan_digest,omitempty"`
}

// PolicyCleanupResult is the preview or the outcome.
type PolicyCleanupResult struct {
	DryRun          bool                 `json:"dry_run"`
	OK              bool                 `json:"ok"`
	Entries         []secretdelete.Entry `json:"entries"`
	KeptEntries     []secretdelete.Entry `json:"kept_entries"`
	ActivateCleared []string             `json:"activate_cleared"`
	Problems        []BulkDeleteProblem  `json:"problems"`
	PolicySHA256    string               `json:"policy_sha256,omitempty"`
	PolicyVersion   int                  `json:"policy_version,omitempty"`
	NewPolicySHA    string               `json:"new_policy_sha256,omitempty"`
	PlanDigest      string               `json:"plan_digest,omitempty"`
	Changes         []policy.Change      `json:"changes"`
	DiffText        string               `json:"diff_text,omitempty"`
	DropsComments   bool                 `json:"drops_comments"`
	Notes           []string             `json:"notes"`
}

type cleanupPlan struct {
	res PolicyCleanupResult
	cp  *secretdelete.CleanupPlan
	doc []byte
}

// auditedSecretPaths is every path that appears as a secret in the audit history.
func (s *Server) auditedSecretPaths(ctx context.Context) (map[string]bool, error) {
	seen := map[string]bool{}
	add := func(p string) {
		if p = strings.TrimSpace(strings.TrimPrefix(p, "secret ")); p != "" {
			seen[p] = true
		}
	}
	for _, action := range []string{"secret.create", "secret.rotate", "secret.reveal", "secret.delete", "secret.activate", "secret.written", "secret.use", "secret.move", "secret.transfer_import"} {
		err := scanAudit(ctx, s.cfg.Store, action, time.Time{}, func(ev contract.Event) {
			if ev.Decision == "deny" || ev.Decision == "error" {
				return
			}
			if action == "secret.transfer_import" {
				// Only the path it arrived at: "from" is a path in the other vault.
				for _, m := range mapsOf(ev.Meta["secrets"]) {
					if p, _ := m["to"].(string); p != "" {
						add(p)
					}
				}
				return
			}
			if action != "secret.move" {
				for _, p := range strings.Split(ev.Target, ",") {
					add(p)
				}
			}
			for _, m := range mapsOf(ev.Meta["moves"]) {
				for _, k := range []string{"from", "to"} {
					if p, _ := m[k].(string); p != "" {
						add(p)
					}
				}
			}
		})
		if err != nil {
			return nil, err
		}
	}
	return seen, nil
}

func (s *Server) planCleanup(ctx context.Context, store contract.Store, st policyState, req PolicyCleanupRequest, seen map[string]bool, defaults, inTx bool) (cleanupPlan, error) {
	out := cleanupPlan{res: PolicyCleanupResult{Entries: []secretdelete.Entry{}, KeptEntries: []secretdelete.Entry{}, ActivateCleared: []string{},
		Problems: []BulkDeleteProblem{}, Changes: []policy.Change{}, Notes: []string{}, PolicySHA256: st.doc.SHA256}}
	secs, err := store.ListSecrets(ctx, "")
	if err != nil {
		return out, storeErr(err, "secret")
	}
	metas := make([]secretwrite.SecretMeta, 0, len(secs))
	for _, sec := range secs {
		var cur contract.SecretVersion
		if sec.Usable() {
			if cur, err = store.GetSecretVersion(ctx, sec.ID, sec.CurrentVersion); err != nil {
				return out, storeErr(err, "secret version")
			}
		}
		metas = append(metas, secretwrite.MetaOf(sec, cur))
	}
	// Entries of secrets that wait in the trash are left alone: they point at
	// something that a restore brings back.
	trashed, err := store.ListTrashedSecrets(ctx)
	if err != nil {
		return out, storeErr(err, "trash")
	}
	inTrash := make(map[string]bool, len(trashed))
	for _, t := range trashed {
		inTrash[t.Path] = true
	}
	cp := secretdelete.BuildCleanup(secretdelete.CleanupInput{Policy: st.pol, Secrets: metas, Trashed: inTrash, Seen: seen, Remove: req.Remove, UseDefaults: defaults})
	out.cp = cp
	out.res.Entries, out.res.KeptEntries, out.res.ActivateCleared = cp.Entries, cp.Kept, cp.Cleared
	if out.res.ActivateCleared == nil {
		out.res.ActivateCleared = []string{}
	}
	out.res.OK = cp.OK()
	for _, pr := range cp.Problems {
		out.res.Problems = append(out.res.Problems, BulkDeleteProblem{Path: pr.Path, Code: pr.Code, Detail: pr.Detail})
	}
	if !out.res.OK {
		return out, nil
	}
	out.res.PlanDigest = secretdelete.CleanupDigest(cp, st.doc.SHA256)
	if !cp.Changed {
		return out, nil
	}
	if out.doc, err = marshalPolicy(cp.Policy); err != nil {
		s.log.Error("api: marshal policy", "err", err)
		return out, contract.NewProblem(contract.CodeInternal, "could not serialise policy")
	}
	if !inTx {
		changes, _, err := s.diffAgainst(ctx, out.doc, st.pol)
		if err != nil {
			return out, err
		}
		out.res.Changes, out.res.DiffText = nonNilChanges(changes), policy.FormatDiff(changes)
	}
	out.res.NewPolicySHA = shaHex(out.doc)
	out.res.PolicyVersion = st.doc.Version + 1
	out.res.DropsComments = yamlHasComments(st.doc.YAML)
	out.res.Notes = append(out.res.Notes, "The protected-paths list is not edited: a leftover protected entry only adds protection.")
	if out.res.DropsComments {
		out.res.Notes = append(out.res.Notes, "The policy is re-written as a whole, so the comments in the stored YAML are dropped.")
	}
	return out, nil
}

func (s *Server) policyCleanup(w http.ResponseWriter, r *http.Request) {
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
	var req PolicyCleanupRequest
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	if !dryRun {
		// version read -> plan -> audit -> Tx -> Load must not interleave with another apply.
		s.policyMu.Lock()
		defer s.policyMu.Unlock()
	}
	st, err := s.loadPolicyState(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	if !st.exists {
		fail(w, contract.NewProblem(contract.CodeConflict, "no policy exists; there is nothing to clean up"))
		return
	}
	if !dryRun || hasPrecondition(r) {
		if _, err := checkWritePrecondition(r, st, false); err != nil {
			fail(w, err)
			return
		}
	}
	seen, err := s.auditedSecretPaths(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	defaults := dryRun && req.Remove == nil
	pl, err := s.planCleanup(r.Context(), s.cfg.Store, st, req, seen, defaults, false)
	if err != nil {
		fail(w, err)
		return
	}
	res := pl.res
	res.DryRun = dryRun
	w.Header().Set("ETag", `"`+st.doc.SHA256+`"`)
	if dryRun {
		writeJSON(w, http.StatusOK, res)
		return
	}
	if !res.OK {
		fail(w, contract.NewProblem(contract.CodeConflict, "the clean-up cannot be applied: "+res.Problems[0].Detail+"; nothing was changed"))
		return
	}
	if pl.doc == nil {
		fail(w, badField("remove", "select at least one entry to remove"))
		return
	}
	if len(req.PlanDigest) != 64 {
		fail(w, badField("plan_digest", "plan_digest is required: preview the clean-up first (dry_run=true) and send its plan_digest"))
		return
	}
	if req.PlanDigest != res.PlanDigest {
		fail(w, contract.NewProblem(contract.CodeConflict, "the plan is stale: the secrets or the policy changed since the preview; preview again"))
		return
	}
	// Audit first, fail closed.
	labels := make([]string, 0, len(res.Entries))
	for _, e := range res.Entries {
		if e.Selected {
			who := "profile " + e.Profile
			if e.Set != "" {
				who = "set " + e.Set
			}
			labels = append(labels, who+" "+e.List+" "+e.Entry)
		}
	}
	meta := map[string]any{"entries_removed": len(labels), "entries": labels, "plan_digest": res.PlanDigest[:16],
		"from_policy_version": st.doc.Version, "policy_version": res.PolicyVersion}
	if err := s.auditOpStrict(r, op, "policy.cleanup", "policy v"+itoa(res.PolicyVersion), meta); err != nil {
		fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable; the policy was not changed"))
		return
	}
	step := func(tx contract.Store) error {
		p2, err := s.planCleanup(r.Context(), tx, st, req, seen, false, true)
		if err != nil {
			return err
		}
		if !p2.res.OK || p2.res.PlanDigest != res.PlanDigest || string(p2.doc) != string(pl.doc) {
			return contract.NewProblem(contract.CodeConflict, "the secrets or the policy changed since the preview; preview again")
		}
		return nil
	}
	applied, err := s.applyPolicyDoc(r, op, pl.doc, false, false, step)
	if err != nil {
		meta["code"], meta["changed"] = string(contract.CodeOf(err)), false
		if _, aerr := s.cfg.Audit.Append(context.WithoutCancel(r.Context()), contract.Event{
			TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
			Action: "policy.cleanup.failed", Target: "policy v" + itoa(res.PolicyVersion), Decision: "error", Meta: meta,
		}); aerr != nil {
			s.log.Error("api: audit append failed", "action", "policy.cleanup.failed", "err", aerr)
		}
		fail(w, err)
		return
	}
	res.PolicyVersion, res.NewPolicySHA = applied.Version, applied.SHA256
	res.Changes, res.DiffText = nonNilChanges(applied.Changes), policy.FormatDiff(applied.Changes)
	s.setMutationHeaders(w, applied)
	writeJSON(w, http.StatusOK, res)
}
