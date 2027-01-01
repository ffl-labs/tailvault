// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretdelete"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// Bulk secret delete. POST /v1/secrets/delete removes a batch of secrets in ONE
// transaction:
//
//   - dry_run=true (operator session; no step-up) returns the plan and writes nothing.
//   - dry_run=false needs a fresh passkey assertion (one for the whole batch). The batch is
//     all-or-nothing: if any selected secret is unknown or still referenced, nothing is deleted
//     and the problems are returned with 409.
//
// Secrets are selected by id, by exact path, or by folder prefix (ends with "/").
// Paths and ids only; no value is read.
//
// The delete also cleans up the policy. Entries of the path lists that name a
// deleted secret literally go with it, in the same transaction and policy
// version (internal/secretdelete). A wildcard entry is never removed unasked.
// When the policy would change, the real run needs the policy ETag (If-Match)
// and the plan_digest of the preview, and plans again inside the transaction.

const maxBulkDelete = 1000

// SecretBulkDeleteRequest is the POST /v1/secrets/delete body.
type SecretBulkDeleteRequest struct {
	IDs      []string `json:"ids,omitempty"`
	Paths    []string `json:"paths,omitempty"`
	Prefixes []string `json:"prefixes,omitempty"`
	// PlanDigest is the digest of the preview. Required when the delete edits the policy.
	PlanDigest string `json:"plan_digest,omitempty"`
	// KeepCreate leaves create.paths entries in place.
	KeepCreate bool `json:"keep_create,omitempty"`
	// ClearEmpty are wildcard entries, offered by the preview as now empty, to remove as well.
	ClearEmpty []secretdelete.Ref `json:"clear_empty,omitempty"`
	// Destroy deletes for good instead of moving the secrets to the trash: the
	// value does not stay in the database or in later backups. It is the only
	// choice when the server runs with trash retention 0.
	Destroy bool `json:"destroy,omitempty"`
}

// BulkDeleteItem is one secret selected for deletion.
type BulkDeleteItem struct {
	ID   string `json:"id"`
	Path string `json:"path"`
	// Preview only: last recorded use, the profiles that can use the secret now,
	// and what the operator should confirm before deleting. Warnings do not block.
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	LastUsedBy  string     `json:"last_used_by,omitempty"`
	LastUsedVia string     `json:"last_used_via,omitempty"`
	Profiles    []string   `json:"profiles,omitempty"`
	Warnings    []string   `json:"warnings,omitempty"`
}

// BulkDeleteProblem is why the batch cannot be applied.
type BulkDeleteProblem struct {
	ID     string `json:"id,omitempty"`
	Path   string `json:"path,omitempty"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// SecretBulkDeleteResult is the plan (dry run) or the outcome.
type SecretBulkDeleteResult struct {
	DryRun   bool                `json:"dry_run"`
	OK       bool                `json:"ok"`
	Secrets  []BulkDeleteItem    `json:"secrets"`
	Problems []BulkDeleteProblem `json:"problems"`
	// Trash is true when the secrets move to the trash (false: they are
	// destroyed). RetentionHours is how long the trash keeps them.
	Trash          bool `json:"trash"`
	RetentionHours int  `json:"retention_hours"`

	// PolicySHA256 is the ETag of the policy the plan was made against (the
	// If-Match of the apply). PolicyVersion is the version the apply writes
	// (or wrote); zero when the policy does not change.
	PolicySHA256  string `json:"policy_sha256,omitempty"`
	PolicyVersion int    `json:"policy_version,omitempty"`
	NewPolicySHA  string `json:"new_policy_sha256,omitempty"`
	PlanDigest    string `json:"plan_digest,omitempty"`
	// PolicyEdits are the entries removed with the secrets (list, entry, tier,
	// profile or set). EmptyEntries are wildcard entries now covering nothing:
	// removed only when named in clear_empty. KeptEntries are literal entries
	// that stay because they still hold back a wildcard grant.
	PolicyEdits     []secretdelete.Entry `json:"policy_edits"`
	EmptyEntries    []secretdelete.Entry `json:"empty_entries"`
	KeptEntries     []secretdelete.Entry `json:"kept_entries"`
	ActivateCleared []string             `json:"activate_cleared"`
	Changes         []policy.Change      `json:"changes"`
	DiffText        string               `json:"diff_text,omitempty"`
	// DropsComments is true when the policy is edited and the stored document
	// has YAML comments: a structured write re-serialises it and loses them.
	DropsComments bool     `json:"drops_comments"`
	Notes         []string `json:"notes"`
}

func newDeleteResult() SecretBulkDeleteResult {
	return SecretBulkDeleteResult{Secrets: []BulkDeleteItem{}, Problems: []BulkDeleteProblem{},
		PolicyEdits: []secretdelete.Entry{}, EmptyEntries: []secretdelete.Entry{}, KeptEntries: []secretdelete.Entry{},
		ActivateCleared: []string{}, Changes: []policy.Change{}, Notes: []string{}}
}

// bulkDeletePlan resolves the selection and checks every secret against store.
// pol is the policy whose services and leases may still reference a secret.
func (s *Server) bulkDeletePlan(ctx context.Context, store contract.Store, pol contract.Policy, req SecretBulkDeleteRequest) (SecretBulkDeleteResult, error) {
	res := newDeleteResult()
	seen := map[string]bool{}
	add := func(sec contract.Secret) {
		if seen[sec.ID] {
			return
		}
		seen[sec.ID] = true
		res.Secrets = append(res.Secrets, BulkDeleteItem{ID: sec.ID, Path: sec.Path})
	}
	for _, id := range req.IDs {
		sec, err := store.GetSecret(ctx, id)
		if err != nil {
			p := storeErr(err, "secret")
			if contract.AsProblem(p).Code != contract.CodeNotFound {
				return res, p
			}
			res.Problems = append(res.Problems, BulkDeleteProblem{ID: id, Code: string(contract.CodeNotFound), Detail: "no such secret"})
			continue
		}
		add(sec)
	}
	if len(req.Paths) > 0 || len(req.Prefixes) > 0 {
		all, err := store.ListSecrets(ctx, "")
		if err != nil {
			return res, storeErr(err, "secret")
		}
		byPath := make(map[string]contract.Secret, len(all))
		for _, sec := range all {
			byPath[sec.Path] = sec
		}
		for _, p := range req.Paths {
			sec, ok := byPath[p]
			if !ok {
				res.Problems = append(res.Problems, BulkDeleteProblem{Path: p, Code: string(contract.CodeNotFound), Detail: "no such secret"})
				continue
			}
			add(sec)
		}
		for _, pre := range req.Prefixes {
			n := 0
			for _, sec := range all {
				if strings.HasPrefix(sec.Path, pre) {
					add(sec)
					n++
				}
			}
			if n == 0 {
				res.Problems = append(res.Problems, BulkDeleteProblem{Path: pre, Code: string(contract.CodeNotFound), Detail: "no secrets under this folder"})
			}
		}
	}
	sort.Slice(res.Secrets, func(i, j int) bool { return res.Secrets[i].Path < res.Secrets[j].Path })
	for _, it := range res.Secrets {
		user, err := s.secretInUseIn(ctx, store, pol, it.Path)
		if err != nil {
			return res, err
		}
		if user != "" {
			res.Problems = append(res.Problems, BulkDeleteProblem{ID: it.ID, Path: it.Path, Code: string(contract.CodeConflict), Detail: "referenced by " + user + "; remove the reference first"})
		}
	}
	if len(res.Secrets) == 0 && len(res.Problems) == 0 {
		return res, badField("ids", "select at least one secret")
	}
	if len(res.Secrets) > maxBulkDelete {
		return res, badField("ids", "at most 1000 secrets per batch")
	}
	res.OK = len(res.Problems) == 0
	return res, nil
}

// deletePlan is the plan of one delete: the secrets and the policy edit that
// goes with them.
type deletePlan struct {
	res SecretBulkDeleteResult
	dp  *secretdelete.Plan // nil when no policy exists
	doc []byte             // the edited policy document; nil when the policy does not change
}

// removedFor is every entry this delete takes out of the policy: the literal
// entries of the deleted secrets and the ticked wildcard entries.
func (p deletePlan) removedFor() []secretdelete.Entry {
	out := append([]secretdelete.Entry{}, p.res.PolicyEdits...)
	for _, e := range p.res.EmptyEntries {
		if e.Selected {
			out = append(out, e)
		}
	}
	return out
}

// effect reports whether the delete changes the policy.
func (p deletePlan) effect() bool { return p.doc != nil }

// planDelete plans the delete against store (the transaction when planning
// again at apply time) and the policy state st.
func (s *Server) planDelete(ctx context.Context, store contract.Store, st policyState, req SecretBulkDeleteRequest, inTx bool) (deletePlan, error) {
	pol := st.pol
	if !st.exists {
		pol = s.cfg.Policy.Current()
	}
	res, err := s.bulkDeletePlan(ctx, store, pol, req)
	res.Trash, res.RetentionHours = s.trashOn() && !req.Destroy, int(s.cfg.TrashRetention/time.Hour)
	out := deletePlan{res: res}
	if err != nil {
		return out, err
	}
	if st.exists {
		out.res.PolicySHA256 = st.doc.SHA256
	}
	if !st.exists || !res.OK {
		return out, nil
	}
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
	deleted := make([]string, len(res.Secrets))
	ids := make([]string, len(res.Secrets))
	for i, it := range res.Secrets {
		deleted[i], ids[i] = it.Path, it.ID
	}
	dp := secretdelete.Build(secretdelete.Input{Policy: st.pol, Secrets: metas, Deleted: deleted,
		Options: secretdelete.Options{KeepCreate: req.KeepCreate, ClearEmpty: req.ClearEmpty}})
	out.dp = dp
	for _, pr := range dp.Problems {
		out.res.OK = false
		out.res.Problems = append(out.res.Problems, BulkDeleteProblem{Path: pr.Path, Code: pr.Code, Detail: pr.Detail})
	}
	out.res.PolicyEdits, out.res.EmptyEntries, out.res.KeptEntries = dp.Removed, dp.Empty, dp.Kept
	if out.res.ActivateCleared = dp.Cleared; out.res.ActivateCleared == nil {
		out.res.ActivateCleared = []string{}
	}
	if !out.res.OK {
		return out, nil
	}
	if dp.Changed {
		if out.doc, err = marshalPolicy(dp.Policy); err != nil {
			s.log.Error("api: marshal policy", "err", err)
			return out, contract.NewProblem(contract.CodeInternal, "could not serialise policy")
		}
		// The semantic diff reads the store outside the transaction; the plan
		// inside it is compared by digest, which does not depend on the diff.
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
	}
	out.res.PlanDigest = secretdelete.Digest(ids, dp, st.doc.SHA256)
	if !out.res.Trash {
		// A preview of a move to the trash must not authorise a destroy.
		sum := sha256.Sum256([]byte(out.res.PlanDigest + "|destroy"))
		out.res.PlanDigest = hex.EncodeToString(sum[:])
	}
	return out, nil
}

// yamlHasComments reports whether the YAML document carries any comment.
func yamlHasComments(b []byte) bool {
	var n yaml.Node
	if err := yaml.Unmarshal(b, &n); err != nil {
		return false
	}
	var walk func(*yaml.Node) bool
	walk = func(n *yaml.Node) bool {
		if n.HeadComment != "" || n.LineComment != "" || n.FootComment != "" {
			return true
		}
		for _, c := range n.Content {
			if walk(c) {
				return true
			}
		}
		return false
	}
	return walk(&n)
}

func (s *Server) bulkDeleteSecrets(w http.ResponseWriter, r *http.Request) {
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
	var req SecretBulkDeleteRequest
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	if len(req.IDs)+len(req.Paths)+len(req.Prefixes) == 0 {
		fail(w, badField("ids", "give ids, paths or prefixes"))
		return
	}
	if len(req.IDs)+len(req.Paths)+len(req.Prefixes) > maxBulkDelete {
		fail(w, badField("ids", "at most 1000 selectors per batch"))
		return
	}
	for _, pre := range req.Prefixes {
		if pre == "" || !strings.HasSuffix(pre, "/") {
			fail(w, badField("prefixes", "a prefix names a folder and must end with /"))
			return
		}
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
	if dryRun && st.exists && hasPrecondition(r) {
		if _, err := checkWritePrecondition(r, st, false); err != nil {
			fail(w, err)
			return
		}
	}
	pl, err := s.planDelete(r.Context(), s.cfg.Store, st, req, false)
	if err != nil {
		fail(w, err)
		return
	}
	res := pl.res
	res.DryRun = dryRun
	if st.exists {
		w.Header().Set("ETag", `"`+st.doc.SHA256+`"`)
	}
	if dryRun {
		if err := s.annotateDeleteUse(r, res.Secrets); err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
		return
	}
	if !res.OK {
		fail(w, contract.NewProblem(contract.CodeConflict, "bulk delete refused: "+res.Problems[0].Detail+"; nothing was deleted"))
		return
	}
	applied, err := s.applyDelete(r, op, st, req, pl, true)
	if err != nil {
		fail(w, err)
		return
	}
	if applied != nil {
		res.PolicyVersion, res.NewPolicySHA = applied.Version, applied.SHA256
		res.Changes, res.DiffText = nonNilChanges(applied.Changes), policy.FormatDiff(applied.Changes)
		s.setMutationHeaders(w, *applied)
	}
	writeJSON(w, http.StatusOK, res)
}

// applyDelete deletes the planned secrets and, when the plan edits the policy,
// writes the new policy version in the same transaction. The caller holds
// s.policyMu. It needs the policy ETag (If-Match) and, for the bulk route, the
// preview's plan_digest whenever the policy changes; it checks the digest
// whenever one is sent; and it plans again inside the transaction: anything
// that differs from what was shown rolls everything back. The single-secret
// route has no preview and so no digest: its If-Match binds the policy it was
// planned against.
func (s *Server) applyDelete(r *http.Request, op contract.Caller, st policyState, req SecretBulkDeleteRequest, pl deletePlan, bulk bool) (*PolicyApplyResult, error) {
	if pl.effect() || (st.exists && hasPrecondition(r)) {
		if _, err := checkWritePrecondition(r, st, false); err != nil {
			return nil, err
		}
	}
	if pl.effect() && bulk && len(req.PlanDigest) != 64 {
		return nil, badField("plan_digest", "this delete edits the policy, so plan_digest is required: preview it first (dry_run=true) and send its plan_digest")
	}
	if req.PlanDigest != "" && req.PlanDigest != pl.res.PlanDigest {
		return nil, contract.NewProblem(contract.CodeConflict, "the plan is stale: the secrets, the policy or the request changed since the preview; preview again")
	}
	// Audit first, fail closed. Each event names the policy entries that go with its secret.
	evs, err := s.auditDeletes(r, op, pl.res.Secrets, bulk, func(it BulkDeleteItem) map[string]any {
		m := map[string]any{"trashed": pl.res.Trash}
		if !st.exists {
			return m
		}
		labels := entryLabels(pl.removedFor(), it.Path)
		m["entries_removed"] = len(labels)
		if pl.effect() {
			m["policy_entries"] = labels
			m["from_policy_version"], m["policy_version"] = st.doc.Version, pl.res.PolicyVersion
		}
		if pl.res.PlanDigest != "" {
			m["plan_digest"] = pl.res.PlanDigest[:16]
		}
		return m
	})
	if err != nil {
		return nil, err
	}
	step := func(tx contract.Store) error {
		// Plan AGAIN from reads made inside this transaction: a secret, a
		// service or a policy change between the preview and now must not slip
		// through unchecked.
		p2, err := s.planDelete(r.Context(), tx, st, req, true)
		if err != nil {
			return err
		}
		if !p2.res.OK {
			return contract.NewProblem(contract.CodeConflict, "the delete can no longer be applied ("+p2.res.Problems[0].Detail+"); nothing was deleted")
		}
		if p2.res.PlanDigest != pl.res.PlanDigest || string(p2.doc) != string(pl.doc) {
			return contract.NewProblem(contract.CodeConflict, "the secrets, services or policy changed since the preview; preview again")
		}
		for _, it := range p2.res.Secrets {
			if !p2.res.Trash {
				if err := tx.DeleteSecret(r.Context(), it.ID); err != nil {
					return err
				}
				continue
			}
			info := contract.TrashInfo{At: s.clock.Now().UTC(), By: op.OperatorID,
				RemovedEntries: removedEntriesJSON(p2.removedFor(), it.Path, p2.res.PolicyVersion)}
			if err := tx.TrashSecret(r.Context(), it.ID, info); err != nil {
				return err
			}
		}
		return nil
	}
	if pl.effect() {
		applied, err := s.applyPolicyDoc(r, op, pl.doc, false, false, step)
		if err != nil {
			s.auditDeleteFailed(r, evs, err)
			return nil, err
		}
		return &applied, nil
	}
	if err := s.cfg.Store.Tx(r.Context(), step); err != nil {
		s.auditDeleteFailed(r, evs, err)
		return nil, storeErr(err, "secret")
	}
	return nil, nil
}

// entryLabels lists the removed entries that belong to one deleted secret as
// "profile P list entry" or "set S list entry".
func entryLabels(es []secretdelete.Entry, path string) []string {
	out := []string{}
	for _, e := range es {
		for _, p := range e.Paths {
			if p != path {
				continue
			}
			who := "profile " + e.Profile
			if e.Set != "" {
				who = "set " + e.Set
			}
			out = append(out, who+" "+e.List+" "+e.Entry)
		}
	}
	return out
}
