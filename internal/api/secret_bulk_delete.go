// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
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

const maxBulkDelete = 1000

// SecretBulkDeleteRequest is the POST /v1/secrets/delete body.
type SecretBulkDeleteRequest struct {
	IDs      []string `json:"ids,omitempty"`
	Paths    []string `json:"paths,omitempty"`
	Prefixes []string `json:"prefixes,omitempty"`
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
}

// bulkDeletePlan resolves the selection and checks every secret.
func (s *Server) bulkDeletePlan(r *http.Request, req SecretBulkDeleteRequest) (SecretBulkDeleteResult, error) {
	res := SecretBulkDeleteResult{Secrets: []BulkDeleteItem{}, Problems: []BulkDeleteProblem{}}
	ctx := r.Context()
	seen := map[string]bool{}
	add := func(sec contract.Secret) {
		if seen[sec.ID] {
			return
		}
		seen[sec.ID] = true
		res.Secrets = append(res.Secrets, BulkDeleteItem{ID: sec.ID, Path: sec.Path})
	}
	for _, id := range req.IDs {
		sec, err := s.cfg.Store.GetSecret(ctx, id)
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
		all, err := s.cfg.Store.ListSecrets(ctx, "")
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
		user, err := s.secretInUse(r, it.Path)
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
	res, err := s.bulkDeletePlan(r, req)
	if err != nil {
		fail(w, err)
		return
	}
	res.DryRun = dryRun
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
	// Audit first, fail closed. The WAL is truncated once after the commit.
	evs, err := s.auditDeletes(r, op, res.Secrets, true)
	if err != nil {
		fail(w, err)
		return
	}
	err = s.cfg.Store.Tx(r.Context(), func(tx contract.Store) error {
		for _, it := range res.Secrets {
			if err := tx.DeleteSecret(r.Context(), it.ID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		s.auditDeleteFailed(r, evs, err)
		fail(w, storeErr(err, "secret"))
		return
	}
	writeJSON(w, http.StatusOK, res)
}
