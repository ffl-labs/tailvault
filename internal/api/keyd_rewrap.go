// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"net/http"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// POST /v1/system/keyd-rewrap re-wraps the in-memory master key through keyd
// as the vault's current node, then stores the result, so the next restart
// unseals through keyd without the recovery kit. It is the way back after a
// restore onto a different node (or a lost tsnet state) followed by a
// recovery-kit unseal. Operator only, fresh step-up, audited. The response
// carries no key material.

// KeydRewrapper re-wraps the unsealed master key through keyd
// (unseal.Manager.RewrapKeyd).
type KeydRewrapper interface {
	RewrapKeyd(ctx context.Context) error
}

// KeydRewrapResult is the POST /v1/system/keyd-rewrap response.
type KeydRewrapResult struct {
	Rewrapped bool `json:"rewrapped"`
}

func (s *Server) keydRewrap(w http.ResponseWriter, r *http.Request) {
	op, err := s.stepUp(r)
	if err != nil {
		fail(w, err)
		return
	}
	if s.cfg.Rewrap == nil {
		fail(w, contract.NewProblem(contract.CodeNotGranted, "re-wrapping the master key is not available on this server"))
		return
	}
	if err := s.cfg.Rewrap.RewrapKeyd(r.Context()); err != nil {
		s.log.Warn("api: keyd re-wrap failed", "code", string(contract.CodeOf(err)))
		fail(w, err)
		return
	}
	s.auditOp(r, op, "system.keyd_rewrap", "system master key", nil)
	writeJSON(w, http.StatusOK, KeydRewrapResult{Rewrapped: true})
}
