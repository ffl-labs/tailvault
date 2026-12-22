// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// Agent secret writes (S26). Every handler authenticates an enrolled agent
// (session token + request signature) and answers with metadata only.
// secrets is nil when the configured PolicyEngine cannot decide secret
// rules; the routes then refuse with not_granted.

// RollbackWindow is how long after a rotation the previous version can be
// restored (SPEC §3).
const RollbackWindow = secretwrite.RollbackWindow

func (s *Server) secretsOrFail(w http.ResponseWriter) bool {
	if s.secrets == nil {
		fail(w, contract.NewProblem(contract.CodeNotGranted, "agent secret writes are not enabled on this server"))
		return false
	}
	return true
}

func (s *Server) agentCreateSecret(w http.ResponseWriter, r *http.Request) {
	c, err := s.agent(r)
	if err != nil {
		fail(w, err)
		return
	}
	if !s.secretsOrFail(w) {
		return
	}
	var req contract.SecretWriteRequest
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	req.Reason = reasonOf(r, req.Reason)
	resp, err := s.secrets.Create(r.Context(), c, req)
	if err != nil {
		fail(w, err)
		return
	}
	writeSecretResponse(w, resp, http.StatusCreated)
}

func writeSecretResponse(w http.ResponseWriter, resp contract.SecretWriteResponse, okStatus int) {
	if resp.VersionStatus == contract.VersionPending {
		w.Header().Set("Retry-After", "3")
		writeJSON(w, http.StatusAccepted, resp)
		return
	}
	writeJSON(w, okStatus, resp)
}

// agentSecretByPath serves POST /v1/agent/secrets/{path...}/versions. The
// secret path has slashes, so the wildcard is dispatched by suffix here.
func (s *Server) agentSecretByPath(w http.ResponseWriter, r *http.Request) {
	c, err := s.agent(r)
	if err != nil {
		fail(w, err)
		return
	}
	rest := r.PathValue("rest")
	path, ok := strings.CutSuffix(rest, "/versions")
	if !ok {
		fail(w, contract.NewProblem(contract.CodeNotFound, "no such route: POST /v1/agent/secrets/<path>/versions rotates a secret"))
		return
	}
	if !s.secretsOrFail(w) {
		return
	}
	var req contract.SecretWriteRequest
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	req.Reason = reasonOf(r, req.Reason)
	resp, err := s.secrets.Rotate(r.Context(), c, path, req)
	if err != nil {
		fail(w, err)
		return
	}
	writeSecretResponse(w, resp, http.StatusOK)
}

func (s *Server) agentListSecrets(w http.ResponseWriter, r *http.Request) {
	c, err := s.agent(r)
	if err != nil {
		fail(w, err)
		return
	}
	if !s.secretsOrFail(w) {
		return
	}
	out, err := s.secrets.List(r.Context(), c)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// agentSecretEnv is `tailvault run --secret`: the one agent response that
// carries values (see contract.SecretEnvResponse).
func (s *Server) agentSecretEnv(w http.ResponseWriter, r *http.Request) {
	c, err := s.agent(r)
	if err != nil {
		fail(w, err)
		return
	}
	if !s.secretsOrFail(w) {
		return
	}
	var req contract.SecretEnvRequest
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	req.Reason = reasonOf(r, req.Reason)
	m, err := s.secrets.Env(r.Context(), c, req)
	if err != nil {
		fail(w, err)
		return
	}
	defer m.Zero()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, contract.SecretEnvResponse{Material: m})
}

// ---- operator side ----

// SecretSummary is one row of GET /v1/secrets: the secret plus what the
// console needs to show origin, status and authorship. No value.
type SecretSummary struct {
	contract.Secret
	// Status is "active", or "pending_activation" while an agent-created
	// secret has no active version yet.
	Status             string   `json:"status"`
	PendingVersion     int      `json:"pending_version,omitempty"`
	PendingApprovalID  string   `json:"pending_approval_id,omitempty"`
	CurrentFingerprint string   `json:"current_fingerprint,omitempty"`
	CurrentCreatedBy   string   `json:"current_created_by,omitempty"`
	Writers            []string `json:"writers"` // distinct principal ids that wrote any version
	AgentWritten       bool     `json:"agent_written"`
}

// SecretVersionInfo is one row of GET /v1/secrets/{id}/versions.
type SecretVersionInfo struct {
	Version      int                    `json:"version"`
	Status       contract.VersionStatus `json:"status"`
	Current      bool                   `json:"current"`
	CreatedBy    string                 `json:"created_by"`
	CreatedAt    time.Time              `json:"created_at"`
	Fingerprint  string                 `json:"fingerprint,omitempty"`
	ApprovalID   string                 `json:"approval_id,omitempty"`
	CanRollback  bool                   `json:"can_rollback"`
	RollbackTill *time.Time             `json:"rollback_until,omitempty"`
}

// SecretRollback is POST /v1/secrets/{id}/rollback.
type SecretRollback struct {
	Version int `json:"version"`
}

func summarize(sec contract.Secret, vs []contract.SecretVersion) SecretSummary {
	sum := SecretSummary{Secret: sec, Status: "active", Writers: []string{}}
	if sum.Origin == "" {
		sum.Origin = contract.OriginOperator
	}
	if !sec.Usable() {
		sum.Status = string(contract.VersionPending)
	}
	for _, v := range vs {
		if v.CreatedBy != "" && !slices.Contains(sum.Writers, v.CreatedBy) {
			sum.Writers = append(sum.Writers, v.CreatedBy)
		}
		if v.Version == sec.CurrentVersion {
			sum.CurrentFingerprint, sum.CurrentCreatedBy = v.Fingerprint, v.CreatedBy
		}
		if v.Status == contract.VersionPending {
			sum.PendingVersion, sum.PendingApprovalID = v.Version, v.ApprovalID
		}
	}
	sum.AgentWritten = sec.Origin == contract.OriginAgent || slices.ContainsFunc(vs, func(v contract.SecretVersion) bool {
		return strings.HasPrefix(v.CreatedBy, "agt_")
	})
	return sum
}

func (s *Server) listSecretVersions(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	sec, err := s.cfg.Store.GetSecret(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, storeErr(err, "secret"))
		return
	}
	if s.secrets != nil {
		s.secrets.ReconcileSecret(r.Context(), sec)
		if cur, err := s.cfg.Store.GetSecret(r.Context(), sec.ID); err == nil {
			sec = cur
		}
	}
	vs, err := s.cfg.Store.ListSecretVersions(r.Context(), sec.ID)
	if err != nil {
		fail(w, storeErr(err, "secret"))
		return
	}
	out := []SecretVersionInfo{}
	now := s.clock.Now()
	for i := len(vs) - 1; i >= 0; i-- {
		v := vs[i]
		info := SecretVersionInfo{Version: v.Version, Status: v.Status, Current: v.Version == sec.CurrentVersion, CreatedBy: v.CreatedBy,
			CreatedAt: v.CreatedAt, Fingerprint: v.Fingerprint, ApprovalID: v.ApprovalID}
		if info.Status == "" {
			info.Status = contract.VersionActive
		}
		if !info.Current && info.Status == contract.VersionActive && sec.RotatedAt != nil {
			until := sec.RotatedAt.Add(RollbackWindow)
			info.CanRollback, info.RollbackTill = now.Before(until), &until
		}
		out = append(out, info)
	}
	writeJSON(w, http.StatusOK, out)
}

// rollbackSecret makes an earlier version current again (operator, step-up).
// The 30-day window runs from the last rotation (SPEC §3).
func (s *Server) rollbackSecret(w http.ResponseWriter, r *http.Request) {
	op, err := s.stepUp(r)
	if err != nil {
		fail(w, err)
		return
	}
	var req SecretRollback
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	if req.Version < 1 {
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "version must be a positive integer"))
		return
	}
	sec, err := s.cfg.Store.GetSecret(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, storeErr(err, "secret"))
		return
	}
	v, err := s.cfg.Store.GetSecretVersion(r.Context(), sec.ID, req.Version)
	if err != nil {
		fail(w, storeErr(err, "secret version"))
		return
	}
	switch {
	case v.Version == sec.CurrentVersion:
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "that version is already current"))
		return
	case v.Status == contract.VersionPending || v.Status == contract.VersionRejected:
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "only a previously active version can be restored"))
		return
	case sec.RotatedAt != nil && s.clock.Now().After(sec.RotatedAt.Add(RollbackWindow)):
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "the 30-day rollback window has passed"))
		return
	}
	// Audit first: no event, no rollback.
	if _, err := s.cfg.Audit.Append(r.Context(), contract.Event{
		TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
		Action: "secret.rollback", Target: "secret " + sec.Path, Decision: "allow",
		Meta: map[string]any{"secret_id": sec.ID, "from_version": sec.CurrentVersion, "to_version": v.Version, "fingerprint": v.Fingerprint},
	}); err != nil {
		fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable; secret not rolled back"))
		return
	}
	if err := s.cfg.Store.ActivateSecretVersion(r.Context(), sec.ID, v.Version, s.clock.Now().UTC()); err != nil {
		fail(w, storeErr(err, "secret version"))
		return
	}
	cur, err := s.cfg.Store.GetSecret(r.Context(), sec.ID)
	if err != nil {
		fail(w, storeErr(err, "secret"))
		return
	}
	writeJSON(w, http.StatusOK, cur)
}

// finalizeSecretApproval applies an operator verdict to a secret activation
// approval (called after Approvals.Decide succeeded).
func (s *Server) finalizeSecretApproval(r *http.Request, op contract.Caller, id string) error {
	if s.secrets == nil {
		return nil
	}
	ap, err := s.cfg.Approvals.Get(r.Context(), id)
	if err != nil || ap.Kind != contract.ApprovalSecret {
		return nil
	}
	changed, err := s.secrets.Finalize(r.Context(), ap)
	if err != nil {
		s.log.Error("api: secret activation failed", "approval", id, "err", err)
		return contract.NewProblem(contract.CodeInternal, "the approval was recorded but activation failed; it will be retried automatically")
	}
	if !changed {
		return nil // nothing was activated or rejected: no event
	}
	action := "secret.activate"
	if ap.Status == contract.ApprovalDenied {
		action = "secret.reject"
	}
	s.auditOp(r, op, action, "secret "+ap.Action.SecretPath, map[string]any{
		"approval_id": ap.ID, "version": ap.Action.SecretVersion, "fingerprint": ap.Action.Fingerprint, "agent_id": ap.AgentID,
	})
	return nil
}
