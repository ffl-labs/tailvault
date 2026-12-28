// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ffl-labs/tailvault/internal/approval"
	"github.com/ffl-labs/tailvault/internal/contract"
)

const maxReason = 500

// reasonOf takes the stated reason from the body, else the X-Tailvault-Reason
// header, and bounds it. Approvals strips control characters itself.
func reasonOf(r *http.Request, body string) string {
	reason := strings.TrimSpace(body)
	if reason == "" {
		reason = strings.TrimSpace(r.Header.Get(contract.HeaderReason))
	}
	if utf8.RuneCountInString(reason) > maxReason {
		reason = string([]rune(reason)[:maxReason])
	}
	return strings.ToValidUTF8(reason, "")
}

func (s *Server) requestApproval(w http.ResponseWriter, r *http.Request) {
	c, err := s.agent(r)
	if err != nil {
		fail(w, err)
		return
	}
	var req contract.ApprovalRequest
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	reason := reasonOf(r, req.Reason)
	if reason == "" {
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "reason is required: tell the operator why"))
		return
	}
	var act contract.Action
	switch {
	case req.Lease != "" && (req.Service != "" || req.Method != "" || req.Path != ""):
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "give either lease or service+method+path, not both"))
		return
	case req.Lease != "":
		act = contract.Action{Kind: contract.ActionLease, Lease: req.Lease}
	case req.Service != "" && req.Method != "" && req.Path != "":
		if !strings.HasPrefix(req.Path, "/") || len(req.Path) > 2048 || hasCtl(req.Path) {
			fail(w, contract.NewProblem(contract.CodeInvalidRequest, "path must start with / and contain no control characters"))
			return
		}
		act = contract.Action{Kind: contract.ActionHTTP, Service: req.Service, Method: strings.ToUpper(req.Method), Path: req.Path}
		if !validMethod(act.Method) {
			fail(w, contract.NewProblem(contract.CodeInvalidRequest, "unknown HTTP method"))
			return
		}
	default:
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "give lease, or service+method+path"))
		return
	}
	// Policy decides which rule (if any) the approval is tied to. An action
	// that is already allowed needs no approval; one the policy refuses
	// outright can still be requested (once-scope only: ruleID is empty), but
	// the service or lease must at least exist in the caller's profile.
	dec := s.cfg.Policy.Decide(r.Context(), c, act)
	ruleID := ""
	switch dec.Effect {
	case contract.EffectAllow:
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "policy already allows this action; no approval needed"))
		return
	case contract.EffectNeedsApproval:
		ruleID = dec.RuleID
	default:
		if dec.Code == contract.CodeServiceUnknown || (act.Kind == contract.ActionLease && dec.Code == contract.CodeNotGranted) || dec.Code == contract.CodeRateLimited {
			p := contract.NewProblem(dec.Code, "")
			p.Service, p.RetryAfterS = act.Service, dec.RetryAfterS
			fail(w, p)
			return
		}
	}
	if act.Kind == contract.ActionHTTP {
		// The request names no body and no headers, so that is what the operator
		// approves. Left empty, these would match no request at all.
		act.BodySHA256, act.HeadersSHA256 = contract.EmptyBodySHA256, contract.EmptyHeadersSHA256
	}
	ap, err := s.cfg.Approvals.Request(r.Context(), c, act, ruleID, reason)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, approval.PendingBody(ap))
}

func hasCtl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validMethod(m string) bool {
	switch m {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		return true
	}
	return false
}

func (s *Server) listApprovals(w http.ResponseWriter, r *http.Request) {
	c, err := s.either(r)
	if err != nil {
		fail(w, err)
		return
	}
	f := contract.ApprovalFilter{Limit: 100}
	if st := r.URL.Query().Get("status"); st != "" {
		f.Status = contract.ApprovalStatus(st)
		switch f.Status {
		case contract.ApprovalPending, contract.ApprovalApproved, contract.ApprovalDenied, contract.ApprovalExpired, contract.ApprovalConsumed:
		default:
			fail(w, contract.NewProblem(contract.CodeInvalidRequest, "unknown approval status"))
			return
		}
	}
	if l := r.URL.Query().Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 || n > 500 {
			fail(w, contract.NewProblem(contract.CodeInvalidRequest, "limit must be 1..500"))
			return
		}
		f.Limit = n
	}
	if c.Kind == contract.CallerAgent {
		f.AgentID = c.AgentID // agents only ever see their own
	}
	out, err := s.cfg.Approvals.List(r.Context(), f)
	if err != nil {
		fail(w, err)
		return
	}
	if out == nil {
		out = []contract.Approval{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getApproval(w http.ResponseWriter, r *http.Request) {
	c, err := s.either(r)
	if err != nil {
		fail(w, err)
		return
	}
	ap, err := s.cfg.Approvals.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, storeErr(err, "approval"))
		return
	}
	// Another agent's approval is indistinguishable from a missing one.
	if c.Kind == contract.CallerAgent && ap.AgentID != c.AgentID {
		fail(w, contract.NewProblem(contract.CodeNotFound, "approval not found"))
		return
	}
	writeJSON(w, http.StatusOK, ap)
}

func (s *Server) decideApproval(w http.ResponseWriter, r *http.Request) {
	op, err := s.operator(r)
	if err != nil {
		fail(w, err)
		return
	}
	var d contract.ApprovalDecision
	if err := decodeJSON(w, r, &d); err != nil {
		fail(w, err)
		return
	}
	if d.Verdict != contract.VerdictApprove && d.Verdict != contract.VerdictDeny {
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "verdict must be approve or deny"))
		return
	}
	// Approvals.Decide owns step-up enforcement; it is not re-checked here so
	// there is a single source of truth, but its error is passed through.
	if err := s.cfg.Approvals.Decide(r.Context(), r.PathValue("id"), op, d.Verdict, d.Scope); err != nil {
		fail(w, mapApprovalErr(err))
		return
	}
	if err := s.finalizeSecretApproval(r, op, r.PathValue("id")); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func mapApprovalErr(err error) error {
	if errors.Is(err, contract.ErrNotFound) {
		return contract.NewProblem(contract.CodeNotFound, "approval not found")
	}
	if errors.Is(err, contract.ErrConflict) {
		return contract.NewProblem(contract.CodeInvalidRequest, "approval is no longer pending")
	}
	return err
}
