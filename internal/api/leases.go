// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/approval"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

func (s *Server) listLeases(w http.ResponseWriter, r *http.Request) {
	c, err := s.either(r)
	if err != nil {
		fail(w, err)
		return
	}
	f := contract.LeaseFilter{Limit: 200}
	if st := r.URL.Query().Get("status"); st != "" {
		f.Status = contract.LeaseStatus(st)
		switch f.Status {
		case contract.LeaseActive, contract.LeaseExpired, contract.LeaseRevoked:
		default:
			fail(w, contract.NewProblem(contract.CodeInvalidRequest, "unknown lease status"))
			return
		}
	}
	if l := r.URL.Query().Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 || n > 1000 {
			fail(w, contract.NewProblem(contract.CodeInvalidRequest, "limit must be 1..1000"))
			return
		}
		f.Limit = n
	}
	if c.Kind == contract.CallerAgent {
		f.AgentID = c.AgentID
	}
	out, err := s.cfg.Store.ListLeases(r.Context(), f)
	if err != nil {
		fail(w, storeErr(err, "lease"))
		return
	}
	if out == nil {
		out = []contract.Lease{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) revokeLease(w http.ResponseWriter, r *http.Request) {
	c, err := s.either(r)
	if err != nil {
		fail(w, err)
		return
	}
	// Leases.Revoke hides other agents' leases as not_found.
	if err := s.cfg.Leases.Revoke(r.Context(), r.PathValue("id"), c); err != nil {
		if errors.Is(err, contract.ErrNotFound) {
			err = contract.NewProblem(contract.CodeNotFound, "lease not found")
		}
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// createLease issues a raw lease (SPEC §6). Order, each step failing closed:
// policy decision → approval (consume or request) → provider Issue → record →
// audit (a lease that cannot be audited is revoked, never delivered).
func (s *Server) createLease(w http.ResponseWriter, r *http.Request) {
	c, err := s.agent(r)
	if err != nil {
		fail(w, err)
		return
	}
	var req contract.LeaseRequest
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	if req.Lease == "" {
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "lease is required"))
		return
	}
	switch req.Deliver {
	case "", "metadata", "material":
	default:
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "deliver must be metadata or material"))
		return
	}
	if req.Reveal && req.Deliver != "material" {
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "reveal needs deliver=material"))
		return
	}
	if req.TTL < 0 {
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "ttl must not be negative"))
		return
	}
	reason := reasonOf(r, req.Reason)

	act := contract.Action{Kind: contract.ActionLease, Lease: req.Lease}
	if req.Reveal {
		act.Kind = contract.ActionReveal
	}
	dec := s.cfg.Policy.Decide(r.Context(), c, act)
	if dec.Effect != contract.EffectAllow && dec.Effect != contract.EffectNeedsApproval {
		code := dec.Code
		if !code.Valid() || code == "" {
			code = contract.CodeNotGranted
		}
		p := contract.NewProblem(code, "")
		p.RetryAfterS = dec.RetryAfterS
		s.auditLease(r, c, "lease.deny", req.Lease, "deny", dec.RuleID, map[string]any{"code": string(code)})
		fail(w, p)
		return
	}
	if dec.Lease == nil {
		fail(w, contract.NewProblem(contract.CodeInternal, ""))
		return
	}
	spec := *dec.Lease
	spec.Name = req.Lease
	ttl, err := policy.EffectiveTTL(spec, req.TTL.D())
	if err != nil {
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, err.Error()))
		return
	}
	spec.TTL = contract.Duration(ttl)
	spec.PublicKey = req.PublicKey
	spec.Reason = reason
	if spec.Mode == contract.LeaseSSHCert && strings.TrimSpace(req.PublicKey) == "" {
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "public_key is required for ssh_cert leases"))
		return
	}
	prov, ok := s.providers[string(spec.Mode)]
	if !ok {
		fail(w, contract.NewProblem(contract.CodeLeaseUnavailable, "no provider for lease mode "+string(spec.Mode)))
		return
	}

	approvedBy := ""
	if dec.Effect == contract.EffectNeedsApproval && spec.Mode != contract.LeaseStatic {
		// Static leases consume (or request) their approval inside Issue;
		// consuming here would spend it before Issue and loop forever.
		ap, used, err := s.cfg.Approvals.Consume(r.Context(), c, act, dec.RuleID)
		if err != nil {
			fail(w, err)
			return
		}
		if !used {
			if reason == "" {
				fail(w, contract.NewProblem(contract.CodeInvalidRequest, "this lease needs approval: give a reason"))
				return
			}
			pend, err := s.cfg.Approvals.Request(r.Context(), c, act, dec.RuleID, reason)
			if err != nil {
				fail(w, err)
				return
			}
			s.auditLease(r, c, "lease.pending", req.Lease, "needs_approval", dec.RuleID, map[string]any{"approval_id": pend.ID})
			writeJSON(w, http.StatusAccepted, approval.PendingBody(pend))
			return
		}
		approvedBy = ap.ID
	}

	l, mat, err := prov.Issue(r.Context(), c, spec)
	defer mat.Zero()
	if err != nil {
		fail(w, err)
		return
	}
	if err := s.cfg.Leases.Record(r.Context(), l); err != nil {
		s.revokeQuietly(r, c, l)
		fail(w, contract.NewProblem(contract.CodeLeaseUnavailable, "could not record lease"))
		return
	}
	if spec.Mode != contract.LeaseStatic { // static providers audit before releasing the value
		meta := map[string]any{"lease_id": l.ID, "kind": string(l.Kind), "ttl_s": int64(ttl / time.Second), "deliver": deliverOf(req.Deliver)}
		if reason != "" {
			meta["reason"] = reason
		}
		if approvedBy != "" {
			meta["approval_id"] = approvedBy
		}
		if _, err := s.cfg.Audit.Append(r.Context(), contract.Event{
			TS: s.clock.Now().UTC(), ActorType: contract.ActorAgent, ActorID: c.AgentID, NodeID: c.NodeID,
			Action: "lease.issue", Target: string(l.Kind) + " " + l.Name, Decision: "allow", RuleID: dec.RuleID, Meta: meta,
		}); err != nil {
			s.revokeQuietly(r, c, l)
			fail(w, contract.NewProblem(contract.CodeLeaseUnavailable, "audit log unavailable"))
			return
		}
	}

	resp := contract.LeaseResponse{Lease: l, Command: "tailvault run --lease " + l.Name + " -- <command>"}
	if req.Deliver == "material" {
		resp.Material = &mat
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, resp)
}

func deliverOf(d string) string {
	if d == "" {
		return "metadata"
	}
	return d
}

func (s *Server) revokeQuietly(r *http.Request, c contract.Caller, l contract.Lease) {
	// The lease may not be recorded; Revoke then returns not_found and the
	// reaper cannot see it either, so also ask the provider directly.
	if err := s.cfg.Leases.Revoke(r.Context(), l.ID, c); err != nil {
		if prov, ok := s.providers[string(l.Kind)]; ok {
			if perr := prov.Revoke(r.Context(), l); perr != nil {
				s.log.Error("api: could not revoke unrecorded lease", "lease", l.ID, "err", perr)
			}
		}
	}
}

func (s *Server) auditLease(r *http.Request, c contract.Caller, action, lease, decision, rule string, meta map[string]any) {
	if _, err := s.cfg.Audit.Append(r.Context(), contract.Event{
		TS: s.clock.Now().UTC(), ActorType: contract.ActorAgent, ActorID: c.AgentID, NodeID: c.NodeID,
		Action: action, Target: "lease " + lease, Decision: decision, RuleID: rule, Meta: meta,
	}); err != nil {
		s.log.Warn("api: audit append failed", "action", action, "err", err)
	}
}
