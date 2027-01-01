// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"math"
	"net/http"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/updatecheck"
)

// Update check (Settings → Updates). The server looks for a newer release on
// a schedule and remembers the answer; these routes show it, change the
// schedule and run one check on request. Check only: nothing is downloaded or
// installed. All three need an operator session (the answer is deliberately
// not part of the unauthenticated /v1/system/status).

// UpdateStatus is the body of GET /v1/system/updates and of a manual check.
type UpdateStatus struct {
	Interval       string     `json:"interval"`
	Intervals      []string   `json:"intervals"`
	RunningVersion string     `json:"running_version"`
	LatestVersion  string     `json:"latest_version,omitempty"`
	Status         string     `json:"status"` // up_to_date | update_available | cannot_compare | unknown
	ReleaseURL     string     `json:"release_url,omitempty"`
	UpgradingURL   string     `json:"upgrading_url,omitempty"`
	CheckedAt      *time.Time `json:"checked_at,omitempty"`
	Error          string     `json:"error,omitempty"`
	ErrorAt        *time.Time `json:"error_at,omitempty"`
	NextCheckAt    *time.Time `json:"next_check_at,omitempty"`
	KeydVersion    string     `json:"keyd_version,omitempty"`
	// KeydStatus compares keyd's version with the latest release, like Status.
	KeydStatus string `json:"keyd_status,omitempty"`
}

// UpdateIntervalRequest is the PUT /v1/system/updates body.
type UpdateIntervalRequest struct {
	Interval string `json:"interval"`
}

func (s *Server) updateStatus(r *http.Request) UpdateStatus {
	ctx := r.Context()
	c := s.cfg.Updates
	st := c.State(ctx)
	out := UpdateStatus{
		Interval: string(c.Interval(ctx)), RunningVersion: s.cfg.Version, LatestVersion: st.Latest,
		Status:    string(updatecheck.Compare(s.cfg.Version, st.Latest)),
		Intervals: make([]string, 0, len(updatecheck.Intervals)),
		CheckedAt: st.CheckedAt, Error: st.Error, ErrorAt: st.ErrorAt, NextCheckAt: c.NextCheck(ctx),
		ReleaseURL: updatecheck.ReleaseURL(st.Latest), UpgradingURL: updatecheck.UpgradingURL(st.Latest),
	}
	for _, i := range updatecheck.Intervals {
		out.Intervals = append(out.Intervals, string(i))
	}
	if s.cfg.KeydVersion != nil {
		if kv := s.cfg.KeydVersion(); kv != "" {
			out.KeydVersion = kv
			out.KeydStatus = string(updatecheck.Compare(kv, st.Latest))
		}
	}
	return out
}

func (s *Server) getUpdates(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	if s.cfg.Updates == nil {
		fail(w, contract.NewProblem(contract.CodeNotFound, "update checks are not available"))
		return
	}
	writeJSON(w, http.StatusOK, s.updateStatus(r))
}

func (s *Server) putUpdates(w http.ResponseWriter, r *http.Request) {
	op, err := s.operator(r)
	if err != nil {
		fail(w, err)
		return
	}
	if s.cfg.Updates == nil {
		fail(w, contract.NewProblem(contract.CodeNotFound, "update checks are not available"))
		return
	}
	var req UpdateIntervalRequest
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	iv := updatecheck.Interval(req.Interval)
	if !iv.Valid() {
		fail(w, badField("interval", "choose off, 6h, daily or weekly"))
		return
	}
	from := s.cfg.Updates.Interval(r.Context())
	// Audit first, fail closed: no log, no change.
	ev := contract.Event{TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
		Action: "system.update_check.interval", Target: "update-check", Decision: "allow",
		Meta: map[string]any{"from": string(from), "to": string(iv)}}
	if _, err := s.cfg.Audit.Append(r.Context(), ev); err != nil {
		fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable; nothing was changed"))
		return
	}
	if err := s.cfg.Updates.SetInterval(r.Context(), iv); err != nil {
		fail(w, storeErr(err, "setting"))
		return
	}
	writeJSON(w, http.StatusOK, s.updateStatus(r))
}

func (s *Server) checkUpdatesNow(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	if s.cfg.Updates == nil {
		fail(w, contract.NewProblem(contract.CodeNotFound, "update checks are not available"))
		return
	}
	if _, err := s.cfg.Updates.CheckNow(r.Context()); err != nil {
		if tooSoon, ok := err.(*updatecheck.ErrTooSoon); ok {
			secs := int(math.Ceil(tooSoon.RetryAfter.Seconds()))
			w.Header().Set("Retry-After", itoa(secs))
			fail(w, rateLimited("an update check was run a moment ago; try again in "+itoa(secs)+" seconds", secs))
			return
		}
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.updateStatus(r))
}
