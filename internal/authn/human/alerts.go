// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

import (
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// SEC-7 console inbox: security alerts are not stored separately; they are the
// operator.* audit rows below (the audit log is the single source of truth),
// minus whatever the operator has acknowledged. The acknowledged position is a
// per-operator audit seq kept in a system key.
const (
	RouteListAlerts = "GET /v1/operator/alerts"
	RouteAckAlerts  = "POST /v1/operator/alerts/ack"

	alertAckPrefix = "security_alert_ack/"
	alertMax       = 50
	alertMaxPages  = 40
)

var alertActions = []string{"operator.passkey.removed", "operator.sessions.revoked_others", "operator.recovery"}

// Alert is one unacknowledged security event.
type Alert struct {
	Seq      int64     `json:"seq"`
	TS       time.Time `json:"ts"`
	Action   string    `json:"action"`
	Decision string    `json:"decision,omitempty"`
	NodeID   string    `json:"node_id,omitempty"`
	Target   string    `json:"target,omitempty"`
	Summary  string    `json:"summary"`
	// Persistent alerts (a successful break-glass recovery) cannot be hidden
	// by the UI; they stay until the operator acknowledges them.
	Persistent bool `json:"persistent"`
}

// AlertList is the GET /v1/operator/alerts body.
type AlertList struct {
	Alerts []Alert `json:"alerts"`
	// AckThrough, when >= 0, is the highest seq an ack may cover (the feed is
	// truncated beyond it); -1 means everything listed can be acked.
	AckThrough int64 `json:"ack_through"`
}

func alertSummary(e contract.Event) string {
	switch {
	case e.Action == "operator.recovery" && e.Decision == "allow":
		return "Operator recovery used the recovery kit: all passkeys and sessions of " + e.Target + " were revoked."
	case e.Action == "operator.recovery":
		return "Operator recovery attempt with a wrong recovery kit (" + e.Target + ")."
	case e.Action == "operator.passkey.removed":
		return "A passkey was removed (" + e.Target + ") and its sessions were revoked."
	default:
		return "Signed out everywhere (" + e.Target + ")."
	}
}

func (s *Service) ackSeq(r *http.Request, opID string) int64 {
	b, err := s.cfg.Store.GetSystem(r.Context(), alertAckPrefix+opID)
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(string(b), 10, 64)
	return n
}

// ListAlerts returns the operator's unacknowledged security events, newest first.
func (s *Service) ListAlerts(r *http.Request) (AlertList, error) {
	c, _, _, err := s.authSession(r)
	if err != nil {
		return AlertList{}, err
	}
	all, through, err := s.collectAlerts(r, s.ackSeq(r, c.OperatorID)+1)
	if err != nil {
		return AlertList{}, err
	}
	out := AlertList{Alerts: []Alert{}, AckThrough: through}
	for _, e := range all {
		out.Alerts = append(out.Alerts, Alert{Seq: e.Seq, TS: e.TS, Action: e.Action, Decision: e.Decision, NodeID: e.NodeID, Target: e.Target,
			Summary: alertSummary(e), Persistent: e.Action == "operator.recovery" && e.Decision == "allow"})
	}
	sort.Slice(out.Alerts, func(i, j int) bool { return out.Alerts[i].Seq > out.Alerts[j].Seq })
	return out, nil
}

// collectAlerts reads the operator's unacknowledged alert rows. Each action is
// paged oldest-first (alertMax per page). When any action's page is full the
// feed is truncated: rows newer than the smallest last-seq among the full
// pages may be missing, so they are not listed (apart from successful
// recoveries, always listed) and ackThrough is that cutoff. An ack can never
// go past ackThrough, so it can never cover an unlisted unacked row.
// ackThrough is -1 when nothing was truncated (no clamp).
func (s *Service) collectAlerts(r *http.Request, from int64) (evs []contract.Event, ackThrough int64, err error) {
	ackThrough = -1
	for _, a := range alertActions {
		page, err := s.cfg.Store.ListAuditEvents(r.Context(), contract.AuditFilter{Action: a, FromSeq: from, Limit: alertMax})
		if err != nil {
			return nil, 0, contract.NewProblem(contract.CodeInternal, "")
		}
		if len(page) >= alertMax {
			last := page[len(page)-1].Seq
			if ackThrough < 0 || last < ackThrough {
				ackThrough = last
			}
		}
		evs = append(evs, page...)
	}
	if ackThrough < 0 {
		return evs, ackThrough, nil
	}
	kept := evs[:0]
	for _, e := range evs {
		if e.Seq <= ackThrough {
			kept = append(kept, e)
		}
	}
	evs = kept
	// Successful recoveries are always listed, however deep the backlog.
	next := ackThrough + 1
	for i := 0; i < alertMaxPages; i++ {
		page, err := s.cfg.Store.ListAuditEvents(r.Context(), contract.AuditFilter{Action: "operator.recovery", FromSeq: next, Limit: alertMax})
		if err != nil {
			return nil, 0, contract.NewProblem(contract.CodeInternal, "")
		}
		for _, e := range page {
			if e.Decision == "allow" {
				evs = append(evs, e)
			}
		}
		if len(page) < alertMax {
			break
		}
		next = page[len(page)-1].Seq + 1
	}
	return evs, ackThrough, nil
}

// AckAlerts acknowledges every alert up to and including seq, clamped so it
// never passes a row that ListAlerts did not show (step-up not needed:
// acknowledging only hides the card, the audit rows stay).
func (s *Service) AckAlerts(r *http.Request, seq int64) error {
	if err := sameOrigin(r); err != nil {
		return err
	}
	c, _, _, err := s.authSession(r)
	if err != nil {
		return err
	}
	if seq < 0 {
		return contract.NewProblem(contract.CodeInvalidRequest, "seq must be non-negative")
	}
	cur := s.ackSeq(r, c.OperatorID)
	if seq <= cur {
		return nil
	}
	evs, through, err := s.collectAlerts(r, cur+1)
	if err != nil {
		return err
	}
	if through >= 0 && seq > through {
		seq = through
	}
	// Never ack rows that do not exist yet: clamp to the newest listed row.
	var newest int64
	for _, e := range evs {
		if e.Seq > newest {
			newest = e.Seq
		}
	}
	if seq > newest {
		seq = newest
	}
	if seq <= cur {
		return nil
	}
	if err := s.cfg.Store.PutSystem(r.Context(), alertAckPrefix+c.OperatorID, []byte(strconv.FormatInt(seq, 10))); err != nil {
		return contract.NewProblem(contract.CodeInternal, "")
	}
	return nil
}

func (s *Service) hListAlerts(w http.ResponseWriter, r *http.Request) {
	res, err := s.ListAlerts(r)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, res)
}

func (s *Service) hAckAlerts(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Seq int64 `json:"seq"`
	}
	if !decode(w, r, &b) {
		return
	}
	if err := s.AckAlerts(r, b.Seq); err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
