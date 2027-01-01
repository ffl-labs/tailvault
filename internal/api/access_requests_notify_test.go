// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/approval"
	"github.com/ffl-labs/tailvault/internal/contract"
)

type sink struct {
	mu   sync.Mutex
	got  []approval.Notification
	fail bool
}

func (s *sink) Notify(_ context.Context, n approval.Notification) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, n)
	if s.fail {
		return errors.New("delivery refused")
	}
	return nil
}

// A new request alerts once; an identical repeat alerts nothing. The alert
// names no path and no value.
func TestAccessRequestAlertsOncePerNewRequest(t *testing.T) {
	s := &sink{}
	svc := &approval.Service{Notifiers: []approval.Notifier{s}, BaseURL: "https://vault.example.ts.net/ui/approvals"}
	e := newAccessEnvWith(t, func(c *api.Config) { c.OnAccessRequest = svc.AnnounceAccessRequest })
	first := e.a.mustFile("shared/prod/cf/KEY")
	again := e.a.mustFile("shared/prod/cf/KEY")
	if first.ID != again.ID {
		t.Fatalf("repeat made a new request: %s vs %s", first.ID, again.ID)
	}
	e.a.mustFile("shared/prod/nowhere/KEY", "folder:shared/prod/cf")
	svc.Flush()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.got) != 2 {
		t.Fatalf("want 2 alerts for 2 distinct requests, got %d: %+v", len(s.got), s.got)
	}
	n := s.got[0]
	if n.Event != approval.EventAccessRequested || n.AgentID == "" || n.NodeID == "" || n.ExpiresAt.IsZero() ||
		n.URL != "https://vault.example.ts.net/ui/approvals" {
		t.Errorf("alert %+v", n)
	}
	counts := map[int]bool{s.got[0].PathCount: true, s.got[1].PathCount: true}
	if !counts[1] || !counts[2] {
		t.Errorf("path counts %v", counts)
	}
	for _, n := range s.got {
		all := strings.Join([]string{n.Event, n.AgentID, n.AgentName, n.NodeID, n.Summary, n.Service, n.RuleID, n.Reason, n.URL}, "|")
		for _, bad := range []string{"shared/prod", "folder:", canaryCF, canaryDNS, canaryDeep} {
			if strings.Contains(all, bad) {
				t.Errorf("alert carries %q: %s", bad, all)
			}
		}
	}
}

// A refused request (limits, bad input) alerts nothing.
func TestAccessRequestRefusalSendsNoAlert(t *testing.T) {
	s := &sink{}
	svc := &approval.Service{Notifiers: []approval.Notifier{s}}
	e := newAccessEnvWith(t, func(c *api.Config) { c.OnAccessRequest = svc.AnnounceAccessRequest })
	if rec := e.a.do("POST", "/v1/agent/access-requests", map[string]any{"paths": []string{"shared/prod/cf/KEY"}, "reason": "x"}); rec.Code == http.StatusAccepted {
		t.Fatalf("short reason accepted: %s", rec.Body)
	}
	svc.Flush()
	if len(s.got) != 0 {
		t.Fatalf("alert for a refused request: %+v", s.got)
	}
}

// A failing channel never affects the request: it is stored and pending.
func TestAccessRequestAlertFailureLeavesRequestPending(t *testing.T) {
	s := &sink{fail: true}
	var errs []error
	var mu sync.Mutex
	svc := &approval.Service{Notifiers: []approval.Notifier{s}, OnNotifyError: func(err error) { mu.Lock(); errs = append(errs, err); mu.Unlock() }}
	e := newAccessEnvWith(t, func(c *api.Config) { c.OnAccessRequest = svc.AnnounceAccessRequest })
	req := e.a.mustFile("shared/prod/cf/KEY")
	svc.Flush()
	mu.Lock()
	n := len(errs)
	mu.Unlock()
	if n != 1 {
		t.Fatalf("want the delivery failure reported once, got %d", n)
	}
	rec := e.a.do("GET", "/v1/agent/access-requests/"+req.ID, nil)
	if rec.Code != http.StatusAccepted && rec.Code != http.StatusOK {
		t.Fatalf("poll: %d %s", rec.Code, rec.Body)
	}
	if got := decode[contract.AccessRequest](t, rec); got.Status != contract.EnrollPending {
		t.Fatalf("status %q, want pending", got.Status)
	}
}
