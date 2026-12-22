// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/egress"
	"github.com/ffl-labs/tailvault/internal/enrollment"
)

// JoinAdmin is the operator-side handle of the Tailscale join credential
// (ADR §6.4, M5). It never exposes the stored value.
type JoinAdmin interface {
	Status(ctx context.Context) enrollment.JoinCredentialStatus
	Configure(ctx context.Context, op contract.Caller, clientID, clientSecret string) error
	Remove(ctx context.Context, op contract.Caller) error
}

// JoinCredentialBody is the PUT body. It is the only place the secret travels,
// inbound only; no response, log line or audit record carries it.
type JoinCredentialBody struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

func (s *Server) joinAdmin() (JoinAdmin, error) {
	if s.cfg.Enroll == nil || s.cfg.Enroll.JoinAdmin == nil {
		return nil, contract.NewProblem(contract.CodeNotFound, "the Tailscale join credential is not available on this vault")
	}
	return s.cfg.Enroll.JoinAdmin, nil
}

func (s *Server) getJoinCredential(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	ja, err := s.joinAdmin()
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ja.Status(r.Context()))
}

func (s *Server) putJoinCredential(w http.ResponseWriter, r *http.Request) {
	op, err := s.stepUp(r)
	if err != nil {
		fail(w, err)
		return
	}
	ja, err := s.joinAdmin()
	if err != nil {
		fail(w, err)
		return
	}
	var body JoinCredentialBody
	if err := decodeJSON(w, r, &body); err != nil {
		fail(w, err)
		return
	}
	if err := ja.Configure(r.Context(), op, body.ClientID, body.ClientSecret); err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ja.Status(r.Context()))
}

func (s *Server) deleteJoinCredential(w http.ResponseWriter, r *http.Request) {
	op, err := s.stepUp(r)
	if err != nil {
		fail(w, err)
		return
	}
	ja, err := s.joinAdmin()
	if err != nil {
		fail(w, err)
		return
	}
	if err := ja.Remove(r.Context(), op); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// tailscaleAPIService is the fixed destination of the join broker. The egress
// guard checks it on every dial; nothing else may be reached with it.
var tailscaleAPIService = contract.ServiceSpec{Name: "tailscale-api", Upstream: enrollment.TailscaleAPI}

// newTailscaleJoin builds the production Path-B broker: sealed credential row,
// calls to api.tailscale.com only, through the egress guard.
func newTailscaleJoin(st contract.Store, ring contract.Keyring, al contract.AuditLog, g *egress.Guard,
	tag string, notify func(event, nodeID, summary, detail string), log *slog.Logger) (*enrollment.TailscaleBroker, error) {
	if tag == "" {
		tag = contract.DefaultTagEnroll
	}
	return enrollment.NewTailscaleBroker(enrollment.TailscaleBrokerConfig{
		Store: st, Keyring: ring, Audit: al, Notify: notify, Log: log,
		Do:  func(r *http.Request) (*http.Response, error) { return g.Do(r, tailscaleAPIService) },
		Tag: func() string { return tag },
	})
}
