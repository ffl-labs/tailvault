// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	ap, err := remoteAddr(r)
	if err != nil {
		fail(w, err)
		return
	}
	var req contract.EnrollRequest
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	resp, err := s.cfg.Agents.Enroll(r.Context(), ap, req)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) createSession(w http.ResponseWriter, r *http.Request) {
	ap, err := remoteAddr(r)
	if err != nil {
		fail(w, err)
		return
	}
	var req contract.SessionRequest
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	resp, err := s.cfg.Agents.CreateSession(r.Context(), ap, req)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) whoami(w http.ResponseWriter, r *http.Request) {
	c, err := s.either(r)
	if err != nil {
		fail(w, err)
		return
	}
	pol := s.cfg.Policy.Current()
	out := contract.WhoAmI{
		Kind: c.Kind, Profile: c.Profile, Node: c.NodeName,
		Tags: nonNil(c.Tags), Services: []contract.ServiceCapability{}, Leases: []contract.LeaseCapability{},
	}
	if out.Node == "" {
		out.Node = c.NodeID
	}
	switch c.Kind {
	case contract.CallerAgent:
		out.Agent = c.AgentID
		out.Services = s.serviceCaps(r.Context(), pol, c)
		out.Leases = leaseCaps(pol, c)
		out.Secrets = secretwrite.Capabilities(pol, c)
		out.SessionExpiresAt = s.sessionExpiry(r)
	case contract.CallerOperator:
		out.Operator = c.OperatorID
		out.Services = s.serviceCaps(r.Context(), pol, c)
		if sess, ok := s.sessionByCookie(r); ok {
			t := sess
			out.SessionExpiresAt = &t
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) listServices(w http.ResponseWriter, r *http.Request) {
	c, err := s.either(r)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.serviceCaps(r.Context(), s.cfg.Policy.Current(), c))
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// serviceCaps summarises services for c. Agents see exactly their profile's
// grants; operators see every defined service (policy + stored) with no
// per-profile allow lists.
func (s *Server) serviceCaps(ctx context.Context, pol contract.Policy, c contract.Caller) []contract.ServiceCapability {
	out := []contract.ServiceCapability{}
	if c.Kind == contract.CallerAgent {
		prof, ok := pol.Profiles[c.Profile]
		if !ok {
			return out
		}
		for name, rules := range prof.Services {
			cap := contract.ServiceCapability{Name: name, BaseURL: s.cfg.BaseURL + "/b/" + name, Allowed: []string{}, NeedsApproval: []string{}}
			for _, rl := range rules.Allow {
				cap.Allowed = append(cap.Allowed, rl.Strings()...)
			}
			for _, rl := range rules.Approve {
				cap.NeedsApproval = append(cap.NeedsApproval, rl.Strings()...)
			}
			cap.Rate = rules.Rate.String()
			cap.Status = s.serviceStatus(ctx, pol, name)
			out = append(out, cap)
		}
	} else {
		names := map[string]bool{}
		for name := range pol.Services {
			names[name] = true
		}
		if recs, err := s.cfg.Store.ListServices(ctx); err == nil {
			for _, rec := range recs {
				names[rec.Name] = true
			}
		}
		for name := range names {
			path, _ := s.serviceSecret(ctx, pol, name)
			out = append(out, contract.ServiceCapability{Name: name, BaseURL: s.cfg.BaseURL + "/b/" + name, Allowed: []string{}, NeedsApproval: []string{},
				Secret: path, Status: s.serviceStatus(ctx, pol, name)})
		}
	}
	slices.SortFunc(out, func(a, b contract.ServiceCapability) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// serviceSecret returns the secret path a service is bound to (policy first,
// then the stored record) and whether the service defines one.
func (s *Server) serviceSecret(ctx context.Context, pol contract.Policy, name string) (string, bool) {
	if spec, ok := pol.Services[name]; ok {
		return spec.Secret, spec.Secret != ""
	}
	if rec, err := s.cfg.Store.GetServiceByName(ctx, name); err == nil {
		return rec.Spec.Secret, rec.Spec.Secret != ""
	}
	return "", false
}

// serviceStatus is ServiceStatusSecretMissing when the service's bound secret
// path has no secret, else "". A store error is not reported as missing.
func (s *Server) serviceStatus(ctx context.Context, pol contract.Policy, name string) string {
	path, ok := s.serviceSecret(ctx, pol, name)
	if !ok {
		return ""
	}
	sec, err := s.cfg.Store.GetSecretByPath(ctx, path)
	if errors.Is(err, contract.ErrNotFound) || (err == nil && !sec.Usable()) { // pending activation = not usable yet
		return contract.ServiceStatusSecretMissing
	}
	return ""
}

func leaseCaps(pol contract.Policy, c contract.Caller) []contract.LeaseCapability {
	out := []contract.LeaseCapability{}
	prof, ok := pol.Profiles[c.Profile]
	if !ok {
		return out
	}
	for name, l := range prof.Leases {
		out = append(out, contract.LeaseCapability{
			Name: name, Mode: l.Mode, TTL: l.TTL, Approve: l.Approve,
			Command: "tailvault run --lease " + name + " -- <command>",
		})
	}
	slices.SortFunc(out, func(a, b contract.LeaseCapability) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func hashToken(tok string) []byte { h := sha256.Sum256([]byte(tok)); return h[:] }

// sessionExpiry looks up the agent session behind r (already authenticated).
func (s *Server) sessionExpiry(r *http.Request) *time.Time {
	tok, ok := contract.ParseAuthorization(r.Header.Get("Authorization"))
	if !ok {
		return nil
	}
	sess, err := s.cfg.Store.GetSession(r.Context(), hashToken(tok))
	if err != nil {
		return nil
	}
	t := sess.ExpiresAt.UTC()
	return &t
}

// sessionByCookie returns the operator session's absolute expiry.
func (s *Server) sessionByCookie(r *http.Request) (time.Time, bool) {
	ck, err := r.Cookie(contract.OperatorCookie)
	if err != nil {
		return time.Time{}, false
	}
	sess, err := s.cfg.Store.GetSession(r.Context(), hashToken(ck.Value))
	if err != nil {
		return time.Time{}, false
	}
	return sess.ExpiresAt.UTC(), true
}
