// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

var _ contract.Authenticator = (*Service)(nil)

func (s *Service) cookie(token string, expires time.Time) *http.Cookie {
	return &http.Cookie{
		Name:     contract.OperatorCookie, // __Host-: Secure, Path=/, no Domain
		Value:    token,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		Secure:   !s.cfg.CookieInsecure,
		SameSite: http.SameSiteStrictMode,
	}
}

// newSession creates a session for op on node, created with credID. A fresh
// login is itself a fresh passkey assertion, so StepUpAt starts at now and
// StepUpCredID is the login credential. The credential must still exist
// inside the same transaction, so a session can never outlive (or race past)
// the removal of the passkey that produced it.
func (s *Service) newSession(ctx context.Context, op contract.Operator, node contract.Caller, credID []byte) (*http.Cookie, error) {
	tok, err := randToken()
	if err != nil {
		return nil, contract.NewProblem(contract.CodeInternal, "")
	}
	now := s.clk.Now().UTC()
	exp := now.Add(IdleTimeout)
	err = s.cfg.Store.Tx(ctx, func(tx contract.Store) error {
		if _, err := tx.GetPasskeyByCredentialID(ctx, credID); err != nil {
			if errors.Is(err, contract.ErrNotFound) {
				return contract.NewProblem(contract.CodeNotGranted, "passkey no longer registered")
			}
			return err
		}
		return tx.CreateSession(ctx, contract.Session{
			IDHash: hashToken(tok), Kind: contract.CallerOperator, PrincipalID: op.ID,
			NodeID: node.NodeID, StepUpAt: &now, ExpiresAt: exp, CreatedAt: now,
			CredID: credID, StepUpCredID: credID,
		})
	})
	if err != nil {
		var p *contract.Problem
		if errors.As(err, &p) {
			return nil, err
		}
		return nil, contract.NewProblem(contract.CodeInternal, "")
	}
	// The cookie lives to the absolute deadline: the server enforces the
	// sliding idle window, and nothing re-issues the cookie, so a shorter
	// Expires would cap every session below AbsoluteTimeout.
	return s.cookie(tok, now.Add(AbsoluteTimeout)), nil
}

// ClearCookie returns a cookie that deletes the session cookie.
func (s *Service) ClearCookie() *http.Cookie {
	c := s.cookie("", time.Unix(0, 0))
	c.MaxAge = -1
	return c
}

// Logout deletes the session behind r (idempotent).
func (s *Service) Logout(r *http.Request) error {
	ck, err := r.Cookie(contract.OperatorCookie)
	if err != nil || ck.Value == "" {
		return nil
	}
	if err := s.cfg.Store.DeleteSession(r.Context(), hashToken(ck.Value)); err != nil && !errors.Is(err, contract.ErrNotFound) {
		return contract.NewProblem(contract.CodeInternal, "")
	}
	return nil
}

// Authenticate turns the request into an operator Caller. It enforces, on
// every request: the node is still an operator node, the session cookie is
// valid (12h idle, 24h absolute), the session is bound to this node, and the
// operator's login is still in the operators config.
func (s *Service) Authenticate(r *http.Request) (contract.Caller, error) {
	c, _, _, err := s.authSession(r)
	return c, err
}

// authSession is Authenticate that also returns the session row and its hash
// (the passkey management endpoints need the credentials behind the session).
func (s *Service) authSession(r *http.Request) (contract.Caller, contract.Session, []byte, error) {
	node, err := s.operatorNode(r)
	if err != nil {
		return contract.Caller{}, contract.Session{}, nil, err
	}
	ck, err := r.Cookie(contract.OperatorCookie)
	if err != nil || ck.Value == "" {
		return contract.Caller{}, contract.Session{}, nil, contract.NewProblem(contract.CodeSessionExpired, "sign in with a passkey")
	}
	ctx := r.Context()
	h := hashToken(ck.Value)
	sess, err := s.cfg.Store.GetSession(ctx, h)
	if err != nil {
		return contract.Caller{}, contract.Session{}, nil, contract.NewProblem(contract.CodeSessionExpired, "unknown session")
	}
	now := s.clk.Now()
	if sess.Kind != contract.CallerOperator || !sess.ExpiresAt.After(now) || !sess.CreatedAt.Add(AbsoluteTimeout).After(now) {
		_ = s.cfg.Store.DeleteSession(ctx, h)
		return contract.Caller{}, contract.Session{}, nil, contract.NewProblem(contract.CodeSessionExpired, "session expired")
	}
	if sess.NodeID != node.NodeID {
		return contract.Caller{}, contract.Session{}, nil, contract.NewProblem(contract.CodeSessionExpired, "session is bound to another node")
	}
	op, err := s.operatorByID(ctx, sess.PrincipalID)
	if err != nil {
		return contract.Caller{}, contract.Session{}, nil, err
	}
	// operatorNode already matched node.Login against the config; the
	// session's operator must be that same login.
	if normLogin(op.TailscaleLogin) != normLogin(node.Login) {
		return contract.Caller{}, contract.Session{}, nil, contract.NewProblem(contract.CodeSessionExpired, "session belongs to another login")
	}
	// Defence in depth for passkey removal: a session whose login credential
	// is gone is dead even if a revocation raced with its creation.
	for _, cid := range [][]byte{sess.CredID, sess.StepUpCredID} {
		if len(cid) == 0 {
			continue
		}
		if _, perr := s.cfg.Store.GetPasskeyByCredentialID(ctx, cid); perr != nil {
			if errors.Is(perr, contract.ErrNotFound) {
				_ = s.cfg.Store.DeleteSession(ctx, h)
				return contract.Caller{}, contract.Session{}, nil, contract.NewProblem(contract.CodeSessionExpired, "passkey was removed")
			}
			return contract.Caller{}, contract.Session{}, nil, contract.NewProblem(contract.CodeInternal, "")
		}
	}
	if now.Sub(sess.ExpiresAt.Add(-IdleTimeout)) >= idleRefreshEvery {
		sess = s.slide(ctx, h, sess, now)
	}
	c := node
	c.Kind = contract.CallerOperator
	c.OperatorID = op.ID
	if sess.StepUpAt != nil {
		c.StepUpAt = sess.StepUpAt.Unix()
	}
	return c, sess, h, nil
}

// slide extends the idle expiry (never past the absolute limit). Best effort:
// on failure the existing session simply keeps its current expiry.
func (s *Service) slide(ctx context.Context, h []byte, old contract.Session, now time.Time) contract.Session {
	next := old
	next.ExpiresAt = minTime(now.Add(IdleTimeout), old.CreatedAt.Add(AbsoluteTimeout)).UTC()
	if s.rewrite(ctx, h, func(cur *contract.Session) { cur.ExpiresAt = next.ExpiresAt }) != nil {
		return old
	}
	return next
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// rewrite atomically replaces a session row (the Store has no update).
func (s *Service) rewrite(ctx context.Context, h []byte, mut func(*contract.Session)) error {
	return s.cfg.Store.Tx(ctx, func(tx contract.Store) error {
		cur, err := tx.GetSession(ctx, h)
		if err != nil {
			return err
		}
		mut(&cur)
		if err := tx.DeleteSession(ctx, h); err != nil {
			return err
		}
		cur.IDHash = h
		return tx.CreateSession(ctx, cur)
	})
}

// markStepUp stamps the session with a fresh assertion made by credID. The
// credential must still be registered inside the same transaction.
func (s *Service) markStepUp(ctx context.Context, h []byte, credID []byte) error {
	now := s.clk.Now().UTC()
	err := s.cfg.Store.Tx(ctx, func(tx contract.Store) error {
		if _, err := tx.GetPasskeyByCredentialID(ctx, credID); err != nil {
			return err
		}
		cur, err := tx.GetSession(ctx, h)
		if err != nil {
			return err
		}
		cur.StepUpAt, cur.StepUpCredID = &now, credID
		if err := tx.DeleteSession(ctx, h); err != nil {
			return err
		}
		cur.IDHash = h
		return tx.CreateSession(ctx, cur)
	})
	if err != nil {
		return contract.NewProblem(contract.CodeInternal, "")
	}
	return nil
}

// RequireStepUp is the helper for sensitive operations (reveal, export,
// policy apply, enrollment approve, raw static lease, recovery): it returns
// step_up_required unless c is an operator whose last passkey assertion is at
// most contract.StepUpTTL old by the Service clock.
func (s *Service) RequireStepUp(c contract.Caller) error {
	return CheckStepUp(c, s.clk.Now())
}

// CheckStepUp is RequireStepUp with an explicit clock reading, for callers
// that hold their own contract.Clock.
func CheckStepUp(c contract.Caller, now time.Time) error {
	if c.Kind != contract.CallerOperator {
		return contract.NewProblem(contract.CodeNotGranted, "operator session required")
	}
	if c.StepUpAt <= 0 {
		return contract.NewProblem(contract.CodeStepUpRequired, "confirm with your passkey")
	}
	age := now.Sub(time.Unix(c.StepUpAt, 0))
	if age < -contract.SignatureMaxSkew || age > contract.StepUpTTL {
		return contract.NewProblem(contract.CodeStepUpRequired, "confirm with your passkey")
	}
	return nil
}
