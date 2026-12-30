// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// PasskeyInfo is one row of GET /v1/operator/passkeys. It is metadata only: no
// public key and no credential ID, just a short fingerprint (the first 6 bytes
// of SHA-256 of the credential ID) so two rows can be told apart.
type PasskeyInfo struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	AAGUID      string     `json:"aaguid,omitempty"`
	Model       string     `json:"model,omitempty"`
	Fingerprint string     `json:"fingerprint"`
	CreatedAt   time.Time  `json:"created_at"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	// Current marks the passkey behind the calling session ("this device").
	Current bool `json:"current"`
}

// PasskeyList is the GET /v1/operator/passkeys body.
type PasskeyList struct {
	Passkeys []PasskeyInfo `json:"passkeys"`
	// Recommended is the number of passkeys to keep registered.
	Recommended int    `json:"recommended"`
	Warning     string `json:"warning,omitempty"`
}

// RemoveResult is the DELETE /v1/operator/passkeys/{id} body.
type RemoveResult struct {
	Removed               string `json:"removed"`
	Remaining             int    `json:"remaining"`
	SessionsRevoked       int    `json:"sessions_revoked"`
	CurrentSessionRevoked bool   `json:"current_session_revoked"`
	Warning               string `json:"warning,omitempty"`
}

// SignOutResult is the POST /v1/operator/sessions/revoke-others body.
type SignOutResult struct {
	Revoked int `json:"revoked"`
}

func fingerprint(credID []byte) string {
	h := sha256.Sum256(credID)
	return hex.EncodeToString(h[:6])
}

func fewWarning(n int) string {
	switch {
	case n >= RecommendedPasskeys:
		return ""
	case n == 1:
		return "Only 1 passkey is registered. If you lose it, the recovery kit is the only way back in. Add a second passkey on a different device."
	default:
		return "No passkeys remain."
	}
}

func info(pk contract.Passkey, curCred []byte) PasskeyInfo {
	return PasskeyInfo{
		ID: pk.ID, Name: pk.Name, AAGUID: aaguidString(pk.AAGUID), Model: aaguidModel(pk.AAGUID),
		Fingerprint: fingerprint(pk.CredentialID), CreatedAt: pk.CreatedAt, LastUsedAt: pk.LastUsedAt,
		Current: len(curCred) > 0 && bytes.Equal(pk.CredentialID, curCred),
	}
}

// sameOrigin refuses cross-site state-changing requests (the cookie is
// SameSite=Strict; this is defence in depth, as in the api package).
func sameOrigin(r *http.Request) error {
	if v := r.Header.Get("Sec-Fetch-Site"); v == "cross-site" {
		return contract.NewProblem(contract.CodeNotGranted, "cross-site request refused")
	}
	if o := r.Header.Get("Origin"); o == "null" {
		return contract.NewProblem(contract.CodeNotGranted, "cross-origin request refused")
	} else if o != "" {
		u, err := url.Parse(o)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return contract.NewProblem(contract.CodeNotGranted, "cross-origin request refused")
		}
	}
	return nil
}

// stepUpFresh reports whether sess carries a fresh step-up (from the row the
// current transaction read, not from the request-start snapshot).
func (s *Service) stepUpFresh(sess contract.Session) error {
	c := contract.Caller{Kind: contract.CallerOperator}
	if sess.StepUpAt != nil {
		c.StepUpAt = sess.StepUpAt.Unix()
	}
	return CheckStepUp(c, s.now())
}

func cleanName(n string) (string, error) {
	n = strings.TrimSpace(n)
	if n == "" || len([]rune(n)) > 64 {
		return "", contract.NewProblem(contract.CodeInvalidRequest, "name is required (max 64 chars)")
	}
	for _, r := range n {
		if unicode.IsControl(r) {
			return "", contract.NewProblem(contract.CodeInvalidRequest, "name must not contain control characters")
		}
	}
	return n, nil
}

// ListPasskeys returns metadata for the session operator's passkeys.
func (s *Service) ListPasskeys(r *http.Request) (PasskeyList, error) {
	c, sess, _, err := s.authSession(r)
	if err != nil {
		return PasskeyList{}, err
	}
	pks, err := s.cfg.Store.ListPasskeys(r.Context(), c.OperatorID)
	if err != nil {
		return PasskeyList{}, contract.NewProblem(contract.CodeInternal, "")
	}
	out := PasskeyList{Passkeys: make([]PasskeyInfo, 0, len(pks)), Recommended: RecommendedPasskeys, Warning: fewWarning(len(pks))}
	for _, pk := range pks {
		out.Passkeys = append(out.Passkeys, info(pk, sess.CredID))
	}
	return out, nil
}

func (s *Service) ownedPasskey(ctx context.Context, st contract.Store, opID, id string) (contract.Passkey, []contract.Passkey, error) {
	pks, err := st.ListPasskeys(ctx, opID)
	if err != nil {
		return contract.Passkey{}, nil, contract.NewProblem(contract.CodeInternal, "")
	}
	for _, pk := range pks {
		if pk.ID == id {
			return pk, pks, nil
		}
	}
	// Another operator's passkey id is indistinguishable from a missing one.
	return contract.Passkey{}, pks, contract.NewProblem(contract.CodeNotFound, "passkey not found")
}

// RenamePasskey renames one of the session operator's passkeys (step-up).
func (s *Service) RenamePasskey(r *http.Request, id, name string) (PasskeyInfo, error) {
	if err := sameOrigin(r); err != nil {
		return PasskeyInfo{}, err
	}
	name, err := cleanName(name)
	if err != nil {
		return PasskeyInfo{}, err
	}
	c, sess, _, err := s.authSession(r)
	if err != nil {
		return PasskeyInfo{}, err
	}
	if err := s.RequireStepUp(c); err != nil {
		return PasskeyInfo{}, err
	}
	ctx := r.Context()
	pk, _, err := s.ownedPasskey(ctx, s.cfg.Store, c.OperatorID, id)
	if err != nil {
		return PasskeyInfo{}, err
	}
	if err := s.cfg.Store.RenamePasskey(ctx, pk.ID, name); err != nil {
		if isNotFound(err) {
			return PasskeyInfo{}, contract.NewProblem(contract.CodeNotFound, "passkey not found")
		}
		return PasskeyInfo{}, contract.NewProblem(contract.CodeInternal, "")
	}
	old := pk.Name
	pk.Name = name
	s.auditEvent(ctx, contract.Event{
		ActorType: contract.ActorOperator, ActorID: c.OperatorID, NodeID: c.NodeID,
		Action: "operator.passkey.renamed", Target: "passkey " + pk.ID, Decision: "allow",
		Meta: map[string]any{"passkey_id": pk.ID, "from": old, "to": name},
	})
	return info(pk, sess.CredID), nil
}

// RemovePasskey removes one of the session operator's passkeys. It needs a
// fresh step-up made with a DIFFERENT passkey than the one removed, refuses to
// remove the last passkey, and revokes every session that credential created
// or stepped up. The checks and the removal run in one transaction, re-reading
// the session row, so concurrent removals cannot both pass the last-passkey
// check and a step-up cannot be swapped between check and delete.
func (s *Service) RemovePasskey(r *http.Request, id string) (RemoveResult, error) {
	if err := sameOrigin(r); err != nil {
		return RemoveResult{}, err
	}
	c, _, h, err := s.authSession(r)
	if err != nil {
		return RemoveResult{}, err
	}
	ctx := r.Context()
	var res RemoveResult
	var removed contract.Passkey
	var stepCred []byte
	err = s.cfg.Store.Tx(ctx, func(tx contract.Store) error {
		sess, err := tx.GetSession(ctx, h)
		if err != nil {
			return contract.NewProblem(contract.CodeSessionExpired, "unknown session")
		}
		if err := s.stepUpFresh(sess); err != nil {
			return err
		}
		pk, pks, err := s.ownedPasskey(ctx, tx, c.OperatorID, id)
		if err != nil {
			return err
		}
		if len(pks) <= 1 {
			return contract.NewProblem(contract.CodeInvalidRequest, "cannot remove the last passkey")
		}
		if len(sess.StepUpCredID) == 0 || bytes.Equal(sess.StepUpCredID, pk.CredentialID) {
			return contract.NewProblem(contract.CodeStepUpRequired, "confirm with a different passkey than the one you are removing")
		}
		if err := tx.DeletePasskey(ctx, pk.ID); err != nil {
			return err
		}
		// The operator completed setup (it has a session), so keep registration
		// session-gated whatever the remaining count is.
		if err := tx.PutSystem(ctx, setupDoneKey(c.OperatorID), []byte{1}); err != nil {
			return err
		}
		if err := tx.PutSystem(ctx, flagsKey(pk.CredentialID), []byte{}); err != nil {
			return err
		}
		n, err := tx.DeleteSessionsForCredential(ctx, c.OperatorID, pk.CredentialID)
		if err != nil {
			return err
		}
		_, gerr := tx.GetSession(ctx, h)
		removed, stepCred = pk, sess.StepUpCredID
		res = RemoveResult{Removed: pk.ID, Remaining: len(pks) - 1, SessionsRevoked: n,
			CurrentSessionRevoked: isNotFound(gerr), Warning: fewWarning(len(pks) - 1)}
		return nil
	})
	if err != nil {
		return RemoveResult{}, asProblem(err)
	}
	s.auditEvent(ctx, contract.Event{
		ActorType: contract.ActorOperator, ActorID: c.OperatorID, NodeID: c.NodeID,
		Action: "operator.passkey.removed", Target: "passkey " + removed.ID, Decision: "allow",
		Meta: map[string]any{"passkey_id": removed.ID, "name": removed.Name, "fingerprint": fingerprint(removed.CredentialID),
			"authorised_by": fingerprint(stepCred), "remaining": res.Remaining, "sessions_revoked": res.SessionsRevoked},
	})
	s.notify("operator.passkey.removed", c.NodeID, "Passkey removed: "+removed.Name,
		"Operator "+c.Login+" removed a passkey; "+itoa(res.SessionsRevoked)+" session(s) revoked, "+itoa(res.Remaining)+" passkey(s) remain.")
	return res, nil
}

// SignOutEverywhere revokes every session of the operator except the current
// one (step-up).
func (s *Service) SignOutEverywhere(r *http.Request) (SignOutResult, error) {
	if err := sameOrigin(r); err != nil {
		return SignOutResult{}, err
	}
	c, _, h, err := s.authSession(r)
	if err != nil {
		return SignOutResult{}, err
	}
	if err := s.RequireStepUp(c); err != nil {
		return SignOutResult{}, err
	}
	n, err := s.cfg.Store.DeleteSessionsExcept(r.Context(), c.OperatorID, h)
	if err != nil {
		return SignOutResult{}, contract.NewProblem(contract.CodeInternal, "")
	}
	s.auditEvent(r.Context(), contract.Event{
		ActorType: contract.ActorOperator, ActorID: c.OperatorID, NodeID: c.NodeID,
		Action: "operator.sessions.revoked_others", Target: "operator " + c.Login, Decision: "allow",
		Meta: map[string]any{"revoked": n},
	})
	s.notify("operator.sessions.revoked_others", c.NodeID, "Signed out everywhere",
		"Operator "+c.Login+" signed out "+itoa(n)+" other session(s).")
	return SignOutResult{Revoked: n}, nil
}

func asProblem(err error) error { return contract.AsProblem(err) }

func itoa(n int) string { return strconv.Itoa(n) }
