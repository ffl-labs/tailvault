// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// RecoveryResult is the POST /v1/system/operator-recovery body.
type RecoveryResult struct {
	PasskeysRevoked int `json:"passkeys_revoked"`
	SessionsRevoked int `json:"sessions_revoked"`
	// RegistrationExpiresAt closes the one-time registration window, which is
	// bound to this login and node and closes after Required new passkeys.
	RegistrationExpiresAt time.Time `json:"registration_expires_at"`
	Required              int       `json:"required"`
	// Recommended is how many passkeys the operator should end up with.
	Recommended int `json:"recommended"`
}

// Recover is the break-glass for an operator who lost every passkey. It is
// accepted only from a user-owned node whose login is in `operators` (tagged
// nodes and other users are refused before anything is attempted), is
// rate-limited per peer like unseal, and needs the vault's recovery kit: the
// kit is unwrapped and compared with the vault MK in constant time by
// Config.VerifyKit. On success every passkey and session of that operator is
// revoked and a RecoveryWindow registration window opens for this login and
// node. Nothing else re-opens registration once setup is done.
func (s *Service) Recover(r *http.Request, kit string) (RecoveryResult, error) {
	if err := sameOrigin(r); err != nil {
		return RecoveryResult{}, err
	}
	node, err := s.operatorNode(r)
	if err != nil {
		return RecoveryResult{}, err
	}
	peer := peerHost(r.RemoteAddr)
	if ok, wait := s.recLim.allow(peer, time.Now()); !ok {
		s.log.Warn("operator recovery rate limited", "peer", r.RemoteAddr, "node", node.NodeID)
		p := contract.NewProblem(contract.CodeRateLimited, "too many recovery attempts")
		p.RetryAfterS = wait
		return RecoveryResult{}, p
	}
	if strings.TrimSpace(kit) == "" {
		return RecoveryResult{}, contract.NewProblem(contract.CodeInvalidRequest, "body must be {\"recovery_kit\": \"...\"}")
	}
	if s.cfg.VerifyKit == nil {
		return RecoveryResult{}, contract.NewProblem(contract.CodeNotGranted, "operator recovery is not enabled")
	}
	ctx := r.Context()
	login := normLogin(node.Login)
	meta := map[string]any{"login": login, "node_id": node.NodeID, "node_name": node.NodeName, "peer": r.RemoteAddr}
	if err := s.cfg.VerifyKit(ctx, kit); err != nil {
		p := contract.AsProblem(err)
		if p.Code == contract.CodeSealed {
			return RecoveryResult{}, p
		}
		s.auditEvent(ctx, contract.Event{
			ActorType: contract.ActorNode, ActorID: node.NodeID, NodeID: node.NodeID,
			Action: "operator.recovery", Target: "operator " + login, Decision: "deny", Meta: meta,
		})
		s.notify("operator.recovery", node.NodeID, "Failed operator recovery attempt",
			"A wrong recovery kit was presented for "+login+" from node "+node.NodeName+" ("+r.RemoteAddr+").")
		return RecoveryResult{}, contract.NewProblem(contract.CodeInvalidRequest, "recovery kit rejected")
	}

	exp := s.now().Add(RecoveryWindow).UTC()
	rec, _ := json.Marshal(recoveryRecord{NodeID: node.NodeID, ExpiresAt: exp.Unix()})
	var res RecoveryResult
	var opID string
	err = s.cfg.Store.Tx(ctx, func(tx contract.Store) error {
		op, err := tx.GetOperatorByLogin(ctx, login)
		if err != nil {
			if !isNotFound(err) {
				return err
			}
			// No operator row yet (no passkey was ever registered, e.g. a
			// vault initialised by a version without a setup code): the kit
			// still opens the one-time registration window for this node.
			if err := tx.PutSystem(ctx, recoveryKey(login), rec); err != nil {
				return err
			}
			res = RecoveryResult{RegistrationExpiresAt: exp, Required: RequiredPasskeys, Recommended: RecommendedPasskeys}
			return nil
		}
		opID = op.ID
		pks, err := tx.ListPasskeys(ctx, op.ID)
		if err != nil {
			return err
		}
		for _, pk := range pks {
			if err := tx.DeletePasskey(ctx, pk.ID); err != nil {
				return err
			}
			if err := tx.PutSystem(ctx, flagsKey(pk.CredentialID), []byte{}); err != nil {
				return err
			}
		}
		n, err := tx.DeleteSessionsForPrincipal(ctx, op.ID)
		if err != nil {
			return err
		}
		// Setup is "not done" again: registration is governed by the window.
		if err := tx.PutSystem(ctx, setupDoneKey(op.ID), []byte{0}); err != nil {
			return err
		}
		if err := tx.PutSystem(ctx, recoveryKey(login), rec); err != nil {
			return err
		}
		res = RecoveryResult{PasskeysRevoked: len(pks), SessionsRevoked: n, RegistrationExpiresAt: exp, Required: RequiredPasskeys, Recommended: RecommendedPasskeys}
		return nil
	})
	if err != nil {
		return RecoveryResult{}, asProblem(err)
	}
	// Ceremonies begun before recovery must not complete after it.
	s.mu.Lock()
	for k, ch := range s.chal {
		if ch.login == login {
			delete(s.chal, k)
		}
	}
	s.mu.Unlock()

	meta["passkeys_revoked"], meta["sessions_revoked"], meta["window_expires_at"] = res.PasskeysRevoked, res.SessionsRevoked, exp.Format(time.RFC3339)
	s.auditEvent(ctx, contract.Event{
		ActorType: contract.ActorOperator, ActorID: firstNonEmpty(opID, login), NodeID: node.NodeID,
		Action: "operator.recovery", Target: "operator " + login, Decision: "allow", Meta: meta,
	})
	s.notify("operator.recovery", node.NodeID, "OPERATOR RECOVERY: all passkeys revoked",
		"The recovery kit was used from node "+node.NodeName+" ("+r.RemoteAddr+") for "+login+". "+
			itoa(res.PasskeysRevoked)+" passkey(s) and "+itoa(res.SessionsRevoked)+" session(s) were revoked; a registration window is open until "+exp.Format(time.RFC3339)+". If this was not you, treat the vault as compromised.")
	return res, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
