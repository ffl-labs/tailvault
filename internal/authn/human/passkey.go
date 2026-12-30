// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// BeginResult is the JSON body of every ceremony "begin" endpoint.
type BeginResult struct {
	ChallengeID string `json:"challenge_id"`
	Options     any    `json:"options"`
}

// RegisterResult is the body of register/finish.
type RegisterResult struct {
	Registered int `json:"registered"`
	Required   int `json:"required"`
	// Recommended is how many passkeys the operator should have; the console
	// suggests adding more until Registered reaches it.
	Recommended int `json:"recommended"`
}

// opUser adapts an operator and its stored passkeys to webauthn.User.
type opUser struct {
	op    contract.Operator
	creds []webauthn.Credential
}

func (u *opUser) WebAuthnID() []byte                         { return []byte(u.op.ID) }
func (u *opUser) WebAuthnName() string                       { return u.op.TailscaleLogin }
func (u *opUser) WebAuthnDisplayName() string                { return u.op.TailscaleLogin }
func (u *opUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// WebAuthn's backup-eligible check compares against the flags recorded at
// registration, but contract.Passkey has no column for them, so they live in
// the system table under this key (one raw flags byte per credential).
func flagsKey(credID []byte) string { return "passkey_flags/" + hex.EncodeToString(credID) }

func (s *Service) loadUser(ctx context.Context, op contract.Operator) (*opUser, error) {
	pks, err := s.cfg.Store.ListPasskeys(ctx, op.ID)
	if err != nil {
		return nil, contract.NewProblem(contract.CodeInternal, "")
	}
	u := &opUser{op: op}
	for _, pk := range pks {
		c := webauthn.Credential{
			ID:        pk.CredentialID,
			PublicKey: pk.PublicKey,
			Authenticator: webauthn.Authenticator{
				AAGUID:    pk.AAGUID,
				SignCount: pk.SignCount,
			},
		}
		if raw, err := s.cfg.Store.GetSystem(ctx, flagsKey(pk.CredentialID)); err == nil && len(raw) == 1 {
			c.Flags = webauthn.NewCredentialFlags(protocol.AuthenticatorFlags(raw[0]))
		}
		u.creds = append(u.creds, c)
	}
	return u, nil
}

func (s *Service) operatorByLogin(ctx context.Context, login string) (contract.Operator, bool, error) {
	op, err := s.cfg.Store.GetOperatorByLogin(ctx, normLogin(login))
	if errors.Is(err, contract.ErrNotFound) {
		return contract.Operator{}, false, nil
	}
	if err != nil {
		return contract.Operator{}, false, contract.NewProblem(contract.CodeInternal, "")
	}
	return op, true, nil
}

func descriptors(creds []webauthn.Credential) []protocol.CredentialDescriptor {
	out := make([]protocol.CredentialDescriptor, 0, len(creds))
	for _, c := range creds {
		out = append(out, c.Descriptor())
	}
	return out
}

// RegisterBegin starts a passkey registration for the operator behind r.
// Until RequiredPasskeys exist (first-run setup) any request from an operator
// node may register; afterwards the caller needs an operator session with a
// fresh step-up.
func (s *Service) RegisterBegin(r *http.Request, name string) (BeginResult, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return BeginResult{}, contract.NewProblem(contract.CodeInvalidRequest, "name is required (max 64 chars)")
	}
	node, err := s.operatorNode(r)
	if err != nil {
		return BeginResult{}, err
	}
	ctx := r.Context()
	login := normLogin(node.Login)
	op, exists, err := s.operatorByLogin(ctx, login)
	if err != nil {
		return BeginResult{}, err
	}
	if !exists {
		id, err := randToken()
		if err != nil {
			return BeginResult{}, contract.NewProblem(contract.CodeInternal, "")
		}
		op = contract.Operator{ID: "op_" + id[:22], TailscaleLogin: login}
	}
	u, err := s.loadUser(ctx, op)
	if err != nil {
		return BeginResult{}, err
	}
	mode, err := s.regGate(ctx, s.cfg.Store, op, exists, node, len(u.creds))
	if err != nil {
		return BeginResult{}, err
	}
	if mode == regSession {
		sc, err := s.Authenticate(r)
		if err != nil {
			return BeginResult{}, err
		}
		if sc.OperatorID != op.ID {
			return BeginResult{}, contract.NewProblem(contract.CodeNotGranted, "session belongs to another operator")
		}
		if err := s.RequireStepUp(sc); err != nil {
			return BeginResult{}, err
		}
	}
	creation, sd, err := s.wa.BeginRegistration(u, webauthn.WithExclusions(descriptors(u.creds)))
	if err != nil {
		return BeginResult{}, contract.NewProblem(contract.CodeInternal, "")
	}
	id, err := s.putChallenge(&challenge{kind: kindRegister, sd: *sd, nodeID: node.NodeID, login: login, opID: op.ID, name: name})
	if err != nil {
		return BeginResult{}, err
	}
	return BeginResult{ChallengeID: id, Options: creation}, nil
}

// RegisterFinish verifies the attestation, stores the passkey and reports how
// many are registered against how many are required.
func (s *Service) RegisterFinish(r *http.Request, challengeID string, credential json.RawMessage) (RegisterResult, error) {
	ch, err := s.takeChallenge(challengeID, kindRegister)
	if err != nil {
		return RegisterResult{}, err
	}
	node, err := s.operatorNode(r)
	if err != nil {
		return RegisterResult{}, err
	}
	if node.NodeID != ch.nodeID || normLogin(node.Login) != ch.login {
		return RegisterResult{}, contract.NewProblem(contract.CodeInvalidRequest, "ceremony started from a different node")
	}
	ctx := r.Context()
	parsed, err := protocol.ParseCredentialCreationResponseBytes(credential)
	if err != nil {
		return RegisterResult{}, contract.NewProblem(contract.CodeInvalidRequest, "malformed credential")
	}
	// Session checks use the main store handle, so they run before the Tx.
	authed := false
	if op, exists, oerr := s.operatorByLogin(ctx, ch.login); oerr != nil {
		return RegisterResult{}, oerr
	} else if exists {
		pks, lerr := s.cfg.Store.ListPasskeys(ctx, op.ID)
		if lerr != nil {
			return RegisterResult{}, contract.NewProblem(contract.CodeInternal, "")
		}
		mode, gerr := s.regGate(ctx, s.cfg.Store, op, true, node, len(pks))
		if gerr != nil {
			return RegisterResult{}, gerr
		}
		if mode == regSession {
			sc, aerr := s.Authenticate(r)
			if aerr != nil {
				return RegisterResult{}, aerr
			}
			if sc.OperatorID != op.ID {
				return RegisterResult{}, contract.NewProblem(contract.CodeNotGranted, "session belongs to another operator")
			}
			if serr := s.RequireStepUp(sc); serr != nil {
				return RegisterResult{}, serr
			}
			authed = true
		}
	}
	var result RegisterResult
	var added contract.Passkey
	err = s.cfg.Store.Tx(ctx, func(tx contract.Store) error {
		op, err := tx.GetOperatorByLogin(ctx, ch.login)
		exists := err == nil
		switch {
		case errors.Is(err, contract.ErrNotFound):
			op = contract.Operator{ID: ch.opID, TailscaleLogin: ch.login, CreatedAt: s.clk.Now().UTC()}
			if err := tx.CreateOperator(ctx, op); err != nil {
				return err
			}
		case err != nil:
			return err
		case op.ID != ch.opID:
			return contract.NewProblem(contract.CodeInvalidRequest, "operator changed during ceremony")
		}
		existing, err := tx.ListPasskeys(ctx, op.ID)
		if err != nil {
			return err
		}
		u := &opUser{op: op}
		for _, pk := range existing {
			u.creds = append(u.creds, webauthn.Credential{ID: pk.CredentialID})
		}
		// The gate is re-checked inside the transaction: if setup completed
		// (or a recovery window closed) since the pre-check, the finish is
		// refused / needs a session.
		mode, gerr := s.regGate(ctx, tx, op, exists, node, len(existing))
		if gerr != nil {
			return gerr
		}
		if mode == regSession && !authed {
			return contract.NewProblem(contract.CodeSessionExpired, "operator session required")
		}
		cred, err := s.wa.CreateCredential(&opUser{op: op, creds: u.creds}, ch.sd, parsed)
		if err != nil {
			return contract.NewProblem(contract.CodeInvalidRequest, "attestation rejected")
		}
		pkid, err := randToken()
		if err != nil {
			return err
		}
		added = contract.Passkey{
			ID: "pk_" + pkid[:22], OperatorID: op.ID, CredentialID: cred.ID, PublicKey: cred.PublicKey,
			SignCount: cred.Authenticator.SignCount, AAGUID: cred.Authenticator.AAGUID,
			Name: ch.name, CreatedAt: s.clk.Now().UTC(),
		}
		if err := tx.CreatePasskey(ctx, added); err != nil {
			if errors.Is(err, contract.ErrConflict) {
				return contract.NewProblem(contract.CodeInvalidRequest, "credential already registered")
			}
			return err
		}
		if err := tx.PutSystem(ctx, flagsKey(cred.ID), []byte{byte(cred.Flags.ProtocolValue())}); err != nil {
			return err
		}
		if len(existing)+1 >= RequiredPasskeys {
			// Setup is complete: from now on registering needs a session even
			// if passkeys are later removed.
			if err := tx.PutSystem(ctx, setupDoneKey(op.ID), []byte{1}); err != nil {
				return err
			}
		}
		result = RegisterResult{Registered: len(existing) + 1, Required: RequiredPasskeys, Recommended: RecommendedPasskeys}
		return nil
	})
	if err != nil {
		var p *contract.Problem
		if errors.As(err, &p) {
			return RegisterResult{}, err
		}
		return RegisterResult{}, contract.NewProblem(contract.CodeInternal, "")
	}
	s.auditEvent(ctx, contract.Event{
		ActorType: contract.ActorOperator, ActorID: added.OperatorID, NodeID: node.NodeID,
		Action: "operator.passkey.added", Target: "passkey " + added.ID, Decision: "allow",
		Meta: map[string]any{"passkey_id": added.ID, "name": added.Name, "aaguid": aaguidString(added.AAGUID),
			"model": aaguidModel(added.AAGUID), "registered": result.Registered, "required": result.Required, "login": ch.login},
	})
	return result, nil
}

// LoginBegin starts a discoverable-credential login. It is refused unless the
// node is an operator node and that operator has RequiredPasskeys
// registered (invalid_request until setup completes).
func (s *Service) LoginBegin(r *http.Request) (BeginResult, error) {
	node, err := s.operatorNode(r)
	if err != nil {
		return BeginResult{}, err
	}
	if err := s.setupComplete(r.Context(), node.Login); err != nil {
		return BeginResult{}, err
	}
	assertion, sd, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return BeginResult{}, contract.NewProblem(contract.CodeInternal, "")
	}
	id, err := s.putChallenge(&challenge{kind: kindLogin, sd: *sd, nodeID: node.NodeID, login: normLogin(node.Login)})
	if err != nil {
		return BeginResult{}, err
	}
	return BeginResult{ChallengeID: id, Options: assertion}, nil
}

func (s *Service) setupComplete(ctx context.Context, login string) error {
	op, exists, err := s.operatorByLogin(ctx, login)
	if err != nil {
		return err
	}
	n := 0
	done := false
	if exists {
		pks, err := s.cfg.Store.ListPasskeys(ctx, op.ID)
		if err != nil {
			return contract.NewProblem(contract.CodeInternal, "")
		}
		n = len(pks)
		done = n >= RequiredPasskeys || s.setupDone(ctx, s.cfg.Store, op.ID)
	}
	if !done || n < 1 {
		return contract.Problemf(contract.CodeInvalidRequest, "setup incomplete: register a passkey first (%d of %d required)", n, RequiredPasskeys)
	}
	return nil
}

// LoginFinish verifies the assertion and, on success, returns the session
// cookie to set. The passkey must belong to the operator who owns the
// requesting node; a passkey presented from someone else's node is refused.
func (s *Service) LoginFinish(r *http.Request, challengeID string, credential json.RawMessage) (*http.Cookie, error) {
	ch, err := s.takeChallenge(challengeID, kindLogin)
	if err != nil {
		return nil, err
	}
	node, err := s.operatorNode(r)
	if err != nil {
		return nil, err
	}
	if node.NodeID != ch.nodeID || normLogin(node.Login) != ch.login {
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "ceremony started from a different node")
	}
	ctx := r.Context()
	parsed, err := protocol.ParseCredentialRequestResponseBytes(credential)
	if err != nil {
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "malformed credential")
	}
	var user *opUser
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		// Authorisation is by the stored credential's owner, never by the
		// client-supplied user handle alone.
		pk, err := s.cfg.Store.GetPasskeyByCredentialID(ctx, rawID)
		if err != nil {
			return nil, err
		}
		if string(userHandle) != pk.OperatorID {
			return nil, errors.New("user handle mismatch")
		}
		ops, err := s.cfg.Store.ListOperators(ctx)
		if err != nil {
			return nil, err
		}
		for _, o := range ops {
			if o.ID == pk.OperatorID {
				user, err = s.loadUser(ctx, o)
				return user, err
			}
		}
		return nil, contract.ErrNotFound
	}
	_, cred, err := s.wa.ValidatePasskeyLogin(handler, ch.sd, parsed)
	if err != nil || user == nil {
		return nil, contract.NewProblem(contract.CodeNotGranted, "passkey assertion rejected")
	}
	if normLogin(user.op.TailscaleLogin) != ch.login {
		return nil, contract.NewProblem(contract.CodeNotGranted, "passkey does not belong to the operator of this node")
	}
	if err := s.setupComplete(ctx, user.op.TailscaleLogin); err != nil {
		return nil, err
	}
	if err := s.recordUse(ctx, user.op, cred); err != nil {
		return nil, err
	}
	return s.newSession(ctx, user.op, node, cred.ID)
}

// recordUse persists sign count and flags, refusing cloned authenticators.
func (s *Service) recordUse(ctx context.Context, op contract.Operator, cred *webauthn.Credential) error {
	if cred.Authenticator.CloneWarning {
		return contract.NewProblem(contract.CodeNotGranted, "authenticator sign counter went backwards")
	}
	pks, err := s.cfg.Store.ListPasskeys(ctx, op.ID)
	if err != nil {
		return contract.NewProblem(contract.CodeInternal, "")
	}
	for _, pk := range pks {
		if string(pk.CredentialID) == string(cred.ID) {
			err := s.cfg.Store.Tx(ctx, func(tx contract.Store) error {
				if err := tx.UpdatePasskeyUse(ctx, pk.ID, cred.Authenticator.SignCount, s.clk.Now().UTC()); err != nil {
					return err
				}
				return tx.PutSystem(ctx, flagsKey(cred.ID), []byte{byte(cred.Flags.ProtocolValue())})
			})
			if err != nil {
				return contract.NewProblem(contract.CodeInternal, "")
			}
			return nil
		}
	}
	return contract.NewProblem(contract.CodeNotGranted, "unknown credential")
}

// StepUpBegin starts a (non-discoverable) assertion restricted to the
// session operator's own passkeys.
func (s *Service) StepUpBegin(r *http.Request) (BeginResult, error) {
	return s.StepUpBeginExcluding(r, "")
}

// StepUpBeginExcluding is StepUpBegin with the passkey excludeID left out of
// the allowed credentials, so the UI can ask for "a different passkey" when
// removing one. The server separately refuses a removal whose step-up was made
// with the credential being removed; this only steers the authenticator prompt.
func (s *Service) StepUpBeginExcluding(r *http.Request, excludeID string) (BeginResult, error) {
	sc, err := s.Authenticate(r)
	if err != nil {
		return BeginResult{}, err
	}
	op, err := s.operatorByID(r.Context(), sc.OperatorID)
	if err != nil {
		return BeginResult{}, err
	}
	u, err := s.loadUser(r.Context(), op)
	if err != nil {
		return BeginResult{}, err
	}
	if excludeID != "" {
		pks, err := s.cfg.Store.ListPasskeys(r.Context(), op.ID)
		if err != nil {
			return BeginResult{}, contract.NewProblem(contract.CodeInternal, "")
		}
		var skip []byte
		for _, pk := range pks {
			if pk.ID == excludeID {
				skip = pk.CredentialID
			}
		}
		if skip == nil {
			return BeginResult{}, contract.NewProblem(contract.CodeNotFound, "passkey not found")
		}
		kept := u.creds[:0:0]
		for _, c := range u.creds {
			if !bytes.Equal(c.ID, skip) {
				kept = append(kept, c)
			}
		}
		if len(kept) == 0 {
			return BeginResult{}, contract.NewProblem(contract.CodeInvalidRequest, "no other passkey is registered")
		}
		u.creds = kept
	}
	assertion, sd, err := s.wa.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return BeginResult{}, contract.NewProblem(contract.CodeInternal, "")
	}
	ck, _ := r.Cookie(contract.OperatorCookie)
	id, err := s.putChallenge(&challenge{kind: kindStepUp, sd: *sd, nodeID: sc.NodeID, login: normLogin(sc.Login), opID: op.ID, sessKey: string(hashToken(ck.Value))})
	if err != nil {
		return BeginResult{}, err
	}
	return BeginResult{ChallengeID: id, Options: assertion}, nil
}

// StepUpFinish verifies the assertion and stamps the session's StepUpAt.
func (s *Service) StepUpFinish(r *http.Request, challengeID string, credential json.RawMessage) error {
	ch, err := s.takeChallenge(challengeID, kindStepUp)
	if err != nil {
		return err
	}
	sc, err := s.Authenticate(r)
	if err != nil {
		return err
	}
	ck, _ := r.Cookie(contract.OperatorCookie)
	if sc.OperatorID != ch.opID || subtle.ConstantTimeCompare(hashToken(ck.Value), []byte(ch.sessKey)) != 1 || sc.NodeID != ch.nodeID {
		return contract.NewProblem(contract.CodeInvalidRequest, "ceremony belongs to a different session")
	}
	ctx := r.Context()
	op, err := s.operatorByID(ctx, sc.OperatorID)
	if err != nil {
		return err
	}
	u, err := s.loadUser(ctx, op)
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(credential)
	if err != nil {
		return contract.NewProblem(contract.CodeInvalidRequest, "malformed credential")
	}
	cred, err := s.wa.ValidateLogin(u, ch.sd, parsed)
	if err != nil {
		return contract.NewProblem(contract.CodeNotGranted, "passkey assertion rejected")
	}
	if err := s.recordUse(ctx, op, cred); err != nil {
		return err
	}
	return s.markStepUp(ctx, hashToken(ck.Value), cred.ID)
}

func (s *Service) operatorByID(ctx context.Context, id string) (contract.Operator, error) {
	ops, err := s.cfg.Store.ListOperators(ctx)
	if err != nil {
		return contract.Operator{}, contract.NewProblem(contract.CodeInternal, "")
	}
	for _, o := range ops {
		if o.ID == id {
			return o, nil
		}
	}
	return contract.Operator{}, contract.NewProblem(contract.CodeSessionExpired, "operator no longer exists")
}
