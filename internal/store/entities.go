// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"log/slog"
	"strconv"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/store/sqlcgen"
)

func newID(prefix string) string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

// ---- system ----

func (s *Store) GetSystem(ctx context.Context, key string) ([]byte, error) {
	v, err := s.rq.GetSystem(ctx, key)
	return v, mapErr(err)
}

func (s *Store) PutSystem(ctx context.Context, key string, value []byte) error {
	if value == nil {
		value = []byte{}
	}
	return mapErr(s.wq.PutSystem(ctx, sqlcgen.PutSystemParams{Key: key, Value: value}))
}

// ---- operators ----

func (s *Store) CreateOperator(ctx context.Context, o contract.Operator) error {
	if err := okTimes(o.CreatedAt); err != nil {
		return err
	}
	if err := needID(o.ID); err != nil {
		return err
	}
	return mapErr(s.wq.CreateOperator(ctx, sqlcgen.CreateOperatorParams{ID: o.ID, TailscaleLogin: o.TailscaleLogin, CreatedAt: ts(o.CreatedAt)}))
}

func opFrom(r sqlcgen.Operator) contract.Operator {
	return contract.Operator{ID: r.ID, TailscaleLogin: r.TailscaleLogin, CreatedAt: fromTS(r.CreatedAt)}
}

func (s *Store) GetOperatorByLogin(ctx context.Context, login string) (contract.Operator, error) {
	r, err := s.rq.GetOperatorByLogin(ctx, login)
	if err != nil {
		return contract.Operator{}, mapErr(err)
	}
	return opFrom(r), nil
}

func (s *Store) ListOperators(ctx context.Context) ([]contract.Operator, error) {
	rs, err := s.rq.ListOperators(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	var out []contract.Operator
	for _, r := range rs {
		out = append(out, opFrom(r))
	}
	return out, nil
}

// ---- passkeys ----

func pkFrom(r sqlcgen.Passkey) contract.Passkey {
	return contract.Passkey{ID: r.ID, OperatorID: r.OperatorID, CredentialID: r.CredentialID, PublicKey: r.PublicKey,
		SignCount: uint32(r.SignCount), AAGUID: r.Aaguid, Name: r.Name, CreatedAt: fromTS(r.CreatedAt), LastUsedAt: fromTSp(r.LastUsedAt)}
}

func (s *Store) CreatePasskey(ctx context.Context, p contract.Passkey) error {
	if err := okTimes(p.CreatedAt, p.LastUsedAt); err != nil {
		return err
	}
	if err := needID(p.ID); err != nil {
		return err
	}
	return mapErr(s.wq.CreatePasskey(ctx, sqlcgen.CreatePasskeyParams{ID: p.ID, OperatorID: p.OperatorID, CredentialID: nz(p.CredentialID),
		PublicKey: nz(p.PublicKey), SignCount: int64(p.SignCount), Aaguid: p.AAGUID, Name: p.Name, CreatedAt: ts(p.CreatedAt), LastUsedAt: tsp(p.LastUsedAt)}))
}

func (s *Store) GetPasskeyByCredentialID(ctx context.Context, credentialID []byte) (contract.Passkey, error) {
	r, err := s.rq.GetPasskeyByCredentialID(ctx, credentialID)
	if err != nil {
		return contract.Passkey{}, mapErr(err)
	}
	return pkFrom(r), nil
}

func (s *Store) ListPasskeys(ctx context.Context, operatorID string) ([]contract.Passkey, error) {
	rs, err := s.rq.ListPasskeys(ctx, operatorID)
	if err != nil {
		return nil, mapErr(err)
	}
	var out []contract.Passkey
	for _, r := range rs {
		out = append(out, pkFrom(r))
	}
	return out, nil
}

func (s *Store) UpdatePasskeyUse(ctx context.Context, id string, signCount uint32, usedAt time.Time) error {
	if err := okTimes(usedAt); err != nil {
		return err
	}
	return rowsOrNotFound(s.wq.UpdatePasskeyUse(ctx, sqlcgen.UpdatePasskeyUseParams{ID: id, SignCount: int64(signCount), UsedAt: tsp(&usedAt)}))
}

func (s *Store) DeletePasskey(ctx context.Context, id string) error {
	return rowsOrNotFound(s.wq.DeletePasskey(ctx, id))
}

// ---- profiles ----

// UpsertProfile inserts or updates by name. An empty ID gets a generated one;
// an existing profile keeps its ID (agents reference it).
func (s *Store) UpsertProfile(ctx context.Context, p contract.Profile) error {
	if p.ID == "" {
		p.ID = newID("prf")
	}
	return mapErr(s.wq.UpsertProfile(ctx, sqlcgen.UpsertProfileParams{ID: p.ID, Name: p.Name, PolicyVersion: int64(p.PolicyVersion)}))
}

func (s *Store) GetProfileByName(ctx context.Context, name string) (contract.Profile, error) {
	r, err := s.rq.GetProfileByName(ctx, name)
	if err != nil {
		return contract.Profile{}, mapErr(err)
	}
	return contract.Profile{ID: r.ID, Name: r.Name, PolicyVersion: int(r.PolicyVersion)}, nil
}

func (s *Store) ListProfiles(ctx context.Context) ([]contract.Profile, error) {
	rs, err := s.rq.ListProfiles(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	var out []contract.Profile
	for _, r := range rs {
		out = append(out, contract.Profile{ID: r.ID, Name: r.Name, PolicyVersion: int(r.PolicyVersion)})
	}
	return out, nil
}

// ---- agents ----

type agentRow struct {
	sqlcgen.Agent
	profileName string
}

func agentFrom(r agentRow) (contract.Agent, error) {
	a := contract.Agent{ID: r.ID, ProfileID: r.ProfileID, Profile: r.profileName, Name: r.Name, NodeID: r.NodeID, NodeName: r.NodeName,
		PubKeyEd25519: r.PubkeyEd25519, Fingerprint: r.Fingerprint, Status: contract.AgentStatus(r.Status), EnrolledBy: r.EnrolledBy,
		ExpiresAt: fromTSp(r.ExpiresAt), CreatedAt: fromTS(r.CreatedAt), LastSeenAt: fromTSp(r.LastSeenAt),
		Origin: contract.AgentOrigin(r.Origin), BindUntil: fromTSp(r.BindUntil)}
	return a, fromJSON(r.TagsJson, &a.Tags)
}

func (s *Store) CreateAgent(ctx context.Context, a contract.Agent) error {
	if err := okTimes(a.ExpiresAt, a.CreatedAt, a.LastSeenAt, a.BindUntil); err != nil {
		return err
	}
	if err := needID(a.ID); err != nil {
		return err
	}
	tags, err := toJSON(a.Tags)
	if err != nil {
		return err
	}
	return mapErr(s.wq.CreateAgent(ctx, sqlcgen.CreateAgentParams{ID: a.ID, ProfileID: a.ProfileID, Name: a.Name, NodeID: a.NodeID,
		NodeName: a.NodeName, TagsJson: tags, PubkeyEd25519: nz(a.PubKeyEd25519), Fingerprint: a.Fingerprint, Status: string(a.Status),
		EnrolledBy: a.EnrolledBy, ExpiresAt: tsp(a.ExpiresAt), CreatedAt: ts(a.CreatedAt), LastSeenAt: tsp(a.LastSeenAt),
		Origin: originOrLegacy(a.Origin), BindUntil: tsp(a.BindUntil)}))
}

func (s *Store) GetAgent(ctx context.Context, id string) (contract.Agent, error) {
	r, err := s.rq.GetAgent(ctx, id)
	if err != nil {
		return contract.Agent{}, mapErr(err)
	}
	return agentFrom(agentRow{sqlcgen.Agent{ID: r.ID, ProfileID: r.ProfileID, Name: r.Name, NodeID: r.NodeID, NodeName: r.NodeName,
		TagsJson: r.TagsJson, PubkeyEd25519: r.PubkeyEd25519, Fingerprint: r.Fingerprint, Status: r.Status, EnrolledBy: r.EnrolledBy,
		ExpiresAt: r.ExpiresAt, CreatedAt: r.CreatedAt, LastSeenAt: r.LastSeenAt, Origin: r.Origin, BindUntil: r.BindUntil}, r.ProfileName})
}

func (s *Store) GetAgentByFingerprint(ctx context.Context, fp string) (contract.Agent, error) {
	r, err := s.rq.GetAgentByFingerprint(ctx, fp)
	if err != nil {
		return contract.Agent{}, mapErr(err)
	}
	return agentFrom(agentRow{sqlcgen.Agent{ID: r.ID, ProfileID: r.ProfileID, Name: r.Name, NodeID: r.NodeID, NodeName: r.NodeName,
		TagsJson: r.TagsJson, PubkeyEd25519: r.PubkeyEd25519, Fingerprint: r.Fingerprint, Status: r.Status, EnrolledBy: r.EnrolledBy,
		ExpiresAt: r.ExpiresAt, CreatedAt: r.CreatedAt, LastSeenAt: r.LastSeenAt, Origin: r.Origin, BindUntil: r.BindUntil}, r.ProfileName})
}

func (s *Store) ListAgents(ctx context.Context, f contract.AgentFilter) ([]contract.Agent, error) {
	rs, err := s.rq.ListAgents(ctx, sqlcgen.ListAgentsParams{Status: string(f.Status), ProfileID: f.ProfileID, NodeID: f.NodeID})
	if err != nil {
		return nil, mapErr(err)
	}
	var out []contract.Agent
	for _, r := range rs {
		a, err := agentFrom(agentRow{sqlcgen.Agent{ID: r.ID, ProfileID: r.ProfileID, Name: r.Name, NodeID: r.NodeID, NodeName: r.NodeName,
			TagsJson: r.TagsJson, PubkeyEd25519: r.PubkeyEd25519, Fingerprint: r.Fingerprint, Status: r.Status, EnrolledBy: r.EnrolledBy,
			ExpiresAt: r.ExpiresAt, CreatedAt: r.CreatedAt, LastSeenAt: r.LastSeenAt, Origin: r.Origin, BindUntil: r.BindUntil}, r.ProfileName})
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

func (s *Store) UpdateAgentStatus(ctx context.Context, id string, st contract.AgentStatus, by string) error {
	return rowsOrNotFound(s.wq.UpdateAgentStatus(ctx, sqlcgen.UpdateAgentStatusParams{ID: id, Status: string(st), EnrolledBy: by}))
}

// BindAgentNode is the M8 compare-and-set: an empty node_id becomes nodeID, once. The
// unique index agents_enrollment_node turns a node that already carries an
// enrollment agent into ErrConflict.
func (s *Store) BindAgentNode(ctx context.Context, id, nodeID, nodeName string) error {
	if err := needID(id); err != nil {
		return err
	}
	if nodeID == "" {
		return contract.NewProblem(contract.CodeInvalidRequest, "empty node id")
	}
	n, err := s.wq.BindAgentNode(ctx, sqlcgen.BindAgentNodeParams{ID: id, NodeID: nodeID, NodeName: nodeName})
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		if _, gerr := s.wq.GetAgent(ctx, id); gerr != nil {
			return mapErr(gerr)
		}
		return contract.ErrConflict
	}
	return nil
}

// SetAgentProfile is the split_profile compare-and-set: profile_id moves from the
// row of fromProfile to the row of toProfile only while the agent still points at
// fromProfile and is enrollment-origin.
func (s *Store) SetAgentProfile(ctx context.Context, agentID, fromProfile, toProfile string) error {
	if err := needID(agentID); err != nil {
		return err
	}
	ag, err := s.wq.GetAgent(ctx, agentID)
	if err != nil {
		return mapErr(err)
	}
	if contract.AgentOrigin(ag.Origin) != contract.AgentOriginEnrollment {
		return contract.NewProblem(contract.CodeInvalidRequest, "only an enrollment-origin agent can be moved to another profile; a legacy agent is bound by a tailnet ACL grant")
	}
	from, err := s.wq.GetProfileByName(ctx, fromProfile)
	if err != nil {
		return mapErr(err)
	}
	to, err := s.wq.GetProfileByName(ctx, toProfile)
	if err != nil {
		if errors.Is(mapErr(err), contract.ErrNotFound) {
			return contract.ErrConflict
		}
		return mapErr(err)
	}
	n, err := s.wq.SetAgentProfile(ctx, sqlcgen.SetAgentProfileParams{ID: agentID, FromProfileID: from.ID, ToProfileID: to.ID})
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		return contract.ErrConflict
	}
	return nil
}

func (s *Store) TouchAgent(ctx context.Context, id string, at time.Time) error {
	if err := okTimes(at); err != nil {
		return err
	}
	return rowsOrNotFound(s.wq.TouchAgent(ctx, sqlcgen.TouchAgentParams{ID: id, At: tsp(&at)}))
}

// ---- sessions ----

func (s *Store) CreateSession(ctx context.Context, ss contract.Session) error {
	if err := okTimes(ss.StepUpAt, ss.ExpiresAt, ss.CreatedAt); err != nil {
		return err
	}
	if len(ss.IDHash) == 0 {
		return contract.NewProblem(contract.CodeInvalidRequest, "empty session id hash")
	}
	return mapErr(s.wq.CreateSession(ctx, sqlcgen.CreateSessionParams{IDHash: ss.IDHash, Kind: string(ss.Kind), PrincipalID: ss.PrincipalID,
		NodeID: ss.NodeID, KeyFp: ss.KeyFP, StepUpAt: tsp(ss.StepUpAt), ExpiresAt: ts(ss.ExpiresAt), CreatedAt: ts(ss.CreatedAt),
		CredID: nilIfEmpty(ss.CredID), StepUpCredID: nilIfEmpty(ss.StepUpCredID)}))
}

func nilIfEmpty(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

func (s *Store) DeleteSessionsForCredential(ctx context.Context, operatorID string, credID []byte) (int, error) {
	if len(credID) == 0 {
		return 0, contract.NewProblem(contract.CodeInvalidRequest, "empty credential id")
	}
	n, err := s.wq.DeleteSessionsForCredential(ctx, sqlcgen.DeleteSessionsForCredentialParams{PrincipalID: operatorID, CredID: credID})
	return int(n), mapErr(err)
}

func (s *Store) DeleteSessionsExcept(ctx context.Context, principalID string, keep []byte) (int, error) {
	n, err := s.wq.DeleteSessionsExcept(ctx, sqlcgen.DeleteSessionsExceptParams{PrincipalID: principalID, Keep: keep})
	return int(n), mapErr(err)
}

func (s *Store) RenamePasskey(ctx context.Context, id, name string) error {
	return rowsOrNotFound(s.wq.RenamePasskey(ctx, sqlcgen.RenamePasskeyParams{ID: id, Name: name}))
}

func (s *Store) GetSession(ctx context.Context, idHash []byte) (contract.Session, error) {
	r, err := s.rq.GetSession(ctx, idHash)
	if err != nil {
		return contract.Session{}, mapErr(err)
	}
	return contract.Session{IDHash: r.IDHash, Kind: contract.CallerKind(r.Kind), PrincipalID: r.PrincipalID, NodeID: r.NodeID, KeyFP: r.KeyFp,
		StepUpAt: fromTSp(r.StepUpAt), ExpiresAt: fromTS(r.ExpiresAt), CreatedAt: fromTS(r.CreatedAt),
		CredID: r.CredID, StepUpCredID: r.StepUpCredID}, nil
}

func (s *Store) DeleteSession(ctx context.Context, idHash []byte) error {
	return rowsOrNotFound(s.wq.DeleteSession(ctx, idHash))
}

func (s *Store) DeleteSessionsForPrincipal(ctx context.Context, principalID string) (int, error) {
	n, err := s.wq.DeleteSessionsForPrincipal(ctx, principalID)
	return int(n), mapErr(err)
}

func (s *Store) DeleteExpiredSessions(ctx context.Context, now time.Time) (int, error) {
	if err := okTimes(now); err != nil {
		return 0, err
	}
	n, err := s.wq.DeleteExpiredSessions(ctx, ts(now))
	return int(n), mapErr(err)
}

// ---- secrets ----

func secFrom(r sqlcgen.Secret) (contract.Secret, error) {
	sec := contract.Secret{ID: r.ID, Path: r.Path, Kind: contract.SecretKind(r.Kind), CurrentVersion: int(r.CurrentVersion),
		Origin: contract.SecretOrigin(r.Origin), CreatedBy: r.CreatedBy,
		RotatedAt: fromTSp(r.RotatedAt), CreatedAt: fromTS(r.CreatedAt)}
	return sec, fromJSON(r.MetadataJson, &sec.Metadata)
}

func verFrom(r sqlcgen.SecretVersion) contract.SecretVersion {
	return contract.SecretVersion{SecretID: r.SecretID, Version: int(r.Version), AADHash: r.AadHash, CreatedBy: r.CreatedBy, CreatedAt: fromTS(r.CreatedAt),
		Status: contract.VersionStatus(r.Status), Fingerprint: r.Fingerprint, ApprovalID: r.ApprovalID, AADVersion: int(r.AadVersion), WriterProfile: r.WriterProfile,
		Envelope: contract.Envelope{Version: uint8(r.EnvVersion), KeyID: r.KeyID, WrappedDEK: r.DekWrapped, Nonce: r.Nonce, Ciphertext: r.Ciphertext}}
}

func insertVersion(ctx context.Context, q *sqlcgen.Queries, v contract.SecretVersion) error {
	return mapErr(q.InsertSecretVersion(ctx, sqlcgen.InsertSecretVersionParams{SecretID: v.SecretID, Version: int64(v.Version),
		EnvVersion: int64(v.Envelope.Version), KeyID: v.Envelope.KeyID, DekWrapped: nz(v.Envelope.WrappedDEK), Nonce: nz(v.Envelope.Nonce),
		Ciphertext: nz(v.Envelope.Ciphertext), AadHash: nz(v.AADHash), CreatedBy: v.CreatedBy, CreatedAt: ts(v.CreatedAt),
		Status: string(statusOr(v.Status)), Fingerprint: v.Fingerprint, ApprovalID: v.ApprovalID,
		AadVersion: int64(max(v.AADVersion, 1)), WriterProfile: v.WriterProfile}))
}

func statusOr(s contract.VersionStatus) contract.VersionStatus {
	if s == "" {
		return contract.VersionActive
	}
	return s
}

// nz maps nil to an empty slice: NOT NULL BLOB columns reject NULL.
func nz(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

func (s *Store) CreateSecret(ctx context.Context, sec contract.Secret, v contract.SecretVersion) error {
	if err := okTimes(sec.RotatedAt, sec.CreatedAt, v.CreatedAt); err != nil {
		return err
	}
	if err := needID(sec.ID); err != nil {
		return err
	}
	if v.Version != 1 {
		return contract.NewProblem(contract.CodeInvalidRequest, "first version must be 1")
	}
	meta, err := toJSON(sec.Metadata)
	if err != nil {
		return err
	}
	v.SecretID = sec.ID
	if sec.Origin == "" {
		sec.Origin = contract.OriginOperator
	}
	cur := int64(1)
	if v.Status == contract.VersionPending {
		cur = 0 // pending activation: nothing is current yet
	}
	return s.Tx(ctx, func(tx contract.Store) error {
		q := tx.(*Store).wq
		if err := mapErr(q.CreateSecret(ctx, sqlcgen.CreateSecretParams{ID: sec.ID, Path: sec.Path, Kind: string(sec.Kind),
			CurrentVersion: cur, Origin: string(sec.Origin), CreatedBy: sec.CreatedBy,
			RotatedAt: tsp(sec.RotatedAt), CreatedAt: ts(sec.CreatedAt), MetadataJson: meta})); err != nil {
			return err
		}
		return insertVersion(ctx, q, v)
	})
}

func (s *Store) GetSecret(ctx context.Context, id string) (contract.Secret, error) {
	r, err := s.rq.GetSecret(ctx, id)
	if err != nil {
		return contract.Secret{}, mapErr(err)
	}
	return secFrom(r)
}

func (s *Store) GetSecretByPath(ctx context.Context, path string) (contract.Secret, error) {
	r, err := s.rq.GetSecretByPath(ctx, path)
	if err != nil {
		return contract.Secret{}, mapErr(err)
	}
	return secFrom(r)
}

func (s *Store) ListSecrets(ctx context.Context, pathPrefix string) ([]contract.Secret, error) {
	rs, err := s.rq.ListSecrets(ctx, pathPrefix)
	if err != nil {
		return nil, mapErr(err)
	}
	var out []contract.Secret
	for _, r := range rs {
		sec, err := secFrom(r)
		if err != nil {
			return nil, err
		}
		out = append(out, sec)
	}
	return out, nil
}

// addVersion appends v when v.Version == max(version)+1. The max is read in
// the same (single-writer) transaction as the insert, so two racing writers
// cannot both succeed; the primary key is the second line of defence.
func (s *Store) addVersion(ctx context.Context, v contract.SecretVersion, pending bool) error {
	if err := okTimes(v.CreatedAt); err != nil {
		return err
	}
	return s.Tx(ctx, func(tx contract.Store) error {
		q := tx.(*Store).wq
		if _, err := q.GetSecret(ctx, v.SecretID); err != nil {
			return mapErr(err) // ErrNotFound for an unknown secret
		}
		max, err := q.MaxSecretVersion(ctx, v.SecretID)
		if err != nil {
			return mapErr(err)
		}
		if int64(v.Version) != max+1 {
			return contract.ErrConflict
		}
		if pending {
			v.Status = contract.VersionPending
		} else {
			v.Status = contract.VersionActive
		}
		if err := insertVersion(ctx, q, v); err != nil { // unique index: one pending per secret
			return err
		}
		if !pending {
			if _, err := q.SetCurrentSecretVersion(ctx, sqlcgen.SetCurrentSecretVersionParams{ID: v.SecretID, Version: int64(v.Version), RotatedAt: tsp(&v.CreatedAt)}); err != nil {
				return mapErr(err)
			}
		}
		return nil
	})
}

// AddSecretVersion appends v as the new current version.
func (s *Store) AddSecretVersion(ctx context.Context, v contract.SecretVersion) error {
	return s.addVersion(ctx, v, false)
}

// AddPendingSecretVersion appends v pending activation; current is unchanged.
func (s *Store) AddPendingSecretVersion(ctx context.Context, v contract.SecretVersion) error {
	return s.addVersion(ctx, v, true)
}

// ActivateSecretVersion makes an existing, non-rejected version current.
func (s *Store) ActivateSecretVersion(ctx context.Context, secretID string, version int, at time.Time) error {
	if err := okTimes(at); err != nil {
		return err
	}
	return s.Tx(ctx, func(tx contract.Store) error {
		q := tx.(*Store).wq
		v, err := q.GetSecretVersion(ctx, sqlcgen.GetSecretVersionParams{SecretID: secretID, Version: int64(version)})
		if err != nil {
			return mapErr(err)
		}
		switch contract.VersionStatus(v.Status) {
		case contract.VersionRejected:
			return contract.ErrConflict
		case contract.VersionPending:
			if _, err := q.SetSecretVersionStatus(ctx, sqlcgen.SetSecretVersionStatusParams{
				SecretID: secretID, Version: int64(version), Status: string(contract.VersionActive), FromStatus: string(contract.VersionPending)}); err != nil {
				return mapErr(err)
			}
		}
		if _, err := q.SetCurrentSecretVersion(ctx, sqlcgen.SetCurrentSecretVersionParams{ID: secretID, Version: int64(version), RotatedAt: tsp(&at)}); err != nil {
			return mapErr(err)
		}
		return nil
	})
}

// RejectSecretVersion marks a pending version rejected.
func (s *Store) RejectSecretVersion(ctx context.Context, secretID string, version int) error {
	n, err := s.wq.SetSecretVersionStatus(ctx, sqlcgen.SetSecretVersionStatusParams{
		SecretID: secretID, Version: int64(version), Status: string(contract.VersionRejected), FromStatus: string(contract.VersionPending)})
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		if _, err := s.wq.GetSecretVersion(ctx, sqlcgen.GetSecretVersionParams{SecretID: secretID, Version: int64(version)}); err != nil {
			return mapErr(err)
		}
		return contract.ErrConflict
	}
	return nil
}

func (s *Store) GetSecretVersion(ctx context.Context, secretID string, version int) (contract.SecretVersion, error) {
	r, err := s.rq.GetSecretVersion(ctx, sqlcgen.GetSecretVersionParams{SecretID: secretID, Version: int64(version)})
	if err != nil {
		return contract.SecretVersion{}, mapErr(err)
	}
	return verFrom(r), nil
}

func (s *Store) ListSecretVersions(ctx context.Context, secretID string) ([]contract.SecretVersion, error) {
	rs, err := s.rq.ListSecretVersions(ctx, secretID)
	if err != nil {
		return nil, mapErr(err)
	}
	var out []contract.SecretVersion
	for _, r := range rs {
		out = append(out, verFrom(r))
	}
	return out, nil
}

func (s *Store) PruneSecretVersions(ctx context.Context, cutoff time.Time) (int, error) {
	if err := okTimes(cutoff); err != nil {
		return 0, err
	}
	n, err := s.wq.PruneSecretVersions(ctx, ts(cutoff))
	return int(n), mapErr(err)
}

// ReapSupersededVersions deletes superseded versions whose rollback window
// (secrets.rotated_at + window) ended before cutoff (STORE-3). The current and
// pending versions are kept. The WAL is truncated afterwards so the page
// images that held the purged ciphertext do not linger in the -wal file.
func (s *Store) ReapSupersededVersions(ctx context.Context, cutoff time.Time) (int, error) {
	if err := okTimes(cutoff); err != nil {
		return 0, err
	}
	n, err := s.wq.ReapSupersededVersions(ctx, ts(cutoff))
	if n > 0 {
		s.scrubWAL()
	}
	return int(n), mapErr(err)
}

// scrubWAL folds the write-ahead log into the main file and truncates it.
// secure_delete zeroes freed content in the page that is written, but the
// previous page image stays in the WAL until its frames are overwritten, so
// deletes truncate it. Inside a transaction it only records that a truncate
// is owed; Tx runs it once after the commit.
//
// The checkpoint can return busy (a reader holds the log) without truncating,
// so the result row is read and the call retried. A checkpoint that stays busy
// is logged: the data is ciphertext, and the next delete or Close truncates it.
func (s *Store) scrubWAL() {
	if s.inTx {
		if s.owed != nil {
			*s.owed = true
		}
		return
	}
	ctx := context.Background()
	// A dedicated connection with a short busy timeout bounds the whole call
	// to about a second; the pool has one writer connection, so everything
	// else that writes waits behind this. The normal timeout is restored on
	// every return.
	conn, err := s.w.Conn(ctx)
	if err != nil {
		slog.Warn("store: write-ahead log not truncated after delete", "err", err)
		return
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout="+strconv.Itoa(int(walScrubBusy/time.Millisecond))); err != nil {
		slog.Warn("store: write-ahead log not truncated after delete", "err", err)
		return
	}
	defer func() {
		if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout="+strconv.Itoa(busyTimeout)); err != nil {
			// Do not return a connection with the short timeout to the pool.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}()
	var busy, logFrames, done int
	for i := 0; i < walScrubTries; i++ {
		busy = 1
		if err := conn.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logFrames, &done); err == nil && busy == 0 {
			return
		}
		time.Sleep(walScrubWait)
	}
	slog.Warn("store: write-ahead log not truncated after delete; a reader kept it busy", "busy", busy, "log_frames", logFrames, "checkpointed", done)
}

const walScrubTries = 5

var walScrubWait = 20 * time.Millisecond

// walScrubBusy is how long one checkpoint try waits for readers: five tries
// stay under about a second in total.
const walScrubBusy = 150 * time.Millisecond

// ReplaceSecretEnvelope overwrites the envelope and fingerprint of one
// version (MK rotation). Nothing else about the row changes.
func (s *Store) ReplaceSecretEnvelope(ctx context.Context, secretID string, version int, env contract.Envelope, fingerprint string) error {
	return rowsOrNotFound(s.wq.ReplaceSecretEnvelope(ctx, sqlcgen.ReplaceSecretEnvelopeParams{
		EnvVersion: int64(env.Version), KeyID: env.KeyID, DekWrapped: nz(env.WrappedDEK), Nonce: nz(env.Nonce),
		Ciphertext: nz(env.Ciphertext), Fingerprint: fingerprint, SecretID: secretID, Version: int64(version)}))
}

// ReplaceSecretEnvelopeAAD is ReplaceSecretEnvelope that also stores the new AAD
// hash (a re-seal under another AAD: a path move).
func (s *Store) ReplaceSecretEnvelopeAAD(ctx context.Context, secretID string, version int, env contract.Envelope, fingerprint string, aadHash []byte) error {
	return rowsOrNotFound(s.wq.ReplaceSecretEnvelopeAAD(ctx, sqlcgen.ReplaceSecretEnvelopeAADParams{
		EnvVersion: int64(env.Version), KeyID: env.KeyID, DekWrapped: nz(env.WrappedDEK), Nonce: nz(env.Nonce),
		Ciphertext: nz(env.Ciphertext), Fingerprint: fingerprint, AadHash: nz(aadHash), SecretID: secretID, Version: int64(version)}))
}

// MoveSecret renames secrets.path in place (see contract.Store.MoveSecret).
func (s *Store) MoveSecret(ctx context.Context, id, newPath string) error {
	return rowsOrNotFound(s.wq.MoveSecretPath(ctx, sqlcgen.MoveSecretPathParams{ID: id, Path: newPath}))
}

func aliasFrom(r sqlcgen.SecretAlias) contract.SecretAlias {
	return contract.SecretAlias{OldPath: r.OldPath, SecretID: r.SecretID, MovedBy: r.MovedBy, CreatedAt: fromTS(r.CreatedAt), ExpiresAt: fromTS(r.ExpiresAt)}
}

func (s *Store) PutSecretAlias(ctx context.Context, a contract.SecretAlias) error {
	if err := okTimes(a.CreatedAt, a.ExpiresAt); err != nil {
		return err
	}
	return mapErr(s.wq.PutSecretAlias(ctx, sqlcgen.PutSecretAliasParams{OldPath: a.OldPath, SecretID: a.SecretID, MovedBy: a.MovedBy,
		CreatedAt: ts(a.CreatedAt), ExpiresAt: ts(a.ExpiresAt)}))
}

func (s *Store) GetSecretAlias(ctx context.Context, oldPath string) (contract.SecretAlias, error) {
	r, err := s.rq.GetSecretAlias(ctx, oldPath)
	if err != nil {
		return contract.SecretAlias{}, mapErr(err)
	}
	return aliasFrom(r), nil
}

func (s *Store) ListSecretAliases(ctx context.Context) ([]contract.SecretAlias, error) {
	rs, err := s.rq.ListSecretAliases(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]contract.SecretAlias, 0, len(rs))
	for _, r := range rs {
		out = append(out, aliasFrom(r))
	}
	return out, nil
}

func (s *Store) DeleteSecretAlias(ctx context.Context, oldPath string) error {
	return rowsOrNotFound(s.wq.DeleteSecretAlias(ctx, oldPath))
}

// DeleteSecret removes the secret and (ON DELETE CASCADE) all its versions.
func (s *Store) DeleteSecret(ctx context.Context, id string) error {
	err := rowsOrNotFound(s.wq.DeleteSecret(ctx, id))
	if err == nil {
		s.scrubWAL()
	}
	return err
}

// ---- services ----

func svcFrom(r sqlcgen.Service) (contract.ServiceRecord, error) {
	rec := contract.ServiceRecord{ID: r.ID, Name: r.Name, SecretID: r.SecretID, CreatedAt: fromTS(r.CreatedAt)}
	return rec, fromJSON(r.SpecJson, &rec.Spec)
}

// UpsertService inserts or updates by name; an existing service keeps its ID
// and created_at. An empty ID gets a generated one.
func (s *Store) UpsertService(ctx context.Context, r contract.ServiceRecord) error {
	if err := okTimes(r.CreatedAt); err != nil {
		return err
	}
	if r.ID == "" {
		r.ID = newID("svc")
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	spec, err := toJSON(r.Spec)
	if err != nil {
		return err
	}
	return mapErr(s.wq.UpsertService(ctx, sqlcgen.UpsertServiceParams{ID: r.ID, Name: r.Name, SpecJson: spec, SecretID: r.SecretID, CreatedAt: ts(r.CreatedAt)}))
}

func (s *Store) GetServiceByName(ctx context.Context, name string) (contract.ServiceRecord, error) {
	r, err := s.rq.GetServiceByName(ctx, name)
	if err != nil {
		return contract.ServiceRecord{}, mapErr(err)
	}
	return svcFrom(r)
}

func (s *Store) ListServices(ctx context.Context) ([]contract.ServiceRecord, error) {
	rs, err := s.rq.ListServices(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	var out []contract.ServiceRecord
	for _, r := range rs {
		rec, err := svcFrom(r)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
}

func (s *Store) DeleteService(ctx context.Context, name string) error {
	return rowsOrNotFound(s.wq.DeleteService(ctx, name))
}

// ---- policy docs ----

func pdFrom(r sqlcgen.PolicyDoc) contract.PolicyDoc {
	return contract.PolicyDoc{Version: int(r.Version), YAML: r.Yaml, SHA256: r.Sha256, AppliedBy: r.AppliedBy, AppliedAt: fromTS(r.AppliedAt)}
}

func (s *Store) InsertPolicyDoc(ctx context.Context, d contract.PolicyDoc) error {
	if err := okTimes(d.AppliedAt); err != nil {
		return err
	}
	n, err := s.wq.InsertPolicyDoc(ctx, sqlcgen.InsertPolicyDocParams{Version: int64(d.Version), Yaml: nz(d.YAML), Sha256: d.SHA256,
		AppliedBy: d.AppliedBy, AppliedAt: ts(d.AppliedAt)})
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		return contract.ErrConflict
	}
	return nil
}

func (s *Store) GetPolicyDoc(ctx context.Context, version int) (contract.PolicyDoc, error) {
	r, err := s.rq.GetPolicyDoc(ctx, int64(version))
	if err != nil {
		return contract.PolicyDoc{}, mapErr(err)
	}
	return pdFrom(r), nil
}

func (s *Store) LatestPolicyDoc(ctx context.Context) (contract.PolicyDoc, error) {
	r, err := s.rq.LatestPolicyDoc(ctx)
	if err != nil {
		return contract.PolicyDoc{}, mapErr(err)
	}
	return pdFrom(r), nil
}

// ListPolicyDocs returns versions newest first.
func (s *Store) ListPolicyDocs(ctx context.Context, limit int) ([]contract.PolicyDoc, error) {
	rs, err := s.rq.ListPolicyDocs(ctx, limitOf(limit))
	if err != nil {
		return nil, mapErr(err)
	}
	var out []contract.PolicyDoc
	for _, r := range rs {
		out = append(out, pdFrom(r))
	}
	return out, nil
}

// ---- approvals ----

func apprFrom(r sqlcgen.Approval) (contract.Approval, error) {
	a := contract.Approval{ID: r.ID, AgentID: r.AgentID, NodeID: r.NodeID, Kind: contract.ApprovalKind(r.Kind), RuleID: r.RuleID, Reason: r.Reason,
		Status: contract.ApprovalStatus(r.Status), DecidedBy: r.DecidedBy, DecidedAt: fromTSp(r.DecidedAt), CreatedAt: fromTS(r.CreatedAt), ExpiresAt: fromTS(r.ExpiresAt)}
	if err := fromJSON(r.RequestJson, &a.Action); err != nil {
		return a, err
	}
	return a, fromJSON(r.ScopeJson, &a.Scope)
}

func (s *Store) CreateApproval(ctx context.Context, a contract.Approval) error {
	if err := okTimes(a.DecidedAt, a.CreatedAt, a.ExpiresAt); err != nil {
		return err
	}
	if err := needID(a.ID); err != nil {
		return err
	}
	act, err := toJSON(a.Action)
	if err != nil {
		return err
	}
	sc, err := toJSON(a.Scope)
	if err != nil {
		return err
	}
	return mapErr(s.wq.CreateApproval(ctx, sqlcgen.CreateApprovalParams{ID: a.ID, AgentID: a.AgentID, NodeID: a.NodeID, Kind: string(a.Kind),
		RequestJson: act, RuleID: a.RuleID, Reason: a.Reason, Status: string(a.Status), DecidedBy: a.DecidedBy, DecidedAt: tsp(a.DecidedAt),
		CreatedAt: ts(a.CreatedAt), ExpiresAt: ts(a.ExpiresAt), ScopeJson: sc}))
}

func (s *Store) GetApproval(ctx context.Context, id string) (contract.Approval, error) {
	r, err := s.rq.GetApproval(ctx, id)
	if err != nil {
		return contract.Approval{}, mapErr(err)
	}
	return apprFrom(r)
}

func (s *Store) UpdateApproval(ctx context.Context, a contract.Approval) error {
	if err := okTimes(a.DecidedAt, a.CreatedAt, a.ExpiresAt); err != nil {
		return err
	}
	act, err := toJSON(a.Action)
	if err != nil {
		return err
	}
	sc, err := toJSON(a.Scope)
	if err != nil {
		return err
	}
	return rowsOrNotFound(s.wq.UpdateApproval(ctx, sqlcgen.UpdateApprovalParams{ID: a.ID, AgentID: a.AgentID, NodeID: a.NodeID, Kind: string(a.Kind),
		RequestJson: act, RuleID: a.RuleID, Reason: a.Reason, Status: string(a.Status), DecidedBy: a.DecidedBy, DecidedAt: tsp(a.DecidedAt),
		CreatedAt: ts(a.CreatedAt), ExpiresAt: ts(a.ExpiresAt), ScopeJson: sc}))
}

// ListApprovals returns approvals newest first.
func (s *Store) ListApprovals(ctx context.Context, f contract.ApprovalFilter) ([]contract.Approval, error) {
	rs, err := s.rq.ListApprovals(ctx, sqlcgen.ListApprovalsParams{Status: string(f.Status), AgentID: f.AgentID, RowLimit: limitOf(f.Limit)})
	if err != nil {
		return nil, mapErr(err)
	}
	var out []contract.Approval
	for _, r := range rs {
		a, err := apprFrom(r)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// ---- leases ----

func leaseFrom(r sqlcgen.Lease) contract.Lease {
	return contract.Lease{ID: r.ID, AgentID: r.AgentID, Name: r.Name, Kind: contract.LeaseMode(r.Kind), Target: r.Target, ExternalRef: r.ExternalRef,
		Status: contract.LeaseStatus(r.Status), IssuedAt: fromTS(r.IssuedAt), ExpiresAt: fromTS(r.ExpiresAt), RevokedAt: fromTSp(r.RevokedAt)}
}

func (s *Store) CreateLease(ctx context.Context, l contract.Lease) error {
	if err := okTimes(l.IssuedAt, l.ExpiresAt, l.RevokedAt); err != nil {
		return err
	}
	if err := needID(l.ID); err != nil {
		return err
	}
	return mapErr(s.wq.CreateLease(ctx, sqlcgen.CreateLeaseParams{ID: l.ID, AgentID: l.AgentID, Name: l.Name, Kind: string(l.Kind), Target: l.Target,
		ExternalRef: l.ExternalRef, Status: string(l.Status), IssuedAt: ts(l.IssuedAt), ExpiresAt: ts(l.ExpiresAt), RevokedAt: tsp(l.RevokedAt)}))
}

func (s *Store) GetLease(ctx context.Context, id string) (contract.Lease, error) {
	r, err := s.rq.GetLease(ctx, id)
	if err != nil {
		return contract.Lease{}, mapErr(err)
	}
	return leaseFrom(r), nil
}

func (s *Store) UpdateLease(ctx context.Context, l contract.Lease) error {
	if err := okTimes(l.IssuedAt, l.ExpiresAt, l.RevokedAt); err != nil {
		return err
	}
	return rowsOrNotFound(s.wq.UpdateLease(ctx, sqlcgen.UpdateLeaseParams{ID: l.ID, AgentID: l.AgentID, Name: l.Name, Kind: string(l.Kind), Target: l.Target,
		ExternalRef: l.ExternalRef, Status: string(l.Status), IssuedAt: ts(l.IssuedAt), ExpiresAt: ts(l.ExpiresAt), RevokedAt: tsp(l.RevokedAt)}))
}

func (s *Store) ListLeases(ctx context.Context, f contract.LeaseFilter) ([]contract.Lease, error) {
	if err := okTimes(f.ExpiringBefore); err != nil {
		return nil, err
	}
	rs, err := s.rq.ListLeases(ctx, sqlcgen.ListLeasesParams{AgentID: f.AgentID, Status: string(f.Status), ExpiringBefore: ts(f.ExpiringBefore), RowLimit: limitOf(f.Limit)})
	if err != nil {
		return nil, mapErr(err)
	}
	var out []contract.Lease
	for _, r := range rs {
		out = append(out, leaseFrom(r))
	}
	return out, nil
}

// ---- audit ----

func evFrom(r sqlcgen.AuditEvent) (contract.Event, error) {
	e := contract.Event{Seq: r.Seq, TS: fromTS(r.Ts), ActorType: contract.ActorType(r.ActorType), ActorID: r.ActorID, NodeID: r.NodeID, Action: r.Action,
		Target: r.Target, Decision: r.Decision, RuleID: r.RuleID, Status: int(r.Status), LatencyMS: r.LatencyMs, Bytes: r.Bytes, PrevHash: r.PrevHash, Hash: r.Hash}
	return e, fromJSON(r.MetaJson, &e.Meta)
}

// AppendAuditEvent stores e verbatim; e.Seq must be last+1 (checked in the
// INSERT itself, so concurrent appenders cannot both win), else ErrConflict.
func (s *Store) AppendAuditEvent(ctx context.Context, e contract.Event) error {
	if err := okTimes(e.TS); err != nil {
		return err
	}
	meta, err := toJSON(e.Meta)
	if err != nil {
		return err
	}
	n, err := s.wq.AppendAuditEvent(ctx, sqlcgen.AppendAuditEventParams{Seq: e.Seq, Ts: ts(e.TS), ActorType: string(e.ActorType), ActorID: e.ActorID,
		NodeID: e.NodeID, Action: e.Action, Target: e.Target, Decision: e.Decision, RuleID: e.RuleID, Status: int64(e.Status), LatencyMs: e.LatencyMS,
		Bytes: e.Bytes, MetaJson: meta, PrevHash: e.PrevHash, Hash: e.Hash})
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		return contract.ErrConflict
	}
	return nil
}

func (s *Store) LastAuditEvent(ctx context.Context) (contract.Event, error) {
	r, err := s.rq.LastAuditEvent(ctx)
	if err != nil {
		return contract.Event{}, mapErr(err)
	}
	return evFrom(r)
}

func (s *Store) ListAuditEvents(ctx context.Context, f contract.AuditFilter) ([]contract.Event, error) {
	if err := okTimes(f.Since); err != nil {
		return nil, err
	}
	rs, err := s.rq.ListAuditEvents(ctx, sqlcgen.ListAuditEventsParams{FromSeq: f.FromSeq, ToSeq: f.ToSeq, ActorID: f.ActorID, Action: f.Action,
		Since: ts(f.Since), RowLimit: limitOf(f.Limit)})
	if err != nil {
		return nil, mapErr(err)
	}
	var out []contract.Event
	for _, r := range rs {
		e, err := evFrom(r)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

func (s *Store) InsertCheckpoint(ctx context.Context, cp contract.Checkpoint) error {
	if err := okTimes(cp.CreatedAt); err != nil {
		return err
	}
	return mapErr(s.wq.InsertCheckpoint(ctx, sqlcgen.InsertCheckpointParams{Seq: cp.Seq, RootHash: nz(cp.RootHash), Signature: nz(cp.Signature), CreatedAt: ts(cp.CreatedAt)}))
}

func cpFrom(r sqlcgen.AuditCheckpoint) contract.Checkpoint {
	return contract.Checkpoint{Seq: r.Seq, RootHash: bytes.Clone(r.RootHash), Signature: bytes.Clone(r.Signature), CreatedAt: fromTS(r.CreatedAt)}
}

func (s *Store) LatestCheckpoint(ctx context.Context) (contract.Checkpoint, error) {
	r, err := s.rq.LatestCheckpoint(ctx)
	if err != nil {
		return contract.Checkpoint{}, mapErr(err)
	}
	return cpFrom(r), nil
}

func (s *Store) ListCheckpoints(ctx context.Context, fromSeq int64, limit int) ([]contract.Checkpoint, error) {
	rs, err := s.rq.ListCheckpoints(ctx, sqlcgen.ListCheckpointsParams{FromSeq: fromSeq, RowLimit: limitOf(limit)})
	if err != nil {
		return nil, mapErr(err)
	}
	var out []contract.Checkpoint
	for _, r := range rs {
		out = append(out, cpFrom(r))
	}
	return out, nil
}
