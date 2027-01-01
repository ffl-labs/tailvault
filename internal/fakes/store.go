// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package fakes

import (
	"bytes"
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Store is a functional in-memory contract.Store with the same error
// conventions as the real one (ErrNotFound, ErrConflict). Tx is serialised and
// rolls back on error.
type Store struct {
	st *storeState
	tx bool // true for the view handed to a Tx callback
}

type storeState struct {
	mu          sync.Mutex
	system      map[string][]byte
	operators   map[string]contract.Operator
	passkeys    map[string]contract.Passkey
	profiles    map[string]contract.Profile
	agents      map[string]contract.Agent
	enrollments map[string]contract.EnrollmentRecord
	accessReqs  map[string]contract.AccessRequestRecord
	sessions    map[string]contract.Session
	secrets     map[string]contract.Secret
	versions    map[string]contract.SecretVersion // secretID/version
	services    map[string]contract.ServiceRecord
	policyDocs  []contract.PolicyDoc
	aliases     map[string]contract.SecretAlias
	trash       map[string]contract.TrashedSecret
	trashVers   map[string]contract.SecretVersion // secretID/version
	approvals   map[string]contract.Approval
	leases      map[string]contract.Lease
	audit       []contract.Event
	checkpoints []contract.Checkpoint
}

func newState() *storeState {
	return &storeState{
		system: map[string][]byte{}, operators: map[string]contract.Operator{}, passkeys: map[string]contract.Passkey{},
		profiles: map[string]contract.Profile{}, agents: map[string]contract.Agent{}, sessions: map[string]contract.Session{},
		enrollments: map[string]contract.EnrollmentRecord{}, accessReqs: map[string]contract.AccessRequestRecord{},
		secrets: map[string]contract.Secret{}, versions: map[string]contract.SecretVersion{},
		services: map[string]contract.ServiceRecord{}, aliases: map[string]contract.SecretAlias{}, trash: map[string]contract.TrashedSecret{}, trashVers: map[string]contract.SecretVersion{}, approvals: map[string]contract.Approval{}, leases: map[string]contract.Lease{},
	}
}

// NewStore returns an empty store.
func NewStore() *Store { return &Store{st: newState()} }

func (s *Store) lock() func() {
	if s.tx {
		return func() {}
	}
	s.st.mu.Lock()
	return s.st.mu.Unlock
}

func (st *storeState) clone() *storeState {
	return &storeState{
		system: dc(st.system), operators: dc(st.operators), passkeys: dc(st.passkeys),
		profiles: dc(st.profiles), agents: dc(st.agents), sessions: dc(st.sessions), enrollments: dc(st.enrollments), accessReqs: dc(st.accessReqs),
		secrets: dc(st.secrets), versions: dc(st.versions), services: dc(st.services), aliases: dc(st.aliases), trash: dc(st.trash), trashVers: dc(st.trashVers),
		policyDocs: dc(st.policyDocs), approvals: dc(st.approvals), leases: dc(st.leases),
		audit: dc(st.audit), checkpoints: dc(st.checkpoints),
	}
}

// restore replaces all data (not the mutex) with that of from.
func (st *storeState) restore(from *storeState) {
	st.system, st.operators, st.passkeys, st.profiles = from.system, from.operators, from.passkeys, from.profiles
	st.agents, st.sessions, st.secrets, st.versions = from.agents, from.sessions, from.secrets, from.versions
	st.enrollments, st.accessReqs = from.enrollments, from.accessReqs
	st.aliases, st.trash, st.trashVers = from.aliases, from.trash, from.trashVers
	st.services, st.policyDocs, st.approvals, st.leases = from.services, from.policyDocs, from.approvals, from.leases
	st.audit, st.checkpoints = from.audit, from.checkpoints
}

func (s *Store) Tx(_ context.Context, fn func(tx contract.Store) error) error {
	if s.tx {
		return fn(s)
	}
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	snap := s.st.clone()
	if err := fn(&Store{st: s.st, tx: true}); err != nil {
		s.st.restore(snap)
		return err
	}
	return nil
}

func get[V any](m map[string]V, k string) (V, error) {
	v, ok := m[k]
	if !ok {
		return v, contract.ErrNotFound
	}
	return dc(v), nil
}

func create[V any](m map[string]V, k string, v V) error {
	if k == "" {
		return contract.NewProblem(contract.CodeInvalidRequest, "empty id")
	}
	if _, ok := m[k]; ok {
		return contract.ErrConflict
	}
	m[k] = dc(v)
	return nil
}

func (s *Store) GetSystem(_ context.Context, key string) ([]byte, error) {
	defer s.lock()()
	v, err := get(s.st.system, key)
	return bytes.Clone(v), err
}

func (s *Store) PutSystem(_ context.Context, key string, value []byte) error {
	defer s.lock()()
	s.st.system[key] = bytes.Clone(value)
	return nil
}

func (s *Store) CreateOperator(_ context.Context, o contract.Operator) error {
	defer s.lock()()
	for _, e := range s.st.operators {
		if e.TailscaleLogin == o.TailscaleLogin {
			return contract.ErrConflict
		}
	}
	return create(s.st.operators, o.ID, o)
}

func (s *Store) GetOperatorByLogin(_ context.Context, login string) (contract.Operator, error) {
	defer s.lock()()
	for _, o := range s.st.operators {
		if o.TailscaleLogin == login {
			return dc(o), nil
		}
	}
	return contract.Operator{}, contract.ErrNotFound
}

func sortedValues[V any](m map[string]V, keep func(V) bool, cmp func(a, b V) int) []V {
	var out []V
	for _, v := range m {
		if keep == nil || keep(v) {
			out = append(out, dc(v))
		}
	}
	slices.SortFunc(out, cmp)
	return out
}

func (s *Store) ListOperators(context.Context) ([]contract.Operator, error) {
	defer s.lock()()
	return sortedValues(s.st.operators, nil, func(a, b contract.Operator) int { return strings.Compare(a.ID, b.ID) }), nil
}

func (s *Store) CreatePasskey(_ context.Context, p contract.Passkey) error {
	defer s.lock()()
	for _, e := range s.st.passkeys {
		if bytes.Equal(e.CredentialID, p.CredentialID) {
			return contract.ErrConflict
		}
	}
	return create(s.st.passkeys, p.ID, p)
}

func (s *Store) GetPasskeyByCredentialID(_ context.Context, cid []byte) (contract.Passkey, error) {
	defer s.lock()()
	for _, p := range s.st.passkeys {
		if bytes.Equal(p.CredentialID, cid) {
			return dc(p), nil
		}
	}
	return contract.Passkey{}, contract.ErrNotFound
}

func (s *Store) ListPasskeys(_ context.Context, operatorID string) ([]contract.Passkey, error) {
	defer s.lock()()
	return sortedValues(s.st.passkeys, func(p contract.Passkey) bool { return operatorID == "" || p.OperatorID == operatorID },
		func(a, b contract.Passkey) int { return strings.Compare(a.ID, b.ID) }), nil
}

func (s *Store) UpdatePasskeyUse(_ context.Context, id string, signCount uint32, usedAt time.Time) error {
	defer s.lock()()
	p, err := get(s.st.passkeys, id)
	if err != nil {
		return err
	}
	p.SignCount, p.LastUsedAt = signCount, &usedAt
	s.st.passkeys[id] = dc(p)
	return nil
}

func (s *Store) DeletePasskey(_ context.Context, id string) error {
	defer s.lock()()
	if _, err := get(s.st.passkeys, id); err != nil {
		return err
	}
	delete(s.st.passkeys, id)
	return nil
}

func (s *Store) UpsertProfile(_ context.Context, p contract.Profile) error {
	defer s.lock()()
	if p.ID == "" {
		if old, ok := s.st.profiles[p.Name]; ok {
			p.ID = old.ID
		} else {
			p.ID = NewID("prf")
		}
	}
	s.st.profiles[p.Name] = dc(p)
	return nil
}

func (s *Store) GetProfileByName(_ context.Context, name string) (contract.Profile, error) {
	defer s.lock()()
	return get(s.st.profiles, name)
}

func (s *Store) ListProfiles(context.Context) ([]contract.Profile, error) {
	defer s.lock()()
	return sortedValues(s.st.profiles, nil, func(a, b contract.Profile) int { return strings.Compare(a.Name, b.Name) }), nil
}

func (s *Store) CreateAgent(_ context.Context, a contract.Agent) error {
	defer s.lock()()
	for _, e := range s.st.agents {
		if e.Fingerprint == a.Fingerprint {
			return contract.ErrConflict
		}
		// Mirrors the partial unique index agents_enrollment_node (M2).
		if a.Origin == contract.AgentOriginEnrollment && a.NodeID != "" && e.Origin == contract.AgentOriginEnrollment && e.NodeID == a.NodeID {
			return contract.ErrConflict
		}
	}
	if a.Origin == "" {
		a.Origin = contract.AgentOriginLegacy
	}
	return create(s.st.agents, a.ID, a)
}

func (s *Store) GetAgent(_ context.Context, id string) (contract.Agent, error) {
	defer s.lock()()
	return get(s.st.agents, id)
}

func (s *Store) GetAgentByFingerprint(_ context.Context, fp string) (contract.Agent, error) {
	defer s.lock()()
	for _, a := range s.st.agents {
		if a.Fingerprint == fp {
			return dc(a), nil
		}
	}
	return contract.Agent{}, contract.ErrNotFound
}

func (s *Store) ListAgents(_ context.Context, f contract.AgentFilter) ([]contract.Agent, error) {
	defer s.lock()()
	return sortedValues(s.st.agents, func(a contract.Agent) bool {
		return (f.Status == "" || a.Status == f.Status) && (f.ProfileID == "" || a.ProfileID == f.ProfileID) && (f.NodeID == "" || a.NodeID == f.NodeID)
	}, func(a, b contract.Agent) int { return a.CreatedAt.Compare(b.CreatedAt) }), nil
}

func (s *Store) UpdateAgentStatus(_ context.Context, id string, st contract.AgentStatus, by string) error {
	defer s.lock()()
	a, err := get(s.st.agents, id)
	if err != nil {
		return err
	}
	a.Status, a.EnrolledBy = st, by
	s.st.agents[id] = dc(a)
	return nil
}

func (s *Store) BindAgentNode(_ context.Context, id, nodeID, nodeName string) error {
	defer s.lock()()
	a, err := get(s.st.agents, id)
	if err != nil {
		return err
	}
	if nodeID == "" {
		return contract.NewProblem(contract.CodeInvalidRequest, "empty node id")
	}
	if a.Origin != contract.AgentOriginEnrollment || a.NodeID != "" {
		return contract.ErrConflict
	}
	for _, o := range s.st.agents {
		if o.Origin == contract.AgentOriginEnrollment && o.NodeID == nodeID {
			return contract.ErrConflict
		}
	}
	a.NodeID, a.NodeName = nodeID, nodeName
	s.st.agents[id] = dc(a)
	return nil
}

// SetAgentProfile mirrors the real store: compare-and-set on the profile name.
func (s *Store) SetAgentProfile(_ context.Context, agentID, fromProfile, toProfile string) error {
	defer s.lock()()
	a, err := get(s.st.agents, agentID)
	if err != nil {
		return err
	}
	if a.Origin != contract.AgentOriginEnrollment {
		return contract.NewProblem(contract.CodeInvalidRequest, "only an enrollment-origin agent can be moved to another profile; a legacy agent is bound by a tailnet ACL grant")
	}
	var fromID, toID string
	for _, p := range s.st.profiles {
		switch p.Name {
		case fromProfile:
			fromID = p.ID
		case toProfile:
			toID = p.ID
		}
	}
	if fromID == "" {
		return contract.ErrNotFound
	}
	if toID == "" || a.ProfileID != fromID {
		return contract.ErrConflict
	}
	a.ProfileID, a.Profile = toID, toProfile
	s.st.agents[agentID] = dc(a)
	return nil
}

func (s *Store) TouchAgent(_ context.Context, id string, at time.Time) error {
	defer s.lock()()
	a, err := get(s.st.agents, id)
	if err != nil {
		return err
	}
	a.LastSeenAt = &at
	s.st.agents[id] = dc(a)
	return nil
}

func sessKey(h []byte) string { return string(h) }

func (s *Store) CreateSession(_ context.Context, ss contract.Session) error {
	defer s.lock()()
	return create(s.st.sessions, sessKey(ss.IDHash), ss)
}

func (s *Store) GetSession(_ context.Context, h []byte) (contract.Session, error) {
	defer s.lock()()
	return get(s.st.sessions, sessKey(h))
}

func (s *Store) DeleteSession(_ context.Context, h []byte) error {
	defer s.lock()()
	if _, err := get(s.st.sessions, sessKey(h)); err != nil {
		return err
	}
	delete(s.st.sessions, sessKey(h))
	return nil
}

func (s *Store) DeleteSessionsForCredential(_ context.Context, operatorID string, credID []byte) (int, error) {
	if len(credID) == 0 {
		return 0, contract.NewProblem(contract.CodeInvalidRequest, "empty credential id")
	}
	defer s.lock()()
	n := 0
	for k, v := range s.st.sessions {
		if v.PrincipalID != operatorID {
			continue
		}
		if len(v.CredID) == 0 || bytes.Equal(v.CredID, credID) || bytes.Equal(v.StepUpCredID, credID) ||
			(v.StepUpAt != nil && len(v.StepUpCredID) == 0) {
			delete(s.st.sessions, k)
			n++
		}
	}
	return n, nil
}

func (s *Store) DeleteSessionsExcept(_ context.Context, principalID string, keep []byte) (int, error) {
	defer s.lock()()
	n := 0
	for k, v := range s.st.sessions {
		if v.PrincipalID == principalID && k != sessKey(keep) {
			delete(s.st.sessions, k)
			n++
		}
	}
	return n, nil
}

func (s *Store) RenamePasskey(_ context.Context, id, name string) error {
	defer s.lock()()
	p, err := get(s.st.passkeys, id)
	if err != nil {
		return err
	}
	p.Name = name
	s.st.passkeys[id] = dc(p)
	return nil
}

func (s *Store) DeleteSessionsForPrincipal(_ context.Context, principalID string) (int, error) {
	defer s.lock()()
	n := 0
	for k, v := range s.st.sessions {
		if v.PrincipalID == principalID {
			delete(s.st.sessions, k)
			n++
		}
	}
	return n, nil
}

func (s *Store) DeleteExpiredSessions(_ context.Context, now time.Time) (int, error) {
	defer s.lock()()
	n := 0
	for k, v := range s.st.sessions {
		if !v.ExpiresAt.After(now) {
			delete(s.st.sessions, k)
			n++
		}
	}
	return n, nil
}

func verKey(id string, v int) string { return id + "/" + strconv.Itoa(v) }

func (s *Store) CreateSecret(_ context.Context, sec contract.Secret, v contract.SecretVersion) error {
	defer s.lock()()
	if v.Version != 1 {
		return contract.NewProblem(contract.CodeInvalidRequest, "first version must be 1")
	}
	for _, e := range s.st.secrets {
		if e.Path == sec.Path {
			return contract.ErrConflict
		}
	}
	sec.CurrentVersion = 1 // CreateSecret owns the version counter
	if v.Status == contract.VersionPending {
		sec.CurrentVersion = 0 // pending activation: nothing is current yet
	}
	if sec.Origin == "" {
		sec.Origin = contract.OriginOperator
	}
	if v.Status == "" {
		v.Status = contract.VersionActive
	}
	if err := create(s.st.secrets, sec.ID, sec); err != nil {
		return err
	}
	v.SecretID = sec.ID
	s.st.versions[verKey(sec.ID, 1)] = dc(v)
	return nil
}

func (s *Store) GetSecret(_ context.Context, id string) (contract.Secret, error) {
	defer s.lock()()
	return get(s.st.secrets, id)
}

func (s *Store) GetSecretByPath(_ context.Context, path string) (contract.Secret, error) {
	defer s.lock()()
	for _, e := range s.st.secrets {
		if e.Path == path {
			return dc(e), nil
		}
	}
	return contract.Secret{}, contract.ErrNotFound
}

func (s *Store) ListSecrets(_ context.Context, prefix string) ([]contract.Secret, error) {
	defer s.lock()()
	return sortedValues(s.st.secrets, func(e contract.Secret) bool { return strings.HasPrefix(e.Path, prefix) },
		func(a, b contract.Secret) int { return strings.Compare(a.Path, b.Path) }), nil
}

func (s *Store) maxVersion(id string) int {
	max := 0
	for _, v := range s.st.versions {
		if v.SecretID == id && v.Version > max {
			max = v.Version
		}
	}
	return max
}

func (s *Store) addVersion(v contract.SecretVersion, pending bool) error {
	defer s.lock()()
	sec, err := get(s.st.secrets, v.SecretID)
	if err != nil {
		return err
	}
	if v.Version != s.maxVersion(sec.ID)+1 {
		return contract.ErrConflict
	}
	if _, exists := s.st.versions[verKey(v.SecretID, v.Version)]; exists {
		return contract.ErrConflict // never overwrite an existing version
	}
	if pending {
		for _, o := range s.st.versions {
			if o.SecretID == sec.ID && o.Status == contract.VersionPending {
				return contract.ErrConflict
			}
		}
		v.Status = contract.VersionPending
	} else {
		v.Status = contract.VersionActive
	}
	s.st.versions[verKey(v.SecretID, v.Version)] = dc(v)
	if !pending {
		sec.CurrentVersion = v.Version
		t := v.CreatedAt
		sec.RotatedAt = &t
		s.st.secrets[sec.ID] = dc(sec)
	}
	return nil
}

func (s *Store) AddSecretVersion(_ context.Context, v contract.SecretVersion) error {
	return s.addVersion(v, false)
}

func (s *Store) AddPendingSecretVersion(_ context.Context, v contract.SecretVersion) error {
	return s.addVersion(v, true)
}

func (s *Store) ActivateSecretVersion(_ context.Context, id string, version int, at time.Time) error {
	defer s.lock()()
	sec, err := get(s.st.secrets, id)
	if err != nil {
		return err
	}
	v, err := get(s.st.versions, verKey(id, version))
	if err != nil {
		return err
	}
	if v.Status == contract.VersionRejected {
		return contract.ErrConflict
	}
	v.Status = contract.VersionActive
	s.st.versions[verKey(id, version)] = dc(v)
	sec.CurrentVersion = version
	sec.RotatedAt = &at
	s.st.secrets[id] = dc(sec)
	return nil
}

func (s *Store) RejectSecretVersion(_ context.Context, id string, version int) error {
	defer s.lock()()
	v, err := get(s.st.versions, verKey(id, version))
	if err != nil {
		return err
	}
	if v.Status != contract.VersionPending {
		return contract.ErrConflict
	}
	v.Status = contract.VersionRejected
	s.st.versions[verKey(id, version)] = dc(v)
	return nil
}

func (s *Store) GetSecretVersion(_ context.Context, id string, version int) (contract.SecretVersion, error) {
	defer s.lock()()
	return get(s.st.versions, verKey(id, version))
}

func (s *Store) ListSecretVersions(_ context.Context, id string) ([]contract.SecretVersion, error) {
	defer s.lock()()
	return sortedValues(s.st.versions, func(v contract.SecretVersion) bool { return v.SecretID == id },
		func(a, b contract.SecretVersion) int { return a.Version - b.Version }), nil
}

func (s *Store) ReapSupersededVersions(_ context.Context, cutoff time.Time) (int, error) {
	defer s.lock()()
	n := 0
	for k, v := range s.st.versions {
		sec, ok := s.st.secrets[v.SecretID]
		if !ok || v.Version == sec.CurrentVersion || v.Status == contract.VersionPending {
			continue
		}
		drop := v.Status == contract.VersionRejected && v.CreatedAt.Before(cutoff)
		if v.Status != contract.VersionRejected && sec.RotatedAt != nil && sec.RotatedAt.Before(cutoff) {
			drop = true
		}
		if drop {
			delete(s.st.versions, k)
			n++
		}
	}
	return n, nil
}

func (s *Store) ReplaceSecretEnvelope(_ context.Context, id string, version int, env contract.Envelope, fp string) error {
	defer s.lock()()
	v, err := get(s.st.versions, verKey(id, version))
	if err != nil {
		return err
	}
	v.Envelope, v.Fingerprint = env, fp
	s.st.versions[verKey(id, version)] = dc(v)
	return nil
}

func (s *Store) PruneSecretVersions(_ context.Context, cutoff time.Time) (int, error) {
	defer s.lock()()
	n := 0
	for k, v := range s.st.versions {
		if sec, ok := s.st.secrets[v.SecretID]; ok && v.Version != sec.CurrentVersion && v.CreatedAt.Before(cutoff) {
			delete(s.st.versions, k)
			n++
		}
	}
	return n, nil
}

func (s *Store) DeleteSecret(_ context.Context, id string) error {
	defer s.lock()()
	if _, err := get(s.st.secrets, id); err != nil {
		return err
	}
	delete(s.st.secrets, id)
	for k, a := range s.st.aliases {
		if a.SecretID == id {
			delete(s.st.aliases, k)
		}
	}
	for k, v := range s.st.versions {
		if v.SecretID == id {
			delete(s.st.versions, k)
		}
	}
	return nil
}

func (s *Store) MoveSecret(_ context.Context, id, newPath string) error {
	defer s.lock()()
	sec, err := get(s.st.secrets, id)
	if err != nil {
		return err
	}
	for _, e := range s.st.secrets {
		if e.Path == newPath && e.ID != id {
			return contract.ErrConflict
		}
	}
	sec.Path = newPath
	s.st.secrets[id] = sec
	return nil
}

func (s *Store) ReplaceSecretEnvelopeAAD(_ context.Context, id string, version int, env contract.Envelope, fp string, aadHash []byte) error {
	defer s.lock()()
	k := verKey(id, version)
	v, ok := s.st.versions[k]
	if !ok {
		return contract.ErrNotFound
	}
	v.Envelope, v.Fingerprint, v.AADHash = dc(env), fp, bytes.Clone(aadHash)
	s.st.versions[k] = v
	return nil
}

func (s *Store) PutSecretAlias(_ context.Context, a contract.SecretAlias) error {
	defer s.lock()()
	if _, err := get(s.st.secrets, a.SecretID); err != nil {
		return err
	}
	s.st.aliases[a.OldPath] = a
	return nil
}

func (s *Store) GetSecretAlias(_ context.Context, oldPath string) (contract.SecretAlias, error) {
	defer s.lock()()
	return get(s.st.aliases, oldPath)
}

func (s *Store) ListSecretAliases(_ context.Context) ([]contract.SecretAlias, error) {
	defer s.lock()()
	return sortedValues(s.st.aliases, func(contract.SecretAlias) bool { return true },
		func(a, b contract.SecretAlias) int { return strings.Compare(a.OldPath, b.OldPath) }), nil
}

func (s *Store) DeleteSecretAlias(_ context.Context, oldPath string) error {
	defer s.lock()()
	if _, err := get(s.st.aliases, oldPath); err != nil {
		return err
	}
	delete(s.st.aliases, oldPath)
	return nil
}

func (s *Store) UpsertService(_ context.Context, r contract.ServiceRecord) error {
	defer s.lock()()
	if r.ID == "" {
		if old, ok := s.st.services[r.Name]; ok {
			r.ID = old.ID
		} else {
			r.ID = NewID("svc")
		}
	}
	s.st.services[r.Name] = dc(r)
	return nil
}

func (s *Store) GetServiceByName(_ context.Context, name string) (contract.ServiceRecord, error) {
	defer s.lock()()
	return get(s.st.services, name)
}

func (s *Store) ListServices(context.Context) ([]contract.ServiceRecord, error) {
	defer s.lock()()
	return sortedValues(s.st.services, nil, func(a, b contract.ServiceRecord) int { return strings.Compare(a.Name, b.Name) }), nil
}

func (s *Store) DeleteService(_ context.Context, name string) error {
	defer s.lock()()
	if _, err := get(s.st.services, name); err != nil {
		return err
	}
	delete(s.st.services, name)
	return nil
}

func (s *Store) InsertPolicyDoc(_ context.Context, d contract.PolicyDoc) error {
	defer s.lock()()
	if d.Version != len(s.st.policyDocs)+1 {
		return contract.ErrConflict
	}
	s.st.policyDocs = append(s.st.policyDocs, dc(d))
	return nil
}

func (s *Store) GetPolicyDoc(_ context.Context, version int) (contract.PolicyDoc, error) {
	defer s.lock()()
	if version < 1 || version > len(s.st.policyDocs) {
		return contract.PolicyDoc{}, contract.ErrNotFound
	}
	return dc(s.st.policyDocs[version-1]), nil
}

func (s *Store) LatestPolicyDoc(_ context.Context) (contract.PolicyDoc, error) {
	defer s.lock()()
	if len(s.st.policyDocs) == 0 {
		return contract.PolicyDoc{}, contract.ErrNotFound
	}
	return dc(s.st.policyDocs[len(s.st.policyDocs)-1]), nil
}

func (s *Store) ListPolicyDocs(_ context.Context, limit int) ([]contract.PolicyDoc, error) {
	defer s.lock()()
	out := dc(s.st.policyDocs)
	slices.Reverse(out) // newest first
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *Store) CreateApproval(_ context.Context, a contract.Approval) error {
	defer s.lock()()
	return create(s.st.approvals, a.ID, a)
}

func (s *Store) GetApproval(_ context.Context, id string) (contract.Approval, error) {
	defer s.lock()()
	return get(s.st.approvals, id)
}

func (s *Store) UpdateApproval(_ context.Context, a contract.Approval) error {
	defer s.lock()()
	if _, err := get(s.st.approvals, a.ID); err != nil {
		return err
	}
	s.st.approvals[a.ID] = dc(a)
	return nil
}

func (s *Store) ListApprovals(_ context.Context, f contract.ApprovalFilter) ([]contract.Approval, error) {
	defer s.lock()()
	out := sortedValues(s.st.approvals, func(a contract.Approval) bool {
		return (f.Status == "" || a.Status == f.Status) && (f.AgentID == "" || a.AgentID == f.AgentID)
	}, func(a, b contract.Approval) int { return b.CreatedAt.Compare(a.CreatedAt) })
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func (s *Store) CreateLease(_ context.Context, l contract.Lease) error {
	defer s.lock()()
	return create(s.st.leases, l.ID, l)
}

func (s *Store) GetLease(_ context.Context, id string) (contract.Lease, error) {
	defer s.lock()()
	return get(s.st.leases, id)
}

func (s *Store) UpdateLease(_ context.Context, l contract.Lease) error {
	defer s.lock()()
	if _, err := get(s.st.leases, l.ID); err != nil {
		return err
	}
	s.st.leases[l.ID] = dc(l)
	return nil
}

func (s *Store) ListLeases(_ context.Context, f contract.LeaseFilter) ([]contract.Lease, error) {
	defer s.lock()()
	out := sortedValues(s.st.leases, func(l contract.Lease) bool {
		return (f.AgentID == "" || l.AgentID == f.AgentID) && (f.Status == "" || l.Status == f.Status) &&
			(f.ExpiringBefore.IsZero() || (l.Status == contract.LeaseActive && l.ExpiresAt.Before(f.ExpiringBefore)))
	}, func(a, b contract.Lease) int { return a.IssuedAt.Compare(b.IssuedAt) })
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func (s *Store) AppendAuditEvent(_ context.Context, e contract.Event) error {
	defer s.lock()()
	if e.Seq != int64(len(s.st.audit))+1 {
		return contract.ErrConflict
	}
	s.st.audit = append(s.st.audit, dc(e))
	return nil
}

func (s *Store) LastAuditEvent(context.Context) (contract.Event, error) {
	defer s.lock()()
	if len(s.st.audit) == 0 {
		return contract.Event{}, contract.ErrNotFound
	}
	return dc(s.st.audit[len(s.st.audit)-1]), nil
}

func (s *Store) ListAuditEvents(_ context.Context, f contract.AuditFilter) ([]contract.Event, error) {
	defer s.lock()()
	var out []contract.Event
	for _, e := range s.st.audit {
		if e.Seq < f.FromSeq || (f.ToSeq > 0 && e.Seq > f.ToSeq) || (f.ActorID != "" && e.ActorID != f.ActorID) ||
			(f.Action != "" && e.Action != f.Action) || (!f.Since.IsZero() && e.TS.Before(f.Since)) {
			continue
		}
		out = append(out, dc(e))
		if f.Limit > 0 && len(out) >= f.Limit {
			break
		}
	}
	return out, nil
}

func (s *Store) InsertCheckpoint(_ context.Context, cp contract.Checkpoint) error {
	defer s.lock()()
	s.st.checkpoints = append(s.st.checkpoints, dc(cp))
	return nil
}

func (s *Store) LatestCheckpoint(context.Context) (contract.Checkpoint, error) {
	defer s.lock()()
	if len(s.st.checkpoints) == 0 {
		return contract.Checkpoint{}, contract.ErrNotFound
	}
	return dc(s.st.checkpoints[len(s.st.checkpoints)-1]), nil
}

func (s *Store) ListCheckpoints(_ context.Context, fromSeq int64, limit int) ([]contract.Checkpoint, error) {
	defer s.lock()()
	var out []contract.Checkpoint
	for _, c := range s.st.checkpoints {
		if c.Seq >= fromSeq {
			out = append(out, dc(c))
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

// Backup is a no-op in the fake.
func (s *Store) Backup(context.Context, string) error { return nil }

// Close is a no-op in the fake.
func (s *Store) Close() error { return nil }

// ---- enrollment requests ----

func (s *Store) CreateEnrollment(_ context.Context, e contract.EnrollmentRecord) error {
	defer s.lock()()
	if !e.Status.Valid() {
		return contract.NewProblem(contract.CodeInvalidRequest, "invalid enrollment status")
	}
	for _, o := range s.st.enrollments {
		if o.SigHash == e.SigHash {
			return contract.ErrConflict
		}
	}
	return create(s.st.enrollments, e.ID, e)
}

func (s *Store) GetEnrollment(_ context.Context, id string) (contract.EnrollmentRecord, error) {
	defer s.lock()()
	return get(s.st.enrollments, id)
}

func (s *Store) ListEnrollments(_ context.Context, f contract.EnrollmentFilter) ([]contract.EnrollmentRecord, error) {
	defer s.lock()()
	out := sortedValues(s.st.enrollments, func(e contract.EnrollmentRecord) bool {
		return (f.Status == "" || e.Status == f.Status) && (f.NodeID == "" || e.Requester.NodeID == f.NodeID) &&
			(f.Fingerprint == "" || e.Fingerprint == f.Fingerprint) && (f.SigHash == "" || e.SigHash == f.SigHash) &&
			!e.CreatedAt.Before(f.CreatedFrom)
	}, func(a, b contract.EnrollmentRecord) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	if out == nil {
		out = []contract.EnrollmentRecord{}
	}
	return out, nil
}

func (s *Store) UpdateEnrollment(_ context.Context, e contract.EnrollmentRecord, from contract.EnrollmentStatus) error {
	defer s.lock()()
	cur, ok := s.st.enrollments[e.ID]
	if !ok {
		return contract.ErrNotFound
	}
	if cur.Status != from {
		return contract.ErrConflict
	}
	s.st.enrollments[e.ID] = dc(e)
	return nil
}

func (s *Store) DeleteEnrollmentsBefore(_ context.Context, cutoff time.Time) (int, error) {
	defer s.lock()()
	n := 0
	for id, e := range s.st.enrollments {
		if (e.Status == contract.EnrollRejected || e.Status == contract.EnrollExpired) && e.UpdatedAt.Before(cutoff) {
			delete(s.st.enrollments, id)
			n++
		}
	}
	return n, nil
}

// ---- agent access requests ----

func (s *Store) CreateAccessRequest(_ context.Context, a contract.AccessRequestRecord) error {
	defer s.lock()()
	if !a.Status.Valid() || a.AgentID == "" {
		return contract.NewProblem(contract.CodeInvalidRequest, "invalid access request")
	}
	return create(s.st.accessReqs, a.ID, a)
}

func (s *Store) GetAccessRequest(_ context.Context, id string) (contract.AccessRequestRecord, error) {
	defer s.lock()()
	return get(s.st.accessReqs, id)
}

func (s *Store) ListAccessRequests(_ context.Context, f contract.AccessRequestFilter) ([]contract.AccessRequestRecord, error) {
	defer s.lock()()
	out := sortedValues(s.st.accessReqs, func(a contract.AccessRequestRecord) bool {
		return (f.Status == "" || a.Status == f.Status) && (f.AgentID == "" || a.AgentID == f.AgentID) && !a.CreatedAt.Before(f.CreatedFrom)
	}, func(a, b contract.AccessRequestRecord) int { // newest first
		if c := b.CreatedAt.Compare(a.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(b.ID, a.ID)
	})
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	if out == nil {
		out = []contract.AccessRequestRecord{}
	}
	return out, nil
}

func (s *Store) UpdateAccessRequest(_ context.Context, a contract.AccessRequestRecord, from contract.AccessRequestStatus) error {
	defer s.lock()()
	cur, ok := s.st.accessReqs[a.ID]
	if !ok {
		return contract.ErrNotFound
	}
	if cur.Status != from {
		return contract.ErrConflict
	}
	s.st.accessReqs[a.ID] = dc(a)
	return nil
}

func (s *Store) DeleteAccessRequestsBefore(_ context.Context, cutoff time.Time) (int, error) {
	defer s.lock()()
	n := 0
	for id, a := range s.st.accessReqs {
		if a.Status != contract.EnrollPending && a.UpdatedAt.Before(cutoff) {
			delete(s.st.accessReqs, id)
			n++
		}
	}
	return n, nil
}
