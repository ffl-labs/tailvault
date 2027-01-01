// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package secretwrite lets agents create and rotate secrets without ever
// being able to read one back (S26, docs/SPEC-addendum-agent-writes.md).
//
// The rules, in the order the code applies them:
//
//   - deny by default: the profile's `secrets` policy block names the path
//     globs a write may touch, the kinds allowed, a write rate and a count cap;
//   - a create never overwrites (unique path, checked at insert, not before);
//   - a rotate only touches paths under a `rotate` rule, so operator secrets
//     are safe unless the operator listed them;
//   - the value is sealed immediately and never returned, logged or audited;
//     the only thing an agent ever sees is a keyed fingerprint;
//   - `activate: approve` stores the version as pending_activation (never
//     usable) and an operator approval with step-up makes it current;
//   - exactly one audit event is written per write, before the write becomes
//     usable.
package secretwrite

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
)

const (
	// MaxValueBytes is the largest value an agent may write.
	MaxValueBytes = 64 << 10
	// MaxReasonRunes bounds the stated reason.
	MaxReasonRunes = 500
	// FingerprintLabel is the HKDF label of the fingerprint key (derived from MK).
	FingerprintLabel = "tailvault/secret-fingerprint/v1"
	// RollbackWindow is how long superseded versions stay available (SPEC §3).
	RollbackWindow = 30 * 24 * time.Hour

	maxMetadataBytes = 4 << 10
	maxEnvItems      = 256 // a service such as the Hermes gateway loads ~130 names in one call
	defaultGenLength = 32
	minGenLength     = 16
	maxGenLength     = 1024
	// staleUnlinked is how long a pending version with no approval may live
	// (an auto-activation that crashed between insert and activate).
	staleUnlinked = 5 * time.Minute
)

// Announcer is told about writes that need no approval (auto activation), so
// ntfy/webhook notifiers see them. approval.Service implements it.
type Announcer interface {
	Announce(c contract.Caller, summary, reason string)
}

// Config wires a Service. Every field except Clock, Announcer, Log and the
// limit overrides is required.
type Config struct {
	Store     contract.Store
	Keyring   contract.Keyring
	Deriver   contract.KeyDeriver // fingerprint key (the unsealed keyring)
	Policy    contract.SecretPolicy
	Approvals contract.Approvals
	Audit     contract.AuditLog
	Clock     contract.Clock
	Announcer Announcer
	Log       *slog.Logger

	// MaxValueBytes overrides the 64 KiB value cap (tests); never above it.
	MaxValueBytes int
}

// Service implements agent secret writes.
type Service struct {
	cfg   Config
	clock contract.Clock
	log   *slog.Logger
	maxV  int

	mu   sync.Mutex
	rate map[string]*window // profile → recent write times
}

type window struct{ times []time.Time }

// New validates cfg and returns a Service.
func New(cfg Config) (*Service, error) {
	switch {
	case cfg.Store == nil, cfg.Keyring == nil, cfg.Deriver == nil, cfg.Policy == nil, cfg.Approvals == nil, cfg.Audit == nil:
		return nil, errors.New("secretwrite: Store, Keyring, Deriver, Policy, Approvals and Audit are required")
	}
	s := &Service{cfg: cfg, clock: cfg.Clock, log: cfg.Log, maxV: MaxValueBytes, rate: map[string]*window{}}
	if s.clock == nil {
		s.clock = contract.SystemClock{}
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if cfg.MaxValueBytes > 0 && cfg.MaxValueBytes < MaxValueBytes {
		s.maxV = cfg.MaxValueBytes
	}
	return s, nil
}

// ---- validation ----

// ValidPath reports whether p is an acceptable secret path: slash-separated
// segments of [A-Za-z0-9._-], no empty, "." or ".." segments, no leading or
// trailing slash. Anything else (encodings, backslashes, control characters,
// unicode lookalikes) is refused before policy or storage ever sees it.
func ValidPath(p string) bool {
	if p == "" || len(p) > 200 || strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") || strings.Contains(p, "//") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for _, c := range seg {
			ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
			if !ok {
				return false
			}
		}
	}
	return true
}

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

func invalid(path, msg string) *contract.Problem {
	p := contract.NewProblem(contract.CodeInvalidRequest, "invalid secret write")
	p.Errors = []contract.ValidationError{{Path: path, Message: msg}}
	return p
}

func cleanReason(r string) (string, error) {
	r = strings.TrimSpace(r)
	if r == "" {
		return "", invalid("/reason", "reason is required: tell the operator why this secret is being written")
	}
	for _, c := range r {
		if unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp) {
			return "", invalid("/reason", "reason must be plain text without control characters")
		}
	}
	if !utf8.ValidString(r) {
		return "", invalid("/reason", "reason must be valid UTF-8")
	}
	if utf8.RuneCountInString(r) > MaxReasonRunes {
		r = string([]rune(r)[:MaxReasonRunes])
	}
	return r, nil
}

func validKind(k contract.SecretKind) bool {
	switch k {
	case contract.SecretAPIKey, contract.SecretPassword, contract.SecretDBAdmin, contract.SecretSSHCA, contract.SecretGeneric:
		return true
	}
	return false
}

// ---- value material ----

// Charsets for GenerateSpec.Charset.
var charsets = map[string]string{
	"alnum":     "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
	"hex":       "0123456789abcdef",
	"base64url": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
	// ascii is printable, shell- and header-safe (no space, quotes, backslash or backtick).
	"ascii": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,-./:;<=>?@[]^_{|}~",
}

// Generate returns a uniformly random value (rejection sampling over the
// charset) from crypto/rand.
func Generate(g contract.GenerateSpec) ([]byte, error) {
	n := g.Length
	if n == 0 {
		n = defaultGenLength
	}
	if n < minGenLength || n > maxGenLength {
		return nil, invalid("/generate/length", fmt.Sprintf("length must be %d..%d", minGenLength, maxGenLength))
	}
	name := g.Charset
	if name == "" {
		name = "alnum"
	}
	cs, ok := charsets[name]
	if !ok {
		return nil, invalid("/generate/charset", "charset must be alnum, hex, base64url or ascii")
	}
	limit := 256 - 256%len(cs)
	out := make([]byte, 0, n)
	buf := make([]byte, n*2)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			crypto.Zero(out)
			return nil, contract.NewProblem(contract.CodeInternal, "")
		}
		for _, b := range buf {
			if int(b) >= limit {
				continue
			}
			out = append(out, cs[int(b)%len(cs)])
			if len(out) == n {
				break
			}
		}
	}
	crypto.Zero(buf)
	return out, nil
}

// Fingerprint is a short keyed digest of a secret value: SHA-256 of the HMAC
// of (secretID, value) under an MK-derived key, first 8 bytes in hex. It lets
// an agent confirm "this is the value I wrote" without exposing the value,
// and cannot be used to guess low-entropy values offline (the key never
// leaves the vault).
func (s *Service) Fingerprint(secretID string, value []byte) (string, error) {
	return s.fingerprint(secretID, 0, value)
}

// FingerprintFor is the fingerprint of version `version` of a secret. The
// version is mixed into the HMAC, so the same value written as two versions
// of one secret yields two different fingerprints: a rotate response can never
// be compared with an earlier version's fingerprint to learn that value (STORE-1).
func (s *Service) FingerprintFor(secretID string, version int, value []byte) (string, error) {
	return s.fingerprint(secretID, version, value)
}

func (s *Service) fingerprint(secretID string, version int, value []byte) (string, error) {
	return FingerprintWith(s.cfg.Deriver, secretID, version, value)
}

// FingerprintWith computes the (versioned, or with version 0 legacy) fingerprint
// under the key derived by d. MK rotation uses it to recompute stored
// fingerprints under the new MK, in the same form each was created with.
func FingerprintWith(d contract.KeyDeriver, secretID string, version int, value []byte) (string, error) {
	key, err := d.Derive(FingerprintLabel, 32)
	if err != nil {
		return "", err
	}
	defer crypto.Zero(key)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(secretID))
	m.Write([]byte{0})
	if version > 0 { // version 0 is the legacy, unversioned form
		m.Write(binary.BigEndian.AppendUint64([]byte("v"), uint64(version)))
		m.Write([]byte{0})
	}
	m.Write(value)
	sum := sha256.Sum256(m.Sum(nil))
	return "fp:" + hex.EncodeToString(sum[:8]), nil
}

func newID(prefix string) string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("secretwrite: entropy unavailable: " + err.Error())
	}
	return prefix + "_" + hex.EncodeToString(b[:])
}

// material resolves the request's value source into plaintext.
func (s *Service) material(req contract.SecretWriteRequest) ([]byte, bool, error) {
	switch {
	case req.Generate != nil && req.Value != "":
		return nil, false, invalid("/value", "give either value or generate, not both")
	case req.Generate != nil:
		b, err := Generate(*req.Generate)
		return b, true, err
	case req.Value == "":
		return nil, false, invalid("/value", "give a value, or generate:{length,charset} to have the vault create one (preferred: the value never enters your context)")
	}
	if len(req.Value) > s.maxV {
		return nil, false, invalid("/value", fmt.Sprintf("value is larger than the %d byte limit", s.maxV))
	}
	if !utf8.ValidString(req.Value) || strings.ContainsRune(req.Value, 0) {
		return nil, false, invalid("/value", "value must be valid UTF-8 without NUL bytes")
	}
	return []byte(req.Value), false, nil
}

func checkMetadata(md map[string]any, value []byte) error {
	if len(md) == 0 {
		return nil
	}
	if len(md) > 16 {
		return invalid("/metadata", "at most 16 metadata keys")
	}
	b, err := json.Marshal(md)
	if err != nil || len(b) > maxMetadataBytes {
		return invalid("/metadata", "metadata must be JSON of at most 4 KiB")
	}
	// Metadata is stored in clear and shown to operators: refuse an obvious
	// attempt to park the value there.
	if len(value) >= 8 && strings.Contains(string(b), string(value)) {
		return invalid("/metadata", "metadata must not contain the secret value")
	}
	return nil
}

// ---- policy, limits ----

func (s *Service) decide(c contract.Caller, op contract.SecretOp, path string, kind contract.SecretKind) (contract.SecretDecision, error) {
	d := s.cfg.Policy.DecideSecret(c, contract.SecretAction{Op: op, Path: path, Kind: kind})
	// needs_approval is only ever returned for use_operator (MIG-4); the
	// caller turns it into an approval request.
	if d.Effect == contract.EffectAllow || d.Effect == contract.EffectNeedsApproval {
		return d, nil
	}
	code := d.Code
	if !code.Valid() || code == "" {
		code = contract.CodeNotGranted
	}
	p := contract.NewProblem(code, d.Detail)
	for _, g := range d.Allowed {
		p.Allowed = append(p.Allowed, string(op)+" "+g)
	}
	p.NextAction = &contract.NextAction{Kind: "contact_operator", Message: "Ask an operator to add this path to your profile's secrets." + string(op) + " rule, or write under one of the allowed paths (see whoami)."}
	return d, p
}

// takeRate enforces the per-profile write rate (sliding window).
func (s *Service) takeRate(profile string, r contract.Rate) error {
	if r.N <= 0 || r.Per <= 0 {
		return nil
	}
	now := s.clock.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.rate[profile]
	if w == nil {
		w = &window{}
		s.rate[profile] = w
	}
	cut := now.Add(-r.Per)
	w.times = slices.DeleteFunc(w.times, func(t time.Time) bool { return !t.After(cut) })
	if len(w.times) >= r.N {
		retry := max(1, int(w.times[0].Add(r.Per).Sub(now).Seconds())+1)
		p := contract.NewProblem(contract.CodeRateLimited, fmt.Sprintf("secret write rate limit (%s) reached", r))
		p.RetryAfterS = retry
		return p
	}
	w.times = append(w.times, now)
	return nil
}

// ---- writes ----

func (s *Service) audit(ctx context.Context, c contract.Caller, action, path, decision, rule string, meta map[string]any) error {
	_, err := s.cfg.Audit.Append(ctx, contract.Event{
		TS: s.clock.Now().UTC(), ActorType: contract.ActorAgent, ActorID: c.AgentID, NodeID: c.NodeID,
		Action: action, Target: "secret " + path, Decision: decision, RuleID: rule, Meta: meta,
	})
	return err
}

// auditDeny records a refused write attempt (action secret.deny). It is a
// refusal, not a write, so the one-event-per-write rule is unaffected.
func (s *Service) auditDeny(ctx context.Context, c contract.Caller, op contract.SecretOp, path, rule string, err error) {
	code := string(contract.CodeOf(err))
	if aerr := s.audit(ctx, c, "secret.deny", path, "deny", rule, map[string]any{"op": string(op), "code": code}); aerr != nil {
		s.log.Warn("secretwrite: audit append failed", "action", "secret.deny", "err", aerr)
	}
}

// Create implements POST /v1/agent/secrets.
func (s *Service) Create(ctx context.Context, c contract.Caller, req contract.SecretWriteRequest) (contract.SecretWriteResponse, error) {
	var zero contract.SecretWriteResponse
	if c.Kind != contract.CallerAgent || c.AgentID == "" {
		return zero, contract.NewProblem(contract.CodeNotGranted, "agent required")
	}
	if !ValidPath(req.Path) {
		return zero, invalid("/path", "must be slash-separated segments of [A-Za-z0-9._-], no empty or dot segments")
	}
	if !validKind(req.Kind) {
		return zero, invalid("/kind", "must be api_key, password, db_admin, ssh_ca or generic")
	}
	reason, err := cleanReason(req.Reason)
	if err != nil {
		return zero, err
	}
	dec, err := s.decide(c, contract.SecretOpCreate, req.Path, req.Kind)
	if err != nil {
		s.auditDeny(ctx, c, contract.SecretOpCreate, req.Path, dec.RuleID, err)
		return zero, err
	}
	if err := s.takeRate(c.Profile, dec.Limits.Rate); err != nil {
		return zero, err
	}
	pt, generated, err := s.material(req)
	if err != nil {
		return zero, err
	}
	defer crypto.Zero(pt)
	if err := checkMetadata(req.Metadata, pt); err != nil {
		return zero, err
	}

	now := s.clock.Now().UTC()
	id := newID("sec")
	fp, err := s.FingerprintFor(id, 1, pt)
	if err != nil {
		return zero, err
	}
	pending := dec.Activate != contract.ActivateAuto
	sec := contract.Secret{ID: id, Path: req.Path, Kind: req.Kind, Origin: contract.OriginAgent, CreatedBy: c.AgentID, CreatedAt: now, Metadata: req.Metadata}
	ver := contract.SecretVersion{SecretID: id, Version: 1, CreatedBy: c.AgentID, CreatedAt: now,
		Status: contract.VersionPending, Fingerprint: fp, AADVersion: contract.SecretAADVersion2, WriterProfile: c.Profile}
	aad := contract.NewVersionAAD(sec, ver)
	env, err := s.cfg.Keyring.Seal(aad, pt)
	if err != nil {
		return zero, err // sealed → sealed problem
	}
	sum := sha256.Sum256(aad)
	ver.Envelope, ver.AADHash = env, sum[:]
	var apr contract.Approval
	if pending {
		// Everything that can be checked cheaply is checked before the
		// approval exists, so a refused write does not bother the operator.
		if err := s.precheckCreate(ctx, dec, req.Path); err != nil {
			return zero, err
		}
		if apr, err = s.requestApproval(ctx, c, dec.RuleID, contract.SecretOpCreate, req.Path, 1, fp, reason); err != nil {
			return zero, err
		}
		ver.ApprovalID = apr.ID
	}
	// The unique path index is the overwrite guard: the existence check and
	// the insert are one statement, so there is no TOCTOU window. The cap is
	// counted in the same transaction.
	err = s.cfg.Store.Tx(ctx, func(tx contract.Store) error {
		if err := countCap(ctx, tx, dec); err != nil {
			return err
		}
		// A live grace alias owns its path: checked in the same Tx as the
		// insert, for auto and approval modes alike.
		if a, aerr := tx.GetSecretAlias(ctx, req.Path); aerr == nil && a.Live(s.clock.Now()) {
			return contract.NewProblem(contract.CodeConflict, "that path is the grace alias of a moved secret; create it after the alias expires")
		}
		return tx.CreateSecret(ctx, sec, ver)
	})
	if err != nil {
		s.withdraw(ctx, apr, req.Path)
		return zero, s.createErr(ctx, c, req.Path, err)
	}
	return s.finish(ctx, c, finishArgs{
		op: contract.SecretOpCreate, path: req.Path, apr: apr, sec: sec, version: 1, fp: fp, reason: reason, dec: dec, generated: generated,
		approvalID: apr.ID, pending: pending,
		undo: func() { _ = s.cfg.Store.DeleteSecret(context.WithoutCancel(ctx), id) },
	})
}

func (s *Service) createErr(ctx context.Context, c contract.Caller, path string, err error) error {
	if errors.Is(err, contract.ErrConflict) {
		p := contract.NewProblem(contract.CodeConflict, "a secret already exists at that path; create never overwrites")
		if d := s.cfg.Policy.DecideSecret(c, contract.SecretAction{Op: contract.SecretOpRotate, Path: path}); d.Effect == contract.EffectAllow {
			p.NextAction = &contract.NextAction{Kind: "rotate", Call: "POST /v1/agent/secrets/" + path + "/versions", Message: "You may rotate this secret instead."}
		} else {
			p.NextAction = &contract.NextAction{Kind: "contact_operator", Message: "Pick another path, or ask an operator to add this path to your secrets.rotate rule."}
		}
		return p
	}
	var pr *contract.Problem
	if errors.As(err, &pr) {
		return pr
	}
	s.log.Error("secretwrite: create failed", "path", path, "err", err)
	return contract.NewProblem(contract.CodeInternal, "")
}

func (s *Service) precheckCreate(ctx context.Context, dec contract.SecretDecision, path string) error {
	if _, err := s.cfg.Store.GetSecretByPath(ctx, path); err == nil {
		return contract.NewProblem(contract.CodeConflict, "a secret already exists at that path; create never overwrites")
	} else if !errors.Is(err, contract.ErrNotFound) {
		return contract.NewProblem(contract.CodeInternal, "")
	}
	if a, err := s.cfg.Store.GetSecretAlias(ctx, path); err == nil && a.Live(s.clock.Now()) {
		return contract.NewProblem(contract.CodeConflict, "that path is the grace alias of a moved secret; create it after the alias expires")
	}
	return countCap(ctx, s.cfg.Store, dec)
}

// resolveAlias maps a requested path to the secret's current path when the
// request names the old path of a moved secret that is still within its grace
// period and no real secret holds that path. Authorisation always runs against
// the returned (current) path: an alias never grants anything the new path
// does not. A secret at the requested path wins over any alias. expired is true
// when the path is the old path of a moved secret whose grace period is over:
// the caller answers not_found (and audits the straggler) instead of treating
// the path as an ungranted one.
func (s *Service) resolveAlias(ctx context.Context, requested string) (path string, alias *contract.SecretAlias, expired bool) {
	if _, err := s.cfg.Store.GetSecretByPath(ctx, requested); !errors.Is(err, contract.ErrNotFound) {
		return requested, nil, false // a real secret, or a store error: no alias applies
	}
	a, err := s.cfg.Store.GetSecretAlias(ctx, requested)
	if err != nil {
		return requested, nil, false
	}
	if !a.Live(s.clock.Now()) {
		return requested, &a, true
	}
	sec, err := s.cfg.Store.GetSecret(ctx, a.SecretID)
	if err != nil {
		return requested, nil, false
	}
	return sec.Path, &a, false
}

// countCap enforces the per-namespace secret count cap.
func countCap(ctx context.Context, st contract.Store, dec contract.SecretDecision) error {
	if dec.InNamespace == nil || dec.Limits.MaxSecrets <= 0 {
		return nil
	}
	all, err := st.ListSecrets(ctx, "")
	if err != nil {
		return contract.NewProblem(contract.CodeInternal, "")
	}
	n := 0
	for _, sec := range all {
		if dec.InNamespace(sec.Path) {
			n++
		}
	}
	if n >= dec.Limits.MaxSecrets {
		return contract.NewProblem(contract.CodeNotGranted, fmt.Sprintf("the namespace already holds %d secrets (cap %d); ask an operator to raise secrets.max_secrets or remove unused ones", n, dec.Limits.MaxSecrets))
	}
	return nil
}

// Rotate implements POST /v1/agent/secrets/{path}/versions: a new version of
// an existing secret, allowed only under a rotate rule.
func (s *Service) Rotate(ctx context.Context, c contract.Caller, path string, req contract.SecretWriteRequest) (contract.SecretWriteResponse, error) {
	var zero contract.SecretWriteResponse
	if c.Kind != contract.CallerAgent || c.AgentID == "" {
		return zero, contract.NewProblem(contract.CodeNotGranted, "agent required")
	}
	if !ValidPath(path) {
		return zero, invalid("/path", "must be slash-separated segments of [A-Za-z0-9._-], no empty or dot segments")
	}
	if req.Path != "" && req.Path != path {
		return zero, invalid("/path", "body path does not match the URL")
	}
	reason, err := cleanReason(req.Reason)
	if err != nil {
		return zero, err
	}
	dec, err := s.decide(c, contract.SecretOpRotate, path, "")
	if err != nil {
		s.auditDeny(ctx, c, contract.SecretOpRotate, path, dec.RuleID, err)
		return zero, err
	}
	if err := s.takeRate(c.Profile, dec.Limits.Rate); err != nil {
		return zero, err
	}
	pt, generated, err := s.material(req)
	if err != nil {
		return zero, err
	}
	defer crypto.Zero(pt)
	if err := checkMetadata(req.Metadata, pt); err != nil {
		return zero, err
	}

	sec, err := s.cfg.Store.GetSecretByPath(ctx, path)
	if err != nil {
		if errors.Is(err, contract.ErrNotFound) {
			p := contract.NewProblem(contract.CodeNotFound, "no secret exists at that path; create it first")
			if d := s.cfg.Policy.DecideSecret(c, contract.SecretAction{Op: contract.SecretOpCreate, Path: path, Kind: contract.SecretGeneric}); d.Effect == contract.EffectAllow {
				p.NextAction = &contract.NextAction{Kind: "create", Call: "POST /v1/agent/secrets"}
			}
			return zero, p
		}
		return zero, contract.NewProblem(contract.CodeInternal, "")
	}
	// The kind allow-list applies to rotation too: the secret's own kind is
	// what must be listed, not whatever the caller claims.
	if kd, kerr := s.decide(c, contract.SecretOpRotate, path, sec.Kind); kerr != nil {
		s.auditDeny(ctx, c, contract.SecretOpRotate, path, kd.RuleID, kerr)
		return zero, kerr
	}
	s.reconcileSecret(ctx, sec)
	pending := dec.Activate != contract.ActivateAuto

	var apr contract.Approval
	var next int
	var fp string
	if pending {
		vs, err := s.cfg.Store.ListSecretVersions(ctx, sec.ID)
		if err != nil {
			return zero, contract.NewProblem(contract.CodeInternal, "")
		}
		next = nextVersion(vs)
		if hasPending(vs) {
			return zero, contract.NewProblem(contract.CodeConflict, "a previous write to this secret is still pending activation; wait for the operator")
		}
		if fp, err = s.FingerprintFor(sec.ID, next, pt); err != nil {
			return zero, err
		}
		if apr, err = s.requestApproval(ctx, c, dec.RuleID, contract.SecretOpRotate, path, next, fp, reason); err != nil {
			return zero, err
		}
	}
	now := s.clock.Now().UTC()
	err = s.cfg.Store.Tx(ctx, func(tx contract.Store) error {
		vs, err := tx.ListSecretVersions(ctx, sec.ID)
		if err != nil {
			return err
		}
		if hasPending(vs) || (pending && nextVersion(vs) != next) {
			return contract.ErrConflict
		}
		next = nextVersion(vs)
		// The version is part of the fingerprint, so it is computed once the
		// number is final.
		if fp, err = s.FingerprintFor(sec.ID, next, pt); err != nil {
			return err
		}
		nv := contract.SecretVersion{SecretID: sec.ID, Version: next, CreatedBy: c.AgentID, CreatedAt: now, Fingerprint: fp,
			ApprovalID: apr.ID, AADVersion: contract.SecretAADVersion2, WriterProfile: c.Profile}
		// The AAD binds the path: seal against the secret as read in THIS
		// transaction, not the pre-Tx copy a concurrent move may have changed.
		cur, err := tx.GetSecret(ctx, sec.ID)
		if err != nil {
			return err
		}
		if pending && cur.Path != sec.Path {
			// Moved since the approval was bound to the old path (an auto write
			// is safe: a move never changes access): withdraw, retry on the new path.
			return contract.ErrConflict
		}
		aad := contract.NewVersionAAD(cur, nv)
		env, err := s.cfg.Keyring.Seal(aad, pt)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(aad)
		nv.Envelope, nv.AADHash = env, sum[:]
		return tx.AddPendingSecretVersion(ctx, nv)
	})
	if err != nil {
		s.withdraw(ctx, apr, path)
		if errors.Is(err, contract.ErrConflict) {
			return zero, contract.NewProblem(contract.CodeConflict, "the secret was changed concurrently, or a write is pending activation; retry")
		}
		var pr *contract.Problem
		if errors.As(err, &pr) {
			return zero, pr
		}
		s.log.Error("secretwrite: rotate failed", "path", path, "err", err)
		return zero, contract.NewProblem(contract.CodeInternal, "")
	}
	if pending && apr.Action.SecretVersion != next {
		// The version number moved between the approval request and the
		// insert (a concurrent rotate). The approval no longer matches: undo.
		_ = s.cfg.Store.RejectSecretVersion(context.WithoutCancel(ctx), sec.ID, next)
		s.withdraw(ctx, apr, path)
		return zero, contract.NewProblem(contract.CodeConflict, "the secret was changed concurrently; retry")
	}
	ver := next
	return s.finish(ctx, c, finishArgs{
		op: contract.SecretOpRotate, path: path, apr: apr, sec: sec, version: ver, fp: fp, reason: reason, dec: dec, generated: generated,
		approvalID: apr.ID, pending: pending,
		undo: func() { _ = s.cfg.Store.RejectSecretVersion(context.WithoutCancel(ctx), sec.ID, ver) },
	})
}

func nextVersion(vs []contract.SecretVersion) int {
	m := 0
	for _, v := range vs {
		m = max(m, v.Version)
	}
	return m + 1
}

func hasPending(vs []contract.SecretVersion) bool {
	return slices.ContainsFunc(vs, func(v contract.SecretVersion) bool { return v.Status == contract.VersionPending })
}

func (s *Service) requestApproval(ctx context.Context, c contract.Caller, rule string, op contract.SecretOp, path string, version int, fp, reason string) (contract.Approval, error) {
	act := contract.Action{
		Kind: contract.ActionSecret, SecretOp: string(op), SecretPath: path, SecretVersion: version, Fingerprint: fp,
		BodyPreview: "value masked · fingerprint " + fp,
	}
	return s.cfg.Approvals.Request(ctx, c, act, rule, reason)
}

// withdrawer is implemented by the approvals service: a system-side
// cancellation of a still-pending approval (no operator verdict).
type withdrawer interface {
	Withdraw(ctx context.Context, id string) error
}

// withdraw cancels the activation approval of a write that failed after the
// approval was requested, so the inbox never shows a fingerprint of a value
// that was not stored. It leaves the approval alone if any stored version
// still references it (approval requests are de-duplicated, so another
// writer may share it).
func (s *Service) withdraw(ctx context.Context, apr contract.Approval, path string) {
	if apr.ID == "" {
		return
	}
	w, ok := s.cfg.Approvals.(withdrawer)
	if !ok {
		return
	}
	ctx = context.WithoutCancel(ctx)
	if sec, err := s.cfg.Store.GetSecretByPath(ctx, path); err == nil {
		if vs, err := s.cfg.Store.ListSecretVersions(ctx, sec.ID); err == nil {
			for _, v := range vs {
				if v.ApprovalID == apr.ID {
					return
				}
			}
		}
	}
	if err := w.Withdraw(ctx, apr.ID); err != nil {
		s.log.Warn("secretwrite: withdraw approval failed", "approval", apr.ID, "err", err)
	}
}

type finishArgs struct {
	path       string
	apr        contract.Approval
	op         contract.SecretOp
	sec        contract.Secret
	version    int
	fp, reason string
	dec        contract.SecretDecision
	generated  bool
	approvalID string
	pending    bool
	undo       func()
}

// finish writes the single audit event for the write, then (auto mode) makes
// the version current. If the audit event cannot be written the write is undone.
func (s *Service) finish(ctx context.Context, c contract.Caller, a finishArgs) (contract.SecretWriteResponse, error) {
	var zero contract.SecretWriteResponse
	activation := contract.ActivateAuto
	if a.pending {
		activation = contract.ActivateApprove
	}
	meta := map[string]any{
		"secret_id": a.sec.ID, "kind": string(a.sec.Kind), "version": a.version, "fingerprint": a.fp,
		"activation": activation, "reason": a.reason, "generated": a.generated,
	}
	if a.approvalID != "" {
		meta["approval_id"] = a.approvalID
	}
	decision := "allow"
	if a.pending {
		decision = string(contract.EffectNeedsApproval)
	}
	if err := s.audit(ctx, c, "secret."+string(a.op), a.sec.Path, decision, a.dec.RuleID, meta); err != nil {
		a.undo()
		s.withdraw(ctx, a.apr, a.path)
		return zero, contract.NewProblem(contract.CodeInternal, "audit log unavailable; secret not written")
	}
	resp := contract.SecretWriteResponse{
		ID: a.sec.ID, Path: a.sec.Path, Kind: a.sec.Kind, Version: a.version, Fingerprint: a.fp,
		Origin: a.sec.Origin, ApprovalID: a.approvalID,
	}
	if a.pending {
		resp.Status, resp.VersionStatus, resp.PollAfterS = string(contract.CodePendingApproval), contract.VersionPending, 3
		return resp, nil
	}
	if err := s.cfg.Store.ActivateSecretVersion(ctx, a.sec.ID, a.version, s.clock.Now().UTC()); err != nil {
		s.log.Error("secretwrite: activation failed", "path", a.sec.Path, "version", a.version, "err", err)
		a.undo()
		s.withdraw(ctx, a.apr, a.path)
		return zero, contract.NewProblem(contract.CodeInternal, "")
	}
	resp.Status, resp.VersionStatus = "active", contract.VersionActive
	if s.cfg.Announcer != nil {
		s.cfg.Announcer.Announce(c, fmt.Sprintf("secret %s %s v%d (%s)", a.op, a.sec.Path, a.version, a.fp), a.reason)
	}
	return resp, nil
}

// ---- activation (operator decisions) ----

// Finalize applies an operator's verdict on a secret approval: approved →
// the pending version becomes current; denied or expired → it is rejected
// and can never become current (a never-activated secret is removed so the
// path is free again). It is idempotent and safe to call for any approval.
// The version must carry this approval's id and fingerprint: an approval can
// never activate a version it was not issued for.
func (s *Service) Finalize(ctx context.Context, ap contract.Approval) (bool, error) {
	if ap.Kind != contract.ApprovalSecret || ap.Action.Kind != contract.ActionSecret {
		return false, nil
	}
	if ap.Status == contract.ApprovalPending || ap.Action.SecretOp == string(contract.SecretOpUse) {
		return false, nil // a `use` approval (MIG-4) releases a value; it never activates a version
	}
	approved := ap.Status == contract.ApprovalApproved || ap.Status == contract.ApprovalConsumed ||
		(ap.Status == contract.ApprovalExpired && ap.DecidedBy != "") // approved, then the use window lapsed
	sec, err := s.cfg.Store.GetSecretByPath(ctx, ap.Action.SecretPath)
	if err != nil {
		return false, nil // secret gone: nothing to activate
	}
	return s.settle(ctx, sec, ap.Action.SecretVersion, ap.ID, ap.Action.Fingerprint, ap.AgentID, approved)
}

func (s *Service) settle(ctx context.Context, sec contract.Secret, version int, approvalID, fp, agentID string, approved bool) (bool, error) {
	changed := false
	err := s.cfg.Store.Tx(ctx, func(tx contract.Store) error {
		changed = false
		v, err := tx.GetSecretVersion(ctx, sec.ID, version)
		if err != nil {
			if errors.Is(err, contract.ErrNotFound) {
				return nil
			}
			return err
		}
		if v.Status != contract.VersionPending || v.ApprovalID != approvalID || v.Fingerprint != fp || (agentID != "" && v.CreatedBy != agentID) {
			return nil // already settled, or not the version this approval was issued for
		}
		changed = true
		if approved {
			return tx.ActivateSecretVersion(ctx, sec.ID, version, s.clock.Now().UTC())
		}
		if err := tx.RejectSecretVersion(ctx, sec.ID, version); err != nil {
			return err
		}
		if cur, err := tx.GetSecret(ctx, sec.ID); err == nil && cur.CurrentVersion == 0 {
			return tx.DeleteSecret(ctx, sec.ID) // never activated: free the path
		}
		return nil
	})
	if err != nil {
		changed = false
	}
	return changed, err
}

// reconcileSecret settles a secret's pending version from its approval's
// state (lazy path: called before a rotate and when listing).
// ReconcileSecret settles sec's pending version from its approval (idempotent).
func (s *Service) ReconcileSecret(ctx context.Context, sec contract.Secret) {
	s.reconcileSecret(ctx, sec)
}

func (s *Service) reconcileSecret(ctx context.Context, sec contract.Secret) {
	vs, err := s.cfg.Store.ListSecretVersions(ctx, sec.ID)
	if err != nil {
		return
	}
	for _, v := range vs {
		if v.Status != contract.VersionPending {
			continue
		}
		if v.ApprovalID == "" {
			if s.clock.Now().Sub(v.CreatedAt) > staleUnlinked { // crashed auto-activation
				_, _ = s.settle(ctx, sec, v.Version, "", v.Fingerprint, "", false)
			}
			continue
		}
		ap, err := s.cfg.Approvals.Get(ctx, v.ApprovalID)
		if err != nil {
			if errors.Is(err, contract.ErrNotFound) && s.clock.Now().Sub(v.CreatedAt) > contract.ApprovalTTL {
				_, _ = s.settle(ctx, sec, v.Version, v.ApprovalID, v.Fingerprint, "", false)
			}
			continue
		}
		if _, err := s.Finalize(ctx, ap); err != nil {
			s.log.Warn("secretwrite: finalize failed", "secret", sec.Path, "version", v.Version, "err", err)
		}
	}
}

// Reconcile settles every pending version (background sweep). A pending
// version with a still-pending approval is left alone.
func (s *Service) Reconcile(ctx context.Context) {
	secs, err := s.cfg.Store.ListSecrets(ctx, "")
	if err != nil {
		return
	}
	for _, sec := range secs {
		s.reconcileSecret(ctx, sec)
	}
}

// Run reconciles pending versions every interval until ctx ends, so a denied
// or expired activation is settled even when nobody lists the secret.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	var lastReap time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Reconcile(ctx)
			if now := s.clock.Now(); now.Sub(lastReap) >= ReapInterval {
				lastReap = now
				s.Reap(ctx)
			}
		}
	}
}

// ReapInterval is how often Run purges superseded versions.
const ReapInterval = time.Hour

// Reap deletes superseded secret versions older than RollbackWindow (STORE-3)
// and returns how many it removed. Together with PRAGMA secure_delete=ON this
// makes the stored ciphertext of a rotated-away value disappear from the live
// database once its rollback window ends. Backups keep their copy until they
// age out, which is why only MK rotation crypto-shreds them.
func (s *Service) Reap(ctx context.Context) int {
	n, err := s.cfg.Store.ReapSupersededVersions(ctx, s.clock.Now().Add(-RollbackWindow))
	if err != nil {
		s.log.Error("reap superseded secret versions failed", "err", err)
		return 0
	}
	if n > 0 {
		s.log.Info("purged superseded secret versions", "count", n)
	}
	return n
}

// ---- listing, capabilities ----

// List returns metadata for the secrets in the caller's profile namespaces
// (create, rotate and use paths). It never contains a value.
func (s *Service) List(ctx context.Context, c contract.Caller) ([]contract.AgentSecret, error) {
	all, err := s.cfg.Store.ListSecrets(ctx, "")
	if err != nil {
		return nil, contract.NewProblem(contract.CodeInternal, "")
	}
	out := []contract.AgentSecret{}
	for _, sec := range all {
		canRotate := s.cfg.Policy.DecideSecret(c, contract.SecretAction{Op: contract.SecretOpRotate, Path: sec.Path}).Effect == contract.EffectAllow
		useOp := contract.SecretOpUse
		if sec.Origin != contract.OriginAgent {
			useOp = contract.SecretOpUseOperator
		}
		useDec := s.cfg.Policy.DecideSecret(c, contract.SecretAction{Op: useOp, Path: sec.Path})
		useEff := useDec.Effect
		canUse := useEff == contract.EffectAllow || useEff == contract.EffectNeedsApproval
		inCreate := s.cfg.Policy.DecideSecret(c, contract.SecretAction{Op: contract.SecretOpCreate, Path: sec.Path, Kind: sec.Kind}).Effect == contract.EffectAllow
		if !canRotate && !canUse && !inCreate {
			continue
		}
		s.reconcileSecret(ctx, sec)
		if cur, err := s.cfg.Store.GetSecret(ctx, sec.ID); err == nil {
			sec = cur
		} else {
			continue
		}
		row := contract.AgentSecret{ID: sec.ID, Path: sec.Path, Kind: sec.Kind, Origin: sec.Origin, CurrentVersion: sec.CurrentVersion,
			RotatedAt: sec.RotatedAt, CreatedAt: sec.CreatedAt, CanUse: canUse && sec.Usable(),
			UseNeedsApproval: useEff == contract.EffectNeedsApproval && sec.Usable()}
		if row.Origin == "" {
			row.Origin = contract.OriginOperator
		}
		vs, err := s.cfg.Store.ListSecretVersions(ctx, sec.ID)
		if err != nil {
			return nil, contract.NewProblem(contract.CodeInternal, "")
		}
		for _, v := range vs {
			if v.Version == sec.CurrentVersion && c.AgentID != "" && v.CreatedBy == c.AgentID {
				// STORE-1: only the agent's own writes show a fingerprint; for
				// anyone else's value it would be an equality oracle.
				row.Fingerprint = v.Fingerprint
			}
			if v.Status == contract.VersionPending {
				row.PendingVersion, row.PendingApproval = v.Version, v.ApprovalID
			}
		}
		row.CanRotate = canRotate && row.PendingVersion == 0
		if sec.Origin == contract.OriginAgent && row.CanUse {
			// Mirror Env: an agent-origin value is released only for versions
			// this caller may receive (AUTH-6), so can_use never over-promises.
			if i := slices.IndexFunc(vs, func(v contract.SecretVersion) bool { return v.Version == sec.CurrentVersion }); i < 0 || !agentVersionReleasable(vs[i], c, useDec) {
				row.CanUse, row.UseNeedsApproval = false, false
			}
		}
		out = append(out, row)
	}
	return out, nil
}

// Capabilities summarises what the caller's profile may write, for whoami.
// nil when the profile has no secrets rules.
func Capabilities(pol contract.Policy, c contract.Caller) *contract.SecretCapabilities {
	prof, ok := pol.Profiles[c.Profile]
	if !ok || prof.Secrets.IsZero() {
		return nil
	}
	// Report what the profile can use, set entries included. The active policy
	// is already expanded; this makes the function right for a policy as written too.
	prof = contract.ExpandProfileSets(pol.SecretSets, prof)
	r := prof.Secrets
	kinds := make([]string, 0, 5)
	if len(r.Kinds) == 0 {
		for _, k := range contract.DefaultSecretKinds {
			kinds = append(kinds, string(k))
		}
	} else {
		kinds = slices.Clone(r.Kinds)
	}
	ns := slices.Concat(r.Create.Paths, r.Rotate.Paths)
	slices.Sort(ns)
	return &contract.SecretCapabilities{
		Create: slices.Clone(r.Create.Paths), CreateMode: r.Create.Activate,
		Rotate: slices.Clone(r.Rotate.Paths), RotateMode: r.Rotate.Activate,
		Use: slices.Clone(r.Use.Paths), UseOperator: slices.Clone(r.Use.OperatorPaths), UseApprove: slices.Clone(r.Use.ApproveOperatorPaths), Kinds: kinds, Namespaces: slices.Compact(ns), MaxBytes: MaxValueBytes,
	}
}

// ---- use (`tailvault run --secret`) ----

// agentVersionReleasable is the `use.paths` release rule for an agent-origin
// secret's current version v: it must be a v2 version (author and profile
// are AAD-bound), written by an agent, and the writer's profile must be the
// caller's or one the caller's use rule lists under from_profiles (AUTH-6).
func agentVersionReleasable(v contract.SecretVersion, c contract.Caller, use contract.SecretDecision) bool {
	return writerReleasable(WriterOf(v), c, use)
}

// ownPendingOnly reports whether sec was created by the calling agent itself and every one of its
// versions is still pending activation. It is the only case in which Env says more than the generic
// not_found: the caller already knows it wrote the secret, so nothing about any other secret leaks.
func (s *Service) ownPendingOnly(ctx context.Context, c contract.Caller, sec contract.Secret) bool {
	if sec.Origin != contract.OriginAgent || sec.CreatedBy == "" || sec.CreatedBy != c.AgentID {
		return false
	}
	vs, err := s.cfg.Store.ListSecretVersions(ctx, sec.ID)
	if err != nil || len(vs) == 0 {
		return false
	}
	for _, v := range vs {
		if v.Status != contract.VersionPending {
			return false
		}
	}
	return true
}

// Env resolves `tailvault run --secret path=ENV` items into child-process
// environment material. It is the only path on which a value leaves the
// vault toward an agent. Agent-written secrets need a `use.paths` match;
// operator-imported secrets are released only when the operator listed their
// path under `use.operator_paths` (no "**"), and the audit event names them.
// Anything else is indistinguishable from missing. One audit event is
// written before any value is opened.
func (s *Service) Env(ctx context.Context, c contract.Caller, req contract.SecretEnvRequest) (contract.Material, error) {
	var zero contract.Material
	if c.Kind != contract.CallerAgent || c.AgentID == "" {
		return zero, contract.NewProblem(contract.CodeNotGranted, "agent required")
	}
	if len(req.Items) == 0 || len(req.Items) > maxEnvItems {
		return zero, invalid("/items", fmt.Sprintf("give 1..%d items", maxEnvItems))
	}
	reason := ""
	if strings.TrimSpace(req.Reason) != "" {
		var err error
		if reason, err = cleanReason(req.Reason); err != nil {
			return zero, err
		}
	}
	seen := map[string]bool{}
	type resolved struct {
		sec contract.Secret
		ver contract.SecretVersion
		env string
	}
	var items []resolved
	var aliasUses []map[string]any
	var rule string
	var operatorPaths, approvePaths []string
	var approveRule string
	for i, it := range req.Items {
		ip := fmt.Sprintf("/items/%d", i)
		if !ValidPath(it.Path) {
			return zero, invalid(ip+"/path", "not a valid secret path")
		}
		if !envNameRE.MatchString(it.Env) || seen[it.Env] {
			return zero, invalid(ip+"/env", "must be a unique environment variable name")
		}
		seen[it.Env] = true
		// Grace alias: the old path of a moved secret resolves to the secret's
		// current path, and everything below (grants, release, audit of the
		// released path) is decided on that current path.
		lookup, alias, expired := s.resolveAlias(ctx, it.Path)
		if expired {
			// Grace is over: indistinguishable from a path that never existed,
			// but the attempt is audited so remaining consumers show up.
			if aerr := s.audit(ctx, c, "secret.alias_use", it.Path, "deny", "", map[string]any{
				"expired": true, "secret_id": alias.SecretID, "expired_at": alias.ExpiresAt.UTC().Format(time.RFC3339), "profile": c.Profile}); aerr != nil {
				s.log.Warn("secretwrite: audit append failed", "action", "secret.alias_use", "err", aerr)
			}
			return zero, contract.NewProblem(contract.CodeNotFound, "no usable secret at "+it.Path+" that this profile may use")
		}
		// Two independent grants: use.paths (agent-written secrets) and
		// use.operator_paths (operator-imported secrets the operator listed
		// explicitly). Which one applies depends on the secret's origin.
		decUse, errUse := s.decide(c, contract.SecretOpUse, lookup, "")
		decOp, errOp := s.decide(c, contract.SecretOpUseOperator, lookup, "")
		if errUse != nil && errOp != nil {
			denied, dd, op := errUse, decUse, contract.SecretOpUse
			if contract.AsProblem(errUse).Code == contract.CodeNotGranted { // no use rule at all: report the operator rule
				denied, dd, op = errOp, decOp, contract.SecretOpUseOperator
			}
			s.auditDeny(ctx, c, op, it.Path, dd.RuleID, denied)
			return zero, denied
		}
		sec, err := s.cfg.Store.GetSecretByPath(ctx, lookup)
		notFound := contract.NewProblem(contract.CodeNotFound, "no usable secret at "+it.Path+" that this profile may use")
		if err != nil || !sec.Usable() {
			if err == nil && s.ownPendingOnly(ctx, c, sec) {
				// Only the creator, who already passed the use-rule check above, learns this.
				return zero, contract.NewProblem(contract.CodeNotFound, "a version of "+it.Path+" is waiting for operator approval; the operator approves it in the console, then retry")
			}
			return zero, notFound
		}
		ver, err := s.cfg.Store.GetSecretVersion(ctx, sec.ID, sec.CurrentVersion)
		if err != nil {
			return zero, contract.NewProblem(contract.CodeInternal, "")
		}
		// The release resolution (origin branch, version writer, lease-kind
		// filter) is the pure ResolveUse logic, shared with policy.Reach.
		rel := Decisions{Use: decUse, Operator: decOp}.Resolve(c, MetaOf(sec, ver))
		switch {
		case rel.Outcome == OutcomeNotFound:
			return zero, notFound
		case rel.Class == ClassAgentWritten:
			rule = rel.Rule
		default:
			rule = rel.Rule
			operatorPaths = append(operatorPaths, sec.Path)
			if rel.Outcome == OutcomeNeedsApproval {
				approvePaths = append(approvePaths, fmt.Sprintf("%s@%d", sec.Path, ver.Version))
				approveRule = rel.Rule
			}
		}
		items = append(items, resolved{sec, ver, it.Env})
		if alias != nil {
			aliasUses = append(aliasUses, map[string]any{"from": it.Path, "to": sec.Path, "secret_id": sec.ID,
				"expires_at": alias.ExpiresAt.UTC().Format(time.RFC3339), "profile": c.Profile})
		}
	}
	// A request that named the OLD path of a moved secret is audited with the
	// caller (the event's actor and node), before any approval or value: the
	// stragglers that still use an old path show up in the audit log. Fail closed.
	for _, au := range aliasUses {
		if aerr := s.audit(ctx, c, "secret.alias_use", au["from"].(string), "allow", rule, au); aerr != nil {
			return zero, contract.NewProblem(contract.CodeInternal, "audit log unavailable; secret not released")
		}
	}
	// MIG-4: operator secrets under approve_operator_paths are released only
	// against an operator-approved, once-scope approval bound to the exact
	// set of paths and versions. No value is touched before that.
	approvalID := ""
	if len(approvePaths) > 0 {
		slices.Sort(approvePaths)
		sum := sha256.Sum256([]byte(strings.Join(approvePaths, "\n")))
		names := make([]string, len(approvePaths))
		for i, p := range approvePaths {
			names[i], _, _ = strings.Cut(p, "@")
		}
		preview := fmt.Sprintf("inject %d operator secret(s) into a child process: %s · values never shown", len(names), strings.Join(names, ", "))
		if len(preview) > 600 {
			preview = preview[:600] + "…"
		}
		act := contract.Action{
			Kind: contract.ActionSecret, SecretOp: string(contract.SecretOpUse), SecretPath: strings.Join(names, ","),
			Fingerprint: hex.EncodeToString(sum[:8]), BodyPreview: preview,
		}
		ap, used, err := s.cfg.Approvals.Consume(ctx, c, act, approveRule)
		if err != nil {
			return zero, err
		}
		if !used {
			if reason == "" {
				return zero, contract.NewProblem(contract.CodeInvalidRequest, "this secret needs operator approval: give a reason (--reason)")
			}
			pend, err := s.cfg.Approvals.Request(ctx, c, act, approveRule, reason)
			if err != nil {
				return zero, err
			}
			if aerr := s.audit(ctx, c, "secret.use", act.SecretPath, string(contract.EffectNeedsApproval), approveRule, map[string]any{"approval_id": pend.ID, "reason": reason}); aerr != nil {
				return zero, contract.NewProblem(contract.CodeInternal, "audit log unavailable; secret not released")
			}
			p := contract.Problemf(contract.CodePendingApproval, "approval %s is pending an operator decision", pend.ID)
			p.ApprovalID, p.PollAfterS = pend.ID, 3
			return zero, p
		}
		approvalID = ap.ID
	}
	paths := make([]string, len(items))
	vers := make([]int, len(items))
	for i, it := range items {
		paths[i], vers[i] = it.sec.Path, it.ver.Version
	}
	// secret_ids pin the event to the secrets, not to paths that may later be
	// reused by a different secret.
	ids := make([]string, len(items))
	for i, it := range items {
		ids[i] = it.sec.ID
	}
	meta := map[string]any{"paths": paths, "versions": vers, "secret_ids": ids}
	if len(operatorPaths) > 0 {
		meta["operator_paths"] = operatorPaths // operator-imported secrets released under use.operator_paths
	}
	if reason != "" {
		meta["reason"] = reason
	}
	if approvalID != "" {
		meta["approval_id"] = approvalID
	}
	if err := s.audit(ctx, c, "secret.use", strings.Join(paths, ","), "allow", rule, meta); err != nil {
		return zero, contract.NewProblem(contract.CodeInternal, "audit log unavailable; secret not released")
	}
	m := contract.Material{Env: map[string]string{}}
	for _, it := range items {
		pt, err := s.cfg.Keyring.Open(contract.VersionAAD(it.sec, it.ver), it.ver.Envelope)
		if err != nil {
			m.Zero()
			if p := contract.AsProblem(err); p.Code == contract.CodeSealed {
				return zero, p
			}
			return zero, contract.NewProblem(contract.CodeInternal, "secret could not be opened")
		}
		m.Env[it.env] = string(pt)
		crypto.Zero(pt)
	}
	return m, nil
}
