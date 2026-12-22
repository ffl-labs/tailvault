// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package secretwrite

import (
	"slices"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// This file is the release resolution for `tailvault run --secret`, as a pure
// function: given the policy, the caller and a secret's metadata, would Env
// release the value, park it behind an operator approval, or answer not_found?
// Env calls it, and policy.Reach loops over it, so the origin branch, the
// version-writer check and the ssh_ca/db_admin kind filter live in one place.
// It never touches the store, the keyring or the audit log.

// UseClass is which grant class decides a release (docs/design/policy-ux.md §2).
type UseClass string

const (
	// ClassNone: no class applies (nothing is released).
	ClassNone UseClass = ""
	// ClassAgentWritten: an agent-origin secret, released through use.paths and
	// use.from_profiles with no per-use approval.
	ClassAgentWritten UseClass = "agent_written"
	// ClassOperator: an operator-imported secret, released only through
	// use.operator_paths (immediately) or use.approve_operator_paths (ask).
	ClassOperator UseClass = "operator"
)

// UseTier is when an operator-class secret is released.
type UseTier string

const (
	TierNone      UseTier = ""
	TierImmediate UseTier = "immediate" // operator_paths: released at once, one audited secret.use
	TierAsk       UseTier = "ask"       // approve_operator_paths: released once after an operator's decision
)

// Outcome is the result of the release resolution.
type Outcome string

const (
	// OutcomeReleased: the value is released (Env still audits first).
	OutcomeReleased Outcome = "released"
	// OutcomeNeedsApproval: released only against an operator-approved once-scope approval.
	OutcomeNeedsApproval Outcome = "needs_approval"
	// OutcomeNotFound: indistinguishable from a missing secret to the caller.
	OutcomeNotFound Outcome = "not_found"
)

// NotFoundReason says why a resolution is OutcomeNotFound. It is for the
// operator-side views and tests; it never reaches an agent.
type NotFoundReason string

const (
	ReasonNone              NotFoundReason = ""
	ReasonNoGrant           NotFoundReason = "no_grant"            // neither use nor use_operator allows the path (or the caller's tags/profile fail)
	ReasonNotUsable         NotFoundReason = "not_usable"          // no active current version
	ReasonVersionNotAllowed NotFoundReason = "version_not_allowed" // agent-origin: current version not releasable to this caller (AUTH-6/STORE-4)
	ReasonLeaseKind         NotFoundReason = "lease_kind"          // operator-origin ssh_ca / db_admin are never released raw
	ReasonWrongClass        NotFoundReason = "wrong_class"         // the grant that matched is for the other origin class
)

// VersionWriter identifies who wrote a secret's current version. Agent-written
// versions are bound into the v2 AAD (author and profile), so these fields are
// verifiable, not self-declared.
type VersionWriter struct {
	AADVersion int
	CreatedBy  string // principal id of the writer ("agt_..." for an agent)
	Profile    string // WriterProfile; "" for operator-written versions
}

// WriterOf extracts the writer facts from a stored version.
func WriterOf(v contract.SecretVersion) VersionWriter {
	return VersionWriter{AADVersion: v.AADVersion, CreatedBy: v.CreatedBy, Profile: v.WriterProfile}
}

// OperatorRotated reports whether the current version was not written by an
// agent (an operator rotated an agent-origin secret): never released via use.
func (w VersionWriter) OperatorRotated() bool { return !strings.HasPrefix(w.CreatedBy, "agt_") }

// SecretMeta is the metadata the release resolution reads about one secret. A
// path alone is not enough: origin, kind, activation and the current version's
// writer all change the answer.
type SecretMeta struct {
	Path   string
	Origin contract.SecretOrigin
	Kind   contract.SecretKind
	// Usable: the secret has an active current version.
	Usable bool
	// Writer describes the current version (only read for agent-origin secrets).
	Writer VersionWriter
}

// MetaOf builds SecretMeta from a stored secret and its current version.
func MetaOf(sec contract.Secret, cur contract.SecretVersion) SecretMeta {
	return SecretMeta{Path: sec.Path, Origin: sec.Origin, Kind: sec.Kind, Usable: sec.Usable(), Writer: WriterOf(cur)}
}

// Decisions are the two independent policy answers for one path: use
// (use.paths, agent-written secrets) and use_operator (operator_paths and
// approve_operator_paths). Which one applies depends on the secret's origin.
type Decisions struct {
	Use      contract.SecretDecision
	Operator contract.SecretDecision
}

// DecideUse asks the policy both questions for path.
func DecideUse(pol contract.SecretPolicy, c contract.Caller, path string) Decisions {
	return Decisions{
		Use:      pol.DecideSecret(c, contract.SecretAction{Op: contract.SecretOpUse, Path: path}),
		Operator: pol.DecideSecret(c, contract.SecretAction{Op: contract.SecretOpUseOperator, Path: path}),
	}
}

func granted(d contract.SecretDecision) bool {
	return d.Effect == contract.EffectAllow || d.Effect == contract.EffectNeedsApproval
}

// Granted reports whether either class grants the path; when neither does, Env
// answers with the policy's denial before it looks the secret up.
func (d Decisions) Granted() bool { return granted(d.Use) || granted(d.Operator) }

// Release is the outcome of the release resolution for one secret.
type Release struct {
	Outcome Outcome
	Class   UseClass // set when Outcome is released or needs_approval
	Tier    UseTier  // operator class only
	Rule    string   // deciding policy rule id (audit rule; the approval rule when needs_approval)
	Reason  NotFoundReason
	// Decision is the policy decision that released it (FromProfiles etc.).
	Decision contract.SecretDecision
}

// Usable reports whether the caller can obtain the value, now or after approval.
func (r Release) Usable() bool { return r.Outcome != OutcomeNotFound }

// ResolveUse is the pure release resolution: the same answer Env gives for a
// secret with metadata m, as released / needs approval / not found.
func ResolveUse(pol contract.SecretPolicy, c contract.Caller, m SecretMeta) Release {
	return DecideUse(pol, c, m.Path).Resolve(c, m)
}

// Resolve is ResolveUse with the two policy decisions already in hand (Env
// needs them earlier, to deny before it looks the secret up).
func (d Decisions) Resolve(c contract.Caller, m SecretMeta) Release {
	notFound := func(r NotFoundReason) Release { return Release{Outcome: OutcomeNotFound, Reason: r} }
	// Env refuses anything but an enrolled agent before it resolves; so does this.
	if c.Kind != contract.CallerAgent || c.AgentID == "" {
		return notFound(ReasonNoGrant)
	}
	if !d.Granted() {
		return notFound(ReasonNoGrant)
	}
	if !m.Usable {
		return notFound(ReasonNotUsable)
	}
	if m.Origin == contract.OriginAgent {
		// use.paths: the current version itself must be agent-written, and the
		// caller must be allowed to receive that writer's values (AUTH-6): same
		// profile, or a profile the policy lists under use.from_profiles. The
		// author and profile are bound into the v2 AAD, so a DB edit cannot
		// forge them; legacy (v1) versions carry no verifiable author and are
		// never released through `use` (STORE-4). An operator-rotated version is
		// never released either.
		if !granted(d.Use) {
			return notFound(ReasonWrongClass)
		}
		if !writerReleasable(m.Writer, c, d.Use) {
			return notFound(ReasonVersionNotAllowed)
		}
		return Release{Outcome: OutcomeReleased, Class: ClassAgentWritten, Rule: d.Use.RuleID, Decision: d.Use}
	}
	// Operator-imported secret: only a use.operator_paths / approve_operator_paths
	// match releases it. A use.paths match alone never does.
	if !granted(d.Operator) {
		return notFound(ReasonWrongClass)
	}
	// Lease-backend kinds (the SSH CA key, the PG admin) are never released raw:
	// that would defeat short-lived leases.
	if m.Kind == contract.SecretSSHCA || m.Kind == contract.SecretDBAdmin {
		return notFound(ReasonLeaseKind)
	}
	if d.Operator.Effect == contract.EffectNeedsApproval {
		return Release{Outcome: OutcomeNeedsApproval, Class: ClassOperator, Tier: TierAsk, Rule: d.Operator.RuleID, Decision: d.Operator}
	}
	return Release{Outcome: OutcomeReleased, Class: ClassOperator, Tier: TierImmediate, Rule: d.Operator.RuleID, Decision: d.Operator}
}

// writerReleasable is the `use.paths` release rule for an agent-origin secret's
// current version: it must be a v2 version (author and profile are AAD-bound),
// written by an agent, and the writer's profile must be the caller's or one the
// caller's use rule lists under from_profiles (AUTH-6).
func writerReleasable(w VersionWriter, c contract.Caller, use contract.SecretDecision) bool {
	return w.AADVersion >= contract.SecretAADVersion2 && strings.HasPrefix(w.CreatedBy, "agt_") && w.Profile != "" &&
		(w.Profile == c.Profile || slices.Contains(use.FromProfiles, w.Profile))
}
