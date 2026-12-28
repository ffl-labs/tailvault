// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Policy is the compiled, active policy document (SPEC §5). S7 owns parsing,
// JSON-Schema validation and glob compilation; these types are the shared,
// read-only view other slices consume via PolicyEngine.Current().
type Policy struct {
	Version  int                    `json:"version" yaml:"version"`
	Profiles map[string]ProfileSpec `json:"profiles" yaml:"profiles"`
	Services map[string]ServiceSpec `json:"services" yaml:"services"`
	// SecretSets are named, reusable lists of operator secret paths that a
	// profile pulls in with secrets.use.sets (docs/design/policy-ux.md §6). They
	// are expanded at compile time (policy.Expand): the engine only ever sees
	// the profile's own entries plus the entries of the sets it names. Additive
	// to schema 1; absent from every document written before sets existed.
	SecretSets map[string]SecretSet `json:"secret_sets,omitempty" yaml:"secret_sets,omitempty"`
	SHA256     string               `json:"sha256,omitempty" yaml:"-"` // hex digest of the source YAML
}

// SecretSet is one named set: only the two operator path lists, with exactly
// the per-entry rules of secrets.use.operator_paths (literal segments, a final
// "*" at most, never under restricted/, never "**"). No nesting.
type SecretSet struct {
	OperatorPaths        []string `json:"operator_paths,omitempty" yaml:"operator_paths,omitempty"`
	ApproveOperatorPaths []string `json:"approve_operator_paths,omitempty" yaml:"approve_operator_paths,omitempty"`
}

// EnrollmentMode is how new agent keys for a profile are admitted.
type EnrollmentMode string

const (
	EnrollApprove EnrollmentMode = "approve" // operator approves with step-up (default)
	EnrollAuto    EnrollmentMode = "auto"    // auto-approve from matching tags (CI fleets)
)

// ProfileSpec is what a class of agents may do.
type ProfileSpec struct {
	Name        string                  `json:"name" yaml:"-"`
	Tailnet     TailnetMatch            `json:"tailnet" yaml:"tailnet"`
	Enrollment  EnrollmentMode          `json:"enrollment" yaml:"enrollment"`
	KeyTTL      Duration                `json:"key_ttl,omitempty" yaml:"key_ttl,omitempty"` // auto-enrolled key lifetime
	AllowReveal bool                    `json:"allow_reveal,omitempty" yaml:"allow_reveal,omitempty"`
	Services    map[string]ServiceRules `json:"services" yaml:"services"`
	Leases      map[string]LeaseSpec    `json:"leases,omitempty" yaml:"leases,omitempty"`
	Secrets     SecretRules             `json:"secrets,omitzero" yaml:"secrets,omitempty"`
}

// Activation modes for agent secret writes (S26).
const (
	ActivateAuto    = "auto"    // the new version becomes current immediately
	ActivateApprove = "approve" // pending_activation until an operator approves with step-up
)

// SecretRules is what a profile may do with secrets (S26, deny by default).
// Paths are secret-path globs ("agents/hermes/**"); "*" is one segment, "**"
// any number, matched with the same matcher as service paths.
type SecretRules struct {
	// Create: new secrets under these paths. A create on an existing path is a conflict.
	Create SecretWrite `json:"create,omitzero" yaml:"create,omitempty"`
	// Rotate: a new version of an EXISTING secret under these paths
	// (including operator-owned ones). Nothing else can be overwritten.
	Rotate SecretWrite `json:"rotate,omitzero" yaml:"rotate,omitempty"`
	// Use: agent-written secrets under these paths may be injected into a
	// child process environment with `tailvault run --secret`.
	Use SecretUse `json:"use,omitzero" yaml:"use,omitempty"`
	// Kinds agents may write (default api_key, password, generic). ssh_ca and
	// db_admin must be listed explicitly.
	Kinds []string `json:"kinds,omitempty" yaml:"kinds,omitempty"`
	// Rate limits writes (create + rotate) per profile (default 60/h).
	Rate Rate `json:"rate,omitzero" yaml:"rate,omitempty"`
	// MaxSecrets caps how many secrets exist under the profile's create paths (default 100).
	MaxSecrets int `json:"max_secrets,omitempty" yaml:"max_secrets,omitempty"`
}

// SecretWrite is one create/rotate rule.
type SecretWrite struct {
	Paths    []string `json:"paths,omitempty" yaml:"paths,omitempty"`
	Activate string   `json:"activate,omitempty" yaml:"activate,omitempty"` // auto | approve (default approve)
}

// SecretUse is the `use` rule.
type SecretUse struct {
	Paths []string `json:"paths,omitempty" yaml:"paths,omitempty"`
	// OperatorPaths lists operator-imported secrets (never agent-written
	// ones) that `tailvault run --secret` may inject into a child process
	// environment. Each entry must name its folder explicitly: "**" is
	// rejected, "*" is one segment ("shared/prod/dns/*"). Every release is
	// audited; the agent still can never read a value back (no MCP tool, no
	// --json, no list output).
	OperatorPaths []string `json:"operator_paths,omitempty" yaml:"operator_paths,omitempty"`
	// ApproveOperatorPaths lists operator-imported secrets whose release needs
	// an operator approval each time (MIG-4: ad-hoc use of high-tier secrets).
	// Same shape rules as OperatorPaths. The first `tailvault run --secret`
	// answers 202 pending_approval; once the operator approves in the inbox
	// the same call releases the value (once-scope, bound to the exact paths
	// and versions). A path in both lists needs approval.
	ApproveOperatorPaths []string `json:"approve_operator_paths,omitempty" yaml:"approve_operator_paths,omitempty"`
	// FromProfiles (AUTH-6) opts in to releasing agent-written secrets that a
	// different profile wrote. By default `use.paths` releases a value only when
	// the profile that wrote the current version is the caller's own; each name
	// listed here (an existing profile, not the caller's) is an additional
	// writer profile whose values the caller may inject. It never widens which
	// paths match: `paths` still decides that.
	FromProfiles []string `json:"from_profiles,omitempty" yaml:"from_profiles,omitempty"`
	// Sets names top-level secret_sets whose operator_paths and
	// approve_operator_paths this profile adds to its own (union; an entry in
	// either approve list still needs approval each time). It is a REFERENCE:
	// anything that reads OperatorPaths or ApproveOperatorPaths must read the
	// policy.Expand-ed form, where Sets is empty and the set entries are
	// inlined. A reader that sees a non-empty Sets sees an incomplete picture.
	Sets []string `json:"sets,omitempty" yaml:"sets,omitempty"`
}

// IsZero lets omitzero drop an empty rules block.
func (r SecretRules) IsZero() bool {
	return len(r.Create.Paths) == 0 && len(r.Rotate.Paths) == 0 && len(r.Use.Paths) == 0 && len(r.Use.OperatorPaths) == 0 && len(r.Use.ApproveOperatorPaths) == 0 && len(r.Use.FromProfiles) == 0 && len(r.Use.Sets) == 0 &&
		len(r.Kinds) == 0 && r.Rate.IsZero() && r.MaxSecrets == 0 && r.Create.Activate == "" && r.Rotate.Activate == ""
}

// TailnetMatch constrains which nodes may use a profile.
type TailnetMatch struct {
	Tags []string `json:"tags" yaml:"tags"`
}

// ServiceRules are a profile's rules for one service.
type ServiceRules struct {
	Allow   []Rule `json:"allow" yaml:"allow"`
	Approve []Rule `json:"approve,omitempty" yaml:"approve,omitempty"`
	Rate    Rate   `json:"rate,omitzero" yaml:"rate,omitempty"`
}

// Rule matches requests by method and path glob ("*" = one segment,
// "**" = any number of segments). ID is assigned by the compiler
// ("<profile>/<service>/allow/<i>") and is what audit/decisions reference.
type Rule struct {
	ID      string   `json:"id,omitempty" yaml:"-"`
	Methods []string `json:"methods" yaml:"methods"`
	Paths   []string `json:"paths" yaml:"paths"`
}

// Strings renders a rule as "METHOD path" pairs, as used in Problem.Allowed.
func (r Rule) Strings() []string {
	var out []string
	for _, m := range r.Methods {
		for _, p := range r.Paths {
			out = append(out, m+" "+p)
		}
	}
	return out
}

// ServiceSpec is one upstream API the broker can reach.
type ServiceSpec struct {
	Name      string     `json:"name" yaml:"-"`
	Upstream  string     `json:"upstream" yaml:"upstream"`                         // https://api.github.com
	Hosts     []string   `json:"hosts,omitempty" yaml:"hosts,omitempty"`           // allowed hosts (default: Upstream's host)
	Inject    InjectSpec `json:"inject" yaml:"inject"`                             // how the credential is added
	Secret    string     `json:"secret" yaml:"secret"`                             // secret path, e.g. github/pat-acme
	Internal  bool       `json:"internal,omitempty" yaml:"internal,omitempty"`     // allow private/100.x targets and plain HTTP
	LogBodies bool       `json:"log_bodies,omitempty" yaml:"log_bodies,omitempty"` // opt-in redacted body audit
	// DenyQuery lists query parameter names the broker refuses (invalid_request)
	// because some upstreams treat them as a method override. Nil means the
	// default [_method]; a non-empty list replaces it. (SEC-4 / AUTH-1.)
	DenyQuery []string `json:"deny_query,omitempty" yaml:"deny_query,omitempty"`
}

// DefaultDenyQuery is the deny_query applied when a service sets none.
var DefaultDenyQuery = []string{"_method"}

// InjectSpec says where the secret goes. Exactly one of Header or Query is set.
// Format contains the literal "{{secret}}" placeholder.
type InjectSpec struct {
	Header string `json:"header,omitempty" yaml:"header,omitempty"`
	Query  string `json:"query,omitempty" yaml:"query,omitempty"`
	Format string `json:"format" yaml:"format"`
}

// SecretPlaceholder is substituted in InjectSpec.Format.
const SecretPlaceholder = "{{secret}}"

// LeaseMode is the kind of raw credential a lease yields.
type LeaseMode string

const (
	LeaseDynamic LeaseMode = "dynamic"  // Postgres role (S10)
	LeaseSSHCert LeaseMode = "ssh_cert" // SSH user certificate (S11)
	LeaseStatic  LeaseMode = "static"   // stored value, approval + TTL (S10)
)

// LeaseSpec is a lease definition from policy merged with request-time
// parameters. LeaseProvider.Issue receives the merged value.
type LeaseSpec struct {
	Name       string    `json:"name" yaml:"-"`
	Mode       LeaseMode `json:"mode" yaml:"mode"`
	Secret     string    `json:"secret,omitempty" yaml:"secret,omitempty"`         // admin DSN / static value / SSH CA secret path
	Role       string    `json:"role,omitempty" yaml:"role,omitempty"`             // dynamic: IN ROLE <role>
	Principals []string  `json:"principals,omitempty" yaml:"principals,omitempty"` // ssh_cert
	TTL        Duration  `json:"ttl" yaml:"ttl"`
	MaxTTL     Duration  `json:"max_ttl,omitempty" yaml:"max_ttl,omitempty"`
	Approve    bool      `json:"approve,omitempty" yaml:"approve,omitempty"`

	// Request-time fields (never in policy YAML).
	PublicKey string `json:"public_key,omitempty" yaml:"-"` // ssh_cert: agent's ephemeral key, authorized_keys format
	Reason    string `json:"reason,omitempty" yaml:"-"`
}

// ActionKind classifies what a caller is trying to do.
type ActionKind string

const (
	ActionHTTP   ActionKind = "http"   // brokered upstream request
	ActionLease  ActionKind = "lease"  // issue a raw lease
	ActionReveal ActionKind = "reveal" // print a lease value (--reveal)
	// ActionSecret is an agent secret write awaiting activation (S26).
	ActionSecret ActionKind = "secret"
)

// EmptyBodySHA256 and EmptyHeadersSHA256 are the Action hashes of a request
// without a body and without bound headers. An approval requested ahead of time
// carries them: it cannot describe either, so it covers only the plain request.
const (
	EmptyBodySHA256    = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	EmptyHeadersSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// Action is the input to PolicyEngine.Decide.
type Action struct {
	Kind    ActionKind `json:"kind"`
	Service string     `json:"service,omitempty"` // http
	Method  string     `json:"method,omitempty"`  // http, upper-case
	Path    string     `json:"path,omitempty"`    // http, upstream path (no query), cleaned
	Query   string     `json:"query,omitempty"`   // http, raw query (informational)
	Lease   string     `json:"lease,omitempty"`   // lease/reveal: lease name
	// BodyPreview is a short, secret-masked preview for approval cards.
	BodyPreview string `json:"body_preview,omitempty"`
	// BodySHA256 (hex) and BodyLen cover the FULL request body; a once-approval
	// is bound to them, so it cannot be spent on a different payload (AUTH-2).
	BodySHA256 string `json:"body_sha256,omitempty"`
	BodyLen    int    `json:"body_len,omitempty"`
	// HeadersSHA256 (hex) covers the agent's request headers as forwarded, apart
	// from a few that only identify the client or trace the call; a once-approval
	// is bound to it. HeadersPreview shows them with credentials masked.
	HeadersSHA256  string `json:"headers_sha256,omitempty"`
	HeadersPreview string `json:"headers_preview,omitempty"`
	// ActionSecret: the secret path, the version awaiting activation, its
	// keyed fingerprint, and whether the write creates or rotates. Never the value.
	SecretPath    string `json:"secret_path,omitempty"`
	SecretVersion int    `json:"secret_version,omitempty"`
	Fingerprint   string `json:"fingerprint,omitempty"`
	SecretOp      string `json:"secret_op,omitempty"` // create | rotate
}

// String renders "METHOD /path" for http, "lease <name>" otherwise.
func (a Action) String() string {
	switch a.Kind {
	case ActionHTTP:
		return a.Method + " " + a.Path
	case ActionSecret:
		if a.SecretOp == "use" {
			return "secret use " + a.SecretPath
		}
		return "secret " + a.SecretOp + " " + a.SecretPath + " v" + strconv.Itoa(a.SecretVersion)
	default:
		return string(a.Kind) + " " + a.Lease
	}
}

// Effect is the outcome of a decision.
type Effect string

const (
	EffectAllow         Effect = "allow"
	EffectDeny          Effect = "deny"
	EffectNeedsApproval Effect = "needs_approval"
)

// Decision is the result of PolicyEngine.Decide. Every decision is audited
// with RuleID (empty when nothing matched → default deny).
type Decision struct {
	Effect      Effect     `json:"effect"`
	Code        ErrorCode  `json:"code,omitempty"` // deny: reason code (path_not_allowed, rate_limited, ...)
	RuleID      string     `json:"rule_id,omitempty"`
	ApprovalID  string     `json:"approval_id,omitempty"` // set by the caller after Approvals.Request
	RetryAfterS int        `json:"retry_after_s,omitempty"`
	Allowed     []string   `json:"allowed,omitempty"` // allowed "METHOD path" patterns, for problem bodies
	Lease       *LeaseSpec `json:"lease,omitempty"`   // lease/reveal: the matched spec
}

// IsAllow reports whether the effect is allow.
func (d Decision) IsAllow() bool { return d.Effect == EffectAllow }

// PolicyEngine evaluates the active policy, deny by default (S7).
// Decide also enforces per-profile rate limits (deny with CodeRateLimited).
type PolicyEngine interface {
	Decide(ctx context.Context, c Caller, a Action) Decision
	Validate(doc []byte) []ValidationError
	// Load validates and compiles doc and atomically makes it active.
	Load(ctx context.Context, doc []byte) (Policy, error)
	// Current returns the active compiled policy (zero Policy before Load).
	Current() Policy
}

// Duration is a time.Duration that (un)marshals as Go duration text ("30m").
type Duration time.Duration

// D returns the time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Rate is "N/unit" with unit s, m, h or d, e.g. "600/h".
type Rate struct {
	N   int
	Per time.Duration
}

// IsZero reports an unset rate (no limit).
func (r Rate) IsZero() bool { return r.N == 0 && r.Per == 0 }

func (r Rate) String() string {
	if r.IsZero() {
		return ""
	}
	unit := map[time.Duration]string{time.Second: "s", time.Minute: "m", time.Hour: "h", 24 * time.Hour: "d"}[r.Per]
	if unit == "" {
		return fmt.Sprintf("%d/%s", r.N, r.Per)
	}
	return fmt.Sprintf("%d/%s", r.N, unit)
}

// ParseRate parses "600/h".
func ParseRate(s string) (Rate, error) {
	n, unit, ok := strings.Cut(strings.TrimSpace(s), "/")
	if !ok {
		return Rate{}, fmt.Errorf("rate %q: want N/unit", s)
	}
	v, err := strconv.Atoi(n)
	if err != nil || v <= 0 {
		return Rate{}, fmt.Errorf("rate %q: N must be a positive integer", s)
	}
	per := map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}[unit]
	if per == 0 {
		return Rate{}, fmt.Errorf("rate %q: unit must be s, m, h or d", s)
	}
	return Rate{N: v, Per: per}, nil
}

func (r Rate) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

func (r *Rate) UnmarshalText(b []byte) error {
	if len(b) == 0 {
		*r = Rate{}
		return nil
	}
	v, err := ParseRate(string(b))
	if err != nil {
		return err
	}
	*r = v
	return nil
}

// SecretOp is what an agent wants to do with a secret path (S26).
type SecretOp string

const (
	SecretOpCreate SecretOp = "create" // new secret
	SecretOpRotate SecretOp = "rotate" // new version of an existing secret
	SecretOpUse    SecretOp = "use"    // inject into a child env (`tailvault run --secret`)
	// SecretOpUseOperator injects an operator-imported secret listed in use.operator_paths.
	SecretOpUseOperator SecretOp = "use_operator"
)

// SecretAction is the input to SecretPolicy.DecideSecret. Path is the secret
// path (no leading slash), already validated by the caller.
type SecretAction struct {
	Op   SecretOp
	Path string
	Kind SecretKind // create only (rotate keeps the existing kind)
}

// SecretLimits are the effective limits of a profile's secret rules.
type SecretLimits struct {
	Kinds      []SecretKind
	Rate       Rate
	MaxSecrets int
}

// SecretDecision is the result of SecretPolicy.DecideSecret. Effect is allow
// or deny (writes never "need approval" at decision time: approve-mode only
// delays activation, see Activate).
type SecretDecision struct {
	Effect   Effect
	Code     ErrorCode // deny: not_granted or path_not_allowed
	Detail   string    // deny: safe human reason
	RuleID   string    // "<profile>/secrets/<op>"
	Activate string    // allow create/rotate: ActivateAuto | ActivateApprove
	Allowed  []string  // deny: the writable globs for this op (for problem bodies)
	Limits   SecretLimits
	// FromProfiles: allow use of agent-written secrets: extra writer profiles
	// whose values the caller may receive (use.from_profiles).
	FromProfiles []string
	// InNamespace reports whether a path is under the profile's create paths
	// (used for the per-namespace secret cap). Never serialised.
	InNamespace func(path string) bool `json:"-"`
}

// SecretPolicy is implemented by the policy engine (S26). It is separate from
// PolicyEngine so that interface stays frozen.
type SecretPolicy interface {
	DecideSecret(c Caller, a SecretAction) SecretDecision
}
