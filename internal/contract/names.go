// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract

// Product-wide names. The spec says "Latch"; the product is Tailvault.
const (
	ProductName = "Tailvault"
	BinaryName  = "tailvault"

	// Tailscale application capabilities (grant "app" keys).
	CapAgent = "tailvault.local/cap/agent" // value: CapAgentGrant
	CapKeyd  = "tailvault.local/cap/keyd"  // value: CapKeydGrant

	// Tailscale tags.
	TagServer = "tag:tailvault"      // the vault server node
	TagKeyd   = "tag:tailvault-keyd" // the keyd node

	// HTTP headers and auth scheme.
	AuthScheme      = "Tailvault"           // Authorization: Tailvault <token>
	HeaderSignature = "Tailvault-Signature" // see FormatSignatureHeader
	HeaderReason    = "X-Tailvault-Reason"  // agent's stated reason, audited
	HeaderAuditID   = "X-Tailvault-Audit-Id"

	// Placeholder key agents put where SDKs insist on one.
	PlaceholderKey = "tailvault-placeholder"

	// HKDF label for the audit checkpoint signing key (derived from MK).
	AuditKeyLabel = "tailvault/audit/v1"

	// Prefix for dynamic Postgres roles: tv_<rand>.
	PGRolePrefix = "tv_"

	// Base for RFC 9457 problem type URIs: ErrorTypeBase + code.
	ErrorTypeBase = "https://tailvault/errors/"

	// Default listen ports (non-root, see SPEC §11).
	DefaultListen     = ":8443" // HTTPS: UI, API, MCP, broker
	DefaultBrokerHTTP = ":8080" // plain HTTP broker (/b/ only) on the tailnet
)

// Environment variables.
const (
	EnvData      = "TAILVAULT_DATA"      // server data dir (sqlite lives here)
	EnvTSSocket  = "TAILVAULT_TS_SOCKET" // tailscaled LocalAPI socket
	EnvKeydURL   = "TAILVAULT_KEYD_URL"  // https://tailvault-keyd.<tailnet>.ts.net
	EnvOperators = "TAILVAULT_OPERATORS" // comma-separated Tailscale logins
	EnvURL       = "TAILVAULT_URL"       // CLI: server base URL
	EnvConfigDir = "TAILVAULT_CONFIG"    // CLI: overrides ~/.config/tailvault
	EnvLogLevel  = "TAILVAULT_LOG_LEVEL" // debug|info|warn|error
)

// CapAgentGrant is one element of the CapAgent capability array in a grant:
// {"tailvault.local/cap/agent":[{"profiles":["claude-code-builder"]}]}.
type CapAgentGrant struct {
	Profiles []string `json:"profiles"`
	// Enroll lets the node file, poll and join enrollment requests. It
	// authorises no data access whatsoever (ADR §6.1).
	Enroll bool `json:"enroll,omitempty"`
}

// CapKeydGrant is one element of the CapKeyd capability array:
// {"tailvault.local/cap/keyd":[{"unwrap":true}]}.
type CapKeydGrant struct {
	Unwrap bool `json:"unwrap"`
}
