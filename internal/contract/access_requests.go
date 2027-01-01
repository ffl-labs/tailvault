// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"
)

// Agent access requests (docs/design/policy-ux.md §8, card C10). An enrolled
// agent names exact secret paths and a reason, never policy text; an operator
// picks the tier and approves with a passkey. A request is not authority: it
// grants nothing until an operator applies it. api/openapi.yaml is the source of
// truth for the wire shapes.
const (
	// AccessRequestTTL is how long a request stays pending (design §8.1: the enrollment lifetime).
	AccessRequestTTL = EnrollTTL
	// AccessRequestRetention is how long decided and expired rows are kept.
	AccessRequestRetention = EnrollRetention

	// Limits per agent (design §13 item 3): pending at once, and requests of any outcome per hour.
	AccessRequestMaxPending = 3
	AccessRequestMaxPerHour = 20

	AccessRequestMaxPaths  = 10
	AccessRequestMinReason = 8
	AccessRequestMaxReason = 280
	AccessRequestMaxBody   = 16 << 10
	AccessRequestPollAfter = 3 // seconds
)

// AccessRequestStatus is the request lifecycle; the values are the enrollment ones.
type AccessRequestStatus = EnrollmentStatus

// AccessRequestPath is one entry of a request: exactly one of Path (a secret)
// or Folder (its direct children that exist at approval time). No globs.
type AccessRequestPath struct {
	Path   string `json:"path,omitempty"`
	Folder string `json:"folder,omitempty"`
}

// AccessRequestCreate is POST /v1/agent/access-requests.
type AccessRequestCreate struct {
	Paths []AccessRequestPath `json:"paths,omitempty"`
	// WriteFolder asks for one folder (no wildcard) where the agent may create,
	// rotate and use secrets. It counts as one of the AccessRequestMaxPaths entries.
	WriteFolder string `json:"write_folder,omitempty"`
	Reason      string `json:"reason"`
}

// AccessRequestRecord is the stored request. It is immutable except for the
// decision fields.
type AccessRequestRecord struct {
	ID        string              `json:"id"`
	Status    AccessRequestStatus `json:"status"`
	AgentID   string              `json:"agent_id"`
	AgentName string              `json:"agent_name"` // self-declared at enrollment; untrusted text
	Profile   string              `json:"profile"`    // the agent's profile when it filed
	Paths     []AccessRequestPath `json:"paths"`      // canonical: sorted, no duplicates
	PathsKey  string              `json:"paths_key"`
	// WriteFolder is the folder the agent asked to write to, if any. Records stored
	// before the field existed decode without it.
	WriteFolder string    `json:"write_folder,omitempty"`
	Reason      string    `json:"reason"` // untrusted text, never markup
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	UpdatedAt   time.Time `json:"updated_at"`

	// Decision (set once, by compare-and-set on status = pending).
	DecidedBy      string     `json:"decided_by,omitempty"`
	DecidedAt      *time.Time `json:"decided_at,omitempty"`
	RejectReason   string     `json:"reject_reason,omitempty"`
	Tier           string     `json:"tier,omitempty"`
	Granted        []string   `json:"granted,omitempty"` // the literal paths approval granted
	WriteGranted   bool       `json:"write_granted,omitempty"`
	AppliedDigest  string     `json:"applied_digest,omitempty"`
	AppliedVersion int        `json:"applied_policy_version,omitempty"`
	AppliedSHA256  string     `json:"applied_policy_sha256,omitempty"`
}

// AccessRequestFilter selects requests. Zero fields match all. Results are newest first.
type AccessRequestFilter struct {
	Status      AccessRequestStatus
	AgentID     string
	CreatedFrom time.Time // created_at >= this
	Limit       int
}

// AccessRequest is the agent-facing view (create, poll). Never a plan, never
// which paths were dropped, never a value.
type AccessRequest struct {
	ID         string              `json:"id"`
	Status     AccessRequestStatus `json:"status"`
	PollAfterS int                 `json:"poll_after_s,omitempty"`
	ExpiresAt  time.Time           `json:"expires_at"`
}

// CanonicalAccessPaths sorts and de-duplicates entries and returns them with
// the hash that identifies the set (an identical re-request has the same key).
func CanonicalAccessPaths(in []AccessRequestPath) ([]AccessRequestPath, string) {
	out := slices.Clone(in)
	slices.SortFunc(out, func(a, b AccessRequestPath) int {
		return strings.Compare(a.Folder+"\x00"+a.Path, b.Folder+"\x00"+b.Path)
	})
	out = slices.Compact(out)
	h := sha256.New()
	for _, p := range out {
		h.Write([]byte(p.Path + "\x00" + p.Folder + "\x01"))
	}
	return out, hex.EncodeToString(h.Sum(nil))
}

// AccessRequestKey is the identity of a whole request: the set of paths and the
// write folder. An identical re-request has the same key. Without a write folder
// it equals the paths key, so keys of existing requests do not change.
func AccessRequestKey(pathsKey, writeFolder string) string {
	if writeFolder == "" {
		return pathsKey
	}
	sum := sha256.Sum256([]byte(pathsKey + "\x02" + writeFolder))
	return hex.EncodeToString(sum[:])
}
