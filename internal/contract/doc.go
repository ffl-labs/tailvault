// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package contract holds the frozen interfaces and shared types every Tailvault
// module codes against (docs/SPEC.md §12). It has no dependencies outside the
// Go standard library and contains no business logic beyond small, pure helpers
// that two or more slices must agree on byte-for-byte (error codes, header
// formats, signing strings, key fingerprints, AAD encoding).
//
// Stability rules:
//   - Adding a field to a struct or a new constant is allowed when needed;
//     explain it in the commit message and flag it in review.
//   - Renaming/removing anything, or changing a method set, needs the
//     maintainer sign-off because every slice compiles against it.
//
// Every interface has an in-memory fake in internal/fakes.
//
// Deviations from the spec's §12 sketch (all deliberate, documented here):
//   - PolicyEngine.Validate returns []ValidationError; the name Problem is
//     reserved for the RFC 9457 problem document.
//   - PolicyEngine gains Load and Current so the broker/API can see the active
//     compiled policy (services, profiles, lease specs).
//   - Approvals gains Get, List and Consume (reuse of an approved window).
//   - Approvals.Request takes the rule ID (Request(ctx, c, a, ruleID, reason));
//     Approvals owns passkey step-up enforcement in Decide; window approvals
//     are scoped to (agent, rule, service) and never match an empty rule ID.
//   - pending_approval (202) is the PendingApproval body, not a Problem;
//     WriteProblem renders it that way.
//   - Store.CreateSecret sets CurrentVersion=1; AddSecretVersion never
//     overwrites an existing version.
//   - AuditLog gains Read (UI timeline / `tailvault audit tail`).
//   - KeyService gains Health (UI "keyd status" and the sealed banner).
//   - Store is a domain-level repository (not raw sqlc Queries) so slices can
//     test against a fake before S2 lands; S2 implements it on top of sqlc.
//   - Authenticator (request → Caller) is added so the broker, API and MCP
//     share one auth middleware implemented by S5 (agents) and S6 (humans).
//   - The error-code set adds four operator/transport codes to the spec's
//     closed set: invalid_request, not_found, step_up_required, internal.
package contract
