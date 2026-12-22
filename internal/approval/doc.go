// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package approval implements contract.Approvals (SPEC §6, S12): the
// human-in-the-loop lifecycle pending -> approved | denied | expired, with
// once and window scopes, a 15 minute pending expiry, blocking Await, and
// ntfy / webhook notifiers.
//
// Security properties:
//   - Decide enforces operator identity and a fresh step-up itself; it does
//     not trust the API layer to have checked.
//   - Window scopes need a policy rule ID (direct agent requests that matched
//     no rule can only be approved once), a positive duration, and are capped
//     at MaxWindow. A window covers one agent, one rule, one kind and one
//     service; never another agent or rule.
//   - A once approval is consumed atomically (a mutex serialises every
//     read-modify-write), so two concurrent callers cannot both use it.
//   - Free text from agents (the reason) is length-capped and stripped of
//     control characters before it is stored or sent to a notifier.
//   - Notifier failures never fail or delay a request; notifiers are given
//     only masked data (never BodyPreview or secrets).
package approval
