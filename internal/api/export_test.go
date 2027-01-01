// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// SetReachAfterForTest swaps the Reach function the pre-commit revoke
// assertion calls and returns a restore func. Tests using it must not run in parallel.
func SetReachAfterForTest(f func(contract.SecretPolicy, contract.Caller, []secretwrite.SecretMeta) []policy.Reachable) func() {
	old := reachAfter
	reachAfter = f
	return func() { reachAfter = old }
}

// SetReachDiffForTest swaps the ReachDiff the same_as/dedupe invariant calls
// and returns a restore func. Tests using it must not run in parallel.
func SetReachDiffForTest(f func(before, after contract.SecretPolicy, caller contract.Caller, metas []secretwrite.SecretMeta) policy.ReachDelta) func() {
	old := setReachDiff
	setReachDiff = f
	return func() { setReachDiff = old }
}

// SortPolicyPathsForTest exposes the sort marshalPolicy applies to secret path lists.
func SortPolicyPathsForTest(p contract.Policy) contract.Policy { return sortPolicyPaths(p) }

// AccessRequestHookForTest returns the hook the server calls after it stores
// a new access request.
func AccessRequestHookForTest(s *Server) func(agentID, agentName, nodeID string, paths int, expires time.Time, reason string) {
	return s.cfg.OnAccessRequest
}
