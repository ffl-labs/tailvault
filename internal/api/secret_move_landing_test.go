// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/secretmove"
)

// Moving an operator secret into a folder an agent may rotate in changes who can replace it,
// so the move is refused and names the path and the rule.
func TestMoveRefusesASecretIntoAFolderAnAgentCanWriteTo(t *testing.T) {
	e := moveEnv(t)
	if res := e.preview([]moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}, nil); !res.OK {
		t.Fatalf("a folder no agent writes to: %+v", res)
	}
	res := e.preview([]moveSpec{mvSpec("smtp/pass", "apps/smtp/PASS")}, nil)
	if res.OK || len(res.Problems) != 1 || res.Problems[0].Code != secretmove.CodeAccessChange ||
		!strings.Contains(res.Problems[0].Detail, "rotate") || !strings.Contains(res.Problems[0].Detail, "apps/smtp/PASS") {
		t.Fatalf("plan: %+v", res)
	}
	if res.PlanDigest != "" {
		t.Fatal("a refused move carries a digest")
	}
}
