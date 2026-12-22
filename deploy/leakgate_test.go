// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package deploy_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The leak gate's scanners must fail on seeded fake identifiers and pass a clean tree.
func TestLeakGateSelfTest(t *testing.T) {
	for _, bin := range []string{"git", "perl", "bash"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not available", bin)
		}
	}
	out, err := exec.Command("bash", "../scripts/leak-test.sh").CombinedOutput()
	if err != nil {
		t.Fatalf("leak-test.sh failed: %v\n%s", err, out)
	}
}

func TestLeakGateWorkflowRunsOnPushAndPR(t *testing.T) {
	raw, err := os.ReadFile("../.github/workflows/leak-gate.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"push:", "pull_request:", "make leakcheck-gitleaks", "scripts/leak-generic.sh", "scripts/leak-denylist.sh", "secrets.LEAK_DENYLIST", "fetch-depth: 0"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("leak-gate.yml missing %q", want)
		}
	}
	if n := strings.Count(string(raw), "if: ${{ !cancelled() }}"); n < 3 {
		t.Errorf("leak-gate.yml: want !cancelled() on gitleaks/generic/denylist steps, found %d", n)
	}
	mk, err := os.ReadFile("../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mk), "leak-gitleaks.sh || rc=1; scripts/leak-generic.sh || rc=1; scripts/leak-denylist.sh || rc=1") {
		t.Error("make leakcheck must run all three checks and fail if any failed")
	}
}
