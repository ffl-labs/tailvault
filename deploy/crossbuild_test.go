// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package deploy_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var crossRe = regexp.MustCompile(`for t in ([^;]+); do`)

// The image cross-compiles the agent CLI for every platform it serves at
// /download/; a platform-specific identifier (e.g. syscall.O_NOFOLLOW) in a
// shared file breaks only the release build. Build the Dockerfile's own matrix.
func TestCLICrossCompiles(t *testing.T) {
	raw, err := os.ReadFile("../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	m := crossRe.FindStringSubmatch(string(raw))
	if m == nil {
		t.Fatal("Dockerfile: CLI cross-compile loop (for t in ...; do) not found")
	}
	targets := strings.Fields(m[1])
	if len(targets) < 6 || !strings.Contains(m[1], "windows/") {
		t.Fatalf("Dockerfile matrix looks wrong: %q", targets)
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	for _, tgt := range targets {
		goos, goarch, ok := strings.Cut(tgt, "/")
		if !ok {
			t.Fatalf("bad target %q", tgt)
		}
		cmd := exec.Command(goBin, "build", "-o", filepath.Join(t.TempDir(), "tailvault"), "./cmd/tailvault")
		cmd.Dir = ".."
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("GOOS=%s GOARCH=%s go build ./cmd/tailvault: %v\n%s", goos, goarch, err, out)
		}
	}
}
