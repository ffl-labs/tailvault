// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package deploy_test

import (
	"strings"
	"testing"
)

// Every shipped build path stamps the same three variables (main.Version,
// main.Commit, main.Date) that cmd/tailvault reads; an unstamped "dev" build
// is reported as a warning by `tailvault version` and /v1/system/status.
func TestBuildPathsStampVersionCommitDate(t *testing.T) {
	const stamp = "-X main.Version=${VERSION} -X main.Commit=${COMMIT} -X main.Date=${DATE}"
	df := read(t, "../Dockerfile")
	if n := strings.Count(df, stamp); n != 2 {
		t.Errorf("Dockerfile stamps Version+Commit+Date in %d go build lines, want 2 (server binary and download matrix)", n)
	}
	for _, arg := range []string{"ARG VERSION", "ARG COMMIT", "ARG DATE"} {
		if !strings.Contains(df, arg) {
			t.Errorf("Dockerfile has no %q build arg", arg)
		}
	}
	if !strings.Contains(read(t, "sbom.sh"), "-X main.Commit=") {
		t.Error("sbom.sh does not stamp the commit")
	}
	gr := read(t, "../.goreleaser.yaml")
	for _, want := range []string{"-X main.Version={{ .Version }}", "-X main.Commit={{ .FullCommit }}", "-X main.Date={{ .CommitDate }}"} {
		if !strings.Contains(gr, want) {
			t.Errorf(".goreleaser.yaml missing %q", want)
		}
	}
}
