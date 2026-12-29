// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"encoding/json"
	"regexp"
	"runtime/debug"
	"strings"
	"testing"
)

func bi(mainVersion string, kv ...string) *debug.BuildInfo {
	b := &debug.BuildInfo{Main: debug.Module{Version: mainVersion}}
	for i := 0; i+1 < len(kv); i += 2 {
		b.Settings = append(b.Settings, debug.BuildSetting{Key: kv[i], Value: kv[i+1]})
	}
	return b
}

func TestResolveVersion(t *testing.T) {
	const sha = "1a2b3c4d5e6f7a8b9c0d1a2b3c4d5e6f7a8b9c0d"
	tests := []struct {
		name                  string
		version, commit, date string
		info                  *debug.BuildInfo
		want                  [3]string
	}{
		{"ldflags win over build info", "0.3.0", sha, "2026-12-01T10:00:00Z",
			bi("v9.9.9", "vcs.revision", "ffff", "vcs.time", "2000-01-01T00:00:00Z"),
			[3]string{"0.3.0", sha, "2026-12-01T10:00:00Z"}},
		{"go install module version", "dev", "unknown", "unknown", bi("v0.4.1"),
			[3]string{"0.4.1", "unknown", "unknown"}},
		{"devel build uses vcs", "dev", "unknown", "unknown",
			bi("(devel)", "vcs.revision", sha, "vcs.time", "2026-12-01T10:00:00Z"),
			[3]string{"dev", sha, "2026-12-01T10:00:00Z"}},
		{"dirty tree", "dev", "unknown", "unknown",
			bi("(devel)", "vcs.revision", sha, "vcs.modified", "true"),
			[3]string{"dev", sha + "+dirty", "unknown"}},
		{"no build info", "dev", "unknown", "unknown", nil,
			[3]string{"dev", "unknown", "unknown"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveVersion(tc.version, tc.commit, tc.date, tc.info)
			if [3]string{got.Version, got.Commit, got.Date} != tc.want {
				t.Fatalf("got %q %q %q, want %q", got.Version, got.Commit, got.Date, tc.want)
			}
			if got.Go == "" || got.OS == "" || got.Arch == "" {
				t.Fatalf("missing runtime fields: %+v", got)
			}
		})
	}
}

func TestHumanVersionFormat(t *testing.T) {
	v := versionOutput{Version: "0.3.0", Commit: "1a2b3c4d5e6f7a8b9c0d1a2b3c4d5e6f7a8b9c0d+dirty",
		Date: "2026-12-01T10:00:00Z", Go: "go1.27.4", OS: "linux", Arch: "amd64"}
	want := "tailvault 0.3.0 (commit 1a2b3c4d5e6f+dirty, built 2026-12-01T10:00:00Z, go1.27.4 linux/amd64)"
	if got := humanVersion("tailvault", v); got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestVersionCommandStamped(t *testing.T) {
	oldV, oldC, oldD := Version, Commit, Date
	t.Cleanup(func() { Version, Commit, Date = oldV, oldC, oldD })
	Version, Commit, Date = "1.2.3", "abcdef0123456789abcdef0123456789abcdef01", "2026-12-01T10:00:00Z"

	_, out, _ := run("version")
	re := regexp.MustCompile(`^tailvault 1\.2\.3 \(commit abcdef012345, built 2026-12-01T10:00:00Z, go\S+ \S+/\S+\)\n$`)
	if !re.MatchString(out) {
		t.Fatalf("human output %q", out)
	}
	_, out, _ = run("version", "--json")
	var v versionOutput
	if err := json.NewDecoder(strings.NewReader(out)).Decode(&v); err != nil {
		t.Fatal(err)
	}
	if v.Version != "1.2.3" || v.Commit != Commit || v.Date != Date {
		t.Fatalf("json %+v", v)
	}
}
