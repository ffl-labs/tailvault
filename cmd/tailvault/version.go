// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
)

// Set at link time by goreleaser and the Dockerfile:
//
//	-X main.Version=<semver without leading v>
//	-X main.Commit=<full git sha>
//	-X main.Date=<RFC 3339 UTC build date>
//
// Version itself lives in main.go. When they are absent, versionInfo falls
// back to runtime/debug.ReadBuildInfo so `go install ...@vX.Y.Z` and plain
// `go build` inside a git checkout report something better than "dev".
var (
	Commit = "unknown"
	Date   = "unknown"
)

// versionOutput is the --json output of `tailvault version`. The "version"
// key predates the other fields and is kept for compatibility.
type versionOutput struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Date    string `json:"date"`
	Go      string `json:"go"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
}

// resolveVersion merges the link-time values with build info. It is a pure
// function so tests can drive it.
func resolveVersion(version, commit, date string, bi *debug.BuildInfo) versionOutput {
	v := versionOutput{Version: version, Commit: commit, Date: date,
		Go: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH}
	if bi == nil {
		return v
	}
	if v.Version == "dev" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		v.Version = strings.TrimPrefix(bi.Main.Version, "v")
	}
	var modified bool
	var vcsRev, vcsTime string
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			vcsRev = s.Value
		case "vcs.time":
			vcsTime = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if v.Commit == "unknown" && vcsRev != "" {
		v.Commit = vcsRev
		if modified {
			v.Commit += "+dirty"
		}
	}
	if v.Date == "unknown" && vcsTime != "" {
		v.Date = vcsTime
	}
	return v
}

func currentVersion() versionOutput {
	bi, _ := debug.ReadBuildInfo()
	return resolveVersion(Version, Commit, Date, bi)
}

// humanVersion renders the one-line form:
// tailvault 0.3.0 (commit 1a2b3c4d5e6f, built 2026-12-01T10:00:00Z, go1.27.4 linux/amd64)
func humanVersion(name string, v versionOutput) string {
	c := v.Commit
	suffix := ""
	if strings.HasSuffix(c, "+dirty") {
		c, suffix = strings.TrimSuffix(c, "+dirty"), "+dirty"
	}
	if len(c) > 12 {
		c = c[:12]
	}
	return fmt.Sprintf("%s %s (commit %s%s, built %s, %s %s/%s)", name, v.Version, c, suffix, v.Date, v.Go, v.OS, v.Arch)
}
