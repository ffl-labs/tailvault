// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

// Stability snapshot tests (docs/stability.md). Each golden under
// testdata/stability/ records part of the public surface that Tailvault
// promises not to break within /v1:
//
//	cli-commands.golden   command tree, every flag name + default
//	cli-json.golden       field names/types of every struct a --json command prints
//	error-codes.golden    error code -> HTTP status, retryable, CLI exit code
//	openapi-ops.golden    every operation with its x-stability class
//
// Additive changes (a new flag, a new optional field, a new code) show up as
// a diff: regenerate with TAILVAULT_UPDATE_GOLDEN=1 go test ./cmd/tailvault
// -run Stability and commit the golden. REMOVALS and RENAMES must go through
// the deprecation policy first; reviewers reject a golden diff that deletes a
// line of a stable surface without a matching CHANGELOG deprecation entry.

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/contract"
)

func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "stability", name)
	if os.Getenv("TAILVAULT_UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (create it with TAILVAULT_UPDATE_GOLDEN=1)", err)
	}
	if string(want) != got {
		t.Errorf("public surface changed vs %s.\n--- diff (- golden, + now) ---\n%s\n"+
			"Additive change: regenerate with TAILVAULT_UPDATE_GOLDEN=1 go test ./cmd/tailvault -run Stability.\n"+
			"Removal/rename of a stable item: follow the deprecation policy in docs/stability.md instead.",
			path, lineDiff(string(want), got))
	}
}

func lineDiff(a, b string) string {
	as, bs := map[string]bool{}, map[string]bool{}
	for _, l := range strings.Split(a, "\n") {
		as[l] = true
	}
	for _, l := range strings.Split(b, "\n") {
		bs[l] = true
	}
	var out []string
	for _, l := range strings.Split(a, "\n") {
		if !bs[l] {
			out = append(out, "- "+l)
		}
	}
	for _, l := range strings.Split(b, "\n") {
		if !as[l] {
			out = append(out, "+ "+l)
		}
	}
	return strings.Join(out, "\n")
}

// cliCommandsSnapshot renders the command tree. Flag defaults that come from
// the environment (TAILVAULT_KEYD_URL feeds --keyd) are cleared first so the
// golden never depends on, or records, the host's real configuration.
func cliCommandsSnapshot(t *testing.T) string {
	t.Helper()
	t.Setenv(contract.EnvKeydURL, "")
	var paths []string
	allCommandPaths(commands(), nil, &paths)
	sort.Strings(paths)
	var b strings.Builder
	for _, p := range paths {
		fmt.Fprintf(&b, "%s\n", p)
		fs := helpFlagSet(lookupPath(p))
		if fs == nil {
			continue
		}
		var fl []string
		fs.VisitAll(func(f *flag.Flag) { fl = append(fl, fmt.Sprintf("  --%s (default %q)", f.Name, f.DefValue)) })
		sort.Strings(fl)
		for _, l := range fl {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

func TestStabilityCLICommandsAndFlags(t *testing.T) {
	checkGolden(t, "cli-commands.golden", cliCommandsSnapshot(t))
}

// Regression: with a deploy-host environment the snapshot is unchanged and
// contains no hostname.
func TestStabilityCLIGoldenIgnoresEnv(t *testing.T) {
	t.Setenv(contract.EnvKeydURL, "https://keyd.example.com:8443")
	got := cliCommandsSnapshot(t)
	if strings.Contains(got, "example.com") {
		t.Fatal("snapshot leaked TAILVAULT_KEYD_URL into flag defaults")
	}
	checkGolden(t, "cli-commands.golden", got)
}

var timeType = reflect.TypeOf(time.Time{})

// shape renders the JSON shape of t: one "path type" line per field, with
// `?` marking omitempty (optional) fields.
func shape(prefix string, t reflect.Type, out *[]string, seen map[reflect.Type]bool) {
	for t.Kind() == reflect.Ptr || t.Kind() == reflect.Slice || t.Kind() == reflect.Array {
		if t.Kind() != reflect.Ptr {
			prefix += "[]"
		}
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || t == timeType {
		return
	}
	if seen[t] {
		return
	}
	seen[t] = true
	defer delete(seen, t)
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if f.PkgPath != "" || tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if name == "" {
			name = f.Name
		}
		opt := ""
		if strings.Contains(opts, "omitempty") || strings.Contains(opts, "omitzero") {
			opt = "?"
		}
		ft := f.Type
		*out = append(*out, fmt.Sprintf("%s.%s%s %s", prefix, name, opt, kindName(ft)))
		shape(prefix+"."+name, ft, out, seen)
	}
}

func kindName(t reflect.Type) string {
	switch {
	case t == timeType:
		return "time"
	case t.Kind() == reflect.Ptr:
		return kindName(t.Elem())
	case t.Kind() == reflect.Slice:
		return "[]" + kindName(t.Elem())
	case t.Kind() == reflect.Map:
		return "map[" + kindName(t.Key()) + "]" + kindName(t.Elem())
	case t.Kind() == reflect.Struct:
		return "object"
	case t.Kind() == reflect.Interface:
		return "any"
	}
	return t.Kind().String()
}

func TestStabilityCLIJSONShapes(t *testing.T) {
	// Everything the agent-facing commands print under --json (enroll, whoami,
	// services, curl, lease, secret, skill install) plus the error document.
	types := []struct {
		cmd string
		v   any
	}{
		{"enroll", cli.EnrollResult{}},
		{"enroll <vault-url>", cli.EnrollOneResult{}},
		{"whoami", contract.WhoAmI{}},
		{"services", []contract.ServiceCapability{}},
		{"curl", cli.CurlResult{}},
		{"lease", cli.LeaseOutput{}},
		{"lease list", []contract.Lease{}},
		{"lease revoke", cli.LeaseRevokeOutput{}},
		{"version", versionOutput{}},
		{"rotate mk", rotateMKOutput{}},
		{"(usage/local error)", usageErrorOutput{}},
		{"secret create/rotate", contract.SecretWriteResponse{}},
		{"secret ls", []contract.AgentSecret{}},
		{"skill install", cli.SkillInstallResult{}},
		{"(server error)", contract.Problem{}},
	}
	var b strings.Builder
	for _, c := range types {
		var lines []string
		shape("", reflect.TypeOf(c.v), &lines, map[reflect.Type]bool{})
		sort.Strings(lines)
		fmt.Fprintf(&b, "## tailvault %s --json  (%s)\n", c.cmd, reflect.TypeOf(c.v))
		for _, l := range lines {
			b.WriteString(l + "\n")
		}
	}
	checkGolden(t, "cli-json.golden", b.String())
}

func TestStabilityErrorCodes(t *testing.T) {
	var b strings.Builder
	exits := map[int]contract.ErrorCode{}
	for _, c := range contract.ErrorCodes() {
		if prev, dup := exits[c.ExitCode()]; dup {
			t.Errorf("exit code %d reused by %s and %s; codes are never reused", c.ExitCode(), prev, c)
		}
		exits[c.ExitCode()] = c
		fmt.Fprintf(&b, "%s status=%d retryable=%v exit=%d\n", c, c.HTTPStatus(), c.Retryable(), c.ExitCode())
	}
	checkGolden(t, "error-codes.golden", b.String())
}

func TestStabilityOpenAPIOperations(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal([]byte(readRepo(t, "api/openapi.yaml")), &doc); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for p, ops := range doc.Paths {
		for m, n := range ops {
			switch m {
			case "get", "post", "put", "patch", "delete", "head", "options", "trace":
			default:
				continue
			}
			var op struct {
				ID        string `yaml:"operationId"`
				Stability string `yaml:"x-stability"`
			}
			if err := n.Decode(&op); err != nil {
				t.Fatal(err)
			}
			switch op.Stability {
			case "stable", "experimental", "internal":
			default:
				t.Errorf("%s %s (%s): x-stability must be stable|experimental|internal, got %q", strings.ToUpper(m), p, op.ID, op.Stability)
			}
			lines = append(lines, fmt.Sprintf("%-6s %-45s %-14s %s", strings.ToUpper(m), p, op.Stability, op.ID))
		}
	}
	sort.Strings(lines)
	checkGolden(t, "openapi-ops.golden", strings.Join(lines, "\n")+"\n")
}
