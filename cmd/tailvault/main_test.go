// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Main(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestVersion(t *testing.T) {
	code, out, _ := run("version")
	if code != 0 || !strings.HasPrefix(out, "tailvault ") {
		t.Fatalf("%d %q", code, out)
	}
	_, out, _ = run("version", "--json")
	if !strings.Contains(out, `"version"`) {
		t.Fatalf("json: %q", out)
	}
}

func TestNoArgsIsUsageError(t *testing.T) {
	code, out, _ := run()
	if code != exitUsage || !strings.Contains(out, "server") || !strings.Contains(out, "keyd") {
		t.Fatalf("%d %q", code, out)
	}
}

func TestUnknownCommand(t *testing.T) {
	if code, _, errb := run("frobnicate"); code != exitUsage || !strings.Contains(errb, "unknown command") {
		t.Fatalf("%d %q", code, errb)
	}
}

func TestEveryCommandIsStubbedWithExample(t *testing.T) {
	var walk func(path []string, cmds []command)
	walk = func(path []string, cmds []command) {
		for _, c := range cmds {
			p := append(append([]string{}, path...), c.Name)
			if c.Example == "" || !strings.HasPrefix(c.Example, "tailvault ") {
				t.Errorf("%v: missing usage example", p)
			}
			if c.Run == nil {
				if c.Slice == "" {
					t.Errorf("%v: stub has no owning slice", p)
				}
				code, _, errb := run(p...)
				if c.Slice == "S16" && len(c.Sub) > 0 { // implemented parent: usage error, never "not implemented"
					if code != exitUsage || strings.Contains(errb, "not implemented") {
						t.Errorf("%v: code=%d stderr=%q", p, code, errb)
					}
					continue
				}
				if code != exitNotImplemented || !strings.Contains(errb, c.Slice) {
					t.Errorf("%v: code=%d stderr=%q", p, code, errb)
				}
			}
			walk(p, c.Sub)
		}
	}
	walk(nil, commands())
	for _, want := range []string{"server", "keyd", "enroll", "whoami", "run", "policy", "audit", "import"} {
		found := false
		for _, c := range commands() {
			found = found || c.Name == want
		}
		if !found {
			t.Errorf("command %q missing", want)
		}
	}
}

func TestJSONFlagAnywhereButAfterDoubleDash(t *testing.T) {
	// isolate from the host's real (possibly enrolled) tailvault config
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "TAILVAULT_") {
			t.Setenv(k, "")
			os.Unsetenv(k)
		}
	}
	empty := t.TempDir()
	t.Setenv("HOME", empty)
	t.Setenv("XDG_CONFIG_HOME", empty)
	_, out, _ := run("whoami", "--json")
	if !strings.Contains(out, `"error"`) {
		t.Fatalf("expected json error, got %q", out)
	}
	// after "--" the flag belongs to the child command and must not be consumed
	got := hoist("run", "--lease", "x", "--", "psql", "--json")
	if got.json || strings.Join(got.args, " ") != "run --lease x -- psql --json" {
		t.Fatalf("%+v", got)
	}
}

type hoisted struct {
	args []string
	json bool
}

func hoist(args ...string) hoisted {
	var j bool
	a := hoistJSON(args, &j)
	return hoisted{a, j}
}

func TestSubcommandHelp(t *testing.T) {
	code, out, _ := run("policy", "--help")
	if code != 0 || !strings.Contains(out, "apply") || !strings.Contains(out, "Example") {
		t.Fatalf("%d %q", code, out)
	}
}
