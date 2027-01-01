// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"flag"
	"regexp"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/flaghelp"
)

// noFlagSet are the only runnable commands allowed to register no FlagSet.
var noFlagSet = map[string]bool{
	"version":  true, // only the global --json
	"import":   true, // parent: its subcommands take the flags
	"transfer": true, // parent: `transfer keygen` takes the flags
	"access":   true, // parent: `access request` takes the flags
}

// (d) Every flag a command registers is listed by that command's --help, with
// its usage text and default. The expected set comes from the command's real
// FlagSet (captured by running it with -h), not from a hand-kept table, and
// the walk covers every command in commands(), so a new command is checked
// without registering it anywhere.
func TestHelpListsEveryFlag(t *testing.T) {
	var paths []string
	allCommandPaths(commands(), nil, &paths)
	checked, withFlags := 0, 0
	for _, p := range paths {
		help := helpOutput(t, p)
		if !strings.Contains(help, "Example:") {
			t.Errorf("tailvault %s --help has no usage example", p)
		}
		cmd := lookupPath(p)
		fs := helpFlagSet(cmd)
		if cmd.Run == nil {
			continue
		}
		if fs == nil {
			if !noFlagSet[p] {
				t.Errorf("tailvault %s registers no capturable FlagSet; use flaghelp.Setup(fs, out) instead of fs.SetOutput (or add it to noFlagSet if it really has no flags)", p)
			}
			continue
		}
		withFlags++
		for _, l := range flaghelp.Lines(fs) {
			checked++
			line := regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(l.Flag) + ` +(.*)$`).FindStringSubmatch(help)
			if line == nil {
				t.Errorf("tailvault %s --help does not list %s", p, l.Flag)
				continue
			}
			if strings.TrimSpace(line[1]) != strings.TrimSpace(l.Usage) {
				t.Errorf("tailvault %s --help: %s shows %q, registered usage is %q", p, l.Flag, line[1], l.Usage)
			}
		}
		// And nothing is listed that the command does not register.
		listed := regexp.MustCompile(`(?m)^  (--?[A-Za-z][\w-]*)`).FindAllStringSubmatch(strings.SplitN(help, "\nFlags:\n", 2)[len(strings.SplitN(help, "\nFlags:\n", 2))-1], -1)
		reg := map[string]bool{"--json": true}
		fs.VisitAll(func(f *flag.Flag) {
			n := "--" + f.Name
			if len(f.Name) == 1 {
				n = "-" + f.Name
			}
			reg[n] = true
		})
		if strings.Contains(help, "\nFlags:\n") {
			for _, m := range listed {
				if !reg[m[1]] && !strings.HasPrefix(m[1], "--json") {
					t.Errorf("tailvault %s --help lists %s, which the command does not register", p, m[1])
				}
			}
		}
	}
	if checked < 150 || withFlags < 25 {
		t.Errorf("checked %d flags on %d commands; did flag registration change shape?", checked, withFlags)
	}
	// The flags that started this card, and the ones the reviewer found wrong.
	h := helpOutput(t, "run")
	for _, want := range []string{"--secret ", "--secrets-from ", "--wait"} {
		if !strings.Contains(h, want) {
			t.Errorf("run --help must list %s:\n%s", want, h)
		}
	}
	if strings.Contains(helpOutput(t, "secret rotate"), "--kind") {
		t.Error("secret rotate --help lists --kind, which rotate does not register")
	}
	if strings.Contains(helpOutput(t, "policy diff"), "--dry-run") {
		t.Error("policy diff --help lists --dry-run, which diff does not register")
	}
	if strings.Contains(helpOutput(t, "backup"), "--prune                      delete snapshots older than 30 days (the newest is always kept)\n") {
		t.Error("backup --help must show that --prune defaults to true")
	}
}
