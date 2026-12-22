// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package flaghelp lets `tailvault <command> --help` list the flags a command
// really registers. Every command's FlagSet is created inside its Run
// function, so --help runs the command with "-h" under Capture: Setup (which
// each FlagSet calls instead of SetOutput) hands the FlagSet to the capturing
// caller when flag parsing reaches "-h", before anything else happens.
package flaghelp

import (
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

var (
	capMu sync.Mutex // serialises Capture calls
	mu    sync.Mutex
	hook  func(*flag.FlagSet)
)

// Setup sets fs's output and routes "-h" to the active Capture, falling back
// to the standard "Usage of ..." listing on out when nothing is capturing.
func Setup(fs *flag.FlagSet, out io.Writer) {
	fs.SetOutput(out)
	fs.Usage = func() {
		mu.Lock()
		h := hook
		mu.Unlock()
		if h != nil {
			h(fs)
			return
		}
		fmt.Fprintf(out, "Usage of %s:\n", fs.Name())
		fs.PrintDefaults()
	}
}

// Capture runs fn (which should invoke a command with "-h") and returns the
// FlagSet that handled the help request, or nil when none did.
func Capture(fn func()) *flag.FlagSet {
	capMu.Lock()
	defer capMu.Unlock()
	var got *flag.FlagSet
	mu.Lock()
	hook = func(fs *flag.FlagSet) {
		if got == nil {
			got = fs
		}
	}
	mu.Unlock()
	defer func() {
		mu.Lock()
		hook = nil
		mu.Unlock()
	}()
	fn()
	return got
}

// Line is one rendered flag.
type Line struct{ Flag, Usage string }

// Lines renders fs's flags sorted by name, as `--name <type>` plus usage and
// default. Defaults of credential-looking flags are never printed.
func Lines(fs *flag.FlagSet) []Line {
	var out []Line
	fs.VisitAll(func(f *flag.Flag) {
		typ, usage := flag.UnquoteUsage(f)
		name := "--" + f.Name
		if len(f.Name) == 1 {
			name = "-" + f.Name
		}
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); !(ok && b.IsBoolFlag()) {
			if typ == "" {
				typ = "value"
			}
			name += " <" + typ + ">"
		}
		if d := f.DefValue; !isZero(d) && !strings.Contains(usage, "default") && !sensitive(f.Name) {
			usage += " (default " + d + ")"
		}
		out = append(out, Line{name, usage})
	})
	sort.SliceStable(out, func(i, j int) bool { return strings.TrimLeft(out[i].Flag, "-") < strings.TrimLeft(out[j].Flag, "-") })
	return out
}

func isZero(d string) bool { return d == "" || d == "0" || d == "false" || d == "0s" }

func sensitive(n string) bool {
	for _, w := range []string{"token", "secret", "password", "cookie", "pass"} {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}
