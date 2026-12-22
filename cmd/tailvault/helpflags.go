// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/ffl-labs/tailvault/internal/flaghelp"
)

// helpFlagSet returns the FlagSet a command registers, found by running it
// with -h under flaghelp.Capture (nil for commands without flags).
func helpFlagSet(cmd *command) *flag.FlagSet {
	if cmd.Run == nil {
		return nil
	}
	return flaghelp.Capture(func() {
		quiet := &env{Stdout: io.Discard, Stderr: io.Discard, Stdin: strings.NewReader(""), Ctx: context.Background()}
		_ = cmd.Run(quiet, []string{"-h"})
	})
}

// printFlags writes the "Flags:" section of `<command> --help`. It is
// generated from the flags the command really registers (names, defaults and
// usage text), so it cannot drift from the code.
func printFlags(w io.Writer, cmd *command) {
	fs := helpFlagSet(cmd)
	if fs == nil {
		return
	}
	fmt.Fprintln(w, "\nFlags:")
	for _, l := range flaghelp.Lines(fs) {
		fmt.Fprintf(w, "  %-28s %s\n", l.Flag, l.Usage)
	}
	fmt.Fprintln(w, "  --json                       machine-readable output (global; may appear anywhere before --)")
}
