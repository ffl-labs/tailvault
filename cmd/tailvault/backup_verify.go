// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/ffl-labs/tailvault/internal/backup"
	"github.com/ffl-labs/tailvault/internal/cli"
)

// exitVerifyFail is the exit status of `backup verify` when the snapshot does
// not verify (same status as a broken audit chain).
const exitVerifyFail = 3

// readKitHidden reads the recovery kit without echo when stdin is a terminal;
// when stdin is a pipe it reads the piped text (automation). The kit is never
// taken from argv or the environment.
func readKitHidden(e *env) (string, error) {
	if f, ok := e.Stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(e.Stderr, "Recovery kit (paste the AGE-SECRET-KEY line; input is hidden): ")
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(e.Stderr)
		if err != nil {
			return "", usageErr("cannot read the recovery kit: " + err.Error())
		}
		return strings.TrimSpace(string(b)), nil
	}
	if e.Stdin == nil {
		return "", usageErr("no input for the recovery kit")
	}
	b, err := io.ReadAll(io.LimitReader(e.Stdin, 1<<16))
	if err != nil {
		return "", usageErr("cannot read the recovery kit: " + err.Error())
	}
	return strings.TrimSpace(string(b)), nil
}

// runBackupVerify proves a snapshot file restores: decrypt, integrity_check,
// audit chain and every stored secret version, all in memory.
func runBackupVerify(e *env, args []string) error {
	fs := newFlags("backup verify", e)
	if err := fs.Parse(args); err != nil {
		return usageErr(err.Error())
	}
	if fs.NArg() != 1 {
		return usageErr("backup verify needs exactly one snapshot file: tailvault backup verify <file.tvbk>")
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		return usageErr("cannot open snapshot: " + err.Error())
	}
	defer f.Close()
	kit, err := readKitHidden(e)
	if err != nil {
		return err
	}
	if kit == "" {
		return usageErr("no recovery kit given")
	}
	res, verr := backup.VerifyBackup(e.Ctx, f, kit)
	if verr != nil {
		reason := strings.Join(strings.Fields(verr.Error()), " ")
		if e.JSON {
			_ = json.NewEncoder(e.Stdout).Encode(map[string]any{"result": "FAIL", "reason": reason})
		} else {
			fmt.Fprintf(e.Stdout, "RESULT: FAIL: %s\n", reason)
		}
		return &cli.ExitError{Code: exitVerifyFail, Silent: true}
	}
	if e.JSON {
		_ = json.NewEncoder(e.Stdout).Encode(map[string]any{"result": "PASS", "snapshot_time": res.SnapshotTime,
			"paths": res.Paths, "versions": res.Versions, "audit_events": res.AuditEvents, "checkpoints": res.Checkpoints})
		return nil
	}
	fmt.Fprintf(e.Stdout, "snapshot time: %s\npaths: %d\nversions decrypted: %d\naudit events: %d\ncheckpoints: %d\nRESULT: PASS\n",
		res.SnapshotTime, res.Paths, res.Versions, res.AuditEvents, res.Checkpoints)
	return nil
}
