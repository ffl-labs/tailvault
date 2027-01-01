// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package suite

// Operator-side doc examples: the importers (llms.txt and the quickstart show
// them as operator-only) and the operator commands the operator guide shows.
// They run through the suite's stepped-up operator session (cookie op-fresh).

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/importer"
	"github.com/ffl-labs/tailvault/internal/importer/bitwarden"
	"github.com/ffl-labs/tailvault/internal/importer/doppler"
	"github.com/ffl-labs/tailvault/internal/importer/hashivault"
	"github.com/ffl-labs/tailvault/internal/importer/infisical"
	"github.com/ffl-labs/tailvault/internal/importer/keepass"
	"github.com/ffl-labs/tailvault/internal/importer/onepassword"
)

type noNet struct{}

func (noNet) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("doc test: no network")
}

func writeDocFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// runImportExample runs one documented `tailvault import ...` line.
//
//   - import file / import scan are offline: they run against the throwaway vault
//     and must succeed.
//   - The remote importers need an export file or a source system the harness does
//     not have. They must get past flag parsing and fail only for that reason (a
//     missing file, missing credentials, no network), never with "flag provided but
//     not defined" or a usage error naming the flag.
func runImportExample(t *testing.T, e *env, doc, line string, args []string, work string, canaries map[string]string) {
	t.Helper()
	if len(args) == 0 {
		t.Errorf("%s: %q has no import subcommand", doc, line)
		return
	}
	var out, errb bytes.Buffer
	envv := map[string]string{"TAILVAULT_URL": baseURL, "TAILVAULT_OPERATOR_COOKIE": "op-fresh", "HOME": work, "XDG_CONFIG_HOME": work,
		"TAILVAULT_BACKUP_DIR": filepath.Join(work, "bk")}
	getenv := func(k string) string { return envv[k] }
	c := importer.CLI{Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(""), Getenv: getenv,
		HTTP: &http.Client{Transport: transport{e, nodeOperator}}}
	remote := importer.CLI{Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(""), Getenv: getenv, HTTP: &http.Client{Transport: noNet{}}}
	ctx := context.Background()
	sub, rest := args[0], args[1:]

	var err error
	offline := false
	switch sub {
	case "file":
		offline = true
		writeDocFile(t, filepath.Join(work, ".env"), "# dummy values\nDOC_API_TOKEN=tvdoc-import-value\nDOC_REGION=eu-west-1\n")
		err = c.RunFile(ctx, rest)
	case "scan":
		offline = true
		writeDocFile(t, filepath.Join(work, "repo", "deploy.env"), "SERVICE_TOKEN=tvdoc-scan-value-0123456789abcdef\n")
		err = c.RunScan(ctx, rest)
	case "infisical":
		err = infisical.CLI{Stdout: &out, Stderr: &errb, Getenv: getenv, HTTP: &http.Client{Transport: noNet{}}}.Run(ctx, rest)
	case "bitwarden":
		err = remote.RunSource(ctx, rest, bitwarden.BitwardenSpec())
	case "1password":
		err = remote.RunSource(ctx, rest, onepassword.OnePasswordSpec())
	case "vault":
		err = remote.RunSource(ctx, rest, hashivault.VaultSpec())
	case "keepass":
		err = remote.RunSource(ctx, rest, keepass.KeePassSpec())
	case "doppler":
		err = remote.RunSource(ctx, rest, doppler.DopplerSpec())
	case "transfer":
		// A file on another vault's disk: the example stops at opening it.
		err = cli.RunImportTransfer(&cli.Env{Ctx: ctx, Stdout: &out, Stderr: &errb, Getenv: getenv, HTTP: &http.Client{Transport: noNet{}}}, rest)
	default:
		t.Errorf("%s: documented %q has no runner for import %s", doc, line, sub)
		return
	}
	all := out.String() + errb.String()
	for p, v := range canaries {
		if strings.Contains(all, v) {
			t.Errorf("%q printed the value of %s", line, p)
		}
	}
	if strings.Contains(all, "tvdoc-import-value") || strings.Contains(all, "tvdoc-scan-value") {
		t.Errorf("%q printed a secret value:\n%s", line, all)
	}
	switch {
	case offline && err != nil:
		t.Errorf("%s: documented %q failed: %v\n%s", doc, line, err, all)
	case err != nil:
		msg := err.Error()
		if strings.Contains(msg, "not defined") || strings.Contains(msg, "unknown flag") || strings.Contains(msg, "unexpected argument") {
			t.Errorf("%s: documented %q is rejected at flag parsing: %v", doc, line, err)
		}
		t.Logf("import %s (remote source, expected to stop at the source): %v", sub, err)
	}
	t.Logf("ran: %s", line)
}

// runOperatorExamples runs the operator commands from the operator guide
// through the operator cookie: approval list, policy diff/apply --dry-run and
// the audit commands.
func runOperatorExamples(t *testing.T, e *env, work string) {
	t.Helper()
	h := e.newHost(nodeOperator)
	h.env["TAILVAULT_OPERATOR_COOKIE"] = "op-fresh"
	writeDocFile(t, filepath.Join(work, "policy.yaml"), docPolicy)
	for _, c := range []struct {
		name string
		fn   func(*cli.Env, []string) error
		args []string
	}{
		{"approve", cli.RunApprove, nil},
		{"approve --all", cli.RunApprove, []string{"--all"}},
		{"policy diff -f policy.yaml", cli.RunPolicyDiff, []string{"-f", "policy.yaml"}},
		{"policy apply -f policy.yaml --dry-run", cli.RunPolicyApply, []string{"-f", "policy.yaml", "--dry-run"}},
		{"audit tail -n 5", cli.RunAuditTail, []string{"-n", "5"}},
		{"audit verify", cli.RunAuditVerify, nil},
	} {
		h.json = false
		if err := c.fn(h.cliEnv(), c.args); err != nil {
			t.Errorf("tailvault %s: %v\n%s%s", c.name, err, h.out.String(), h.errb.String())
		}
	}
}
