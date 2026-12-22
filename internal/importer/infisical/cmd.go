// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package infisical

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/ffl-labs/tailvault/internal/flaghelp"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"

	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/importer"
)

// Environment variables read by the command.
const (
	EnvClientID     = "INFISICAL_CLIENT_ID"
	EnvClientSecret = "INFISICAL_CLIENT_SECRET"
	EnvSiteURL      = "INFISICAL_URL"
)

// CLI carries process state so the command is testable. Zero values use the
// process.
type CLI struct {
	Stdout, Stderr io.Writer
	JSON           bool
	Getenv         func(string) string
	HTTP           *http.Client // both Infisical and vault; nil = default
}

func (c CLI) getenv(k string) string {
	if c.Getenv != nil {
		return c.Getenv(k)
	}
	return os.Getenv(k)
}

func usage(format string, a ...any) error {
	return &cli.ExitError{Code: cli.ExitUsage, Msg: fmt.Sprintf(format, a...)}
}

// Run implements `tailvault import infisical`.
func (c CLI) Run(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tailvault import infisical", flag.ContinueOnError)
	flaghelp.Setup(fs, io.Discard)
	project := fs.String("project", "", "Infisical project id (required)")
	env := fs.String("env", "", "Infisical environment slug, e.g. prod (required)")
	path := fs.String("path", "/", "Infisical folder to import (recursive)")
	name := fs.String("name", "", "Tailvault path prefix (default: the project id)")
	kind := fs.String("kind", string(contract.SecretGeneric), "secret kind: generic, api_key or password")
	dry := fs.Bool("dry-run", false, "print the diff and write nothing")
	site := fs.String("site-url", "", "Infisical base URL (default $"+EnvSiteURL+" or "+DefaultSiteURL+")")
	clientID := fs.String("client-id", "", "machine identity client id (default $"+EnvClientID+")")
	secretFile := fs.String("client-secret-file", "", "file holding the client secret (default $"+EnvClientSecret+")")
	vaultURL := fs.String("url", "", "Tailvault base URL")
	cookieFile := fs.String("cookie-file", "", "file holding the operator console session cookie (default $"+cli.EnvOperatorCookie+")")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return usage("see `tailvault import infisical --help`")
		}
		return usage("%v", err)
	}
	if fs.NArg() > 0 {
		return usage("unexpected argument %q", fs.Arg(0))
	}
	if *project == "" || *env == "" {
		return usage("usage: tailvault import infisical --project <id> --env <slug> [--path /] [--name prefix] [--dry-run]")
	}

	secret := c.getenv(EnvClientSecret)
	if *secretFile != "" {
		b, err := importer.ReadSecretFile(*secretFile, "client secret")
		if err != nil {
			return err
		}
		secret = strings.TrimSpace(b)
	}
	id := *clientID
	if id == "" {
		id = c.getenv(EnvClientID)
	}
	siteURL := *site
	if siteURL == "" {
		siteURL = c.getenv(EnvSiteURL)
	}
	src, err := NewClient(siteURL, id, secret, c.HTTP)
	if err != nil {
		return err
	}

	sink, err := importer.Session{Getenv: c.getenv, HTTP: c.HTTP, URL: *vaultURL, CookieFile: *cookieFile}.Sink()
	if err != nil {
		return err
	}

	rep, err := Run(ctx, src, sink, Options{
		Project: *project, Env: *env, Path: *path, Name: *name,
		Kind: contract.SecretKind(*kind), DryRun: *dry,
	})
	if err != nil {
		return err
	}
	if perr := c.print(rep); perr != nil {
		return perr
	}
	if rep.Failed() {
		return &cli.ExitError{Code: cli.ExitLocal, Silent: true,
			Msg: fmt.Sprintf("%d secret(s) failed to import", rep.Counts[ActionFailed])}
	}
	return nil
}

func (c CLI) print(rep Report) error {
	if c.JSON {
		return jsonLine(c.Stdout, rep)
	}
	mark := map[string]string{ActionCreate: "+", ActionUnchanged: "=", ActionConflict: "!", ActionSkip: "-", ActionFailed: "x"}
	for _, it := range rep.Items {
		line := fmt.Sprintf("%s %s", mark[it.Action], it.Target)
		if it.Action == ActionSkip || it.Action == ActionConflict || it.Action == ActionFailed || it.Reason != "" {
			line += "  (" + it.Action + ": " + clean(it.Reason) + ")"
		}
		fmt.Fprintln(c.Stdout, line)
	}
	verb := map[bool]string{true: "would create", false: "created"}[rep.DryRun]
	keys := make([]string, 0, len(rep.Counts))
	for k := range rep.Counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		label := k
		if k == ActionCreate {
			label = verb
		}
		parts = append(parts, fmt.Sprintf("%d %s", rep.Counts[k], label))
	}
	if len(parts) == 0 {
		parts = []string{"nothing to import"}
	}
	fmt.Fprintln(c.Stdout, strings.Join(parts, ", "))
	if !rep.DryRun && rep.Counts[ActionCreate] > 0 {
		fmt.Fprintln(c.Stderr, "reminder: rotate every imported credential, then delete the Infisical machine identity (SPEC §15)")
	}
	return nil
}

func jsonLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}
