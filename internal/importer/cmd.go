// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package importer

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/ffl-labs/tailvault/internal/flaghelp"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// CLI carries process state so the commands are testable. Zero values use
// the process.
type CLI struct {
	Stdout, Stderr io.Writer
	Stdin          io.Reader
	JSON           bool
	Getenv         func(string) string
	HTTP           *http.Client
}

type varFlag map[string]string

func (v varFlag) String() string { return "" }
func (v varFlag) Set(s string) error {
	k, val, ok := strings.Cut(s, "=")
	if !ok || k == "" {
		return errors.New("want name=value")
	}
	v[k] = val
	return nil
}

type common struct {
	prefix, template, kind, conflict string
	dry, noNormalize                 bool
	vars                             varFlag
	url, cookieFile                  string
}

func (c *common) register(fs *flag.FlagSet) {
	c.vars = varFlag{}
	fs.StringVar(&c.prefix, "prefix", "", "Tailvault path prefix, e.g. import-test")
	fs.StringVar(&c.template, "template", "", "path template below the prefix (default "+DefaultTemplate+"); variables: {NAME} {name} {path} {file} {format} and any --var")
	fs.Var(c.vars, "var", "template variable name=value, repeatable (e.g. --var project=web --var env=prod)")
	fs.StringVar(&c.kind, "kind", "", "force the secret kind: generic, api_key or password (default: infer from the name)")
	fs.StringVar(&c.conflict, "conflict", "skip", "when the target exists with a different value: skip | new-version | fail")
	fs.BoolVar(&c.dry, "dry-run", false, "print the diff (values masked) and write nothing")
	fs.BoolVar(&c.noNormalize, "no-normalize", false, "reject names with characters outside [A-Za-z0-9._-] instead of rewriting them to _")
	fs.StringVar(&c.url, "url", "", "Tailvault base URL")
	fs.StringVar(&c.cookieFile, "cookie-file", "", "file holding the operator console session cookie (default $"+cli.EnvOperatorCookie+")")
}

func (c *common) options() Options {
	return Options{
		Prefix: c.prefix, Template: c.template, Vars: c.vars, Mode: ConflictMode(c.conflict),
		DryRun: c.dry, DefaultKind: contract.SecretKind(c.kind), NoNormalize: c.noNormalize,
	}
}

func (c CLI) getenv(k string) string {
	if c.Getenv != nil {
		return c.Getenv(k)
	}
	return os.Getenv(k)
}

func parseFlags(fs *flag.FlagSet, args []string, name string) error {
	flaghelp.Setup(fs, io.Discard)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return Usage("see `tailvault import %s --help`", name)
		}
		return Usage("%v", err)
	}
	return nil
}

// RunFile implements `tailvault import file <path>`.
func (c CLI) RunFile(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tailvault import file", flag.ContinueOnError)
	var cm common
	cm.register(fs)
	format := fs.String("format", FormatAuto, "auto|"+strings.Join(Formats, "|"))
	all := fs.Bool("all", false, "compose: import every variable, not only secret-looking ones")
	// Go's flag package stops at the first positional argument; accept the
	// path before or after the flags.
	path, rest := splitPositional(args)
	if err := parseFlags(fs, rest, "file"); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		if path != "" {
			return Usage("unexpected argument %q", fs.Arg(0))
		}
		path = fs.Arg(0)
	}
	if path == "" {
		return Usage("usage: tailvault import file <path> [--format auto|%s] [--prefix p] [--template t] [--conflict skip|new-version|fail] [--dry-run] [--all]", strings.Join(Formats, "|"))
	}
	if *format != FormatAuto && !contains(Formats, *format) {
		return Usage("--format must be auto or one of %s", strings.Join(Formats, ", "))
	}
	o := cm.options()
	if err := o.Validate(); err != nil {
		return err
	}
	o.File = filepath.Base(path)
	src := &FileSource{Path: path, Fmt: *format, All: *all}
	// Parse before touching the network or asking for credentials.
	if _, err := src.Items(ctx); err != nil {
		return err
	}
	sink, err := Session{Getenv: c.getenv, HTTP: c.HTTP, URL: cm.url, CookieFile: cm.cookieFile}.Sink()
	if err != nil {
		return err
	}
	rep, err := Run(ctx, src, sink, o)
	if perr := c.print(rep, err == nil || len(rep.Items) > 0); perr != nil {
		return perr
	}
	if err != nil {
		return err
	}
	return c.finish(rep)
}

func splitPositional(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func (c CLI) finish(rep Report) error {
	if rep.Failed() {
		return &cli.ExitError{Code: cli.ExitLocal, Silent: true,
			Msg: fmt.Sprintf("%d secret(s) failed to import", rep.Counts[ActionFailed])}
	}
	return nil
}

// print renders a report: values are never shown, only the mask; no
// value-derived hash is printed either (STORE-2).
func (c CLI) print(rep Report, show bool) error {
	if !show {
		return nil
	}
	if c.JSON {
		return jsonLine(c.Stdout, rep)
	}
	mark := map[string]string{ActionCreate: "+", ActionNewVersion: "~", ActionSkip: "-", ActionConflict: "!", ActionFailed: "x"}
	for _, it := range rep.Items {
		line := fmt.Sprintf("%s %s", mark[it.Action], orDash(it.Target))
		if it.Masked != "" {
			line += "  " + it.Masked
		}
		if it.Kind != "" && (it.Action == ActionCreate || it.Action == ActionNewVersion) {
			line += " [" + it.Kind + "]"
		}
		if it.Reason != "" {
			line += "  (" + it.Action + ": " + Clean(it.Reason) + ")"
		}
		fmt.Fprintln(c.Stdout, line)
	}
	keys := make([]string, 0, len(rep.Counts))
	for k := range rep.Counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		label := k
		if rep.DryRun && (k == ActionCreate || k == ActionNewVersion) {
			label = "would " + k
		}
		parts = append(parts, fmt.Sprintf("%d %s", rep.Counts[k], label))
	}
	if len(parts) == 0 {
		parts = []string{"nothing to import"}
	}
	fmt.Fprintln(c.Stdout, strings.Join(parts, ", "))
	for _, w := range rep.Warnings {
		fmt.Fprintln(c.Stderr, "warning: "+Clean(w))
	}
	if !rep.DryRun && rep.Counts[ActionCreate]+rep.Counts[ActionNewVersion] > 0 {
		fmt.Fprintln(c.Stderr, "reminder: rotate every imported credential that lived in a file, then delete the source (SPEC §15)")
	}
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func jsonLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}

// RunScan implements `tailvault import scan <dir>`.
func (c CLI) RunScan(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tailvault import scan", flag.ContinueOnError)
	var cm common
	cm.register(fs)
	minConf := fs.String("min-confidence", ConfMedium, "report candidates at or above low|medium|high")
	noGitignore := fs.Bool("no-gitignore", false, "also scan files matched by .gitignore (secret files usually are)")
	doImport := fs.Bool("import", false, "import the candidates into the vault")
	yes := fs.Bool("yes", false, "with --import: do not ask for confirmation")
	rewrite := fs.Bool("rewrite", false, "with --import: replace each imported value in its file with "+Placeholder+" (a backup is written first)")
	force := fs.Bool("force", false, "with --rewrite: also rewrite files tracked by git")
	root, rest := splitPositional(args)
	if err := parseFlags(fs, rest, "scan"); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		if root != "" {
			return Usage("unexpected argument %q", fs.Arg(0))
		}
		root = fs.Arg(0)
	}
	if root == "" {
		return Usage("usage: tailvault import scan <dir> [--min-confidence low|medium|high] [--import [--yes] [--rewrite [--force]]] [--prefix p]")
	}
	if *rewrite && !*doImport {
		return Usage("--rewrite requires --import")
	}
	if *force && !*rewrite {
		return Usage("--force requires --rewrite")
	}
	if *rewrite && cm.dry {
		return Usage("--rewrite cannot be combined with --dry-run")
	}
	o := cm.options()
	if err := o.Validate(); err != nil {
		return err
	}
	res, err := Scan(ctx, root, ScanOptions{MinConfidence: *minConf, NoGitignore: *noGitignore})
	if err != nil {
		return err
	}
	if !*doImport {
		return c.printScan(res, *noGitignore)
	}
	if c.JSON {
		// the machine-readable form of an import is the import report
	} else if err := c.printScan(res, *noGitignore); err != nil {
		return err
	}
	if len(res.Candidates) == 0 {
		return nil
	}
	if !*yes && !cm.dry {
		fmt.Fprintf(c.Stderr, "import %d candidate(s) into the vault? [y/N] ", len(res.Candidates))
		in := c.Stdin
		if in == nil {
			in = os.Stdin
		}
		line, _ := bufio.NewReader(in).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			return &cli.ExitError{Code: cli.ExitUsage, Msg: "aborted; nothing imported (pass --yes to skip the prompt)"}
		}
	}
	sink, err := Session{Getenv: c.getenv, HTTP: c.HTTP, URL: cm.url, CookieFile: cm.cookieFile}.Sink()
	if err != nil {
		return err
	}
	o.Format, o.File = "scan", filepath.ToSlash(filepath.Clean(root))
	if o.File != "" && filepath.IsAbs(root) {
		o.File = filepath.Base(root)
	}
	if o.Template == "" {
		o.Template = DefaultTemplate
	}
	src := candSource{items: CandidateItems(res.Candidates)}
	rep, err := Run(ctx, src, sink, o)
	if perr := c.print(rep, err == nil || len(rep.Items) > 0); perr != nil {
		return perr
	}
	if err != nil {
		return err
	}
	if rep.Failed() {
		return c.finish(rep)
	}
	if !*rewrite {
		return nil
	}
	var ts []RewriteTarget
	for _, it := range rep.Items {
		ok := it.Action == ActionCreate || it.Action == ActionNewVersion || (it.Action == ActionSkip && it.Reason == "unchanged")
		if ok && it.Tag >= 0 && it.Tag < len(res.Candidates) {
			ts = append(ts, RewriteTarget{C: res.Candidates[it.Tag], Target: it.Target})
		}
	}
	results := Rewrite(root, ts, *force)
	return c.printRewrite(results)
}

type candSource struct{ items []Item }

func (candSource) Format() string                          { return "scan" }
func (s candSource) Items(context.Context) ([]Item, error) { return s.items, nil }

func (c CLI) printScan(res ScanResult, noGitignore bool) error {
	if c.JSON {
		return jsonLine(c.Stdout, res)
	}
	for _, k := range res.Candidates {
		name := k.Name
		if name == "" {
			name = "-"
		}
		fmt.Fprintf(c.Stdout, "%s:%d  %-18s %-6s %s  %s\n", Clean(k.File), k.Line, k.Detector, k.Confidence, Clean(name), k.Masked)
	}
	fmt.Fprintf(c.Stdout, "%d candidate(s) in %d file(s)", len(res.Candidates), res.Files)
	var extra []string
	if res.Ignored > 0 {
		extra = append(extra, fmt.Sprintf("%d ignored by .gitignore (--no-gitignore to include)", res.Ignored))
	}
	if res.Binary > 0 {
		extra = append(extra, fmt.Sprintf("%d binary", res.Binary))
	}
	if res.Large > 0 {
		extra = append(extra, fmt.Sprintf("%d too large", res.Large))
	}
	if res.Symlinks > 0 {
		extra = append(extra, fmt.Sprintf("%d symlink(s) not followed", res.Symlinks))
	}
	if len(extra) > 0 {
		fmt.Fprintf(c.Stdout, "; skipped: %s", strings.Join(extra, ", "))
	}
	fmt.Fprintln(c.Stdout)
	if res.Backups > 0 {
		fmt.Fprintf(c.Stderr, "note: %d *.tailvault-bak* file(s) inside the scanned tree still hold original values; delete them once the rewrite is verified\n", res.Backups)
	}
	return nil
}

func (c CLI) printRewrite(rs []RewriteResult) error {
	if c.JSON {
		return jsonLine(c.Stdout, map[string]any{"rewrite": rs})
	}
	failed := 0
	for _, r := range rs {
		switch {
		case r.Replaced > 0:
			fmt.Fprintf(c.Stdout, "rewrote %s: %d value(s) replaced with %s, backup %s\n", Clean(r.File), r.Replaced, Placeholder, Clean(r.Backup))
			fmt.Fprintln(c.Stdout, "  hint: "+RunHint(r.Targets))
			if r.Skipped != "" {
				fmt.Fprintf(c.Stdout, "  note: %s\n", Clean(r.Skipped))
			}
		default:
			failed++
			fmt.Fprintf(c.Stdout, "not rewritten %s: %s\n", Clean(r.File), Clean(r.Skipped))
		}
	}
	if len(rs) > 0 {
		fmt.Fprintln(c.Stderr, "reminder: the backup files still contain the original values; delete them once everything works, and rotate the credentials")
	}
	if failed > 0 {
		return &cli.ExitError{Code: cli.ExitLocal, Silent: true, Msg: fmt.Sprintf("%d file(s) were not rewritten", failed)}
	}
	return nil
}
