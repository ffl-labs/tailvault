// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package importer

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/ffl-labs/tailvault/internal/cli"
)

// SourceEnv is what a vault/password-manager source may read from the process.
// Credentials for the *source* system come from here (stdin, 0600 files,
// environment) — never from argv — and are never stored in Tailvault.
type SourceEnv struct {
	Stdin  io.Reader
	Getenv func(string) string
	HTTP   *http.Client
}

// Env returns the value of an environment variable.
func (e SourceEnv) Env(k string) string {
	if e.Getenv != nil {
		return e.Getenv(k)
	}
	return os.Getenv(k)
}

// StdinReader returns Stdin or the process stdin.
func (e SourceEnv) StdinReader() io.Reader {
	if e.Stdin != nil {
		return e.Stdin
	}
	return os.Stdin
}

// SourceSpec describes one `tailvault import <name>` command that is built on
// the shared core.
type SourceSpec struct {
	Name  string // "bitwarden"
	Usage string // one line shown on a usage error
	// Register adds the source's own flags to fs and returns the opener,
	// which runs after flag parsing. It returns the Source and the label used
	// as the audit origin (a file name or host name — never a credential).
	Register func(fs *flag.FlagSet) func(SourceEnv) (Source, string, error)
}

// preloaded replays items that were already read (so the KDF / network round
// trip runs once).
type preloaded struct {
	format string
	items  []Item
}

func (p preloaded) Format() string                        { return p.format }
func (p preloaded) Items(context.Context) ([]Item, error) { return p.items, nil }

// RunSource implements `tailvault import <source>` for any SourceSpec.
//
// The source is read completely before the vault is contacted: a wrong
// password, an unreadable export or an unreachable source system therefore
// fails with nothing written (and without asking for an operator cookie).
func (c CLI) RunSource(ctx context.Context, args []string, spec SourceSpec) error {
	fs := flag.NewFlagSet("tailvault import "+spec.Name, flag.ContinueOnError)
	var cm common
	cm.register(fs)
	open := spec.Register(fs)
	if err := parseFlags(fs, args, spec.Name); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return Usage("unexpected argument %q (secrets and file names are flags here; see `tailvault import %s --help`)", fs.Arg(0), spec.Name)
	}
	o := cm.options()
	if err := o.Validate(); err != nil {
		return err
	}
	src, origin, err := open(SourceEnv{Stdin: c.Stdin, Getenv: c.getenv, HTTP: c.HTTP})
	if err != nil {
		return err
	}
	items, err := src.Items(ctx)
	if err != nil {
		return err
	}
	o.File = origin
	o.Format = src.Format()
	sink, err := Session{Getenv: c.getenv, HTTP: c.HTTP, URL: cm.url, CookieFile: cm.cookieFile}.Sink()
	if err != nil {
		return err
	}
	rep, err := Run(ctx, preloaded{format: src.Format(), items: items}, sink, o)
	if perr := c.print(rep, err == nil || len(rep.Items) > 0); perr != nil {
		return perr
	}
	if err != nil {
		return err
	}
	return c.finish(rep)
}

// ---- helpers shared by the sources ----

const maxSecretInput = 4096

// Segment makes a source-supplied name safe to use as one path segment: "/"
// and "\" would add path levels, "." and ".." are traversal, and an empty name
// maps nowhere. Characters outside [A-Za-z0-9._-] are handled by the core's
// normalisation (or rejected with --no-normalize).
func Segment(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' {
			return '_'
		}
		return r
	}, strings.TrimSpace(s))
	switch s {
	case "":
		return "unnamed"
	case ".", "..":
		return "_" + s
	}
	return s
}

// FolderPath turns "a/b" (a nested folder name) into safe segments joined by
// "/". Empty input gives "".
func FolderPath(s string) string {
	var out []string
	for _, p := range strings.Split(s, "/") {
		if strings.TrimSpace(p) == "" {
			continue
		}
		out = append(out, Segment(p))
	}
	return strings.Join(out, "/")
}

// JoinPath joins non-empty path parts with "/".
func JoinPath(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "/")
}

// ReadSecretFile reads a credential from a file that only its owner can read
// (mode 0600 or stricter). Group/world-readable files are refused so a
// credential is never taken from a file that leaks it. Trailing line breaks are
// removed; nothing else is changed.
func ReadSecretFile(path, what string) (string, error) {
	f, err := OpenRegular(path, 0)
	if errors.Is(err, ErrNotRegular) {
		return "", Usage("%s file %s is not a regular file", what, Clean(filepath.Base(path)))
	}
	if err != nil {
		return "", &cli.ExitError{Code: cli.ExitLocal, Msg: "read " + what + " file: " + errText2(err)}
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", &cli.ExitError{Code: cli.ExitLocal, Msg: "read " + what + " file: " + errText2(err)}
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "", Usage("%s file %s must not be readable by group or others (chmod 600)", what, Clean(filepath.Base(path)))
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSecretInput+1))
	if err != nil {
		return "", &cli.ExitError{Code: cli.ExitLocal, Msg: "read " + what + " file: " + errText2(err)}
	}
	if len(b) > maxSecretInput {
		return "", Usage("%s file is larger than %d bytes", what, maxSecretInput)
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

func errText2(err error) string {
	if u := errors.Unwrap(err); u != nil {
		err = u
	}
	return Clean(err.Error())
}

// ReadSecretStdin reads one line (a master password) from r. The line break is
// removed; an empty line is an error. Input is capped.
func ReadSecretStdin(r io.Reader, what string) (string, error) {
	line, err := bufio.NewReaderSize(io.LimitReader(r, maxSecretInput+1), 512).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", &cli.ExitError{Code: cli.ExitLocal, Msg: "read " + what + " from stdin: " + errText2(err)}
	}
	if len(line) > maxSecretInput {
		return "", Usage("%s on stdin is longer than %d bytes", what, maxSecretInput)
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", Usage("no %s on stdin (pipe it in, or use the matching --…-file flag)", what)
	}
	return line, nil
}

// ReadPasswordInput resolves a master password: from file when set, else the
// first line of stdin. It is never taken from argv.
func ReadPasswordInput(env SourceEnv, file, what string) (string, error) {
	if file != "" {
		p, err := ReadSecretFile(file, what)
		if err != nil {
			return "", err
		}
		if p == "" {
			return "", Usage("%s file is empty", what)
		}
		return p, nil
	}
	return ReadSecretStdin(env.StdinReader(), what)
}

// SecretFromEnvOrFile reads a credential from a 0600 file when file is set,
// otherwise from the environment variable envName. Empty is returned as "".
func SecretFromEnvOrFile(env SourceEnv, file, envName, what string) (string, error) {
	if file != "" {
		return ReadSecretFile(file, what)
	}
	return strings.TrimSpace(env.Env(envName)), nil
}

// Wrap formats an error from a source without any value material.
func Wrap(format string, a ...any) error {
	return &cli.ExitError{Code: cli.ExitLocal, Msg: Clean(fmt.Sprintf(format, a...))}
}

// HostOf returns the host[:port] of a URL, for audit origin labels (never the
// path, query or userinfo).
func HostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "unknown"
	}
	return Clean(u.Host)
}
