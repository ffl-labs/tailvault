// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// ResticTarget stores each snapshot as one restic snapshot of a stdin stream
// named /<name>, tagged resticTag. Restic provides dedup and its own
// repository encryption on top of ours. The restic child runs with an
// allow-listed environment (see resticEnv), never the full process
// environment, and the repository is passed as RESTIC_REPOSITORY, not argv
// (SUPPLY-8).
type ResticTarget struct {
	Repo string
	Bin  string   // default "restic"
	Env  []string // extra KEY=VALUE, filtered through the same allow-list
}

// resticEnvPrefixes are the variable-name prefixes restic's backends read:
// restic itself, S3/B2, Azure, GCS, Swift (OS_*, ST_*) and rclone. The exact
// names allowed besides these are listed in resticEnvAllowed and documented
// in deploy/RUNBOOK.md ("Restic backup environment").
var resticEnvPrefixes = []string{"RESTIC_", "AWS_", "B2_", "AZURE_", "GOOGLE_", "OS_", "ST_", "RCLONE_"}

// resticEnvAllowed reports whether a variable may reach the restic child.
// TAILVAULT_* and TS_* are always refused, even if the prefix rules would
// otherwise match. RESTIC_REPOSITORY and RESTIC_REPOSITORY_FILE are never
// inherited: the target's own repository is authoritative.
func resticEnvAllowed(k string) bool {
	if strings.HasPrefix(k, "TAILVAULT_") || strings.HasPrefix(k, "TS_") {
		return false
	}
	if k == "RESTIC_REPOSITORY" || k == "RESTIC_REPOSITORY_FILE" {
		return false
	}
	switch k {
	case "PATH", "HOME", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR", "SSH_AUTH_SOCK",
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
		"http_proxy", "https_proxy", "no_proxy", "all_proxy":
		return true
	}
	for _, p := range resticEnvPrefixes {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

// resticEnv builds the child environment from base (normally os.Environ())
// plus extra, keeping only allow-listed names, and appends the repository.
func resticEnv(base, extra []string, repo string) []string {
	var out []string
	for _, kv := range append(append([]string{}, base...), extra...) {
		k, _, ok := strings.Cut(kv, "=")
		if ok && resticEnvAllowed(k) {
			out = append(out, kv)
		}
	}
	return append(out, "RESTIC_REPOSITORY="+repo)
}

const resticTag = "tailvault-backup"

func (r *ResticTarget) cmd(ctx context.Context, args ...string) *exec.Cmd {
	bin := r.Bin
	if bin == "" {
		bin = "restic"
	}
	c := exec.CommandContext(ctx, bin, args...)
	c.Env = resticEnv(os.Environ(), r.Env, r.Repo)
	return c
}

func (r *ResticTarget) run(c *exec.Cmd) ([]byte, error) {
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		// restic echoes the repository in some errors, and a rest: URL can
		// carry credentials, so never copy it into our error strings.
		msg := strings.TrimSpace(errb.String())
		if r.Repo != "" {
			msg = strings.ReplaceAll(msg, r.Repo, "<repository>")
		}
		return nil, fmt.Errorf("backup: restic %s: %w: %s", c.Args[len(c.Args)-1], err, msg)
	}
	return out.Bytes(), nil
}

func (r *ResticTarget) Put(ctx context.Context, name string, rd io.ReadSeeker) error {
	if err := checkName(name); err != nil {
		return err
	}
	c := r.cmd(ctx, "backup", "--stdin", "--stdin-filename", name, "--host", "tailvault", "--tag", resticTag)
	c.Stdin = rd
	_, err := r.run(c)
	return err
}

type resticSnap struct {
	ID    string    `json:"id"`
	Time  time.Time `json:"time"`
	Paths []string  `json:"paths"`
}

func (r *ResticTarget) snaps(ctx context.Context) ([]resticSnap, error) {
	out, err := r.run(r.cmd(ctx, "snapshots", "--json", "--tag", resticTag))
	if err != nil {
		return nil, err
	}
	var s []resticSnap
	if err := json.Unmarshal(out, &s); err != nil {
		return nil, fmt.Errorf("backup: restic snapshots: %w", err)
	}
	return s, nil
}

func (s resticSnap) name() string {
	if len(s.Paths) == 1 {
		n := strings.TrimPrefix(s.Paths[0], "/")
		if ValidName(n) {
			return n
		}
	}
	return ""
}

func (r *ResticTarget) List(ctx context.Context) ([]Object, error) {
	ss, err := r.snaps(ctx)
	if err != nil {
		return nil, err
	}
	var out []Object
	for _, s := range ss {
		if n := s.name(); n != "" {
			out = append(out, Object{Name: n, ModTime: s.Time})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (r *ResticTarget) ids(ctx context.Context, name string) ([]string, error) {
	ss, err := r.snaps(ctx)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, s := range ss {
		// IDs come from restic's JSON; refuse anything that could be a flag.
		if s.name() == name && s.ID != "" && !strings.HasPrefix(s.ID, "-") {
			ids = append(ids, s.ID)
		}
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("backup: restic: snapshot %s not found", name)
	}
	return ids, nil
}

func (r *ResticTarget) Get(ctx context.Context, name string) (io.ReadCloser, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	ids, err := r.ids(ctx, name)
	if err != nil {
		return nil, err
	}
	out, err := r.run(r.cmd(ctx, "dump", ids[len(ids)-1], "/"+name))
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(out)), nil
}

func (r *ResticTarget) Delete(ctx context.Context, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	ids, err := r.ids(ctx, name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	_, err = r.run(r.cmd(ctx, append([]string{"forget", "--prune"}, ids...)...))
	return err
}
