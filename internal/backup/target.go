// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Object is one stored snapshot.
type Object struct {
	Name    string
	ModTime time.Time
}

// Target is where encrypted snapshots live. All names are validated with
// ValidName before use so a hostile name can never traverse a directory,
// inject a CLI flag or escape an S3 prefix.
type Target interface {
	Put(ctx context.Context, name string, r io.ReadSeeker) error
	List(ctx context.Context) ([]Object, error)
	Get(ctx context.Context, name string) (io.ReadCloser, error)
	Delete(ctx context.Context, name string) error
}

const (
	namePrefix = "tailvault-"
	nameExt    = ".tvbk"
	nameLayout = "20060102T150405Z"
)

var nameRE = regexp.MustCompile(`^tailvault-[0-9]{8}T[0-9]{6}Z\.tvbk$`)

// ValidName reports whether name is a snapshot name we would ever create.
func ValidName(name string) bool { return nameRE.MatchString(name) }

// SnapshotName is the object name for a snapshot taken at t.
func SnapshotName(t time.Time) string { return namePrefix + t.UTC().Format(nameLayout) + nameExt }

// ParseName extracts the snapshot time from a name.
func ParseName(name string) (time.Time, bool) {
	if !ValidName(name) {
		return time.Time{}, false
	}
	t, err := time.Parse(nameLayout, strings.TrimSuffix(strings.TrimPrefix(name, namePrefix), nameExt))
	return t, err == nil
}

func checkName(name string) error {
	if !ValidName(name) {
		return fmt.Errorf("backup: invalid snapshot name %q", name)
	}
	return nil
}

// Latest returns the newest snapshot (by the time encoded in its name).
func Latest(ctx context.Context, t Target) (Object, error) {
	objs, err := t.List(ctx)
	if err != nil {
		return Object{}, err
	}
	var best Object
	var bt time.Time
	for _, o := range objs {
		if ts, ok := ParseName(o.Name); ok && (best.Name == "" || ts.After(bt)) {
			best, bt = o, ts
		}
	}
	if best.Name == "" {
		return Object{}, errors.New("backup: no snapshots found at target")
	}
	return best, nil
}

// ---- directory target (local disk, NFS, or a PBS/other mounted datastore) ----

// DirTarget stores snapshots as files in Dir (0600, written via temp+rename).
type DirTarget struct{ Dir string }

func (d DirTarget) Put(_ context.Context, name string, r io.ReadSeeker) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := os.MkdirAll(d.Dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(d.Dir, ".upload-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(d.Dir, name))
}

func (d DirTarget) List(context.Context) ([]Object, error) {
	ents, err := os.ReadDir(d.Dir)
	if err != nil {
		return nil, err
	}
	var out []Object
	for _, e := range ents {
		if !e.Type().IsRegular() || !ValidName(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, Object{Name: e.Name(), ModTime: info.ModTime()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (d DirTarget) Get(_ context.Context, name string) (io.ReadCloser, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	return os.Open(filepath.Join(d.Dir, name))
}

func (d DirTarget) Delete(_ context.Context, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	return os.Remove(filepath.Join(d.Dir, name))
}

// ParseTarget builds a Target from a spec:
//
//	dir:/path                      local directory (also any mounted network datastore)
//	s3://bucket/prefix?endpoint=https://host&region=us-east-1
//	restic:<repository>            restic CLI (allow-listed env, repo via RESTIC_REPOSITORY)
//
// A bare path is treated as dir:. Credentials never appear in the spec: S3
// reads AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY (/ AWS_SESSION_TOKEN), restic
// reads its usual environment, filtered. S3 credentials may instead come from an
// AWS-style shared credentials file (AWS_SHARED_CREDENTIALS_FILE, profile
// AWS_PROFILE or "default"); environment variables win when both are set.
// The restic child sees only: RESTIC_*,
// AWS_*, B2_*, AZURE_*, GOOGLE_*, OS_*, ST_*, RCLONE_*, PATH, HOME, TMPDIR,
// SSL_CERT_FILE, SSL_CERT_DIR, SSH_AUTH_SOCK and the HTTP/HTTPS/ALL/NO _PROXY
// variables (either case). TAILVAULT_* and TS_* never reach it, and an
// ambient RESTIC_REPOSITORY / RESTIC_REPOSITORY_FILE is ignored.
func ParseTarget(spec string, getenv func(string) string) (Target, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	switch {
	case strings.HasPrefix(spec, "dir:"):
		return DirTarget{Dir: strings.TrimPrefix(spec, "dir:")}, nil
	case strings.HasPrefix(spec, "s3://"):
		u, err := url.Parse(spec)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("backup: bad s3 target %q", spec)
		}
		q := u.Query()
		ak, sk, tok, err := s3Credentials(getenv)
		if err != nil {
			return nil, err
		}
		t := &S3Target{
			Endpoint: q.Get("endpoint"), Bucket: u.Host, Prefix: strings.Trim(u.Path, "/"),
			Region: q.Get("region"), AccessKey: ak,
			SecretKey: sk, SessionToken: tok,
		}
		if t.Region == "" {
			t.Region = firstNonEmpty(getenv("AWS_REGION"), "us-east-1")
		}
		if t.Endpoint == "" {
			t.Endpoint = "https://s3." + t.Region + ".amazonaws.com"
		}
		if t.AccessKey == "" || t.SecretKey == "" {
			return nil, errors.New("backup: s3 target needs AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY in the environment, or AWS_SHARED_CREDENTIALS_FILE")
		}
		if err := t.validate(); err != nil {
			return nil, err
		}
		return t, nil
	case strings.HasPrefix(spec, "restic:"):
		repo := strings.TrimPrefix(spec, "restic:")
		if repo == "" || strings.HasPrefix(repo, "-") {
			return nil, errors.New("backup: bad restic repository")
		}
		return &ResticTarget{Repo: repo}, nil
	case spec == "":
		return nil, errors.New("backup: empty target")
	}
	return DirTarget{Dir: spec}, nil
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}
