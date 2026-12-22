// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/backup"
)

// SUPPLY-8: the restic child gets an allow-listed environment and the
// repository travels in RESTIC_REPOSITORY, never in argv.
func TestResticChildEnvAllowListAndRepoNotInArgv(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "restic")
	if err := os.WriteFile(bin, []byte(fakeRestic), 0o755); err != nil {
		t.Fatal(err)
	}
	dump := filepath.Join(dir, "dump")
	repo := filepath.Join(dir, "repo-location-marker")

	t.Setenv("RESTIC_ENV_DUMP", dump)
	t.Setenv("TAILVAULT_MASTER_TOKEN", "leak-1")
	t.Setenv("TAILVAULT_TS_SOCKET", "leak-2")
	t.Setenv("TS_AUTHKEY", "leak-3")
	t.Setenv("TS_SOCKET", "leak-4")
	t.Setenv("NTFY_TOKEN", "leak-5")
	t.Setenv("RESTIC_REPOSITORY", "ambient-repo-must-not-win")
	t.Setenv("RESTIC_PASSWORD", "pw-ok")
	t.Setenv("AWS_ACCESS_KEY_ID", "aws-ok")
	t.Setenv("B2_ACCOUNT_ID", "b2-ok")
	t.Setenv("HTTPS_PROXY", "proxy-ok")
	t.Setenv("https_proxy", "proxy-lc-ok")
	t.Setenv("NO_PROXY", "noproxy-ok")
	t.Setenv("AZURE_ACCOUNT_NAME", "az-ok")
	t.Setenv("GOOGLE_PROJECT_ID", "gcs-ok")
	t.Setenv("OS_AUTH_URL", "swift-ok")
	t.Setenv("ST_AUTH", "swift2-ok")
	t.Setenv("RCLONE_CONFIG", "rclone-ok")
	t.Setenv("SSH_AUTH_SOCK", "agent-ok")
	t.Setenv("RESTIC_REPOSITORY_FILE", "ambient-file-must-not-win")

	tg := &backup.ResticTarget{
		Repo: repo, Bin: bin,
		Env: []string{"TAILVAULT_EXTRA=leak-6", "TS_EXTRA=leak-7", "RESTIC_COMPRESSION=auto"},
	}
	if err := tg.Put(context.Background(), backup.SnapshotName(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)), strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}

	envRaw, err := os.ReadFile(dump)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	for _, l := range strings.Split(string(envRaw), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			env[k] = v
		}
	}
	for k, v := range env {
		if strings.HasPrefix(k, "TAILVAULT_") || strings.HasPrefix(k, "TS_") {
			t.Errorf("child saw forbidden variable %s", k)
		}
		if strings.Contains(v, "leak-") {
			t.Errorf("child saw leaked value in %s", k)
		}
	}
	if _, ok := env["NTFY_TOKEN"]; ok {
		t.Error("child saw non-allow-listed NTFY_TOKEN")
	}
	if env["RESTIC_REPOSITORY"] != repo {
		t.Errorf("RESTIC_REPOSITORY = %q, want the target repo", env["RESTIC_REPOSITORY"])
	}
	for k, want := range map[string]string{
		"RESTIC_PASSWORD": "pw-ok", "AWS_ACCESS_KEY_ID": "aws-ok",
		"B2_ACCOUNT_ID": "b2-ok", "RESTIC_COMPRESSION": "auto",
		"HTTPS_PROXY": "proxy-ok", "https_proxy": "proxy-lc-ok", "NO_PROXY": "noproxy-ok",
		"AZURE_ACCOUNT_NAME": "az-ok", "GOOGLE_PROJECT_ID": "gcs-ok",
		"OS_AUTH_URL": "swift-ok", "ST_AUTH": "swift2-ok",
		"RCLONE_CONFIG": "rclone-ok", "SSH_AUTH_SOCK": "agent-ok",
	} {
		if env[k] != want {
			t.Errorf("%s = %q, want %q (allow-listed, must pass)", k, env[k], want)
		}
	}
	if _, ok := env["RESTIC_REPOSITORY_FILE"]; ok {
		t.Error("ambient RESTIC_REPOSITORY_FILE reached the child")
	}
	if env["PATH"] == "" {
		t.Error("PATH missing from child environment")
	}

	argv, err := os.ReadFile(dump + ".argv")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(argv), "repo-location-marker") || strings.Contains(string(argv), "-r\n") {
		t.Errorf("repository leaked into argv:\n%s", argv)
	}
	if !strings.Contains(string(argv), "backup") {
		t.Errorf("fake restic did not record argv:\n%s", argv)
	}
}

// A restic failure must not copy the repository (which may embed rest:
// credentials) into the returned error.
func TestResticErrorMasksRepository(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "restic")
	script := "#!/bin/sh\necho \"fatal: cannot open $RESTIC_REPOSITORY\" >&2\nexit 1\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	repo := "rest:https://user:pw-marker@backup.example.invalid/repo"
	tg := &backup.ResticTarget{Repo: repo, Bin: bin}
	_, err := tg.List(context.Background())
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "pw-marker") || strings.Contains(err.Error(), "backup.example.invalid") {
		t.Errorf("error leaks repository: %v", err)
	}
}
