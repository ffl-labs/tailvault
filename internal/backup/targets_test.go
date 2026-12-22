// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/backup"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

// targetRoundTrip is the generic acceptance check for a Target: take two real
// snapshots of a real vault, list/prune by count, fetch the newest back,
// restore it with the recovery kit (keyd destroyed) and prove the restored
// vault holds the same secret and a verifying audit chain.
func targetRoundTrip(t *testing.T, tg backup.Target) {
	t.Helper()
	ctx := context.Background()
	v := newVault(t)
	b, err := backup.New(backup.Config{Store: v.st, Deriver: v.ring, Target: tg, Clock: v.clk, TempDir: t.TempDir(), Log: nolog, Keep: 1})
	if err != nil {
		t.Fatal(err)
	}
	first, err := b.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v.clk.Advance(time.Hour)
	second, err := b.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if objs, err := tg.List(ctx); err != nil || len(objs) != 2 {
		t.Fatalf("list after two snapshots: %v %v", objs, err)
	}
	del, err := b.Prune(ctx)
	if err != nil || len(del) != 1 || del[0] != first.Name {
		t.Fatalf("prune keep=1: %v %v (want %s)", del, err, first.Name)
	}
	latest, err := backup.Latest(ctx, tg)
	if err != nil || latest.Name != second.Name {
		t.Fatalf("latest: %v %v (want %s)", latest, err, second.Name)
	}
	rc, err := tg.Get(ctx, latest.Name)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	db := filepath.Join(t.TempDir(), "restored", "vault.db")
	res, err := backup.Restore(ctx, backup.RestoreOptions{Src: rc, DBPath: db, Kit: v.kit.Text()})
	if err != nil {
		t.Fatal(err)
	}
	if res.UnsealedVia != "recovery-kit" || !res.AuditVerified {
		t.Fatalf("%+v", res)
	}
	assertRestored(t, db, nil, func(m *unseal.Manager, ctx context.Context) error {
		return m.UnsealWithRecovery(ctx, v.kit.Identity)
	})
}

// ---- local directory ----

func TestDirTargetBasics(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "nested", "backups") // created on demand
	tg, err := backup.ParseTarget("dir:"+dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := backup.SnapshotName(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	if n != "tailvault-20260102T030405Z.tvbk" {
		t.Fatalf("timestamped name: %s", n)
	}
	if err := tg.Put(ctx, n, strings.NewReader("ciphertext")); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, n))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("stat: %v %v", fi, err)
	}
	if di, _ := os.Stat(dir); di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", di.Mode())
	}
	// Foreign files and temp leftovers are never listed.
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600)
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".upload-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	objs, err := tg.List(ctx)
	if err != nil || len(objs) != 1 || objs[0].Name != n {
		t.Fatalf("list: %v %v", objs, err)
	}
	rc, err := tg.Get(ctx, n)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	if string(got) != "ciphertext" {
		t.Fatalf("got %q", got)
	}
	for _, bad := range []string{"../x", "notes.txt", "/etc/passwd"} {
		if err := tg.Put(ctx, bad, strings.NewReader("x")); err == nil {
			t.Fatalf("Put(%q) accepted", bad)
		}
		if err := tg.Delete(ctx, bad); err == nil {
			t.Fatalf("Delete(%q) accepted", bad)
		}
	}
	if err := tg.Delete(ctx, n); err != nil {
		t.Fatal(err)
	}
	if objs, _ := tg.List(ctx); len(objs) != 0 {
		t.Fatalf("after delete: %v", objs)
	}
}

func TestDirTargetBareAndPrefixedSpecsAgree(t *testing.T) {
	d := t.TempDir()
	a, _ := backup.ParseTarget(d, nil)
	b, _ := backup.ParseTarget("dir:"+d, nil)
	if a != b {
		t.Fatalf("%#v != %#v", a, b)
	}
}

// Restore round trip through a local directory target, including count-based
// retention.
func TestDirTargetRestoreRoundTrip(t *testing.T) {
	tg, err := backup.ParseTarget("dir:"+t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	targetRoundTrip(t, tg)
}

func TestPruneKeepCount(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	dir := t.TempDir()
	tg := backup.DirTarget{Dir: dir}
	b, err := backup.New(backup.Config{Store: v.st, Deriver: v.ring, Target: tg, Clock: v.clk, TempDir: t.TempDir(), Log: nolog, Keep: 3})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for i := 0; i < 5; i++ {
		o, err := b.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, o.Name)
		v.clk.Advance(time.Minute) // all well inside the 30-day age window
	}
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600)
	del, err := b.Prune(ctx)
	if err != nil || len(del) != 2 || del[0] != names[0] || del[1] != names[1] {
		t.Fatalf("pruned %v %v, want oldest two %v", del, err, names[:2])
	}
	objs, _ := tg.List(ctx)
	if len(objs) != 3 || objs[0].Name != names[2] {
		t.Fatalf("remaining: %v", objs)
	}
	if _, err := os.Stat(filepath.Join(dir, "notes.txt")); err != nil {
		t.Fatal("foreign file deleted")
	}
	// Keep == 0 means count retention is off.
	b0, _ := backup.New(backup.Config{Store: v.st, Deriver: v.ring, Target: tg, Clock: v.clk, TempDir: t.TempDir(), Log: nolog})
	if del, _ := b0.Prune(ctx); len(del) != 0 {
		t.Fatalf("keep=0 pruned %v", del)
	}
}

// ---- S3 credential sources ----

func TestS3CredentialsFromFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "credentials")
	body := "# comment\n[default]\naws_access_key_id = example-default-key\naws_secret_access_key = example-default-secret\n\n[backup]\naws_access_key_id=example-backup-key\naws_secret_access_key=example-backup-secret\naws_session_token=example-token\n"
	if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	mk := func(env map[string]string) func(string) string { return func(k string) string { return env[k] } }
	spec := "s3://example-bucket/tv?endpoint=http://127.0.0.1:9000"
	cases := []struct {
		name string
		env  map[string]string
		ak   string
		fail bool
	}{
		{"default profile", map[string]string{"AWS_SHARED_CREDENTIALS_FILE": f}, "example-default-key", false},
		{"named profile", map[string]string{"AWS_SHARED_CREDENTIALS_FILE": f, "AWS_PROFILE": "backup"}, "example-backup-key", false},
		{"env wins", map[string]string{"AWS_SHARED_CREDENTIALS_FILE": f, "AWS_ACCESS_KEY_ID": "env-key", "AWS_SECRET_ACCESS_KEY": "env-secret"}, "env-key", false},
		{"missing profile", map[string]string{"AWS_SHARED_CREDENTIALS_FILE": f, "AWS_PROFILE": "nope"}, "", true},
		{"missing file", map[string]string{"AWS_SHARED_CREDENTIALS_FILE": f + ".absent"}, "", true},
		{"nothing", map[string]string{}, "", true},
	}
	for _, c := range cases {
		tg, err := backup.ParseTarget(spec, mk(c.env))
		if c.fail {
			if err == nil {
				t.Errorf("%s: want error", c.name)
			} else if strings.Contains(err.Error(), "example-") {
				t.Errorf("%s: error leaks credential material: %v", c.name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := tg.(*backup.S3Target).AccessKey; got != c.ak {
			t.Errorf("%s: access key %q want %q", c.name, got, c.ak)
		}
	}
}

// ---- integration: real MinIO (S3) ----

// startMinIO returns an s3:// spec backed by a real MinIO. If
// TAILVAULT_TEST_S3_ENDPOINT is set it uses that server (the bucket named by
// TAILVAULT_TEST_S3_BUCKET must exist; credentials come from AWS_ACCESS_KEY_ID
// / AWS_SECRET_ACCESS_KEY). Otherwise it starts the `minio` binary from PATH on
// a loopback port with a throwaway data dir.
func startMinIO(t *testing.T) (spec string, getenv func(string) string) {
	t.Helper()
	if ep := os.Getenv("TAILVAULT_TEST_S3_ENDPOINT"); ep != "" {
		bkt := os.Getenv("TAILVAULT_TEST_S3_BUCKET")
		if bkt == "" {
			t.Fatal("TAILVAULT_TEST_S3_BUCKET is required with TAILVAULT_TEST_S3_ENDPOINT")
		}
		prefix := fmt.Sprintf("tv-test-%d", time.Now().UnixNano())
		return "s3://" + bkt + "/" + prefix + "?endpoint=" + ep + "&region=us-east-1", os.Getenv
	}
	bin, err := exec.LookPath("minio")
	if err != nil {
		t.Skip("no S3 server: set TAILVAULT_TEST_S3_ENDPOINT/_BUCKET or put `minio` on PATH")
	}
	data := t.TempDir()
	const bucket = "example-bucket"
	if err := os.Mkdir(filepath.Join(data, bucket), 0o700); err != nil { // fs-mode MinIO: a directory is a bucket
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	const ak, sk = "example-access-key", "example-secret-key-0123"
	cmd := exec.Command(bin, "server", data, "--address", addr, "--console-address", "127.0.0.1:0", "--quiet")
	cmd.Env = append(os.Environ(), "MINIO_ROOT_USER="+ak, "MINIO_ROOT_PASSWORD="+sk, "MINIO_BROWSER=off")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := http.Get("http://" + addr + "/minio/health/live")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("minio did not become healthy")
		}
		time.Sleep(100 * time.Millisecond)
	}
	env := map[string]string{"AWS_ACCESS_KEY_ID": ak, "AWS_SECRET_ACCESS_KEY": sk}
	return "s3://" + bucket + "/tailvault?endpoint=http://" + addr + "&region=us-east-1", func(k string) string { return env[k] }
}

// TestS3MinIORoundTrip is an integration test: it needs a real S3 server (a
// local `minio` binary or the container from docs/backup.md) and is skipped
// otherwise. Run: TAILVAULT_E2E_S3=1 go test -run MinIO ./internal/backup
func TestS3MinIORoundTrip(t *testing.T) {
	if os.Getenv("TAILVAULT_E2E_S3") != "1" {
		t.Skip("integration test; set TAILVAULT_E2E_S3=1 (needs minio on PATH or TAILVAULT_TEST_S3_ENDPOINT)")
	}
	spec, getenv := startMinIO(t)
	tg, err := backup.ParseTarget(spec, getenv)
	if err != nil {
		t.Fatal(err)
	}
	targetRoundTrip(t, tg)
}

// ---- integration: real restic ----

// TestResticRealRoundTrip drives the real restic binary against a local repository.
// Run: TAILVAULT_E2E_RESTIC=1 go test -run RealRestic ./internal/backup
func TestResticRealRoundTrip(t *testing.T) {
	if os.Getenv("TAILVAULT_E2E_RESTIC") != "1" {
		t.Skip("integration test; set TAILVAULT_E2E_RESTIC=1 (needs restic on PATH)")
	}
	bin, err := exec.LookPath("restic")
	if err != nil {
		t.Skip("restic not on PATH")
	}
	repo := filepath.Join(t.TempDir(), "repo")
	pwFile := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pwFile, []byte("example-restic-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RESTIC_PASSWORD_FILE", pwFile)
	t.Setenv("RESTIC_CACHE_DIR", t.TempDir())
	if out, err := exec.Command(bin, "-r", repo, "init").CombinedOutput(); err != nil {
		t.Fatalf("restic init: %v: %s", err, out)
	}
	tg, err := backup.ParseTarget("restic:"+repo, nil)
	if err != nil {
		t.Fatal(err)
	}
	targetRoundTrip(t, tg)
}
