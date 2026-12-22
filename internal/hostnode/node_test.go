// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package hostnode_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/hostnode"
	"github.com/ffl-labs/tailvault/internal/hostnode/hostnodetest"
)

const canaryKey = "tskey-auth-CANARY-0123456789abcdef"

// shortDir returns a short temp dir (unix socket paths are limited to ~100 bytes).
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "tvn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func newNode(t *testing.T, d *hostnodetest.Daemon) (*hostnode.Node, hostnode.Layout) {
	t.Helper()
	l := hostnode.Layout{Root: filepath.Join(shortDir(t), "state", "tailvault")}
	env := map[string]string{"HOME": "/home/agent", "PATH": "/usr/bin", "TS_AUTHKEY": canaryKey, "TAILVAULT_SECRET": canaryKey}
	return &hostnode.Node{
		Layout: l, Binary: "/opt/ts/tailscaled", Hostname: "tailvault-devbox", Tag: "tag:tailvault-agent",
		Getenv: func(k string) string { return env[k] },
		Spawn:  d.Spawn, Open: d.Open, Sleep: func(time.Duration) {}, StartTimeout: time.Second,
	}, l
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestPrepareCreatesPrivateDirs(t *testing.T) {
	_, l := newNode(t, hostnodetest.New())
	// A permissive umask must not widen anything.
	if err := l.Prepare(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{l.Root, l.EnrollDir(), l.TSDir()} {
		if m := mode(t, p); m != 0o700 {
			t.Errorf("%s mode %04o, want 0700", p, m)
		}
	}
	// Idempotent.
	if err := l.Prepare(); err != nil {
		t.Fatalf("second Prepare: %v", err)
	}
}

func TestPrepareRefusesUnsafePaths(t *testing.T) {
	cases := []struct {
		name  string
		setup func(l hostnode.Layout) error
		want  string
	}{
		{"group-readable state root", func(l hostnode.Layout) error { return os.Chmod(l.Root, 0o750) }, "must not be accessible"},
		{"world-readable ts dir", func(l hostnode.Layout) error { return os.Chmod(l.TSDir(), 0o755) }, "must not be accessible"},
		{"symlinked ts dir", func(l hostnode.Layout) error {
			if err := os.Remove(l.TSDir()); err != nil {
				return err
			}
			return os.Symlink(os.TempDir(), l.TSDir())
		}, "symlink"},
		{"symlinked enroll dir", func(l hostnode.Layout) error {
			if err := os.Remove(l.EnrollDir()); err != nil {
				return err
			}
			return os.Symlink(os.TempDir(), l.EnrollDir())
		}, "symlink"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, l := newNode(t, hostnodetest.New())
			if err := l.Prepare(); err != nil {
				t.Fatal(err)
			}
			if err := c.setup(l); err != nil {
				t.Fatal(err)
			}
			err := l.Prepare()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Prepare = %v, want error containing %q", err, c.want)
			}
		})
	}
}

func TestCreatePrivateFileExclusiveNoFollow(t *testing.T) {
	_, l := newNode(t, hostnodetest.New())
	if err := l.Prepare(); err != nil {
		t.Fatal(err)
	}
	p := l.JoinKeyFile("enr_1")
	if err := hostnode.CreatePrivateFile(p, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, p); m != 0o600 {
		t.Errorf("mode %04o, want 0600", m)
	}
	if err := hostnode.CreatePrivateFile(p, []byte("y")); err == nil {
		t.Error("O_EXCL: second create must fail")
	}
	link := filepath.Join(l.EnrollDir(), "link.join.key")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if err := hostnode.CreatePrivateFile(link, []byte("z")); err == nil {
		t.Error("create through a symlink must fail")
	}
	if _, err := hostnode.ReadPrivateFile(link); err == nil {
		t.Error("read through a symlink must fail")
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := hostnode.ReadPrivateFile(p); err == nil || !strings.Contains(err.Error(), "must not be accessible") {
		t.Errorf("read of a 0644 file = %v, want refusal", err)
	}
}

func TestDaemonSpecHasNoProxyNoSecretsMinimalEnv(t *testing.T) {
	n, l := newNode(t, hostnodetest.New())
	s := n.DaemonSpec()
	want := []string{"--tun=userspace-networking", "--statedir=" + l.TSDir(), "--socket=" + l.Socket(), "--port=0"}
	if strings.Join(s.Args, " ") != strings.Join(want, " ") {
		t.Fatalf("args = %v, want %v", s.Args, want)
	}
	for _, a := range s.Args {
		for _, bad := range []string{"socks", "proxy", "authkey", "auth-key", "tskey", "--cleanup"} {
			if strings.Contains(strings.ToLower(a), bad) {
				t.Errorf("arg %q contains %q", a, bad)
			}
		}
	}
	sort.Strings(s.Env)
	if strings.Join(s.Env, ",") != "HOME=/home/agent,PATH=/usr/bin" {
		t.Errorf("env = %v, want exactly HOME and PATH", s.Env)
	}
	if strings.Contains(strings.Join(append(s.Args, s.Env...), " "), canaryKey) {
		t.Error("canary in argv/env")
	}
}

func TestEnsureStartsOnceAndRestartsWithoutKey(t *testing.T) {
	d := hostnodetest.New()
	n, l := newNode(t, d)
	if _, err := n.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d.SpawnCount() != 1 {
		t.Fatalf("spawns = %d", d.SpawnCount())
	}
	// A second supervisor (another process) finds it alive: no second daemon.
	n2, _ := newNode(t, d)
	n2.Layout = l
	if _, err := n2.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d.SpawnCount() != 1 {
		t.Fatalf("second Ensure spawned again (%d)", d.SpawnCount())
	}
	// Daemon dies: next Ensure restarts it with the same flags; no key involved.
	d.Kill()
	n3, _ := newNode(t, d)
	n3.Layout = l
	if _, err := n3.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d.SpawnCount() != 2 {
		t.Fatalf("restart did not spawn (%d)", d.SpawnCount())
	}
	if strings.Join(d.Spawns[0].Args, " ") != strings.Join(d.Spawns[1].Args, " ") {
		t.Error("restart used different flags")
	}
	if len(d.StartKeys) != 0 {
		t.Error("restart must not need or send a key")
	}
	if m := mode(t, l.LogFile()); m != 0o600 {
		t.Errorf("log mode %04o, want 0600", m)
	}
}

func TestEnsureForcesShieldsUpBeforeAnythingElse(t *testing.T) {
	d := hostnodetest.New()
	n, _ := newNode(t, d)
	if _, err := n.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !d.Prefs.ShieldsUp {
		t.Fatal("ShieldsUp not set on a fresh daemon")
	}
}

func TestShieldsDownIsRefused(t *testing.T) { // mutation: remove the readback check and this fails
	d := hostnodetest.New()
	d.IgnoreShieldsEdit = true
	n, _ := newNode(t, d)
	_, err := n.Ensure(context.Background())
	if !errors.Is(err, hostnode.ErrShieldsDown) {
		t.Fatalf("Ensure = %v, want ErrShieldsDown", err)
	}
	// And Join must never send the key to such a node.
	if err := n.Join(context.Background(), canaryKey); err == nil {
		t.Fatal("Join succeeded on a node that is not shields-up")
	}
	if len(d.StartKeys) != 0 {
		t.Fatal("auth key was sent to a node that is not shields-up")
	}
}

func TestJoinSendsKeyOnlyOverLocalAPIAfterShields(t *testing.T) {
	d := hostnodetest.New()
	n, l := newNode(t, d)
	if err := n.Join(context.Background(), canaryKey); err != nil {
		t.Fatal(err)
	}
	if len(d.StartKeys) != 1 || d.StartKeys[0] != canaryKey {
		t.Fatalf("Start keys = %v", d.StartKeys)
	}
	if sh, st := d.CallIndex("EditPrefs:shields=true"), d.CallIndex("Start"); sh < 0 || st < 0 || sh > st {
		t.Errorf("ShieldsUp must be set before Start (shields at %d, start at %d)", sh, st)
	}
	p := d.Prefs
	if !p.ShieldsUp || p.RunSSH || p.RouteAll || len(p.AdvertiseTags) != 1 || p.AdvertiseTags[0] != "tag:tailvault-agent" || p.Hostname != "tailvault-devbox" {
		t.Errorf("prefs = shields %v ssh %v routes %v tags %v host %q", p.ShieldsUp, p.RunSSH, p.RouteAll, p.AdvertiseTags, p.Hostname)
	}
	// The key is nowhere on disk.
	filepath.Walk(filepath.Dir(l.Root), func(path string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			b, _ := os.ReadFile(path)
			if strings.Contains(string(b), canaryKey) {
				t.Errorf("canary found in %s", path)
			}
		}
		return nil
	})
	for _, s := range d.Spawns {
		if strings.Contains(strings.Join(append(s.Args, s.Env...), "\x00"), canaryKey) {
			t.Error("canary in daemon argv/env")
		}
	}
}

func TestJoinErrorsNeverContainTheKey(t *testing.T) {
	d := hostnodetest.New()
	d.StartErr = errors.New("control said no to key " + canaryKey)
	n, _ := newNode(t, d)
	err := n.Join(context.Background(), canaryKey)
	if err == nil || strings.Contains(err.Error(), canaryKey) {
		t.Fatalf("error = %v; must exist and be redacted", err)
	}
}

func TestOnlyThePrivateSocketIsEverOpened(t *testing.T) {
	d := hostnodetest.New()
	n, l := newNode(t, d)
	if err := n.Join(context.Background(), canaryKey); err != nil {
		t.Fatal(err)
	}
	if _, err := n.Leave(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, s := range append(n.OpenedSockets(), d.Sockets...) {
		if s != l.Socket() {
			t.Errorf("opened %s, want only %s", s, l.Socket())
		}
		if hostnode.IsSystemSocket(s) {
			t.Errorf("opened a system tailscaled socket: %s", s)
		}
	}
	if len(n.OpenedSockets()) == 0 {
		t.Fatal("test saw no socket use")
	}
}

func TestIsSystemSocket(t *testing.T) {
	for _, p := range []string{"/var/run/tailscale/tailscaled.sock", "/run/tailscale/tailscaled.sock", "/var/run/../run/tailscale/tailscaled.sock"} {
		if !hostnode.IsSystemSocket(p) {
			t.Errorf("%s should be recognised as the system socket", p)
		}
	}
	if hostnode.IsSystemSocket("/home/u/.local/state/tailvault/ts/tailscaled.sock") {
		t.Error("private socket misclassified")
	}
}

func TestLeaveLogsOutPrivateNodeAndDeletesState(t *testing.T) {
	d := hostnodetest.New()
	n, l := newNode(t, d)
	if err := n.Join(context.Background(), canaryKey); err != nil {
		t.Fatal(err)
	}
	out, err := n.Leave(context.Background())
	if err != nil || !out || d.Logouts != 1 {
		t.Fatalf("Leave = %v, %v; logouts %d", out, err, d.Logouts)
	}
	if _, err := os.Stat(l.TSDir()); !os.IsNotExist(err) {
		t.Errorf("ts dir still exists: %v", err)
	}
}

func TestDialContextGoesThroughLocalAPI(t *testing.T) {
	d := hostnodetest.New()
	n, _ := newNode(t, d)
	_, err := n.DialContext(context.Background(), "tcp", "vault.example.ts.net:8443")
	if err == nil {
		t.Fatal("fake has no dial target; expected its error")
	}
	if d.DialCount() != 1 || d.Dials[0] != "vault.example.ts.net" {
		t.Fatalf("dials = %v", d.Dials)
	}
	if _, err := n.DialContext(context.Background(), "udp", "x:1"); err == nil {
		t.Error("udp must be refused")
	}
}

func TestRealSpawnArgsEnvAndLog(t *testing.T) {
	dir := shortDir(t)
	out := filepath.Join(dir, "out")
	script := filepath.Join(dir, "tailscaled")
	body := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + out + ".args\nenv > " + out + ".env\necho hello-from-daemon >&2\nsleep 30\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	l := hostnode.Layout{Root: filepath.Join(dir, "state")}
	if err := l.Prepare(); err != nil {
		t.Fatal(err)
	}
	n := &hostnode.Node{Layout: l, Binary: script, Hostname: "h", Tag: "tag:x",
		Getenv: func(k string) string {
			return map[string]string{"HOME": "/h", "PATH": "/usr/bin:/bin", "TS_AUTHKEY": canaryKey}[k]
		},
		Sleep: func(time.Duration) {}, StartTimeout: 300 * time.Millisecond}
	// There is no real LocalAPI behind the script, so Ensure times out; that is
	// fine: we only inspect what was executed.
	_, _ = n.Ensure(context.Background())
	t.Cleanup(func() { _ = n.Stop() })
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(out + ".env"); err == nil {
			time.Sleep(100 * time.Millisecond)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	envb, err := os.ReadFile(out + ".env")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(envb)), "\n") {
		k, _, _ := strings.Cut(line, "=")
		switch k {
		case "HOME", "PATH", "PWD", "SHLVL", "_", "OLDPWD": // the shell adds the last four
		default:
			t.Errorf("unexpected env var %q in daemon environment", k)
		}
	}
	if strings.Contains(string(envb), canaryKey) {
		t.Error("canary leaked into daemon environment")
	}
	args, _ := os.ReadFile(out + ".args")
	for _, w := range []string{"--tun=userspace-networking", "--socket=" + l.Socket(), "--statedir=" + l.TSDir(), "--port=0"} {
		if !strings.Contains(string(args), w) {
			t.Errorf("args %q missing %s", args, w)
		}
	}
	if m := mode(t, l.LogFile()); m != 0o600 {
		t.Errorf("log mode %04o", m)
	}
	if m := mode(t, l.PidFile()); m != 0o600 {
		t.Errorf("pid file mode %04o", m)
	}
}
