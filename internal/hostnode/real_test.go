// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package hostnode_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/hostnode"
)

// TestRealTailscaledPrivateNode starts a REAL private userspace tailscaled (no
// tailnet login, so it stays in NeedsLogin) and checks, against the real
// LocalAPI, that: ShieldsUp reads back true; the daemon opens no listening TCP
// socket; its environment is only HOME and PATH; the socket and state files are
// private; and the host's system tailscaled (pid, socket inode/mtime) is
// untouched. Gated: it needs a tailscaled binary and Linux /proc.
//
//	TAILVAULT_E2E_TSD=1 go test ./internal/hostnode -run RealTailscaled -v
func TestRealTailscaledPrivateNode(t *testing.T) {
	if os.Getenv("TAILVAULT_E2E_TSD") != "1" {
		t.Skip("set TAILVAULT_E2E_TSD=1 to run against a real tailscaled binary")
	}
	if runtime.GOOS != "linux" {
		t.Skip("needs Linux /proc")
	}
	bin, err := hostnode.ResolveBinary(os.Getenv)
	if err != nil {
		t.Skipf("no tailscaled: %v", err)
	}
	before := systemSnapshot(t)

	l := hostnode.Layout{Root: filepath.Join(shortDir(t), "tailvault")}
	n := &hostnode.Node{Layout: l, Binary: bin, Hostname: "tailvault-e2e", Tag: "tag:tailvault-agent", StartTimeout: 40 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	t.Cleanup(func() { _, _ = n.Leave(context.Background()) })

	api, err := n.Ensure(ctx)
	if err != nil {
		b, _ := os.ReadFile(l.LogFile())
		t.Fatalf("Ensure: %v\ndaemon log:\n%s", err, b)
	}
	p, err := api.GetPrefs(ctx)
	if err != nil || !p.ShieldsUp || p.RunSSH {
		t.Fatalf("real prefs: err=%v shields=%v ssh=%v", err, p != nil && p.ShieldsUp, p != nil && p.RunSSH)
	}
	// A second Ensure from a new supervisor reuses the daemon.
	pid1, _ := os.ReadFile(l.PidFile())
	n2 := &hostnode.Node{Layout: l, Binary: bin, Hostname: "tailvault-e2e", Tag: "tag:tailvault-agent"}
	if _, err := n2.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	if pid2, _ := os.ReadFile(l.PidFile()); string(pid1) != string(pid2) {
		t.Error("second Ensure started another daemon")
	}

	pid, _ := strconv.Atoi(strings.TrimSpace(string(pid1)))
	if pid <= 1 {
		t.Fatalf("bad pid file %q", pid1)
	}
	if ls := listeningTCP(t, pid); len(ls) != 0 {
		t.Errorf("private tailscaled has listening TCP sockets: %v", ls)
	}
	env, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ")
	for _, kv := range strings.Split(strings.TrimRight(string(env), "\x00"), "\x00") {
		if k, _, _ := strings.Cut(kv, "="); k != "HOME" && k != "PATH" {
			t.Errorf("daemon environment has %q", k)
		}
	}
	cmdline, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	for _, bad := range []string{"socks", "proxy", "authkey"} {
		if strings.Contains(string(cmdline), bad) {
			t.Errorf("daemon cmdline contains %q", bad)
		}
	}
	for _, f := range []string{l.TSDir(), l.Socket(), l.PidFile(), l.LogFile(), l.LockFile()} {
		fi, err := os.Lstat(f)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s mode %04o", f, fi.Mode().Perm())
		}
	}

	if _, err := n.Leave(ctx); err != nil {
		t.Fatal(err)
	}
	if after := systemSnapshot(t); after != before {
		t.Errorf("system tailscaled changed:\nbefore: %s\nafter:  %s", before, after)
	}
}

// systemSnapshot captures what would change if the system tailscaled were
// restarted or reconfigured: its pid(s), start time and socket inode/mtime.
func systemSnapshot(t *testing.T) string {
	t.Helper()
	var sb strings.Builder
	if out, err := exec.Command("pgrep", "-a", "-f", "tailscaled").Output(); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if strings.Contains(l, "/var/lib/tailscale") || strings.Contains(l, "/run/tailscale/tailscaled.sock") {
				pid, _, _ := strings.Cut(l, " ")
				st, _ := os.ReadFile("/proc/" + pid + "/stat")
				f := strings.Fields(string(st))
				start := ""
				if len(f) > 21 {
					start = f[21]
				}
				sb.WriteString(l + " start=" + start + "\n")
			}
		}
	}
	for _, s := range []string{"/run/tailscale/tailscaled.sock", "/var/lib/tailscale/tailscaled.state"} {
		if fi, err := os.Stat(s); err == nil {
			sb.WriteString(s + " " + fi.ModTime().String() + " " + strconv.FormatInt(fi.Size(), 10) + "\n")
		}
	}
	return sb.String()
}

func listeningTCP(t *testing.T, pid int) []string {
	t.Helper()
	inodes := map[string]bool{}
	fds, _ := os.ReadDir("/proc/" + strconv.Itoa(pid) + "/fd")
	for _, fd := range fds {
		if l, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/fd/" + fd.Name()); err == nil && strings.HasPrefix(l, "socket:[") {
			inodes[strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")] = true
		}
	}
	var out []string
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, _ := os.ReadFile(f)
		for _, line := range strings.Split(string(b), "\n")[1:] {
			c := strings.Fields(line)
			if len(c) > 9 && c[3] == "0A" && inodes[c[9]] {
				out = append(out, c[1])
			}
		}
	}
	return out
}
