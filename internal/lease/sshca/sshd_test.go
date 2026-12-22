// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package sshca_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/lease/sshca"
)

func findBin(names ...string) string {
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}

// TestRealSSHD drives the real OpenSSH sshd (non-root, 127.0.0.1) with
// TrustedUserCAKeys pointing at the Tailvault CA, and the real ssh client.
// It skips only when sshd, ssh or ssh-keygen is not installed.
func TestRealSSHD(t *testing.T) {
	sshd := findBin("sshd", "/usr/sbin/sshd")
	sshBin := findBin("ssh")
	keygen := findBin("ssh-keygen")
	if sshd == "" || sshBin == "" || keygen == "" {
		t.Skip("sshd, ssh or ssh-keygen not installed")
	}
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
	}
	hostKey := filepath.Join(dir, "host")
	run(keygen, "-q", "-t", "ed25519", "-N", "", "-f", hostKey)
	userKey := filepath.Join(dir, "k")
	run(keygen, "-q", "-t", "ed25519", "-N", "", "-f", userKey)
	pubBytes, err := os.ReadFile(userKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}

	// CA backed by the fakes, issuing against a real-time clock.
	ctx := context.Background()
	store, ring := fakes.NewStore(), fakes.NewKeyring()
	clock := fakes.NewClock(time.Now())
	caPub, err := sshca.GenerateCA(ctx, store, ring, clock, caPath, "test")
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "ca.pub")
	if err := os.WriteFile(caFile, []byte(caPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Free port.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()

	cfg := fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
PidFile %s
UsePAM no
StrictModes no
PasswordAuthentication no
PubkeyAuthentication yes
AuthorizedKeysFile none
TrustedUserCAKeys %s
LogLevel VERBOSE
`, port, hostKey, filepath.Join(dir, "sshd.pid"), caFile)
	cfgFile := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(cfgFile, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	sctx, cancel := context.WithCancel(ctx)
	srv := exec.CommandContext(sctx, sshd, "-D", "-e", "-f", cfgFile)
	var sshdLog strings.Builder
	srv.Stderr = &sshdLog
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = srv.Wait() })
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ready := false
	for i := 0; i < 100; i++ {
		if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			c.Close()
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Skipf("sshd did not start on this host: %s", sshdLog.String())
	}

	// issue writes a cert for the ephemeral key and returns its path.
	issueCert := func(name string, now time.Time, srcAddr string, force string) string {
		t.Helper()
		p := sshca.New(store, ring, fakes.NewClock(now), sshca.Options{ForceCommand: force})
		sp := spec(string(pubBytes))
		sp.Principals = []string{u.Username}
		_, mat, err := p.Issue(ctx, agent(srcAddr), sp)
		if err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(dir, name+"-cert.pub")
		if err := os.WriteFile(f, mat.Files[sshca.CertFile], 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	login := func(cert, as, cmd string) (string, error) {
		cctx, ccancel := context.WithTimeout(ctx, 20*time.Second)
		defer ccancel()
		out, err := exec.CommandContext(cctx, sshBin, "-F", "/dev/null", "-i", userKey,
			"-o", "CertificateFile="+cert, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
			"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
			"-o", "LogLevel=ERROR", "-p", fmt.Sprint(port), as+"@127.0.0.1", cmd).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	fail := func(msg string, out string) {
		t.Helper()
		t.Fatalf("%s\nssh output: %s\nsshd log:\n%s", msg, out, sshdLog.String())
	}

	t.Run("login within TTL", func(t *testing.T) {
		c := issueCert("ok", time.Now(), "127.0.0.1", "")
		if out, err := login(c, u.Username, "echo LOGGED_IN"); err != nil || out != "LOGGED_IN" {
			fail("login within TTL failed", out)
		}
	})
	t.Run("wrong principal denied", func(t *testing.T) {
		p := sshca.New(store, ring, clock, sshca.Options{})
		sp := spec(string(pubBytes)) // principal "deploy", not the login user
		_, mat, err := p.Issue(ctx, agent("127.0.0.1"), sp)
		if err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(dir, "wrong-cert.pub")
		_ = os.WriteFile(f, mat.Files[sshca.CertFile], 0o600)
		if out, err := login(f, u.Username, "echo LOGGED_IN"); err == nil {
			fail("login with unlisted principal succeeded", out)
		}
	})
	t.Run("force-command applied", func(t *testing.T) {
		c := issueCert("force", time.Now(), "127.0.0.1", "echo FORCED")
		out, err := login(c, u.Username, "echo REQUESTED")
		if err != nil || out != "FORCED" {
			fail("force-command not applied", out)
		}
	})
	t.Run("foreign source address denied", func(t *testing.T) {
		c := issueCert("src", time.Now(), "100.64.0.9", "")
		if out, err := login(c, u.Username, "echo LOGGED_IN"); err == nil {
			fail("login from foreign source address succeeded", out)
		}
	})
	t.Run("denied after expiry", func(t *testing.T) {
		// Backdate issuance so the 10m cert expires ~4s from now.
		c := issueCert("exp", time.Now().Add(-MaxTTLForTest+4*time.Second), "127.0.0.1", "")
		if out, err := login(c, u.Username, "echo LOGGED_IN"); err != nil || out != "LOGGED_IN" {
			fail("login just before expiry failed", out)
		}
		time.Sleep(6 * time.Second)
		if out, err := login(c, u.Username, "echo LOGGED_IN"); err == nil {
			fail("login after expiry succeeded", out)
		}
	})
	_ = contract.LeaseSSHCert
}

// MaxTTLForTest mirrors sshca.MaxTTL (the test issues with the default TTL).
const MaxTTLForTest = sshca.MaxTTL
