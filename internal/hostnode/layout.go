// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package hostnode supervises the private, userspace tailscaled that
// `tailvault enroll` creates for hosts that cannot be tagged
// (docs/design/agent-enrollment-one-request.md §7).
//
// Hard rules, each covered by a test:
//   - the daemon uses its own state dir, socket and port; the host's system
//     tailscaled (its socket, state or config) is never opened, configured or
//     restarted, and no command is sent to any socket but the private one;
//   - the node runs shields-up with no SOCKS/HTTP listener; ShieldsUp is set
//     before the node joins and re-verified on every start (ADR B1);
//   - vault traffic is dialled through LocalAPI /dial on the 0600 socket;
//   - the tailnet join key lives only in memory and in the LocalAPI request
//     body: never in argv, environment, files or logs.
package hostnode

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// EnvTailscaled overrides the tailscaled binary to supervise.
const EnvTailscaled = "TAILVAULT_TAILSCALED"

// Layout is the private node's file layout under the tailvault state dir
// (ADR §7.2):
//
//	<root>/                    0700
//	  enroll/                  0700   <request>.join.key (age identity, 0600)
//	  ts/                      0700
//	    tailscaled.state       0600   created by tailscaled
//	    tailscaled.sock        0600   LocalAPI socket (the only way in)
//	    tsd.lock               0600   flock held while (re)starting
//	    tailscaled.pid         0600   pid of the daemon this supervisor started
//	    tailscaled.log         0600   daemon stderr, truncated per start
type Layout struct{ Root string }

func (l Layout) EnrollDir() string { return filepath.Join(l.Root, "enroll") }
func (l Layout) TSDir() string     { return filepath.Join(l.Root, "ts") }
func (l Layout) Socket() string    { return filepath.Join(l.TSDir(), "tailscaled.sock") }
func (l Layout) StateFile() string { return filepath.Join(l.TSDir(), "tailscaled.state") }
func (l Layout) LockFile() string  { return filepath.Join(l.TSDir(), "tsd.lock") }
func (l Layout) PidFile() string   { return filepath.Join(l.TSDir(), "tailscaled.pid") }
func (l Layout) LogFile() string   { return filepath.Join(l.TSDir(), "tailscaled.log") }

// JoinKeyFile is the age identity file for one request.
func (l Layout) JoinKeyFile(requestID string) string {
	return filepath.Join(l.EnrollDir(), requestID+".join.key")
}

// systemSockets are the default tailscaled sockets of the host's own daemon.
// A private layout that resolves to one of them is refused.
var systemSockets = []string{
	"/var/run/tailscale/tailscaled.sock",
	"/run/tailscale/tailscaled.sock",
	"/var/run/tailscaled.socket",
	"/Library/Tailscale/ipnport",
}

// IsSystemSocket reports whether path is a system tailscaled socket.
func IsSystemSocket(path string) bool {
	c := filepath.Clean(path)
	for _, s := range systemSockets {
		if c == s {
			return true
		}
	}
	if r, err := filepath.EvalSymlinks(filepath.Dir(c)); err == nil {
		c = filepath.Join(r, filepath.Base(c))
		for _, s := range systemSockets {
			if rd, err := filepath.EvalSymlinks(filepath.Dir(s)); err == nil && c == filepath.Join(rd, filepath.Base(s)) {
				return true
			}
		}
	}
	return false
}

// Prepare creates the state dirs (0700) and refuses unsafe ones: symlinks,
// directories owned by someone else, group/world-accessible directories, and
// any layout whose socket is the system tailscaled's.
func (l Layout) Prepare() error {
	if l.Root == "" {
		return errors.New("no state directory (set XDG_STATE_HOME or HOME)")
	}
	if IsSystemSocket(l.Socket()) {
		return errors.New("refusing to use the system tailscaled socket")
	}
	if err := os.MkdirAll(filepath.Dir(l.Root), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(l.Root), err)
	}
	for _, d := range []string{l.Root, l.EnrollDir(), l.TSDir()} {
		if err := EnsurePrivateDir(d); err != nil {
			return err
		}
	}
	return nil
}

// EnsurePrivateDir creates path with mode 0700 if absent, then requires it to
// be a real directory owned by the current user with no group/other access.
// Errors name the path and never its contents.
func EnsurePrivateDir(path string) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create %s: %w", path, err)
		}
	}
	return CheckPrivate(path, true)
}

// CheckPrivate refuses a path that is a symlink, is not owned by the current
// user, or is accessible by group/other.
func CheckPrivate(path string, wantDir bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("check %s: %w", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink; refusing to use it", path)
	}
	if wantDir != fi.IsDir() {
		return fmt.Errorf("%s has the wrong file type", path)
	}
	if !ownedByCurrentUser(fi) {
		return fmt.Errorf("%s is not owned by the current user; refusing to use it", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s has mode %04o; it must not be accessible by group/other (chmod %s)", path, fi.Mode().Perm(), map[bool]string{true: "700", false: "600"}[wantDir])
	}
	return nil
}

// CreatePrivateFile creates path exclusively (O_EXCL|O_NOFOLLOW, mode 0600,
// inside a 0700 dir) and writes data. It never chmods after the fact.
func CreatePrivateFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	return f.Close()
}

// ReadPrivateFile reads path after CheckPrivate.
func ReadPrivateFile(path string) ([]byte, error) {
	if err := CheckPrivate(path, false); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	defer f.Close()
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := f.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			break
		}
		if sb.Len() > 1<<20 {
			return nil, fmt.Errorf("%s is too large", path)
		}
	}
	return []byte(sb.String()), nil
}

// ErrNoTailscaled means no tailscaled binary was found; enroll never installs one.
var ErrNoTailscaled = errors.New("tailscaled not found: install Tailscale, or set " + EnvTailscaled + " to the tailscaled binary (tailvault does not install software)")

// ResolveBinary finds the tailscaled to supervise: $TAILVAULT_TAILSCALED, else PATH.
func ResolveBinary(getenv func(string) string) (string, error) {
	if p := getenv(EnvTailscaled); p != "" {
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("%s=%s: %w", EnvTailscaled, p, err)
		}
		return p, nil
	}
	p, err := exec.LookPath("tailscaled")
	if err != nil {
		return "", ErrNoTailscaled
	}
	return p, nil
}
