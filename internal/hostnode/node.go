// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package hostnode

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
)

// LocalAPI is the subset of tailscale.com/client/local.Client the supervisor
// uses. Every method is a LocalAPI call on the private 0600 socket.
type LocalAPI interface {
	StatusWithoutPeers(ctx context.Context) (*ipnstate.Status, error)
	GetPrefs(ctx context.Context) (*ipn.Prefs, error)
	EditPrefs(ctx context.Context, mp *ipn.MaskedPrefs) (*ipn.Prefs, error)
	Start(ctx context.Context, opts ipn.Options) error
	// StartLoginInteractive kicks off the login that Start alone does not:
	// like `tailscale up --auth-key`, a node with no node key yet needs both
	// (found by the testcontrol test; without it the node sat in NeedsLogin).
	StartLoginInteractive(ctx context.Context) error
	Logout(ctx context.Context) error
	DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error)
}

// Spec is exactly what the supervisor asks the OS to run.
type Spec struct {
	Binary  string
	Args    []string
	Env     []string
	LogPath string
}

// Spawner starts the daemon detached and returns its pid.
type Spawner func(Spec) (pid int, err error)

// ErrShieldsDown means the node would not report ShieldsUp=true.
var ErrShieldsDown = errors.New("the private node is not shields-up; refusing to use it")

// Node supervises one private userspace tailscaled.
type Node struct {
	Layout   Layout
	Binary   string
	Hostname string // tailnet hostname for the node
	Tag      string // the enrollment tag, e.g. tag:tailvault-agent
	Getenv   func(string) string

	// ControlURL points the node at a control server other than Tailscale's.
	// It is a test seam (the shields test joins a tstest testcontrol server);
	// production never sets it, so the default control plane is used.
	ControlURL string

	// Test seams; zero values use the real thing.
	Spawn Spawner
	Open  func(socket string) LocalAPI
	Sleep func(time.Duration)

	// StartTimeout bounds the wait for the daemon socket and for Running.
	StartTimeout time.Duration

	mu     sync.Mutex
	api    LocalAPI
	opened []string // every socket this Node has opened (tests assert on it)
}

// OpenedSockets lists every LocalAPI socket this Node opened.
func (n *Node) OpenedSockets() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.opened...)
}

func (n *Node) sleep(d time.Duration) {
	if n.Sleep != nil {
		n.Sleep(d)
		return
	}
	time.Sleep(d)
}

func (n *Node) timeout() time.Duration {
	if n.StartTimeout > 0 {
		return n.StartTimeout
	}
	return 30 * time.Second
}

// open returns a client for the private socket and nothing else. It is the
// only place a LocalAPI client is created, so no code path can reach the
// system tailscaled's socket.
func (n *Node) open() (LocalAPI, error) {
	sock := n.Layout.Socket()
	if IsSystemSocket(sock) {
		return nil, errors.New("refusing to use the system tailscaled socket")
	}
	n.mu.Lock()
	n.opened = append(n.opened, sock)
	n.mu.Unlock()
	if n.Open != nil {
		return n.Open(sock), nil
	}
	return &local.Client{Socket: sock, UseSocketOnly: true}, nil
}

func (n *Node) alive(ctx context.Context) (LocalAPI, bool) {
	if _, err := os.Lstat(n.Layout.Socket()); err != nil {
		return nil, false
	}
	api, err := n.open()
	if err != nil {
		return nil, false
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if _, err := api.StatusWithoutPeers(cctx); err != nil {
		return nil, false
	}
	return api, true
}

// DaemonSpec is the command line and environment of the private daemon.
// There is no --socks5-server, no --outbound-http-proxy-listen, no auth key
// and no TS_* variable: the environment is HOME and PATH only.
func (n *Node) DaemonSpec() Spec {
	env := []string{}
	for _, k := range []string{"HOME", "PATH"} {
		if v := n.getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return Spec{
		Binary: n.Binary,
		Args: []string{
			"--tun=userspace-networking",
			"--statedir=" + n.Layout.TSDir(),
			"--socket=" + n.Layout.Socket(),
			"--port=0",
		},
		Env:     env,
		LogPath: n.Layout.LogFile(),
	}
}

func (n *Node) getenv(k string) string {
	if n.Getenv != nil {
		return n.Getenv(k)
	}
	return os.Getenv(k)
}

// Ensure makes sure the private daemon is running and shields-up, starting it
// under tsd.lock if needed (state is already authenticated after a join, so no
// key is needed to restart). It never touches the system tailscaled.
func (n *Node) Ensure(ctx context.Context) (LocalAPI, error) {
	n.mu.Lock()
	if n.api != nil {
		api := n.api
		n.mu.Unlock()
		return api, nil
	}
	n.mu.Unlock()
	if err := n.Layout.Prepare(); err != nil {
		return nil, err
	}
	api, ok := n.alive(ctx)
	if !ok {
		var err error
		if api, err = n.startLocked(ctx); err != nil {
			return nil, err
		}
	}
	if err := n.verifyShields(ctx, api, true); err != nil {
		return nil, err
	}
	n.mu.Lock()
	n.api = api
	n.mu.Unlock()
	return api, nil
}

func (n *Node) startLocked(ctx context.Context) (LocalAPI, error) {
	if n.Binary == "" {
		return nil, ErrNoTailscaled
	}
	lk, err := lockFile(n.Layout.LockFile(), n.timeout(), n.sleep)
	if err != nil {
		return nil, err
	}
	defer lk.unlock()
	// Someone else may have started it while we waited for the lock.
	if api, ok := n.alive(ctx); ok {
		return api, nil
	}
	if err := n.removeStaleFiles(); err != nil {
		return nil, err
	}
	spec := n.DaemonSpec()
	spawn := n.Spawn
	if spawn == nil {
		spawn = defaultSpawn
	}
	pid, err := spawn(spec)
	if err != nil {
		return nil, fmt.Errorf("start private tailscaled: %w", err)
	}
	if pid > 0 {
		_ = os.Remove(n.Layout.PidFile())
		if err := CreatePrivateFile(n.Layout.PidFile(), []byte(strconv.Itoa(pid)+"\n")); err != nil {
			return nil, err
		}
	}
	deadline := time.Now().Add(n.timeout())
	for {
		if api, ok := n.alive(ctx); ok {
			// tailscaled creates its socket 0666; the contract is 0600 (the 0700 ts/
			// directory already keeps other users out, this closes the file itself).
			if err := os.Chmod(n.Layout.Socket(), 0o600); err != nil {
				return nil, fmt.Errorf("secure %s: %w", n.Layout.Socket(), err)
			}
			return api, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("private tailscaled did not answer on its socket in %s (see %s)", n.timeout(), n.Layout.LogFile())
		}
		n.sleep(100 * time.Millisecond)
	}
}

// removeStaleFiles clears a dead daemon's socket and log so the new daemon can
// bind and the log is truncated per supervised start.
func (n *Node) removeStaleFiles() error {
	if fi, err := os.Lstat(n.Layout.Socket()); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("%s exists and is not a socket; refusing to remove it", n.Layout.Socket())
		}
		_ = os.Remove(n.Layout.Socket())
	}
	if _, err := os.Lstat(n.Layout.LogFile()); err == nil {
		if err := CheckPrivate(n.Layout.LogFile(), false); err != nil {
			return err
		}
		_ = os.Remove(n.Layout.LogFile())
	}
	return nil
}

func defaultSpawn(s Spec) (int, error) {
	lf, err := os.OpenFile(s.LogPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, 0o600)
	if err != nil {
		return 0, fmt.Errorf("create %s: %w", s.LogPath, err)
	}
	defer lf.Close()
	cmd := exec.Command(s.Binary, s.Args...)
	cmd.Env = s.Env // exactly this; nothing inherited
	cmd.Dir = filepath.Dir(s.LogPath)
	cmd.Stdin = nil
	cmd.Stdout, cmd.Stderr = lf, lf
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	return pid, nil
}

// verifyShields requires ShieldsUp=true, setting it first when fix is true.
func (n *Node) verifyShields(ctx context.Context, api LocalAPI, fix bool) error {
	p, err := api.GetPrefs(ctx)
	if err != nil {
		return fmt.Errorf("read private node prefs: %w", err)
	}
	if p.ShieldsUp && !p.RunSSH {
		return nil
	}
	if fix {
		if _, err := api.EditPrefs(ctx, &ipn.MaskedPrefs{
			Prefs:        ipn.Prefs{ShieldsUp: true, RunSSH: false},
			ShieldsUpSet: true,
			RunSSHSet:    true,
		}); err != nil {
			_ = n.Stop()
			return fmt.Errorf("%w: %v", ErrShieldsDown, err)
		}
		p, err = api.GetPrefs(ctx)
		if err == nil && p.ShieldsUp && !p.RunSSH {
			return nil
		}
	}
	_ = n.Stop()
	return ErrShieldsDown
}

// Join authenticates the node with a single-use tailnet join key. The key is
// passed only inside the LocalAPI Start request on the private 0600 socket.
// ShieldsUp is set (and read back) before the key is used and verified again
// once the node is Running.
func (n *Node) Join(ctx context.Context, authKey string) error {
	if authKey == "" {
		return errors.New("no join key")
	}
	api, err := n.Ensure(ctx)
	if err != nil {
		return redact(err, authKey)
	}
	prefs := ipn.NewPrefs()
	prefs.WantRunning = true
	prefs.Hostname = n.Hostname
	prefs.AdvertiseTags = []string{n.Tag}
	prefs.ShieldsUp = true
	prefs.RunSSH = false
	prefs.RouteAll = false
	if n.ControlURL != "" {
		prefs.ControlURL = n.ControlURL
	}
	if err := api.Start(ctx, ipn.Options{AuthKey: authKey, UpdatePrefs: prefs}); err != nil {
		return redact(fmt.Errorf("join the tailnet: %w", err), authKey)
	}
	// Same as `tailscale up --auth-key`: Start stores the key, but a node that
	// has no node key yet only begins to register after a login is requested.
	if st, err := api.StatusWithoutPeers(ctx); err == nil && !st.HaveNodeKey {
		if err := api.StartLoginInteractive(ctx); err != nil {
			return redact(fmt.Errorf("join the tailnet: %w", err), authKey)
		}
	}
	deadline := time.Now().Add(n.timeout())
	for {
		st, err := api.StatusWithoutPeers(ctx)
		if err == nil && st.BackendState == ipn.Running.String() {
			break
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			state := "unknown"
			if st != nil {
				state = st.BackendState
			}
			return fmt.Errorf("the private node did not reach Running (state %s; see %s)", state, n.Layout.LogFile())
		}
		n.sleep(250 * time.Millisecond)
	}
	if err := n.verifyShields(ctx, api, false); err != nil {
		return err
	}
	p, err := api.GetPrefs(ctx)
	if err != nil {
		return err
	}
	if len(p.AdvertiseTags) != 1 || p.AdvertiseTags[0] != n.Tag {
		return errors.New("the private node did not keep its enrollment tag; refusing to continue")
	}
	return nil
}

// DialContext dials addr ("host:port") through the private node's LocalAPI
// /dial endpoint. It starts the daemon first when needed.
func (n *Node) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("unsupported network %q", network)
	}
	host, ps, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(ps, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("bad port in %q", addr)
	}
	api, err := n.Ensure(ctx)
	if err != nil {
		return nil, err
	}
	return api.DialTCP(ctx, host, uint16(port))
}

// Leave logs the private node out at the control plane (on the private socket
// only), stops the private daemon and deletes the ts/ state dir. It does not
// touch the vault and never the system tailscaled.
func (n *Node) Leave(ctx context.Context) (loggedOut bool, err error) {
	if api, ok := n.alive(ctx); ok {
		if err := api.Logout(ctx); err == nil {
			loggedOut = true
		}
	}
	if err := n.Stop(); err != nil {
		return loggedOut, err
	}
	n.mu.Lock()
	n.api = nil
	n.mu.Unlock()
	if _, err := os.Lstat(n.Layout.TSDir()); err == nil {
		if err := CheckPrivate(n.Layout.TSDir(), true); err != nil {
			return loggedOut, err
		}
		if err := os.RemoveAll(n.Layout.TSDir()); err != nil {
			return loggedOut, fmt.Errorf("remove %s: %w", n.Layout.TSDir(), err)
		}
	}
	return loggedOut, nil
}

// Stop terminates the daemon this supervisor started (pid file), after
// checking that the pid still belongs to a process serving the private socket.
func (n *Node) Stop() error {
	b, err := os.ReadFile(n.Layout.PidFile())
	if err != nil {
		return nil
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		return nil
	}
	cl, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil || !bytes.Contains(cl, []byte(n.Layout.Socket())) {
		return nil // gone, or the pid was reused by something else: leave it alone
	}
	_ = signalTerm(pid)
	for i := 0; i < 50 && processAlive(pid); i++ {
		n.sleep(100 * time.Millisecond)
	}
	if processAlive(pid) {
		_ = signalKill(pid)
	}
	_ = os.Remove(n.Layout.PidFile())
	return nil
}

// redact removes secret from err's text.
func redact(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, s := range secrets {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, "[redacted]")
		}
	}
	return errors.New(msg)
}
