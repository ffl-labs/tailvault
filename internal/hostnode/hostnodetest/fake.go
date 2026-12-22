// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package hostnodetest is an in-process fake of a private userspace tailscaled
// for tests of internal/hostnode and `tailvault enroll`. It records what the
// supervisor asked the OS to run and every LocalAPI call, without starting a
// real daemon. Test-only: never imported by the binary.
package hostnodetest

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"

	"github.com/ffl-labs/tailvault/internal/hostnode"
)

// Daemon fakes tailscaled plus its LocalAPI.
type Daemon struct {
	mu sync.Mutex

	// Behaviour switches.
	IgnoreShieldsEdit bool                                             // EditPrefs silently keeps ShieldsUp as-is
	StartErr          error                                            // returned by Start
	DialTo            func(host string, port uint16) (net.Conn, error) // backs DialTCP

	// Recorded activity.
	Spawns     []hostnode.Spec
	Calls      []string // "Status", "GetPrefs", "EditPrefs:shields=true", "Start", "Logout", "Dial:host:port"
	StartKeys  []string // AuthKey of every Start
	Sockets    []string // every socket path Open was called with
	Logouts    int
	Dials      []string
	Prefs      ipn.Prefs
	State      string // NoState | NeedsLogin | Running
	running    bool
	listener   net.Listener
	socketPath string
}

// New returns a daemon with default prefs (shields down, like a fresh tailscaled).
func New() *Daemon {
	return &Daemon{Prefs: *ipn.NewPrefs(), State: "NeedsLogin"}
}

// Spawn is a hostnode.Spawner. It mimics defaultSpawn's visible effects: a
// 0600 log file and a live unix socket at --socket.
func (d *Daemon) Spawn(spec hostnode.Spec) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.Spawns = append(d.Spawns, spec)
	sock := ""
	for _, a := range spec.Args {
		if v, ok := strings.CutPrefix(a, "--socket="); ok {
			sock = v
		}
	}
	if sock == "" {
		return 0, errors.New("fake: no --socket")
	}
	lf, err := os.OpenFile(spec.LogPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	lf.Close()
	l, err := net.Listen("unix", sock)
	if err != nil {
		return 0, err
	}
	_ = os.Chmod(sock, 0o600)
	d.listener, d.socketPath, d.running = l, sock, true
	if d.State == "NoState" {
		d.State = "NeedsLogin"
	}
	return 0, nil // pid 0: the supervisor writes no pid file and never signals anything
}

// Kill simulates the daemon dying (the persisted state and prefs survive).
func (d *Daemon) Kill() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.running = false
	if d.listener != nil {
		d.listener.Close()
		_ = os.Remove(d.socketPath)
	}
}

// Open is a hostnode Node.Open.
func (d *Daemon) Open(sock string) hostnode.LocalAPI {
	d.mu.Lock()
	d.Sockets = append(d.Sockets, sock)
	d.mu.Unlock()
	return &api{d}
}

// SpawnCount is the number of daemon starts.
func (d *Daemon) SpawnCount() int { d.mu.Lock(); defer d.mu.Unlock(); return len(d.Spawns) }

// DialCount is the number of DialTCP calls.
func (d *Daemon) DialCount() int { d.mu.Lock(); defer d.mu.Unlock(); return len(d.Dials) }

// CallIndex returns the index of the first call with this prefix, or -1.
func (d *Daemon) CallIndex(prefix string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i, c := range d.Calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

type api struct{ d *Daemon }

var errDown = errors.New("fake: daemon not running")

func (a *api) rec(c string) { a.d.Calls = append(a.d.Calls, c) }

func (a *api) StatusWithoutPeers(context.Context) (*ipnstate.Status, error) {
	a.d.mu.Lock()
	defer a.d.mu.Unlock()
	a.rec("Status")
	if !a.d.running {
		return nil, errDown
	}
	return &ipnstate.Status{BackendState: a.d.State}, nil
}

func (a *api) GetPrefs(context.Context) (*ipn.Prefs, error) {
	a.d.mu.Lock()
	defer a.d.mu.Unlock()
	a.rec("GetPrefs")
	if !a.d.running {
		return nil, errDown
	}
	p := a.d.Prefs.Clone()
	return p, nil
}

func (a *api) EditPrefs(_ context.Context, mp *ipn.MaskedPrefs) (*ipn.Prefs, error) {
	a.d.mu.Lock()
	defer a.d.mu.Unlock()
	if !a.d.running {
		return nil, errDown
	}
	if mp.ShieldsUpSet {
		a.rec("EditPrefs:shields=" + map[bool]string{true: "true", false: "false"}[mp.ShieldsUp])
		if !a.d.IgnoreShieldsEdit {
			a.d.Prefs.ShieldsUp = mp.ShieldsUp
		}
	}
	if mp.RunSSHSet {
		a.d.Prefs.RunSSH = mp.RunSSH
	}
	return a.d.Prefs.Clone(), nil
}

func (a *api) Start(_ context.Context, o ipn.Options) error {
	a.d.mu.Lock()
	defer a.d.mu.Unlock()
	a.rec("Start")
	if !a.d.running {
		return errDown
	}
	if a.d.StartErr != nil {
		return a.d.StartErr
	}
	a.d.StartKeys = append(a.d.StartKeys, o.AuthKey)
	if o.UpdatePrefs != nil {
		a.d.Prefs = *o.UpdatePrefs.Clone()
	}
	if o.AuthKey != "" {
		a.d.State = "Running"
	}
	return nil
}

func (a *api) StartLoginInteractive(context.Context) error {
	a.d.mu.Lock()
	defer a.d.mu.Unlock()
	a.rec("StartLoginInteractive")
	if !a.d.running {
		return errDown
	}
	return nil
}

func (a *api) Logout(context.Context) error {
	a.d.mu.Lock()
	defer a.d.mu.Unlock()
	a.rec("Logout")
	if !a.d.running {
		return errDown
	}
	a.d.Logouts++
	a.d.State = "NeedsLogin"
	return nil
}

func (a *api) DialTCP(_ context.Context, host string, port uint16) (net.Conn, error) {
	a.d.mu.Lock()
	defer a.d.mu.Unlock()
	if !a.d.running {
		return nil, errDown
	}
	a.rec("Dial")
	a.d.Dials = append(a.d.Dials, host)
	if a.d.DialTo == nil {
		return nil, errors.New("fake: no dial target")
	}
	return a.d.DialTo(host, port)
}
