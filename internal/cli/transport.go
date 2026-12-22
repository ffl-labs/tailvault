// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/hostnode"
)

// EnvStateDir overrides the state directory (default
// $XDG_STATE_HOME/tailvault, else ~/.local/state/tailvault).
const EnvStateDir = "TAILVAULT_STATE_DIR"

const (
	agentStateFile = "agent.json"

	// TransportHost: the agent node is itself tagged; the CLI reaches the
	// vault over the host network and no private daemon exists.
	TransportHost = "host"
	// TransportPrivate: the CLI reaches the vault through the managed private
	// userspace node (LocalAPI /dial on its 0600 socket).
	TransportPrivate = "private"

	// Phases of an enrollment on this host, persisted in agent.json so a
	// re-run resumes instead of filing a second request or a second node.
	PhaseFiled    = "filed"    // request filed, waiting for the operator
	PhaseApproved = "approved" // approved; join (path B) not finished
	PhaseJoined   = "joined"   // private node joined; bind not finished
	PhaseEnrolled = "enrolled" // done
)

// AgentState is <config dir>/agent.json (0600). It holds no secrets.
type AgentState struct {
	VaultURL    string `json:"vault_url"`
	AgentID     string `json:"agent_id,omitempty"`
	RequestID   string `json:"request_id,omitempty"`
	Name        string `json:"name"`
	Transport   string `json:"transport,omitempty"` // host | private
	Phase       string `json:"phase,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	Tag         string `json:"tag,omitempty"`
}

// StateDir resolves the state directory for the private node and join keys.
func (e *Env) StateDir() (string, error) {
	if d := e.getenv(EnvStateDir); d != "" {
		return d, nil
	}
	if x := e.getenv("XDG_STATE_HOME"); x != "" {
		return filepath.Join(x, "tailvault"), nil
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", localf("cannot find a home directory; set %s", EnvStateDir)
	}
	return filepath.Join(h, ".local", "state", "tailvault"), nil
}

func (e *Env) agentStatePath() (string, error) {
	dir, err := e.ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, agentStateFile), nil
}

// LoadAgentState reads agent.json; a missing file yields the zero state.
func (e *Env) LoadAgentState() (AgentState, error) {
	var s AgentState
	p, err := e.agentStatePath()
	if err != nil {
		return s, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, localf("read %s: %v", p, err)
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, localf("parse %s: %v", p, err)
	}
	return s, nil
}

func (e *Env) saveAgentState(s AgentState) error {
	p, err := e.agentStatePath()
	if err != nil {
		return err
	}
	if err := ensureDir(filepath.Dir(p)); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	return writeFile0600(p, append(b, '\n'))
}

// newNode builds the supervisor for this host's private node. It resolves the
// tailscaled binary lazily: a node that is already running needs none.
func (e *Env) newNode(name, tag string) (*hostnode.Node, error) {
	sd, err := e.StateDir()
	if err != nil {
		return nil, err
	}
	bin, _ := hostnode.ResolveBinary(e.getenv) // missing is reported only when a start is needed
	if tag == "" {
		tag = defaultEnrollTag
	}
	n := &hostnode.Node{
		Layout:   hostnode.Layout{Root: sd},
		Binary:   bin,
		Hostname: "tailvault-" + name,
		Tag:      tag,
		Getenv:   e.getenv,
	}
	if e.NodeHook != nil {
		e.NodeHook(n)
	}
	return n, nil
}

// defaultEnrollTag is the ADR's dedicated tag; the join response's tags are
// authoritative when present.
const defaultEnrollTag = "tag:tailvault-agent"

// privateTransport returns the transport that reaches the vault through the
// managed private node, or nil when this host uses the host network (not
// enrolled, path A, or the enroll pre-join phase). There is no proxy: the
// connection is a LocalAPI /dial on the private 0600 socket.
func (e *Env) privateTransport() http.RoundTripper {
	if e.forceHost {
		return nil
	}
	if e.priv != nil {
		return e.priv
	}
	st, err := e.LoadAgentState()
	if err != nil || st.Transport != TransportPrivate {
		return nil
	}
	n, err := e.newNode(st.Name, st.Tag)
	if err != nil {
		return nil
	}
	e.priv = &http.Transport{
		Proxy:               nil, // never an env proxy; the node is the route
		DialContext:         n.DialContext,
		ForceAttemptHTTP2:   true,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 15 * time.Second,
		IdleConnTimeout:     30 * time.Second,
	}
	return e.priv
}

// hostOnly returns a copy of e whose HTTP always uses the host network.
func (e *Env) hostOnly() *Env {
	c := *e
	c.forceHost = true
	c.priv = nil
	return &c
}

func sanitizeName(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 64 {
		out = strings.Trim(out[:64], "-")
	}
	if out == "" {
		out = "agent"
	}
	return out
}
