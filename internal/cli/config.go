// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Config is the non-secret CLI state, stored as <config dir>/config.json.
type Config struct {
	URL      string `json:"url,omitempty"`
	Profile  string `json:"profile,omitempty"`
	Name     string `json:"name,omitempty"`
	AgentID  string `json:"agent_id,omitempty"`
	KeyFP    string `json:"key_fp,omitempty"`
	Keystore string `json:"keystore,omitempty"` // file | keychain
}

const (
	configFile  = "config.json"
	keyFile     = "agent.key"
	sessionFile = "session.json"

	// EnvKeystore selects where the agent key lives: "file" (default) or
	// "keychain" (the freedesktop Secret Service via secret-tool).
	EnvKeystore = "TAILVAULT_KEYSTORE"
	// EnvOperatorCookie carries an operator console session cookie for the
	// operator-only commands (approve decisions, policy, audit).
	EnvOperatorCookie = "TAILVAULT_OPERATOR_COOKIE"
)

// ConfigDir resolves the CLI state directory: $TAILVAULT_CONFIG, else
// $XDG_CONFIG_HOME/tailvault, else ~/.config/tailvault.
func (e *Env) ConfigDir() (string, error) {
	if d := e.getenv(contract.EnvConfigDir); d != "" {
		return d, nil
	}
	if x := e.getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "tailvault"), nil
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", localf("cannot find a home directory; set %s", contract.EnvConfigDir)
	}
	return filepath.Join(h, ".config", "tailvault"), nil
}

func ensureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return localf("create %s: %v", dir, err)
	}
	return nil
}

// LoadConfig reads config.json; a missing file yields the zero Config.
func (e *Env) LoadConfig() (Config, error) {
	var c Config
	dir, err := e.ConfigDir()
	if err != nil {
		return c, err
	}
	b, err := os.ReadFile(filepath.Join(dir, configFile))
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, localf("read config: %v", err)
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, localf("parse %s: %v", filepath.Join(dir, configFile), err)
	}
	return c, nil
}

// SaveConfig writes config.json with mode 0600.
func (e *Env) SaveConfig(c Config) error {
	dir, err := e.ConfigDir()
	if err != nil {
		return err
	}
	if err := ensureDir(dir); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return writeFile0600(filepath.Join(dir, configFile), append(b, '\n'))
}

// writeFile0600 atomically writes b with mode 0600 (temp file + rename, so a
// crash never leaves a half-written key and the mode is never wider).
func writeFile0600(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tv-*")
	if err != nil {
		return localf("write %s: %v", path, err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return localf("write %s: %v", path, err)
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return localf("write %s: %v", path, err)
	}
	if err := tmp.Close(); err != nil {
		return localf("write %s: %v", path, err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return localf("write %s: %v", path, err)
	}
	return nil
}

// ServerURL resolves the vault base URL: flag > $TAILVAULT_URL > config.
func (e *Env) ServerURL(flagVal string, cfg Config) (string, error) {
	u := firstNonEmpty(flagVal, e.getenv(contract.EnvURL), cfg.URL)
	if u == "" {
		return "", usagef("no vault URL: pass --url, set %s, or run `tailvault enroll --url https://tailvault.<tailnet>.ts.net`", contract.EnvURL)
	}
	return normalizeURL(u)
}

func normalizeURL(raw string) (string, error) {
	pu, err := url.Parse(raw)
	if err != nil || (pu.Scheme != "https" && pu.Scheme != "http") || pu.Host == "" || pu.User != nil {
		return "", usagef("invalid vault URL %q (want https://host[:port])", raw)
	}
	pu.RawQuery, pu.Fragment = "", ""
	pu.Path = strings.TrimRight(pu.Path, "/")
	return pu.String(), nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// ---- key storage ----

// KeyStore holds the agent's Ed25519 private key.
type KeyStore interface {
	Name() string
	Load() (ed25519.PrivateKey, error) // returns errNoKey when absent
	Save(ed25519.PrivateKey) error
	Delete() error // removes the key; absent is not an error
}

var errNoKey = errors.New("no agent key")

// OpenKeyStore returns the store selected by name ("" => the configured one,
// else $TAILVAULT_KEYSTORE, else file).
func (e *Env) OpenKeyStore(name string) (KeyStore, error) {
	dir, err := e.ConfigDir()
	if err != nil {
		return nil, err
	}
	switch firstNonEmpty(name, e.getenv(EnvKeystore), "file") {
	case "file":
		return &fileStore{path: filepath.Join(dir, keyFile)}, nil
	case "keychain":
		return &keychainStore{service: "tailvault", account: dir, run: e.runCmd}, nil
	default:
		return nil, usagef("unknown keystore %q (want file or keychain)", name)
	}
}

// GenerateKey makes a fresh Ed25519 key.
func GenerateKey() (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

func encodeKey(k ed25519.PrivateKey) []byte {
	return []byte(base64.StdEncoding.EncodeToString(k.Seed()) + "\n")
}

func decodeKey(b []byte) (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, localf("agent key is corrupt")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

type fileStore struct{ path string }

func (s *fileStore) Name() string { return "file" }

func (s *fileStore) Load() (ed25519.PrivateKey, error) {
	st, err := os.Stat(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errNoKey
	}
	if err != nil {
		return nil, localf("read agent key: %v", err)
	}
	// A key readable by others is as good as leaked: refuse rather than warn.
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return nil, localf("%s has mode %04o; it must not be accessible by group/other (chmod 600)", s.path, st.Mode().Perm())
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		return nil, localf("read agent key: %v", err)
	}
	return decodeKey(b)
}

func (s *fileStore) Save(k ed25519.PrivateKey) error {
	if err := ensureDir(filepath.Dir(s.path)); err != nil {
		return err
	}
	return writeFile0600(s.path, encodeKey(k))
}

func (s *fileStore) Delete() error {
	if err := os.Remove(s.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return localf("remove agent key: %v", err)
	}
	return nil
}

// keychainStore uses the freedesktop Secret Service through `secret-tool`,
// feeding the secret on stdin (never argv, which other users can read).
type keychainStore struct {
	service, account string
	run              func(name string, stdin []byte, args ...string) ([]byte, error)
}

func (s *keychainStore) Name() string { return "keychain" }

func (s *keychainStore) Load() (ed25519.PrivateKey, error) {
	out, err := s.run("secret-tool", nil, "lookup", "service", s.service, "account", s.account)
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) { // secret-tool exits 1 when nothing matches
			return nil, errNoKey
		}
		return nil, localf("keychain unavailable (is secret-tool installed?): %v", err)
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return nil, errNoKey
	}
	return decodeKey(out)
}

func (s *keychainStore) Save(k ed25519.PrivateKey) error {
	_, err := s.run("secret-tool", encodeKey(k), "store", "--label=Tailvault agent key", "service", s.service, "account", s.account)
	if err != nil {
		return localf("keychain store failed (is secret-tool installed?): %v", err)
	}
	return nil
}

// Delete clears the Secret Service entry. secret-tool exits 1 when nothing matches; that is success here.
func (s *keychainStore) Delete() error {
	_, err := s.run("secret-tool", nil, "clear", "service", s.service, "account", s.account)
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		return localf("keychain clear failed (is secret-tool installed?): %v", err)
	}
	return nil
}

// ---- cached session ----

type cachedSession struct {
	URL       string    `json:"url"`
	KeyFP     string    `json:"key_fp"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}
