// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// downloadEnv serves a throwaway download directory: one binary and its SHA256SUMS.
func downloadEnv(t *testing.T) *env {
	dir := t.TempDir()
	bin := []byte("not-a-real-binary")
	sum := sha256.Sum256(bin)
	writeFile(t, filepath.Join(dir, "tailvault-linux-amd64"), bin)
	writeFile(t, filepath.Join(dir, "SHA256SUMS"), []byte(hex.EncodeToString(sum[:])+"  tailvault-linux-amd64\n"))
	return newEnv(t, func(c *api.Config) { c.DownloadDir = dir })
}

func writeFile(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDownloadServesBinaryAndSums(t *testing.T) {
	e := downloadEnv(t)
	// No credentials of any kind: this is what a host fetches before it can enroll.
	rec := e.do("GET", "/download/tailvault-linux-amd64", nil, from("100.64.0.99"))
	if rec.Code != 200 || rec.Body.String() != "not-a-real-binary" {
		t.Fatalf("binary: %d %q", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("content-type %q", ct)
	}
	sums := e.do("GET", "/download/SHA256SUMS", nil)
	sum := sha256.Sum256(rec.Body.Bytes())
	if sums.Code != 200 || !strings.Contains(sums.Body.String(), hex.EncodeToString(sum[:])+"  tailvault-linux-amd64") {
		t.Fatalf("SHA256SUMS does not match the binary: %d %q", sums.Code, sums.Body)
	}
	// Read-only: no method but GET/HEAD.
	if rec := e.do("POST", "/download/tailvault-linux-amd64", nil); rec.Code == 200 {
		t.Fatalf("POST accepted")
	}
	if rec := e.do("HEAD", "/download/tailvault-linux-amd64", nil); rec.Code != 200 || rec.Body.Len() != 0 {
		t.Fatalf("HEAD: %d %d", rec.Code, rec.Body.Len())
	}
}

func TestDownloadRefusesEverythingElse(t *testing.T) {
	e := downloadEnv(t)
	dir := e.cfg.DownloadDir
	writeFile(t, filepath.Join(dir, "secret.txt"), []byte("x"))
	writeFile(t, filepath.Join(dir, "tailvault-linux-386"), []byte("x"))
	for _, name := range []string{"secret.txt", "tailvault-linux-386", "tailvault-windows-arm64", "..%2Fsecret.txt", "%2e%2e%2fetc%2fpasswd", "tailvault-linux-amd64%00"} {
		rec := e.do("GET", "/download/"+name, nil)
		if rec.Code != 404 {
			t.Errorf("%q: status %d, want 404", name, rec.Code)
		}
	}
	// A directory or a symlink-less non-regular file with an allowed name is not served.
	if err := os.Mkdir(filepath.Join(dir, "tailvault-darwin-arm64"), 0o755); err != nil {
		t.Fatal(err)
	}
	if rec := e.do("GET", "/download/tailvault-darwin-arm64", nil); rec.Code != 404 {
		t.Errorf("directory served: %d", rec.Code)
	}
	// Unconfigured: nothing is served.
	e2 := newEnv(t)
	if rec := e2.do("GET", "/download/SHA256SUMS", nil); rec.Code != 404 {
		t.Errorf("unconfigured: %d", rec.Code)
	}
}

func TestDownloadSizeBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("writes a sparse file")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "tailvault-linux-amd64")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(api.MaxDownloadBytes + 1); err != nil {
		t.Skipf("sparse files unsupported: %v", err)
	}
	f.Close()
	e := newEnv(t, func(c *api.Config) { c.DownloadDir = dir })
	if rec := e.do("GET", "/download/tailvault-linux-amd64", nil); rec.Code != 404 {
		t.Fatalf("oversize file served: %d", rec.Code)
	}
}

// A user-owned device calling any agent endpoint gets not_agent_node, never the
// misleading session_expired, and the guidance never says to retag it.
func TestNotAgentNodeFromUserDevice(t *testing.T) {
	e := newEnv(t)
	e.seed()
	for _, target := range []string{"/v1/whoami", "/v1/services", "/v1/leases", "/v1/agent/secrets", "/b/github/repos/acme/x"} {
		rec := e.do("GET", target, nil, from(nodeUserDev))
		p := wantCode(t, rec, contract.CodeNotAgentNode)
		na := p.NextAction
		if na == nil || na.Kind != "enroll" || !strings.HasPrefix(na.Command, "tailvault enroll ") {
			t.Fatalf("%s: next_action %+v", target, na)
		}
		low := strings.ToLower(p.Detail + " " + na.Message + " " + na.Command)
		if strings.Contains(low, "advertise-tags") || strings.Contains(low, "tailscale up") || strings.Contains(low, "tailscale set") {
			t.Fatalf("%s: guidance suggests changing the host's tailscale: %s", target, low)
		}
		if !strings.Contains(low, "do not tag this machine") || strings.Contains(low, "auth key from the operator") {
			t.Fatalf("%s: guidance does not forbid retagging: %s", target, low)
		}
	}
	// Enroll from the same device: same answer.
	pub, priv, _ := ed25519.GenerateKey(nil)
	ts := time.Now().Unix()
	fp := contract.KeyFingerprint(pub)
	req := contract.EnrollRequest{Profile: "builder", Name: "x", PublicKey: pub, TS: ts, Signature: ed25519.Sign(priv, contract.EnrollSigningString("builder", fp, ts))}
	wantCode(t, e.do("POST", "/v1/enroll", jsonBody(req), from(nodeUserDev)), contract.CodeNotAgentNode)
}

// A tagged node without the grant is still not_granted (the operator must grant
// it), and an operator on the same user device with a cookie is unaffected.
func TestNotAgentNodeDoesNotMaskOtherAnswers(t *testing.T) {
	e := newEnv(t)
	e.seed()
	if p := problemOf(t, e.do("GET", "/v1/whoami", nil, from(nodeStranger))); p.Code == contract.CodeNotAgentNode {
		t.Fatalf("a tagged node must not be told it is an untagged device")
	}
	if rec := e.do("GET", "/v1/whoami", nil, from(nodeUserDev), asOp("op-fresh")); rec.Code != http.StatusOK {
		t.Fatalf("operator whoami from the user device: %d %s", rec.Code, rec.Body)
	}
}
