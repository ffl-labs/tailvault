// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package hashivault

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ffl-labs/tailvault/internal/importer/importtest"
)

const goodToken = "hvs.TOKEN-CANARY-abc123"

type ver struct {
	data    map[string]any
	deleted bool
}

// fakeVault speaks the subset of the Vault/OpenBao HTTP API the importer uses.
type fakeVault struct {
	srv      *httptest.Server
	v1       map[string]map[string]any // path → data
	v2       map[string][]ver          // path → versions (1-based)
	requests atomic.Int32
	evil     atomic.Int32
	extra    func(w http.ResponseWriter, r *http.Request) bool
}

func newFake(t *testing.T) *fakeVault {
	t.Helper()
	f := &fakeVault{
		v1: map[string]map[string]any{
			"app/db":       {"password": "VPW-CANARY-v1-db", "user": "app"},
			"app/api/key":  {"api_key": "VKEY-CANARY-v1", "retries": json.Number("3"), "nested": map[string]any{"a": "b"}},
			"top":          {"token": "VTOK-CANARY-v1-top"},
			"app/empty/..": {"x": "y"},
		},
		v2: map[string][]ver{
			"svc/db":      {{data: map[string]any{"password": "VPW-CANARY-v2-old"}}, {data: map[string]any{"password": "VPW-CANARY-v2-mid"}, deleted: true}, {data: map[string]any{"password": "VPW-CANARY-v2-cur"}}},
			"svc/web/key": {{data: map[string]any{"api_key": "VKEY-CANARY-v2"}}},
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", f.handle)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeVault) reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeVault) handle(w http.ResponseWriter, r *http.Request) {
	f.requests.Add(1)
	if r.URL.Path == "/evil" {
		f.evil.Add(1)
		return
	}
	if r.Header.Get("X-Vault-Token") != goodToken {
		f.reply(w, 403, map[string]any{"errors": []string{"permission denied"}})
		return
	}
	if f.extra != nil && f.extra(w, r) {
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/v1/")
	list := r.URL.Query().Get("list") == "true"
	switch {
	case strings.HasPrefix(p, "sys/internal/ui/mounts/"):
		m := strings.TrimPrefix(p, "sys/internal/ui/mounts/")
		switch m {
		case "kv1":
			f.reply(w, 200, map[string]any{"data": map[string]any{"type": "kv", "options": map[string]string{"version": "1"}}})
		case "kv2":
			f.reply(w, 200, map[string]any{"data": map[string]any{"type": "kv", "options": map[string]string{"version": "2"}}})
		case "transit":
			f.reply(w, 200, map[string]any{"data": map[string]any{"type": "transit"}})
		case "noacl":
			f.reply(w, 403, nil)
		default:
			f.reply(w, 404, nil)
		}
	case strings.HasPrefix(p, "kv1/"):
		f.kv1(w, strings.TrimPrefix(p, "kv1/"), list)
	case strings.HasPrefix(p, "kv2/metadata/"):
		f.kv2meta(w, strings.TrimPrefix(p, "kv2/metadata/"), list)
	case strings.HasPrefix(p, "kv2/data/"):
		f.kv2data(w, strings.TrimPrefix(p, "kv2/data/"), r.URL.Query().Get("version"))
	default:
		f.reply(w, 404, nil)
	}
}

func children(paths []string, dir string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range paths {
		if !strings.HasPrefix(p, dir) {
			continue
		}
		rest := strings.TrimPrefix(p, dir)
		if i := strings.Index(rest, "/"); i >= 0 {
			rest = rest[:i+1]
		}
		if !seen[rest] {
			seen[rest] = true
			out = append(out, rest)
		}
	}
	return out
}

func (f *fakeVault) kv1(w http.ResponseWriter, p string, list bool) {
	if list {
		var paths []string
		for k := range f.v1 {
			paths = append(paths, k)
		}
		ch := children(paths, strings.TrimSuffix(p, "/")+"/")
		if strings.TrimSuffix(p, "/") == "" {
			ch = children(paths, "")
		}
		if len(ch) == 0 {
			f.reply(w, 404, nil)
			return
		}
		f.reply(w, 200, map[string]any{"data": map[string]any{"keys": ch}})
		return
	}
	d, ok := f.v1[p]
	if !ok {
		f.reply(w, 404, nil)
		return
	}
	f.reply(w, 200, map[string]any{"data": d})
}

func (f *fakeVault) kv2meta(w http.ResponseWriter, p string, list bool) {
	if list {
		var paths []string
		for k := range f.v2 {
			paths = append(paths, k)
		}
		dir := strings.TrimSuffix(p, "/") + "/"
		if strings.TrimSuffix(p, "/") == "" {
			dir = ""
		}
		ch := children(paths, dir)
		if len(ch) == 0 {
			f.reply(w, 404, nil)
			return
		}
		f.reply(w, 200, map[string]any{"data": map[string]any{"keys": ch}})
		return
	}
	vs, ok := f.v2[p]
	if !ok {
		f.reply(w, 404, nil)
		return
	}
	versions := map[string]any{}
	for i, v := range vs {
		dt := ""
		if v.deleted {
			dt = "2024-01-01T00:00:00Z"
		}
		versions[strconv.Itoa(i+1)] = map[string]any{"deletion_time": dt, "destroyed": false}
	}
	f.reply(w, 200, map[string]any{"data": map[string]any{"current_version": len(vs), "versions": versions}})
}

func (f *fakeVault) kv2data(w http.ResponseWriter, p, version string) {
	vs, ok := f.v2[p]
	if !ok {
		f.reply(w, 404, nil)
		return
	}
	n := len(vs)
	if version != "" {
		n, _ = strconv.Atoi(version)
	}
	if n < 1 || n > len(vs) || vs[n-1].deleted {
		f.reply(w, 404, map[string]any{"data": map[string]any{"data": nil}})
		return
	}
	f.reply(w, 200, map[string]any{"data": map[string]any{"data": vs[n-1].data, "metadata": map[string]any{"version": n}}})
}

func (f *fakeVault) source(mount string) Source {
	return Source{Addr: f.srv.URL, Token: goodToken, Mount: mount, KV: "auto", Label: "fake"}
}

func got(t *testing.T, s Source) map[string]string {
	t.Helper()
	its, err := s.Items(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, it := range its {
		out[it.Path+"/"+it.Name] = it.Value
	}
	return out
}

func eq(t *testing.T, g, w map[string]string) {
	t.Helper()
	for k, v := range w {
		if g[k] != v {
			t.Errorf("%s = %q, want %q", k, g[k], v)
		}
	}
	if len(g) != len(w) {
		t.Errorf("got %d items %v, want %d", len(g), g, len(w))
	}
}

func TestKV1Mapping(t *testing.T) {
	f := newFake(t)
	eq(t, got(t, f.source("kv1")), map[string]string{
		"vault/kv1/app/db/password":     "VPW-CANARY-v1-db",
		"vault/kv1/app/db/user":         "app",
		"vault/kv1/app/api/key/api_key": "VKEY-CANARY-v1",
		"vault/kv1/app/api/key/retries": "3",
		"vault/kv1/app/api/key/nested":  `{"a":"b"}`,
		"vault/kv1/top/token":           "VTOK-CANARY-v1-top",
	})
	s := f.source("kv1")
	s.Path = "app/db"
	eq(t, got(t, s), map[string]string{"vault/kv1/app/db/password": "VPW-CANARY-v1-db", "vault/kv1/app/db/user": "app"})
	s.Path = "app/api"
	if g := got(t, s); len(g) != 3 {
		t.Errorf("subtree: %v", g)
	}
}

func TestKV2CurrentVersionOnlyAndAllVersions(t *testing.T) {
	f := newFake(t)
	eq(t, got(t, f.source("kv2")), map[string]string{
		"vault/kv2/svc/db/password":     "VPW-CANARY-v2-cur",
		"vault/kv2/svc/web/key/api_key": "VKEY-CANARY-v2",
	})
	s := f.source("kv2")
	s.AllVersions = true
	eq(t, got(t, s), map[string]string{
		"vault/kv2/svc/db/password":     "VPW-CANARY-v2-cur",
		"vault/kv2/svc/db/password.v1":  "VPW-CANARY-v2-old", // v2 is deleted and skipped
		"vault/kv2/svc/web/key/api_key": "VKEY-CANARY-v2",
	})
}

func TestMountDetectionAndErrors(t *testing.T) {
	f := newFake(t)
	for mount, want := range map[string]string{"transit": "not KV", "noacl": "--kv-version", "missing": "--kv-version"} {
		_, err := f.source(mount).Items(t.Context())
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", mount, err)
		}
	}
	s := f.source("kv1")
	s.Token = "wrong-token-VALUE"
	_, err := s.Items(t.Context())
	if err == nil || strings.Contains(err.Error(), "wrong-token-VALUE") {
		t.Fatalf("bad token: %v", err)
	}
	s = f.source("kv1")
	s.KV = "1" // explicit version skips detection
	if len(got(t, s)) == 0 {
		t.Fatal("explicit kv version")
	}
	for _, p := range []string{"../x", "a/../b", "a?b", `a\b`} {
		s.Path = p
		if _, err := s.Items(t.Context()); err == nil {
			t.Errorf("path %q accepted", p)
		}
	}
}

func TestHostileServer(t *testing.T) {
	// endless depth
	f := newFake(t)
	f.extra = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/v1/deep/") && r.URL.Query().Get("list") == "true" {
			f.reply(w, 200, map[string]any{"data": map[string]any{"keys": []string{"d/"}}})
			return true
		}
		if strings.HasPrefix(r.URL.Path, "/v1/wide/") && r.URL.Query().Get("list") == "true" {
			var ks []string
			for i := 0; i < 1000; i++ {
				ks = append(ks, "k"+strconv.Itoa(i)+"/")
			}
			f.reply(w, 200, map[string]any{"data": map[string]any{"keys": ks}})
			return true
		}
		if strings.HasPrefix(r.URL.Path, "/v1/odd/") && r.URL.Query().Get("list") == "true" {
			f.reply(w, 200, map[string]any{"data": map[string]any{"keys": []string{"../", "..", "a/b", "ok", "x?y"}}})
			return true
		}
		if strings.HasPrefix(r.URL.Path, "/v1/odd/") {
			f.reply(w, 200, map[string]any{"data": map[string]any{"v": "ODD-CANARY"}})
			return true
		}
		if strings.HasPrefix(r.URL.Path, "/v1/big/") {
			_, _ = w.Write([]byte(`{"data":{"keys":["` + strings.Repeat("a", 40<<20) + `"]}}`))
			return true
		}
		return false
	}
	s := Source{Addr: f.srv.URL, Token: goodToken, Mount: "deep", KV: "1", Label: "x"}
	if _, err := s.Items(t.Context()); err == nil || !strings.Contains(err.Error(), "deeper") {
		t.Errorf("depth: %v", err)
	}
	s.Mount = "big"
	if _, err := s.Items(t.Context()); err == nil || !strings.Contains(err.Error(), "oversized") {
		t.Errorf("oversized: %v", err)
	}
	s.Mount = "odd"
	g := got(t, s)
	if len(g) != 1 || g["vault/odd/ok/v"] != "ODD-CANARY" {
		t.Errorf("odd names followed: %v", g)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	f := newFake(t)
	f.extra = func(w http.ResponseWriter, r *http.Request) bool {
		http.Redirect(w, r, "/evil", http.StatusTemporaryRedirect)
		return true
	}
	s := f.source("kv1")
	s.KV = "1"
	if _, err := s.Items(t.Context()); err == nil {
		t.Fatal("redirect accepted")
	}
	if f.evil.Load() != 0 {
		t.Fatal("token replayed to the redirect target")
	}
}

func TestCommandFlowRerunConflictsAndCanary(t *testing.T) {
	f := newFake(t)
	h := importtest.NewHarness(t)
	h.Env[EnvAddr] = f.srv.URL
	h.Env[EnvToken] = goodToken
	spec := VaultSpec()
	var all strings.Builder
	out, err := h.Run(spec, "", "--mount", "kv2", "--prefix", "p", "--dry-run")
	all.WriteString(out.All())
	if err != nil || h.Vault.Count() != 0 || !strings.Contains(out.Stdout.String(), "would create") {
		t.Fatalf("%v\n%s", err, out.All())
	}
	out, err = h.Run(spec, "", "--mount", "kv2", "--prefix", "p")
	all.WriteString(out.All())
	if err != nil {
		t.Fatal(err)
	}
	p := "p/vault/kv2/svc/db/password"
	if h.Vault.Value(p) != "VPW-CANARY-v2-cur" {
		t.Fatalf("%v", h.Vault.Paths())
	}
	w := h.Vault.Writes
	out, _ = h.Run(spec, "", "--mount", "kv2", "--prefix", "p")
	all.WriteString(out.All())
	if h.Vault.Writes != w {
		t.Fatal("rerun wrote")
	}
	h.Vault.Set(p, "diverged")
	if _, err := h.Run(spec, "", "--mount", "kv2", "--prefix", "p", "--conflict", "fail"); err == nil || h.Vault.Writes != w {
		t.Fatalf("fail: %v", err)
	}
	if _, err := h.Run(spec, "", "--mount", "kv2", "--prefix", "p", "--conflict", "new-version"); err != nil || h.Vault.Versions(p) != 2 {
		t.Fatalf("new-version: %v", err)
	}
	h.JSON = true
	out, _ = h.Run(spec, "", "--mount", "kv1", "--prefix", "q")
	all.WriteString(out.All())
	// a wrong token imports nothing and never echoes the token
	h2 := importtest.NewHarness(t)
	h2.Env[EnvAddr] = f.srv.URL
	h2.Env[EnvToken] = "bad-token-VALUE"
	out, err = h2.Run(spec, "", "--mount", "kv1")
	if err == nil || h2.Vault.Writes != 0 {
		t.Fatalf("bad token: %v", err)
	}
	all.WriteString(out.All() + err.Error())
	all.WriteString(h.Vault.EventText())
	for _, c := range []string{"CANARY", "bad-token-VALUE"} {
		if strings.Contains(all.String(), c) {
			t.Errorf("output leaks %s", c)
		}
	}
	// token file: must be 0600
	tf := filepath.Join(t.TempDir(), "tok")
	_ = os.WriteFile(tf, []byte(goodToken+"\n"), 0o644)
	h3 := importtest.NewHarness(t)
	h3.Env[EnvAddr] = f.srv.URL
	if _, err := h3.Run(spec, "", "--mount", "kv1", "--token-file", tf); err == nil || !strings.Contains(err.Error(), "must not be readable") {
		t.Fatalf("0644 token file: %v", err)
	}
	_ = os.Chmod(tf, 0o600)
	if _, err := h3.Run(spec, "", "--mount", "kv1", "--token-file", tf); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--kv-version", "3"}, {"--kv-version", "1", "--all-versions"}} {
		if _, err := h3.Run(spec, "", append([]string{"--token-file", tf}, args...)...); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}
