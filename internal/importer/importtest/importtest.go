// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package importtest is an in-memory Tailvault (importer.Sink plus an HTTP
// front that speaks the operator API subset the importer uses) for the tests of
// every import source.
package importtest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/importer"
)

type secret struct {
	contract.Secret
	value string
	hist  []string
}

// Vault is the in-memory sink.
type Vault struct {
	mu       sync.Mutex
	secrets  map[string]*secret
	Events_  []importer.EventBatch
	FailPath string // Create fails for this path
	Writes   int    // number of Create+Rotate calls
}

// New returns an empty vault.
func New() *Vault { return &Vault{secrets: map[string]*secret{}} }

func (v *Vault) List(_ context.Context, prefix string) ([]contract.Secret, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []contract.Secret
	for p, s := range v.secrets {
		if strings.HasPrefix(p, prefix) {
			out = append(out, s.Secret)
		}
	}
	return out, nil
}

func (v *Vault) Create(_ context.Context, r importer.CreateRequest) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if r.Path == v.FailPath {
		return contract.NewProblem(contract.CodeInternal, "boom")
	}
	if _, ok := v.secrets[r.Path]; ok {
		return contract.NewProblem(contract.CodeInvalidRequest, "exists")
	}
	v.Writes++
	v.secrets[r.Path] = &secret{Secret: contract.Secret{ID: "sec_" + r.Path, Path: r.Path, Kind: r.Kind, CurrentVersion: 1, Metadata: r.Metadata}, value: r.Value, hist: []string{r.Value}}
	return nil
}

func (v *Vault) Rotate(_ context.Context, id, value string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, s := range v.secrets {
		if s.ID == id {
			v.Writes++
			s.value = value
			s.hist = append(s.hist, value)
			s.CurrentVersion++
			return nil
		}
	}
	return contract.NewProblem(contract.CodeNotFound, "no such secret")
}

func (v *Vault) Check(_ context.Context, items []importer.CheckItem) (map[string]string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := map[string]string{}
	for _, it := range items {
		s, ok := v.secrets[it.Path]
		switch {
		case !ok:
			out[it.Path] = "absent"
		case importer.Fingerprint(it.Path, s.value) == it.Fingerprint:
			out[it.Path] = importer.StateSame
		default:
			out[it.Path] = importer.StateDifferent
		}
	}
	return out, nil
}

func (v *Vault) Events(_ context.Context, b importer.EventBatch) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.Events_ = append(v.Events_, b)
	return nil
}

// Value returns the current value at path ("<absent>" when missing).
func (v *Vault) Value(path string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	if s, ok := v.secrets[path]; ok {
		return s.value
	}
	return "<absent>"
}

// Versions returns the number of versions at path.
func (v *Vault) Versions(path string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	if s, ok := v.secrets[path]; ok {
		return len(s.hist)
	}
	return 0
}

// Paths lists every secret path.
func (v *Vault) Paths() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []string
	for p := range v.secrets {
		out = append(out, p)
	}
	return out
}

// Count is the number of secrets.
func (v *Vault) Count() int { v.mu.Lock(); defer v.mu.Unlock(); return len(v.secrets) }

// AllText returns every value and path, for canary scans.
func (v *Vault) EventText() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	b, _ := json.Marshal(v.Events_)
	return string(b)
}

// Server exposes the vault over the operator API subset; the returned cookie
// must be sent as TAILVAULT_OPERATOR_COOKIE-equivalent.
func (v *Vault) Server(t testing.TB) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		l, _ := v.List(r.Context(), r.URL.Query().Get("prefix"))
		if l == nil {
			l = []contract.Secret{}
		}
		_ = json.NewEncoder(w).Encode(l)
	})
	mux.HandleFunc("POST /v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Path     string
			Kind     contract.SecretKind
			Value    string
			Metadata map[string]any
		}
		_ = json.NewDecoder(r.Body).Decode(&q)
		if err := v.Create(r.Context(), importer.CreateRequest{Path: q.Path, Kind: q.Kind, Value: q.Value, Metadata: q.Metadata}); err != nil {
			problem(w, err)
			return
		}
		w.WriteHeader(201)
		_, _ = w.Write([]byte("{}"))
	})
	mux.HandleFunc("POST /v1/secrets/{id}/versions", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Value string }
		_ = json.NewDecoder(r.Body).Decode(&q)
		if err := v.Rotate(r.Context(), r.PathValue("id"), q.Value); err != nil {
			problem(w, err)
			return
		}
		w.WriteHeader(201)
		_, _ = w.Write([]byte("{}"))
	})
	mux.HandleFunc("POST /v1/imports/check", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Items []importer.CheckItem }
		_ = json.NewDecoder(r.Body).Decode(&q)
		m, _ := v.Check(r.Context(), q.Items)
		out := struct {
			Results []map[string]string `json:"results"`
		}{}
		for p, s := range m {
			out.Results = append(out.Results, map[string]string{"path": p, "state": s})
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("POST /v1/imports/events", func(w http.ResponseWriter, r *http.Request) {
		var b importer.EventBatch
		_ = json.NewDecoder(r.Body).Decode(&b)
		_ = v.Events(r.Context(), b)
		_, _ = w.Write([]byte("{}"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func problem(w http.ResponseWriter, err error) {
	p := contract.AsProblem(err)
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(400)
	_ = json.NewEncoder(w).Encode(p)
}

// Set replaces the current value at path without creating a version (test
// setup: simulates a value that diverged inside Tailvault).
func (v *Vault) Set(path, value string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if s, ok := v.secrets[path]; ok {
		s.value = value
	}
}
