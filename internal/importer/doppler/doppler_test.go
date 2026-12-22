// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package doppler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ffl-labs/tailvault/internal/importer/importtest"
)

const tok = "dp.st.TOKEN-CANARY-xyz"

func fake(t *testing.T) (*httptest.Server, *atomic.Int32) {
	var evil atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v3/configs/config/secrets/download", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			http.Error(w, `{"messages":["Invalid Auth token TOKEN-CANARY"]}`, http.StatusUnauthorized)
			return
		}
		q := r.URL.Query()
		switch q.Get("config") {
		case "redir":
			http.Redirect(w, r, "/evil", http.StatusTemporaryRedirect)
			return
		case "missing":
			http.Error(w, "{}", 404)
			return
		}
		if q.Get("project") != "web" || q.Get("format") != "json" {
			http.Error(w, "{}", 400)
			return
		}
		_, _ = w.Write([]byte(`{"DB_PASSWORD":"DPW-CANARY-1","STRIPE_KEY":"DKEY-CANARY-2","PORT":8080,"EMPTY":null,"DOPPLER_PROJECT":"web","DOPPLER_CONFIG":"prd","DOPPLER_ENVIRONMENT":"prd","weird/name":"DX-CANARY-3"}`))
	})
	mux.HandleFunc("/evil", func(w http.ResponseWriter, r *http.Request) { evil.Add(1) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &evil
}

func TestDopplerImportFlow(t *testing.T) {
	srv, evil := fake(t)
	h := importtest.NewHarness(t)
	h.Env[EnvToken] = tok
	spec := DopplerSpec()
	args := []string{"--project", "web", "--config", "prd", "--api-url", srv.URL, "--allow-http", "--prefix", "d"}
	var all strings.Builder
	out, err := h.Run(spec, "", append(args, "--dry-run")...)
	all.WriteString(out.All())
	if err != nil || h.Vault.Count() != 0 {
		t.Fatalf("dry-run: %v", err)
	}
	out, err = h.Run(spec, "", args...)
	all.WriteString(out.All())
	if err != nil {
		t.Fatalf("%v\n%s", err, out.All())
	}
	for p, w := range map[string]string{
		"d/doppler/web/prd/DB_PASSWORD": "DPW-CANARY-1", "d/doppler/web/prd/STRIPE_KEY": "DKEY-CANARY-2",
		"d/doppler/web/prd/PORT": "8080", "d/doppler/web/prd/weird_name": "DX-CANARY-3",
	} {
		if h.Vault.Value(p) != w {
			t.Errorf("%s = %q (%v)", p, h.Vault.Value(p), h.Vault.Paths())
		}
	}
	if h.Vault.Count() != 4 {
		t.Errorf("count %d: %v", h.Vault.Count(), h.Vault.Paths())
	}
	w := h.Vault.Writes
	out, _ = h.Run(spec, "", args...)
	all.WriteString(out.All())
	if h.Vault.Writes != w {
		t.Fatal("rerun wrote")
	}
	h.Vault.Set("d/doppler/web/prd/PORT", "1")
	if _, err := h.Run(spec, "", append(args, "--conflict", "fail")...); err == nil || h.Vault.Writes != w {
		t.Fatalf("fail mode: %v", err)
	}
	if _, err := h.Run(spec, "", append(args, "--conflict", "new-version")...); err != nil || h.Vault.Versions("d/doppler/web/prd/PORT") != 2 {
		t.Fatalf("new-version: %v", err)
	}
	// errors never echo the token or response bodies; redirects are not followed
	h2 := importtest.NewHarness(t)
	h2.Env[EnvToken] = "wrong-token-VALUE"
	out, err = h2.Run(spec, "", args...)
	if err == nil || h2.Vault.Writes != 0 {
		t.Fatalf("bad token: %v", err)
	}
	all.WriteString(out.All() + err.Error())
	h2.Env[EnvToken] = tok
	a2 := append([]string{}, args...)
	a2[3] = "redir"
	if _, err := h2.Run(spec, "", a2...); err == nil || evil.Load() != 0 {
		t.Fatalf("redirect: %v", err)
	}
	a2[3] = "missing"
	if _, err := h2.Run(spec, "", a2...); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("404: %v", err)
	}
	if _, err := h2.Run(spec, "", "--project", "web", "--config", "prd", "--api-url", srv.URL); err == nil {
		t.Fatal("plain http accepted without --allow-http")
	}
	all.WriteString(h.Vault.EventText())
	for _, c := range []string{"CANARY", "wrong-token-VALUE"} {
		if strings.Contains(all.String(), c) {
			t.Errorf("output leaks %s", c)
		}
	}
}
