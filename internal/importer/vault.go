// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package importer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/contract"
)

const maxResponse = 64 << 20

// VaultClient writes through the Tailvault operator API with a console
// session cookie (the same credential `tailvault approve` and `policy` use).
// It implements Sink.
type VaultClient struct {
	base   string
	cookie string
	hc     *http.Client

	mu   sync.Mutex
	warn []string
}

// NewVaultClient builds a Sink for the vault at base (already normalized).
func NewVaultClient(base, cookie string, hc *http.Client) *VaultClient {
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	c := *hc
	// A redirect would replay the session cookie wherever Location points.
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &VaultClient{base: base, cookie: cookie, hc: &c}
}

func (v *VaultClient) String() string { return "importer.VaultClient{" + v.base + "}" }

func (v *VaultClient) List(ctx context.Context, prefix string) ([]contract.Secret, error) {
	var out []contract.Secret
	err := v.do(ctx, http.MethodGet, "/v1/secrets?prefix="+url.QueryEscape(prefix), nil, &out)
	return out, err
}

func (v *VaultClient) Create(ctx context.Context, r CreateRequest) error {
	b, _ := json.Marshal(map[string]any{"path": r.Path, "kind": r.Kind, "value": r.Value, "metadata": r.Metadata})
	var res struct {
		Warnings []string `json:"warnings"`
	}
	v.mu.Lock()
	v.warn = nil
	v.mu.Unlock()
	if err := v.do(ctx, http.MethodPost, "/v1/secrets", b, &res); err != nil {
		return err
	}
	v.mu.Lock()
	v.warn = res.Warnings
	v.mu.Unlock()
	return nil
}

// TakeWarnings returns the warnings the server sent with the last successful
// Create and clears them.
func (v *VaultClient) TakeWarnings() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	w := v.warn
	v.warn = nil
	return w
}

func (v *VaultClient) Rotate(ctx context.Context, id, value string) error {
	b, _ := json.Marshal(map[string]any{"value": value})
	return v.do(ctx, http.MethodPost, "/v1/secrets/"+url.PathEscape(id)+"/versions", b, nil)
}

func (v *VaultClient) Check(ctx context.Context, items []CheckItem) (map[string]string, error) {
	out := map[string]string{}
	const batch = 500
	for len(items) > 0 {
		n := min(batch, len(items))
		b, _ := json.Marshal(map[string]any{"items": items[:n]})
		var res struct {
			Results []struct {
				Path  string `json:"path"`
				State string `json:"state"`
			} `json:"results"`
		}
		if err := v.do(ctx, http.MethodPost, "/v1/imports/check", b, &res); err != nil {
			return nil, err
		}
		for _, r := range res.Results {
			out[r.Path] = r.State
		}
		items = items[n:]
	}
	return out, nil
}

func (v *VaultClient) Events(ctx context.Context, e EventBatch) error {
	const batch = 500
	items := e.Items
	first := true
	for first || len(items) > 0 {
		n := min(batch, len(items))
		part := e
		part.Items = append([]EventItem{}, items[:n]...)
		if !first {
			part.Counts = nil // the summary is recorded once
		}
		b, _ := json.Marshal(part)
		if err := v.do(ctx, http.MethodPost, "/v1/imports/events", b, nil); err != nil {
			return err
		}
		items = items[n:]
		first = false
	}
	return nil
}

func (v *VaultClient) do(ctx context.Context, method, target string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, v.base+target, bytes.NewReader(body))
	if err != nil {
		return contract.NewProblem(contract.CodeInternal, "build request")
	}
	req.Header.Set("Cookie", contract.OperatorCookie+"="+v.cookie)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := v.hc.Do(req)
	if err != nil {
		return contract.NewProblem(contract.CodeInternal, "request to "+v.base+" failed: "+URLErr(err))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(b) > maxResponse {
		return contract.NewProblem(contract.CodeInternal, "unreadable or oversized response")
	}
	if resp.StatusCode/100 != 2 {
		var p contract.Problem
		if json.Unmarshal(b, &p) == nil && p.Code != "" {
			p.Detail = Clean(p.Detail)
			return &p
		}
		return contract.NewProblem(contract.CodeInternal, fmt.Sprintf("vault returned HTTP %d", resp.StatusCode))
	}
	if out == nil || len(b) == 0 {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return contract.NewProblem(contract.CodeInternal, "server sent an unreadable response")
	}
	return nil
}

// URLErr renders a transport error without the request URL's query.
func URLErr(err error) string {
	if ue, ok := err.(*url.Error); ok {
		return Clean(ue.Err.Error())
	}
	return Clean(err.Error())
}

// Usage builds a usage error.
func Usage(format string, a ...any) error {
	return &cli.ExitError{Code: cli.ExitUsage, Msg: fmt.Sprintf(format, a...)}
}

// Session carries what every import command needs to reach the vault.
type Session struct {
	Getenv     func(string) string
	HTTP       *http.Client
	URL        string // --url
	CookieFile string // --cookie-file
}

// Sink resolves the vault URL and the operator cookie (import is an operator
// action) and returns the Sink. The cookie never appears in errors.
func (s Session) Sink() (Sink, error) {
	getenv := s.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	ce := &cli.Env{Getenv: getenv}
	cfg, err := ce.LoadConfig()
	if err != nil {
		return nil, err
	}
	base, err := ce.ServerURL(s.URL, cfg)
	if err != nil {
		return nil, err
	}
	raw := getenv(cli.EnvOperatorCookie)
	if s.CookieFile != "" {
		b, err := ReadSecretFile(s.CookieFile, "cookie")
		if err != nil {
			return nil, err
		}
		raw = b
	}
	cookie := strings.TrimPrefix(strings.TrimSpace(raw), contract.OperatorCookie+"=")
	if cookie == "" {
		p := contract.NewProblem(contract.CodeNotGranted, "this command needs an operator session")
		p.NextAction = &contract.NextAction{Kind: "operator_session",
			Command: "export " + cli.EnvOperatorCookie + "=<" + contract.OperatorCookie + " cookie from the console> (or pass --cookie-file)"}
		return nil, p
	}
	if strings.ContainsAny(cookie, " \t\r\n;,\"\\") {
		return nil, Usage("operator cookie must be the bare %s value", contract.OperatorCookie)
	}
	return NewVaultClient(base, cookie, s.HTTP), nil
}
