// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package bitwarden

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/importer"
)

const maxAPIResponse = 256 << 20

// LiveConfig configures a live import.
type LiveConfig struct {
	Server       string // https://vault.example (or http:// with AllowHTTP)
	ClientID     string // "user.<uuid>" from Account settings → Keys → API key
	ClientSecret string
	Password     string // master password; used locally only, never sent
	AllowHTTP    bool
	HTTP         *http.Client
}

// LiveSkip counts what a live import could not read.
type liveResult struct {
	vault *vaultJSON
	// OrgSkipped is the number of organisation-owned items (their keys are
	// RSA-wrapped; not supported).
	OrgSkipped int
}

func (c LiveConfig) endpoints() (identity, api string, err error) {
	if c.Server == "" {
		c.Server = "https://vault.bitwarden.com"
	}
	u, err := url.Parse(c.Server)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return "", "", errors.New("invalid --server URL (want https://host)")
	}
	if u.Scheme == "http" && !c.AllowHTTP {
		return "", "", errors.New("--server is plain http: the API key and every item would cross the network unencrypted (use https, or pass --allow-http for a trusted network)")
	}
	u.RawQuery, u.Fragment = "", ""
	base := strings.TrimRight(u.String(), "/")
	switch u.Hostname() {
	case "vault.bitwarden.com", "bitwarden.com", "identity.bitwarden.com", "api.bitwarden.com":
		return "https://identity.bitwarden.com", "https://api.bitwarden.com", nil
	case "vault.bitwarden.eu", "bitwarden.eu", "identity.bitwarden.eu", "api.bitwarden.eu":
		return "https://identity.bitwarden.eu", "https://api.bitwarden.eu", nil
	}
	return base + "/identity", base + "/api", nil
}

func (c LiveConfig) client() *http.Client {
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 120 * time.Second}
	}
	cc := *hc
	// A redirect would replay the bearer token / client secret elsewhere.
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &cc
}

func (c LiveConfig) do(ctx context.Context, hc *http.Client, method, target string, form url.Values, bearer string, out any) error {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return errors.New("build request")
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Bitwarden-Client-Name", "cli")
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %s", importer.URLErr(err))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponse+1))
	if err != nil || len(b) > maxAPIResponse {
		return errors.New("unreadable or oversized response")
	}
	if resp.StatusCode/100 != 2 {
		// Response bodies can echo request fields; report the status only.
		switch resp.StatusCode {
		case 400, 401:
			return fmt.Errorf("server refused the credentials (HTTP %d): check --client-id / the API key secret", resp.StatusCode)
		}
		return fmt.Errorf("server returned HTTP %d", resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return errors.New("server sent an unreadable response")
	}
	return nil
}

type tokenResp struct {
	AccessToken    string `json:"access_token"`
	Key            string `json:"Key"`
	Kdf            *int   `json:"Kdf"`
	KdfIterations  int    `json:"KdfIterations"`
	KdfMemory      int    `json:"KdfMemory"`
	KdfParallelism int    `json:"KdfParallelism"`
}

type syncResp struct {
	Profile struct {
		Email string `json:"email"`
		Key   string `json:"key"`
	} `json:"profile"`
	Folders []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"folders"`
	Ciphers []struct {
		ID             string  `json:"id"`
		FolderID       string  `json:"folderId"`
		OrganizationID *string `json:"organizationId"`
		Type           int     `json:"type"`
		Name           string  `json:"name"`
		Notes          string  `json:"notes"`
		Key            string  `json:"key"`
		DeletedDate    *string `json:"deletedDate"`
		Login          *struct {
			Username string `json:"username"`
			Password string `json:"password"`
			TOTP     string `json:"totp"`
		} `json:"login"`
		Fields []fieldJSON `json:"fields"`
	} `json:"ciphers"`
}

// FetchLive logs in with the API key, downloads the encrypted vault and
// decrypts it locally with the master password. The master password never
// leaves the process; on a wrong one the first MAC check fails and nothing has
// been read.
func FetchLive(ctx context.Context, c LiveConfig) (*liveResult, error) {
	if c.ClientID == "" || c.ClientSecret == "" {
		return nil, importer.Usage("live import needs --client-id and the API key secret (--client-secret-file or $BW_CLIENTSECRET)")
	}
	if c.Password == "" {
		return nil, importer.Usage("live import needs the master password (stdin or --master-password-file)")
	}
	identity, api, err := c.endpoints()
	if err != nil {
		return nil, importer.Usage("%v", err)
	}
	hc := c.client()
	var tok tokenResp
	err = c.do(ctx, hc, http.MethodPost, identity+"/connect/token", url.Values{
		"grant_type": {"client_credentials"}, "scope": {"api"},
		"client_id": {c.ClientID}, "client_secret": {c.ClientSecret},
		"deviceType": {"8"}, "deviceName": {"tailvault-import"},
		"deviceIdentifier": {"00000000-0000-4000-8000-7461696c7661"},
	}, "", &tok)
	if err != nil {
		return nil, fmt.Errorf("login: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, errors.New("login: server returned no access token")
	}
	var sy syncResp
	if err := c.do(ctx, hc, http.MethodGet, api+"/sync?excludeDomains=true", nil, tok.AccessToken, &sy); err != nil {
		return nil, fmt.Errorf("sync: %w", err)
	}
	email := strings.ToLower(strings.TrimSpace(sy.Profile.Email))
	userKeyEnc := tok.Key
	if userKeyEnc == "" {
		userKeyEnc = sy.Profile.Key
	}
	if email == "" || userKeyEnc == "" {
		return nil, errors.New("sync: profile has no e-mail or key")
	}
	kdf := KDF{Type: KDFPBKDF2, Iterations: tok.KdfIterations, MemoryMB: tok.KdfMemory, Parallelism: tok.KdfParallelism}
	if tok.Kdf != nil {
		kdf.Type = *tok.Kdf
	}
	if kdf.Type == KDFPBKDF2 && kdf.Iterations == 0 {
		kdf.Iterations = 600000
	}
	mk, err := MasterKey(c.Password, []byte(email), kdf)
	if err != nil {
		return nil, err
	}
	stretched, err := Stretch(mk)
	if err != nil {
		return nil, err
	}
	ukb, err := Decrypt(userKeyEnc, stretched)
	if err != nil {
		if errors.Is(err, ErrWrongPassword) {
			return nil, errors.New("wrong master password (nothing was imported)")
		}
		return nil, err
	}
	userKey, err := KeyFromBytes(ukb)
	if err != nil {
		return nil, err
	}

	res := &liveResult{vault: &vaultJSON{}}
	dec := func(s string, k Key) (string, error) {
		if s == "" {
			return "", nil
		}
		b, err := Decrypt(s, k)
		return string(b), err
	}
	for _, f := range sy.Folders {
		n, err := dec(f.Name, userKey)
		if err != nil {
			return nil, fmt.Errorf("decrypt folder: %w", err)
		}
		res.vault.Folders = append(res.vault.Folders, folderJSON{ID: f.ID, Name: n})
	}
	for _, ci := range sy.Ciphers {
		if ci.DeletedDate != nil && *ci.DeletedDate != "" {
			continue // trash
		}
		if ci.OrganizationID != nil && *ci.OrganizationID != "" {
			res.OrgSkipped++
			continue
		}
		k := userKey
		if ci.Key != "" { // per-item key
			kb, err := Decrypt(ci.Key, userKey)
			if err != nil {
				return nil, fmt.Errorf("decrypt item key: %w", err)
			}
			if k, err = KeyFromBytes(kb); err != nil {
				return nil, err
			}
		}
		out := cipherJSON{ID: ci.ID, FolderID: ci.FolderID, Type: ci.Type}
		var derr error
		d := func(s string) string {
			v, err := dec(s, k)
			if err != nil && derr == nil {
				derr = err
			}
			return v
		}
		out.Name = d(ci.Name)
		out.Notes = d(ci.Notes)
		if ci.Login != nil {
			out.Login = &struct {
				Username string `json:"username"`
				Password string `json:"password"`
				TOTP     string `json:"totp"`
			}{Username: "", Password: d(ci.Login.Password), TOTP: d(ci.Login.TOTP)}
		}
		for _, f := range ci.Fields {
			nf := fieldJSON{Name: d(f.Name), Type: f.Type}
			if f.Type != 2 {
				nf.Value = d(f.Value)
			}
			out.Fields = append(out.Fields, nf)
		}
		if derr != nil {
			return nil, fmt.Errorf("decrypt item: %w", derr)
		}
		res.vault.Items = append(res.vault.Items, out)
	}
	return res, nil
}
