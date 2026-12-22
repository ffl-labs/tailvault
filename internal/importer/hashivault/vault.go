// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package hashivault imports from HashiCorp Vault and OpenBao KV secrets
// engines (v1 and v2) over the HTTP API with a token from VAULT_TOKEN or a
// 0600 file.
//
// Mapping: vault/<mount>/<secret path>/<key>. For KV v2 only the current
// version is read unless AllVersions is set; older versions land beside the
// current one as <key>.v<N>.
package hashivault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/importer"
)

// Root is the first path segment of everything this source produces.
const Root = "vault"

const (
	maxResponse = 32 << 20
	maxDepth    = 32
	maxSecrets  = 200_000
	maxVersions = 1000
)

// Source reads one mount (or a subtree of it).
type Source struct {
	Addr, Token, Namespace string
	Mount, Path            string
	KV                     string // "", "auto", "1", "2"
	AllVersions            bool
	HTTP                   *http.Client
	Label                  string
}

func (Source) Format() string { return "vault" }

type client struct {
	base, token, ns string
	hc              *http.Client
	secrets         int
}

func (s Source) newClient() (*client, error) {
	u, err := url.Parse(s.Addr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, importer.Usage("invalid VAULT_ADDR / --addr (want https://host:8200)")
	}
	if s.Token == "" {
		return nil, importer.Usage("no token: set VAULT_TOKEN or pass --token-file")
	}
	hc := s.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	c := *hc
	// A redirect would replay X-Vault-Token wherever Location points.
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client{base: strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/"), token: s.Token, ns: s.Namespace, hc: &c}, nil
}

type apiError struct{ status int }

func (e apiError) Error() string { return fmt.Sprintf("vault returned HTTP %d", e.status) }

func (c *client) get(ctx context.Context, p string, query url.Values, out any) error {
	target := c.base + "/v1/" + p
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return errors.New("build request")
	}
	req.Header.Set("X-Vault-Token", c.token)
	req.Header.Set("X-Vault-Request", "true")
	if c.ns != "" {
		req.Header.Set("X-Vault-Namespace", c.ns)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %s", importer.URLErr(err))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(b) > maxResponse {
		return errors.New("unreadable or oversized response")
	}
	if resp.StatusCode/100 != 2 {
		return apiError{resp.StatusCode}
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		return errors.New("server sent an unreadable response")
	}
	return nil
}

func escapePath(p string) string {
	var out []string
	for _, seg := range strings.Split(p, "/") {
		if seg != "" {
			out = append(out, url.PathEscape(seg))
		}
	}
	return strings.Join(out, "/")
}

func cleanPath(p string) (string, error) {
	var out []string
	for _, seg := range strings.Split(p, "/") {
		if seg == "" {
			continue
		}
		if seg == "." || seg == ".." || strings.ContainsAny(seg, "?#\\") {
			return "", importer.Usage("invalid path segment %q", importer.Clean(seg))
		}
		out = append(out, seg)
	}
	return strings.Join(out, "/"), nil
}

func (c *client) kvVersion(ctx context.Context, mount string) (string, error) {
	var r struct {
		Data struct {
			Type    string            `json:"type"`
			Options map[string]string `json:"options"`
		} `json:"data"`
	}
	err := c.get(ctx, "sys/internal/ui/mounts/"+escapePath(mount), nil, &r)
	if err != nil {
		var ae apiError
		if errors.As(err, &ae) && (ae.status == 403 || ae.status == 404) {
			return "", importer.Usage("cannot detect the KV version of mount %q (HTTP %d); pass --kv-version 1 or 2", importer.Clean(mount), ae.status)
		}
		return "", err
	}
	if t := r.Data.Type; t != "kv" && t != "generic" {
		return "", importer.Usage("mount %q is a %q engine, not KV", importer.Clean(mount), importer.Clean(t))
	}
	if r.Data.Options["version"] == "2" {
		return "2", nil
	}
	return "1", nil
}

type listResp struct {
	Data struct {
		Keys []string `json:"keys"`
	} `json:"data"`
}

// walk lists secret paths (relative to the start path, "/"-joined) below
// prefix. listBase is "<mount>" for v1 or "<mount>/metadata" for v2.
func (c *client) walk(ctx context.Context, listBase, rel string, depth int, out *[]string) error {
	if depth > maxDepth {
		return fmt.Errorf("tree deeper than %d levels", maxDepth)
	}
	p := listBase
	if rel != "" {
		p += "/" + rel
	}
	var lr listResp
	err := c.get(ctx, escapePath(p)+"/", url.Values{"list": {"true"}}, &lr)
	if err != nil {
		var ae apiError
		if errors.As(err, &ae) && ae.status == 404 {
			return nil // empty folder
		}
		return err
	}
	sort.Strings(lr.Data.Keys)
	for _, k := range lr.Data.Keys {
		if t := strings.Trim(k, "/"); t == ".." || t == "." || strings.ContainsAny(k, "\\?#") {
			continue // never follow odd names from the server
		}
		if c.secrets++; c.secrets > maxSecrets {
			return fmt.Errorf("more than %d entries", maxSecrets)
		}
		child := rel
		if child != "" {
			child += "/"
		}
		if strings.HasSuffix(k, "/") {
			if strings.Trim(k, "/") == "" {
				continue
			}
			if err := c.walk(ctx, listBase, child+strings.TrimSuffix(k, "/"), depth+1, out); err != nil {
				return err
			}
			continue
		}
		if k == "" || strings.Contains(k, "/") {
			continue
		}
		*out = append(*out, child+k)
	}
	return nil
}

func stringify(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

func (s Source) Items(ctx context.Context) ([]importer.Item, error) {
	c, err := s.newClient()
	if err != nil {
		return nil, err
	}
	mount, err := cleanPath(s.Mount)
	if err != nil {
		return nil, err
	}
	if mount == "" {
		return nil, importer.Usage("--mount is required")
	}
	start, err := cleanPath(s.Path)
	if err != nil {
		return nil, err
	}
	kv := s.KV
	if kv == "" || kv == "auto" {
		if kv, err = c.kvVersion(ctx, mount); err != nil {
			return nil, wrap(err)
		}
	}
	origin := "import:vault:" + s.Label
	items, err := s.read(ctx, c, kv, mount, start, origin)
	if err != nil {
		return nil, wrap(err)
	}
	return items, nil
}

func wrap(err error) error {
	var ee *cli.ExitError
	if errors.As(err, &ee) {
		return err
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var ae apiError
	if errors.As(err, &ae) {
		switch ae.status {
		case 403:
			return importer.Wrap("vault denied access (HTTP 403): the token needs read/list on the mount")
		case 401:
			return importer.Wrap("vault rejected the token (HTTP 401)")
		}
	}
	return importer.Wrap("%v", err)
}

func (s Source) read(ctx context.Context, c *client, kv, mount, start, origin string) ([]importer.Item, error) {
	listBase, dataBase := mount, mount
	if kv == "2" {
		listBase, dataBase = mount+"/metadata", mount+"/data"
	}
	var paths []string
	// The start path may itself be a secret rather than a folder.
	if start != "" {
		var probe struct {
			Data json.RawMessage `json:"data"`
		}
		if err := c.get(ctx, escapePath(dataBase+"/"+start), nil, &probe); err == nil && len(probe.Data) > 0 {
			paths = append(paths, "")
		}
	}
	if err := c.walk(ctx, listBase+joinSlash(start), "", 0, &paths); err != nil {
		return nil, err
	}
	var out []importer.Item
	for _, rel := range paths {
		full := strings.Trim(start+"/"+rel, "/")
		items, err := s.readSecret(ctx, c, kv, mount, dataBase, full, origin)
		if err != nil {
			return nil, err
		}
		out = append(out, items...)
	}
	return out, nil
}

func joinSlash(p string) string {
	if p == "" {
		return ""
	}
	return "/" + p
}

func (s Source) readSecret(ctx context.Context, c *client, kv, mount, dataBase, full, origin string) ([]importer.Item, error) {
	itemPath := importer.JoinPath(Root, importer.FolderPath(mount), importer.FolderPath(full))
	add := func(out *[]importer.Item, data map[string]any, suffix string, version int) {
		keys := make([]string, 0, len(data))
		for k := range data {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := stringify(data[k])
			md := map[string]any{"vault_kv": kv}
			if version > 0 {
				md["vault_version"] = version
			}
			*out = append(*out, importer.Item{Path: itemPath, Name: importer.Segment(k) + suffix, Value: v, Origin: origin, Metadata: md})
		}
	}
	var out []importer.Item
	if kv != "2" {
		var r struct {
			Data map[string]any `json:"data"`
		}
		if err := c.get(ctx, escapePath(dataBase+"/"+full), nil, &r); err != nil {
			var ae apiError
			if errors.As(err, &ae) && ae.status == 404 {
				return nil, nil
			}
			return nil, err
		}
		add(&out, r.Data, "", 0)
		return out, nil
	}
	type v2 struct {
		Data struct {
			Data     map[string]any `json:"data"`
			Metadata struct {
				Version json.Number `json:"version"`
			} `json:"metadata"`
		} `json:"data"`
	}
	var cur v2
	if err := c.get(ctx, escapePath(dataBase+"/"+full), nil, &cur); err != nil {
		var ae apiError
		if !(errors.As(err, &ae) && ae.status == 404) { // 404: deleted current version
			return nil, err
		}
	}
	curV, _ := cur.Data.Metadata.Version.Int64()
	add(&out, cur.Data.Data, "", int(curV))
	if !s.AllVersions {
		return out, nil
	}
	var meta struct {
		Data struct {
			Versions map[string]struct {
				DeletionTime string `json:"deletion_time"`
				Destroyed    bool   `json:"destroyed"`
			} `json:"versions"`
		} `json:"data"`
	}
	if err := c.get(ctx, escapePath(mount+"/metadata/"+full), nil, &meta); err != nil {
		return nil, err
	}
	if len(meta.Data.Versions) > maxVersions {
		return nil, fmt.Errorf("secret has more than %d versions", maxVersions)
	}
	var nums []int
	for k, ver := range meta.Data.Versions {
		n, err := strconv.Atoi(k)
		if err != nil || n < 1 || int64(n) == curV || ver.Destroyed || ver.DeletionTime != "" {
			continue
		}
		nums = append(nums, n)
	}
	sort.Ints(nums)
	for _, n := range nums {
		var old v2
		if err := c.get(ctx, escapePath(dataBase+"/"+full), url.Values{"version": {strconv.Itoa(n)}}, &old); err != nil {
			var ae apiError
			if errors.As(err, &ae) && ae.status == 404 {
				continue
			}
			return nil, err
		}
		add(&out, old.Data.Data, ".v"+strconv.Itoa(n), n)
	}
	return out, nil
}
