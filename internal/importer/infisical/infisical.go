// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package infisical implements `tailvault import infisical` (SPEC §15, slice
// S21): it reads secrets from an Infisical project through a machine identity
// (Universal Auth) and stores them in Tailvault under
//
//	<name>/<env>/<folder...>/<SECRET_NAME>
//
// where <name> defaults to the Infisical project and <folder...> is the
// secret's Infisical folder path. Tailvault is written through its operator
// API (POST /v1/secrets), so the server seals every value; this package never
// holds key material.
//
// Properties:
//   - import is create-only and idempotent: each imported secret carries
//     metadata {source: "infisical", infisical_id, infisical_version}; a re-run
//     finds the same target path with the same infisical_id and leaves it alone;
//   - a pre-existing Tailvault secret that was not imported from the very same
//     Infisical secret is reported as a conflict and never modified;
//   - --dry-run performs the same reads and prints the diff (names only) but
//     writes nothing;
//   - secret values and credentials are never printed or put in errors.
package infisical

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/importer"
)

// DefaultSiteURL is Infisical Cloud (US); self-hosters pass --site-url.
const DefaultSiteURL = "https://app.infisical.com"

const (
	maxValueBytes = 65536 // OpenAPI SecretCreate.value maxLength
	maxResponse   = 64 << 20
	sourceName    = "infisical"
)

// Options select what to import.
type Options struct {
	Project string // Infisical project (workspace) id
	Env     string // Infisical environment slug, e.g. prod
	Path    string // Infisical folder to read, default "/"
	Name    string // Tailvault path prefix; default Project
	Kind    contract.SecretKind
	DryRun  bool
}

func (o Options) withDefaults() Options {
	if o.Path == "" {
		o.Path = "/"
	}
	if o.Name == "" {
		o.Name = o.Project
	}
	if o.Kind == "" {
		o.Kind = contract.SecretGeneric
	}
	return o
}

// Secret is one Infisical secret. Its String/GoString never reveal the value,
// so an accidental %v or %#v in a log line is harmless.
type Secret struct {
	ID      string
	Version int
	Key     string // name, e.g. DATABASE_URL
	Folder  string // folder path, e.g. /backend/db ("/" for the root)
	Value   string
	Hidden  bool // Infisical withheld the value (identity lacks read-value permission)
}

func (s Secret) String() string   { return "infisical.Secret{" + s.Folder + " " + s.Key + "}" }
func (s Secret) GoString() string { return s.String() }

// Source reads secrets from Infisical.
type Source interface {
	Fetch(ctx context.Context, project, env, path string) ([]Secret, error)
}

// CreateRequest is a new Tailvault secret.
type CreateRequest = importer.CreateRequest

// Sink is the Tailvault side (operator API).
type Sink interface {
	// List returns metadata of secrets whose path starts with prefix.
	List(ctx context.Context, prefix string) ([]contract.Secret, error)
	Create(ctx context.Context, r CreateRequest) error
}

// Actions in a Report.
const (
	ActionCreate    = "create"    // would be / was created
	ActionUnchanged = "unchanged" // already imported from this Infisical secret
	ActionConflict  = "conflict"  // target path exists, not imported from it
	ActionSkip      = "skip"      // cannot be imported (see Reason)
	ActionFailed    = "failed"    // the write failed
)

// Item is one line of the diff. It never carries a value.
type Item struct {
	Source string `json:"source"` // Infisical folder + name, e.g. /backend/DB_URL
	Target string `json:"target"` // Tailvault path
	Action string `json:"action"`
	Reason string `json:"reason,omitempty"`
}

// Report is the outcome of a Run.
type Report struct {
	DryRun bool           `json:"dry_run"`
	Items  []Item         `json:"items"`
	Counts map[string]int `json:"counts"`
}

// Failed reports whether any write failed.
func (r Report) Failed() bool { return r.Counts[ActionFailed] > 0 }

// Run reads from src, diffs against the vault and (unless DryRun) creates the
// missing secrets. It returns the report even when some writes failed.
func Run(ctx context.Context, src Source, sink Sink, o Options) (Report, error) {
	o = o.withDefaults()
	if err := o.validate(); err != nil {
		return Report{}, err
	}
	secrets, err := src.Fetch(ctx, o.Project, o.Env, o.Path)
	if err != nil {
		return Report{}, err
	}
	prefix := o.Name + "/" + o.Env + "/"
	existing, err := sink.List(ctx, prefix)
	if err != nil {
		return Report{}, err
	}
	byPath := make(map[string]contract.Secret, len(existing))
	for _, s := range existing {
		byPath[s.Path] = s
	}

	rep := Report{DryRun: o.DryRun, Counts: map[string]int{}}
	add := func(it Item) {
		rep.Items = append(rep.Items, it)
		rep.Counts[it.Action]++
	}
	sort.Slice(secrets, func(i, j int) bool {
		a, b := secrets[i], secrets[j]
		if a.Folder != b.Folder {
			return a.Folder < b.Folder
		}
		return a.Key < b.Key
	})
	claimed := map[string]bool{}
	var firstErr error
	for _, s := range secrets {
		it := Item{Source: joinSource(s)}
		target, why := targetPath(o, s)
		it.Target = target
		switch {
		case why != "":
			it.Action, it.Reason = ActionSkip, why
		case s.Hidden:
			it.Action, it.Reason = ActionSkip, "value hidden by Infisical (identity lacks read-value permission)"
		case s.Value == "":
			it.Action, it.Reason = ActionSkip, "empty value"
		case len(s.Value) > maxValueBytes:
			it.Action, it.Reason = ActionSkip, fmt.Sprintf("value larger than %d bytes", maxValueBytes)
		case claimed[target]:
			it.Action, it.Reason = ActionConflict, "two Infisical secrets map to this path"
		default:
			claimed[target] = true
			if cur, ok := byPath[target]; ok {
				it.Action, it.Reason = classifyExisting(cur, s)
			} else if o.DryRun {
				it.Action = ActionCreate
			} else if err := sink.Create(ctx, CreateRequest{Path: target, Kind: o.Kind, Value: s.Value, Metadata: metadataFor(o, s)}); err != nil {
				it.Action, it.Reason = ActionFailed, errText(err)
				if firstErr == nil {
					firstErr = err
				}
				if ctx.Err() != nil {
					add(it)
					return rep, ctx.Err()
				}
			} else {
				it.Action = ActionCreate
			}
		}
		add(it)
	}
	return rep, nil
}

func classifyExisting(cur contract.Secret, s Secret) (action, reason string) {
	if cur.Metadata["source"] != sourceName || cur.Metadata["infisical_id"] != s.ID || s.ID == "" {
		return ActionConflict, "a secret already exists here and was not imported from this Infisical secret"
	}
	if v, ok := asInt(cur.Metadata["infisical_version"]); ok && v != s.Version {
		return ActionUnchanged, fmt.Sprintf("Infisical is at version %d, imported version was %d; not updated (rotate in Tailvault instead)", s.Version, v)
	}
	return ActionUnchanged, ""
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	}
	return 0, false
}

func metadataFor(o Options, s Secret) map[string]any {
	return map[string]any{
		"source":            sourceName,
		"infisical_project": o.Project,
		"infisical_env":     o.Env,
		"infisical_path":    s.Folder,
		"infisical_id":      s.ID,
		"infisical_version": s.Version,
	}
}

func joinSource(s Secret) string { return strings.TrimRight(s.Folder, "/") + "/" + s.Key }

func errText(err error) string { return clean(contract.AsProblem(err).Error()) }

func (o Options) validate() error {
	if o.Project == "" {
		return contract.NewProblem(contract.CodeInvalidRequest, "--project is required")
	}
	if o.Env == "" {
		return contract.NewProblem(contract.CodeInvalidRequest, "--env is required")
	}
	if !strings.HasPrefix(o.Path, "/") {
		return contract.NewProblem(contract.CodeInvalidRequest, "--path must start with /")
	}
	if !validSegment(o.Env) {
		return contract.NewProblem(contract.CodeInvalidRequest, "--env must consist of [A-Za-z0-9._-]")
	}
	for _, seg := range strings.Split(o.Name, "/") {
		if !validSegment(seg) {
			return contract.NewProblem(contract.CodeInvalidRequest,
				"the Tailvault name prefix must be slash-separated segments of [A-Za-z0-9._-]; pass --name to choose one")
		}
	}
	switch o.Kind {
	case contract.SecretAPIKey, contract.SecretPassword, contract.SecretGeneric:
	default:
		return contract.NewProblem(contract.CodeInvalidRequest, "--kind must be api_key, password or generic")
	}
	return nil
}

// targetPath maps an Infisical secret to its Tailvault path, or explains why
// it cannot be mapped. Names are never rewritten: silently renaming could
// merge two distinct secrets.
func targetPath(o Options, s Secret) (string, string) {
	segs := []string{o.Name, o.Env}
	for _, f := range strings.Split(strings.Trim(s.Folder, "/"), "/") {
		if f != "" {
			segs = append(segs, f)
		}
	}
	segs = append(segs, s.Key)
	for _, seg := range segs[2:] {
		if !validSegment(seg) {
			return strings.Join(segs, "/"), "name or folder has characters outside [A-Za-z0-9._-]"
		}
	}
	return strings.Join(segs, "/"), ""
}

func validSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-'
		if !ok {
			return false
		}
	}
	return true
}

// clean makes server-supplied text safe for a terminal.
func clean(s string) string { return importer.Clean(s) }

// ---- Infisical API client ----

// Client talks to the Infisical REST API with a machine identity.
type Client struct {
	base         string
	clientID     string
	clientSecret string
	hc           *http.Client
}

// NewClient validates site and builds a client. clientSecret never appears in
// any error or String output.
func NewClient(site, clientID, clientSecret string, hc *http.Client) (*Client, error) {
	if site == "" {
		site = DefaultSiteURL
	}
	base, err := checkBaseURL(site)
	if err != nil {
		return nil, err
	}
	if clientID == "" || clientSecret == "" {
		return nil, contract.NewProblem(contract.CodeInvalidRequest,
			"missing Infisical machine identity: set INFISICAL_CLIENT_ID and INFISICAL_CLIENT_SECRET (or --client-secret-file)")
	}
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	c := *hc
	// A redirect would replay the bearer token wherever Location points.
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{base: base, clientID: clientID, clientSecret: clientSecret, hc: &c}, nil
}

func (c *Client) String() string { return "infisical.Client{" + c.base + "}" }

// checkBaseURL requires https, except plain http to a loopback host (tests,
// local self-hosting), so credentials are never sent in clear over a network.
func checkBaseURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	bad := func(msg string) error {
		return contract.NewProblem(contract.CodeInvalidRequest, "invalid Infisical URL: "+msg)
	}
	if err != nil || u.Host == "" || u.User != nil {
		return "", bad("want https://host")
	}
	switch u.Scheme {
	case "https":
	case "http":
		ip := net.ParseIP(u.Hostname())
		if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", bad("http is only allowed for localhost; use https")
		}
	default:
		return "", bad("want https://host")
	}
	u.RawQuery, u.Fragment = "", ""
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), nil
}

// Fetch logs in and lists the secrets under path (recursively).
func (c *Client) Fetch(ctx context.Context, project, env, path string) ([]Secret, error) {
	tok, err := c.login(ctx)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Set("workspaceId", project)
	q.Set("environment", env)
	q.Set("secretPath", path)
	q.Set("recursive", "true")
	q.Set("include_imports", "false")
	q.Set("expandSecretReferences", "true")
	var out struct {
		Secrets []struct {
			ID      string `json:"id"`
			Version int    `json:"version"`
			Type    string `json:"type"`
			Key     string `json:"secretKey"`
			Value   string `json:"secretValue"`
			Path    string `json:"secretPath"`
			Hidden  bool   `json:"secretValueHidden"`
		} `json:"secrets"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v3/secrets/raw?"+q.Encode(), tok, nil, &out); err != nil {
		return nil, err
	}
	res := make([]Secret, 0, len(out.Secrets))
	for _, s := range out.Secrets {
		if s.Type != "" && s.Type != "shared" { // personal overrides belong to a person
			continue
		}
		folder := s.Path
		if folder == "" {
			folder = path
		}
		res = append(res, Secret{ID: s.ID, Version: s.Version, Key: s.Key, Folder: folder, Value: s.Value, Hidden: s.Hidden})
	}
	return res, nil
}

func (c *Client) login(ctx context.Context) (string, error) {
	body, _ := json.Marshal(map[string]string{"clientId": c.clientID, "clientSecret": c.clientSecret})
	var out struct {
		AccessToken string `json:"accessToken"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/auth/universal-auth/login", "", body, &out); err != nil {
		return "", err
	}
	if out.AccessToken == "" {
		return "", contract.NewProblem(contract.CodeInternal, "Infisical login returned no access token")
	}
	return out.AccessToken, nil
}

func (c *Client) do(ctx context.Context, method, target, token string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base+target, bytes.NewReader(body))
	if err != nil {
		return contract.NewProblem(contract.CodeInternal, "build Infisical request")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return contract.NewProblem(contract.CodeInternal, "request to Infisical failed: "+urlErr(err))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(b) > maxResponse {
		return contract.NewProblem(contract.CodeInternal, "unreadable or oversized Infisical response")
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(b, &e)
		msg := fmt.Sprintf("Infisical returned HTTP %d", resp.StatusCode)
		if e.Message != "" {
			msg += ": " + clean(e.Message)
		}
		return contract.NewProblem(contract.CodeInternal, msg)
	}
	if err := json.Unmarshal(b, out); err != nil {
		return contract.NewProblem(contract.CodeInternal, "Infisical sent an unreadable response")
	}
	return nil
}

func urlErr(err error) string {
	if ue, ok := err.(*url.Error); ok {
		return clean(ue.Err.Error())
	}
	return clean(err.Error())
}

// ---- Tailvault operator API (shared importer core) ----

// VaultClient is the importer core's operator-API client.
type VaultClient = importer.VaultClient

// NewVaultClient builds a Sink for the vault at base (already normalized).
func NewVaultClient(base, cookie string, hc *http.Client) *VaultClient {
	return importer.NewVaultClient(base, cookie, hc)
}
