// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package doppler imports one Doppler project/config over the API with a
// token from $DOPPLER_TOKEN (or a 0600 file).
//
// Mapping: doppler/<project>/<config>/<NAME>.
package doppler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/importer"
)

// Root is the first path segment of everything this source produces.
const Root = "doppler"

// EnvToken is the environment variable holding the API token.
const EnvToken = "DOPPLER_TOKEN"

// DefaultAPI is the Doppler API base.
const DefaultAPI = "https://api.doppler.com"

const maxResponse = 32 << 20

// Source downloads one config.
type Source struct {
	API, Token, Project, Config string
	HTTP                        *http.Client
	AllowHTTP                   bool
}

func (Source) Format() string { return "doppler" }

// injected are variables Doppler adds to every download; they are metadata,
// not secrets.
var injected = map[string]bool{"DOPPLER_PROJECT": true, "DOPPLER_CONFIG": true, "DOPPLER_ENVIRONMENT": true}

func (s Source) Items(ctx context.Context) ([]importer.Item, error) {
	api := s.API
	if api == "" {
		api = DefaultAPI
	}
	u, err := url.Parse(api)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(u.Scheme == "http" && s.AllowHTTP)) {
		return nil, importer.Usage("invalid --api-url (want https://…; --allow-http for a trusted test server)")
	}
	if s.Token == "" {
		return nil, importer.Usage("no token: set %s or pass --token-file", EnvToken)
	}
	q := url.Values{"project": {s.Project}, "config": {s.Config}, "format": {"json"}}
	target := strings.TrimRight(u.String(), "/") + "/v3/configs/config/secrets/download?" + q.Encode()
	hc := s.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, importer.Wrap("build request")
	}
	req.Header.Set("Authorization", "Bearer "+s.Token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return nil, importer.Wrap("request failed: %s", importer.URLErr(err))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(b) > maxResponse {
		return nil, importer.Wrap("unreadable or oversized response")
	}
	if resp.StatusCode/100 != 2 {
		switch resp.StatusCode {
		case 401, 403:
			return nil, importer.Wrap("doppler refused the token (HTTP %d)", resp.StatusCode)
		case 404:
			return nil, importer.Wrap("doppler: project or config not found (HTTP 404)")
		}
		return nil, importer.Wrap("doppler returned HTTP %d", resp.StatusCode)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, importer.Wrap("doppler sent an unreadable response")
	}
	origin := "import:doppler:" + importer.HostOf(api)
	base := importer.JoinPath(Root, importer.Segment(s.Project), importer.Segment(s.Config))
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []importer.Item
	for _, k := range names {
		if injected[k] {
			continue
		}
		var v string
		switch x := m[k].(type) {
		case string:
			v = x
		case nil:
			continue
		default:
			bb, _ := json.Marshal(x)
			v = string(bb)
		}
		out = append(out, importer.Item{Path: base, Name: importer.Segment(k), Value: v, Origin: origin})
	}
	return out, nil
}

// DopplerSpec is `tailvault import doppler`.
func DopplerSpec() importer.SourceSpec {
	return importer.SourceSpec{
		Name:  "doppler",
		Usage: "tailvault import doppler --project p --config c [--dry-run]   (token in $DOPPLER_TOKEN or --token-file)",
		Register: func(fs *flag.FlagSet) func(importer.SourceEnv) (importer.Source, string, error) {
			project := fs.String("project", "", "Doppler project (required)")
			config := fs.String("config", "", "Doppler config, e.g. prd (required)")
			api := fs.String("api-url", "", "API base URL (default "+DefaultAPI+")")
			tokenFile := fs.String("token-file", "", "file (0600) holding the token (default $"+EnvToken+")")
			allowHTTP := fs.Bool("allow-http", false, "allow a plain-http --api-url (test servers only)")
			return func(env importer.SourceEnv) (importer.Source, string, error) {
				if *project == "" || *config == "" {
					return nil, "", importer.Usage("usage: tailvault import doppler --project <p> --config <c>")
				}
				tok, err := importer.SecretFromEnvOrFile(env, *tokenFile, EnvToken, "token")
				if err != nil {
					return nil, "", err
				}
				a := *api
				if a == "" {
					a = DefaultAPI
				}
				return Source{API: a, Token: tok, Project: *project, Config: *config, HTTP: env.HTTP, AllowHTTP: *allowHTTP},
					fmt.Sprintf("%s/%s", importer.Segment(*project), importer.Segment(*config)), nil
			}
		},
	}
}

var _ = errors.New
