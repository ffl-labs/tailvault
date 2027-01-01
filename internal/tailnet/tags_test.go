// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package tailnet

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeState writes a tailscaled.state in the file-store layout: a JSON object
// whose values are byte strings (base64 in JSON).
func writeState(t *testing.T, dir string, entries map[string]string) {
	t.Helper()
	m := map[string][]byte{}
	for k, v := range entries {
		m[k] = []byte(v)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tailscaled.state"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCheckStoredTags(t *testing.T) {
	tagged := map[string]string{
		"_current-profile": "profile-ab12",
		"profile-ab12":     `{"AdvertiseTags":["tag:example-vault","tag:example-two"],"Hostname":"x"}`,
	}
	untagged := map[string]string{
		"_current-profile": "profile-ab12",
		"profile-ab12":     `{"AdvertiseTags":null,"Hostname":"x"}`,
	}
	cases := []struct {
		name       string
		state      map[string]string
		raw        string // used instead of state when set
		noState    bool
		configured []string
		wantErr    []string
		wantWarn   bool
	}{
		{name: "tagged state, empty tags refuses", state: tagged, wantErr: []string{EnvTags, "tag:example-vault,tag:example-two"}},
		{name: "same tags starts", state: tagged, configured: []string{"tag:example-vault", "tag:example-two"}},
		{name: "headscale style, no stored tags starts", state: untagged},
		{name: "no state starts", noState: true},
		{name: "legacy daemon prefs refuse", state: map[string]string{"_daemon": `{"AdvertiseTags":["tag:example-vault"]}`}, wantErr: []string{EnvTags, "tag:example-vault"}},
		{name: "tags in a non-current profile are ignored", state: map[string]string{
			"_current-profile": "profile-cd34",
			"profile-ab12":     `{"AdvertiseTags":["tag:example-vault"]}`,
			"profile-cd34":     `{}`,
		}},
		{name: "unreadable state warns and starts", raw: "not json {{", wantWarn: true},
		{name: "unreadable prefs warn and start", state: map[string]string{"_current-profile": "profile-ab12", "profile-ab12": "garbage"}, wantWarn: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			switch {
			case tc.noState:
			case tc.raw != "":
				if err := os.WriteFile(filepath.Join(dir, "tailscaled.state"), []byte(tc.raw), 0o600); err != nil {
					t.Fatal(err)
				}
			default:
				writeState(t, dir, tc.state)
			}
			before, _ := os.ReadFile(filepath.Join(dir, "tailscaled.state"))
			var buf strings.Builder
			err := checkStoredTags(dir, tc.configured, slog.New(slog.NewTextHandler(&buf, nil)))
			if len(tc.wantErr) == 0 && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(tc.wantErr) > 0 {
				if err == nil {
					t.Fatal("want refusal, got nil")
				}
				for _, w := range tc.wantErr {
					if !strings.Contains(err.Error(), w) {
						t.Errorf("error %q lacks %q", err, w)
					}
				}
			}
			if got := strings.Contains(buf.String(), "level=WARN"); got != tc.wantWarn {
				t.Errorf("warning logged = %v, want %v (%q)", got, tc.wantWarn, buf.String())
			}
			after, _ := os.ReadFile(filepath.Join(dir, "tailscaled.state"))
			if string(before) != string(after) {
				t.Error("state file was modified")
			}
		})
	}
}

// A tagged node's state with empty configured tags must be refused before any
// connection to the control server is attempted.
func TestStartRefusesBeforeDial(t *testing.T) {
	dir := t.TempDir()
	writeState(t, dir, map[string]string{
		"_current-profile": "profile-ab12",
		"profile-ab12":     `{"AdvertiseTags":["tag:example-vault"]}`,
	})
	// A closed local port: any dial attempt would produce a different error.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	n, err := Start(ctx, Config{Mode: ModeTSNet, StateDir: dir, ControlURL: "http://127.0.0.1:1"})
	if err == nil {
		n.Close()
		t.Fatal("Start succeeded")
	}
	if !strings.Contains(err.Error(), EnvTags) || !strings.Contains(err.Error(), "tag:example-vault") {
		t.Fatalf("error %q does not name the setting and previous tags", err)
	}
	if strings.Contains(err.Error(), "tsnet") {
		t.Fatalf("error %q suggests tsnet was started", err)
	}
}

func TestNeedsLoginErrors(t *testing.T) {
	first := needsLoginError(false).Error()
	for _, w := range []string{"no stored state", EnvAuthKeyFile, EnvAuthKey} {
		if !strings.Contains(first, w) {
			t.Errorf("no-state error %q lacks %q", first, w)
		}
	}
	if strings.Contains(first, "logged out") {
		t.Errorf("no-state error mentions logout: %q", first)
	}
	again := needsLoginError(true).Error()
	for _, w := range []string{"logged out", "expired", "single-use", "tagged auth key", EnvTags, EnvAuthKeyFile, "Headscale"} {
		if !strings.Contains(again, w) {
			t.Errorf("stored-state error %q lacks %q", again, w)
		}
	}
	if strings.Contains(again, "no stored state") {
		t.Errorf("stored-state error claims no state: %q", again)
	}
}
