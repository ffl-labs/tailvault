// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package bitwarden

import (
	"context"
	"flag"
	"path/filepath"

	"github.com/ffl-labs/tailvault/internal/importer"
)

// Environment variables read by the live import.
const (
	EnvClientSecret = "BW_CLIENTSECRET"
	EnvClientID     = "BW_CLIENTID"
	EnvServer       = "BW_SERVER"
)

// BitwardenSpec is `tailvault import bitwarden`.
func BitwardenSpec() importer.SourceSpec {
	return importer.SourceSpec{
		Name:  "bitwarden",
		Usage: "tailvault import bitwarden (--file export.json | --server URL --client-id user.… ) [--password-file f] [--notes] [--dry-run]",
		Register: func(fs *flag.FlagSet) func(importer.SourceEnv) (importer.Source, string, error) {
			file := fs.String("file", "", "Bitwarden/Vaultwarden JSON export (unencrypted, or password-protected: the password is read from stdin or --password-file)")
			server := fs.String("server", "", "live import: server URL (default $"+EnvServer+" or https://vault.bitwarden.com); Vaultwarden: https://host")
			clientID := fs.String("client-id", "", "live import: API key client id, user.<uuid> (default $"+EnvClientID+")")
			secretFile := fs.String("client-secret-file", "", "live import: file (0600) holding the API key secret (default $"+EnvClientSecret+")")
			pwFile := fs.String("password-file", "", "file (0600) holding the export password or the master password (default: first line of stdin; never argv)")
			notes := fs.Bool("notes", false, "also import the notes of secure notes and logins as …/notes")
			allowHTTP := fs.Bool("allow-http", false, "live import: allow a plain-http server (trusted network only)")
			return func(env importer.SourceEnv) (importer.Source, string, error) {
				readPW := func() (string, error) {
					return importer.ReadPasswordInput(env, *pwFile, "password")
				}
				if *file != "" {
					if *server != "" || *clientID != "" || *secretFile != "" {
						return nil, "", importer.Usage("--file cannot be combined with the live-import flags")
					}
					path := *file
					return Source{Notes: *notes, Label: filepath.Base(path),
						Load: func(context.Context) (*vaultJSON, int, error) {
							v, err := ReadExport(path, readPW)
							if err != nil {
								return nil, 0, importer.Wrap("%v", err)
							}
							return v, 0, nil
						}}, filepath.Base(path), nil
				}
				srv := *server
				if srv == "" {
					srv = env.Env(EnvServer)
				}
				id := *clientID
				if id == "" {
					id = env.Env(EnvClientID)
				}
				secret, err := importer.SecretFromEnvOrFile(env, *secretFile, EnvClientSecret, "API key secret")
				if err != nil {
					return nil, "", err
				}
				if id == "" || secret == "" {
					return nil, "", importer.Usage("usage: tailvault import bitwarden --file export.json | --server URL --client-id user.<uuid> (API key secret in $%s or --client-secret-file)", EnvClientSecret)
				}
				cfg := LiveConfig{Server: srv, ClientID: id, ClientSecret: secret, AllowHTTP: *allowHTTP, HTTP: env.HTTP}
				if _, _, err := cfg.endpoints(); err != nil {
					return nil, "", importer.Usage("%v", err)
				}
				_, api, _ := cfg.endpoints()
				return Source{Notes: *notes, Label: importer.HostOf(api),
					Load: func(ctx context.Context) (*vaultJSON, int, error) {
						pw, err := readPW()
						if err != nil {
							return nil, 0, err
						}
						cfg.Password = pw
						r, err := FetchLive(ctx, cfg)
						if err != nil {
							return nil, 0, importer.Wrap("%v", err)
						}
						return r.vault, r.OrgSkipped, nil
					}}, importer.HostOf(api), nil
			}
		},
	}
}
