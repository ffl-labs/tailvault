// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package hashivault

import (
	"flag"
	"net/url"
	"strings"

	"github.com/ffl-labs/tailvault/internal/importer"
)

// Environment variables read by the command (the same ones the vault/bao
// CLIs use).
const (
	EnvAddr      = "VAULT_ADDR"
	EnvToken     = "VAULT_TOKEN"
	EnvNamespace = "VAULT_NAMESPACE"
)

// VaultSpec is `tailvault import vault` (HashiCorp Vault and OpenBao).
func VaultSpec() importer.SourceSpec {
	return importer.SourceSpec{
		Name:  "vault",
		Usage: "tailvault import vault --mount secret [--path app/prod] [--kv-version auto|1|2] [--all-versions] [--dry-run]   (VAULT_ADDR, VAULT_TOKEN or --token-file)",
		Register: func(fs *flag.FlagSet) func(importer.SourceEnv) (importer.Source, string, error) {
			mount := fs.String("mount", "secret", "KV mount path")
			path := fs.String("path", "", "start below this path in the mount (default: the whole mount)")
			kv := fs.String("kv-version", "auto", "auto | 1 | 2")
			all := fs.Bool("all-versions", false, "KV v2: also import non-deleted older versions as <key>.v<N>")
			addr := fs.String("addr", "", "server address (default $"+EnvAddr+")")
			tokenFile := fs.String("token-file", "", "file (0600) holding the token (default $"+EnvToken+")")
			ns := fs.String("namespace", "", "namespace (default $"+EnvNamespace+")")
			return func(env importer.SourceEnv) (importer.Source, string, error) {
				switch *kv {
				case "auto", "1", "2":
				default:
					return nil, "", importer.Usage("--kv-version must be auto, 1 or 2")
				}
				if *all && *kv == "1" {
					return nil, "", importer.Usage("--all-versions needs KV v2")
				}
				a := strings.TrimSpace(*addr)
				if a == "" {
					a = strings.TrimSpace(env.Env(EnvAddr))
				}
				if a == "" {
					return nil, "", importer.Usage("no server address: set %s or pass --addr", EnvAddr)
				}
				if u, err := url.Parse(a); err != nil || u.Host == "" {
					return nil, "", importer.Usage("invalid server address")
				}
				tok, err := importer.SecretFromEnvOrFile(env, *tokenFile, EnvToken, "token")
				if err != nil {
					return nil, "", err
				}
				n := *ns
				if n == "" {
					n = env.Env(EnvNamespace)
				}
				label := importer.HostOf(a)
				return Source{Addr: a, Token: tok, Namespace: n, Mount: *mount, Path: *path, KV: *kv,
					AllVersions: *all, HTTP: env.HTTP, Label: label}, label, nil
			}
		},
	}
}
