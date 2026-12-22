// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package onepassword

import (
	"flag"
	"path/filepath"

	"github.com/ffl-labs/tailvault/internal/importer"
)

// OnePasswordSpec is `tailvault import 1password`.
func OnePasswordSpec() importer.SourceSpec {
	return importer.SourceSpec{
		Name:  "1password",
		Usage: "tailvault import 1password (--file export.1pux | --live [--vault name]) [--all-fields] [--notes] [--dry-run]",
		Register: func(fs *flag.FlagSet) func(importer.SourceEnv) (importer.Source, string, error) {
			file := fs.String("file", "", "1Password .1pux export")
			live := fs.Bool("live", false, "read the vault through the `op` CLI (uses your existing op session or $OP_SERVICE_ACCOUNT_TOKEN)")
			vault := fs.String("vault", "", "live: only this vault (name or id)")
			all := fs.Bool("all-fields", false, "also import plain text fields (usernames, URLs, …), not only concealed ones")
			notes := fs.Bool("notes", false, "also import item notes as …/notes")
			return func(env importer.SourceEnv) (importer.Source, string, error) {
				opts := Options{Notes: *notes, AllFields: *all}
				switch {
				case *file != "" && *live:
					return nil, "", importer.Usage("--file and --live are mutually exclusive")
				case *file != "":
					if *vault != "" {
						return nil, "", importer.Usage("--vault only applies to --live")
					}
					return Source{Opts: opts, File: *file, Label: filepath.Base(*file)}, filepath.Base(*file), nil
				case *live:
					return Source{Opts: opts, Label: "op", Live: &Live{Vault: *vault}}, "op", nil
				}
				return nil, "", importer.Usage("usage: tailvault import 1password --file export.1pux | --live")
			}
		},
	}
}
