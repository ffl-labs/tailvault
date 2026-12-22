// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keepass

import (
	"errors"
	"flag"
	"io"
	"path/filepath"

	"github.com/ffl-labs/tailvault/internal/importer"
)

// KeePassSpec is `tailvault import keepass`.
func KeePassSpec() importer.SourceSpec {
	return importer.SourceSpec{
		Name:  "keepass",
		Usage: "tailvault import keepass --file db.kdbx [--key-file k [--no-password]] [--password-file f] [--notes] [--all-fields] [--dry-run]",
		Register: func(fs *flag.FlagSet) func(importer.SourceEnv) (importer.Source, string, error) {
			file := fs.String("file", "", "KeePass database (.kdbx, KDBX 4)")
			keyFile := fs.String("key-file", "", "key file")
			noPW := fs.Bool("no-password", false, "the database has a key file and no password")
			pwFile := fs.String("password-file", "", "file (0600) holding the master password (default: first line of stdin; never argv)")
			notes := fs.Bool("notes", false, "also import entry notes as …/notes")
			all := fs.Bool("all-fields", false, "also import unprotected custom fields, user names and URLs")
			return func(env importer.SourceEnv) (importer.Source, string, error) {
				if *file == "" {
					return nil, "", importer.Usage("usage: tailvault import keepass --file db.kdbx [--key-file k]")
				}
				if *noPW && *keyFile == "" {
					return nil, "", importer.Usage("--no-password needs --key-file")
				}
				if *noPW && *pwFile != "" {
					return nil, "", importer.Usage("--no-password and --password-file are mutually exclusive")
				}
				base := filepath.Base(*file)
				return Source{
					Opts: Options{Notes: *notes, AllFields: *all}, File: *file, Label: base,
					Creds: func() (Creds, error) {
						var c Creds
						if *keyFile != "" {
							b, err := readBounded(*keyFile, 8<<20)
							if err != nil {
								return c, importer.Wrap("read key file: %s", errMsg(err))
							}
							c.KeyFile = b
						}
						if !*noPW {
							pw, err := importer.ReadPasswordInput(env, *pwFile, "master password")
							if err != nil {
								return c, err
							}
							c.Password, c.HavePassword = pw, true
						}
						return c, nil
					},
				}, base, nil
			}
		},
	}
}

// readBounded reads at most max bytes of a file and fails if there is more
// (so /dev/zero or a huge file cannot exhaust memory).
func readBounded(path string, max int64) ([]byte, error) {
	f, err := importer.OpenRegular(path, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("file is too large")
	}
	return b, nil
}
