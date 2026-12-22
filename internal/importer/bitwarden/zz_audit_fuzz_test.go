// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package bitwarden

// Security audit (docs/security/findings-access-input.md): fuzz the Bitwarden
// JSON export parser (plain and the encrypted envelope up to key derivation)
// and the vault-to-item mapping.
//
//	go test ./internal/importer/bitwarden -run '^$' -fuzz FuzzAuditExport -fuzztime 1m

import (
	"errors"
	"os"
	"testing"
)

func FuzzAuditExport(f *testing.F) {
	for _, n := range []string{"export-plain.json", "bw-cli-plain.json", "export-enc-pbkdf2.json"} {
		if b, err := os.ReadFile("testdata/" + n); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte(`{"encrypted":false,"folders":[{"id":"1","name":"../../x"}],"items":[{"type":1,"name":"a/b","folderId":"1","login":{"password":"p"}}]}`))
	noPass := func() (string, error) { return "", errors.New("no password in fuzzing") }
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := ParseExport(b, noPass)
		if err != nil || v == nil {
			return
		}
		_ = mapVault(v, true, "fuzz")
	})
}
