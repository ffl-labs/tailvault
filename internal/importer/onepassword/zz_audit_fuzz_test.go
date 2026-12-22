// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package onepassword

// Security audit (docs/security/findings-access-input.md): fuzz the .1pux
// export.data parser and item mapping.
//
//	go test ./internal/importer/onepassword -run '^$' -fuzz FuzzAuditPUX -fuzztime 1m

import (
	"os"
	"testing"
)

func FuzzAuditPUX(f *testing.F) {
	if b, err := os.ReadFile("testdata/export.data.json"); err == nil {
		f.Add(b)
	}
	f.Add([]byte(`{"accounts":[{"vaults":[{"attrs":{"name":"../.."},"items":[{"overview":{"title":"/"},"details":{"loginFields":[{"designation":"password","value":"x"}]}}]}]}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		its, err := parsePUX(b)
		if err != nil {
			return
		}
		_ = Options{Notes: true, AllFields: true}.Items(its, "fuzz")
	})
}
