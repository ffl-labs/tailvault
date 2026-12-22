// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keepass

// Security audit (docs/security/findings-access-input.md): fuzz the KDBX
// inner header and XML tree builder (everything after decryption, which the
// HMAC would otherwise keep a fuzzer away from).
//
//	go test ./internal/importer/keepass -run '^$' -fuzz FuzzAuditInnerXML -fuzztime 2m

import (
	"context"
	"os"
	"testing"
	"time"
)

func FuzzAuditInnerXML(f *testing.F) {
	if b, err := os.ReadFile("testdata/keepassxc-source.xml"); err == nil {
		f.Add(b)
	}
	f.Add([]byte(`<KeePassFile><Meta><RecycleBinUUID>AA==</RecycleBinUUID></Meta><Root><Group><Name>g</Name>` +
		`<Entry><String><Key>Password</Key><Value Protected="True">AAAA</Value></String>` +
		`<String><Key>Notes</Key><Value>n</Value></String></Entry><Group><Name>h</Name></Group></Group></Root></KeePassFile>`))
	f.Add([]byte(`<!DOCTYPE x [<!ENTITY a "aaaa">]><KeePassFile>&a;&a;</KeePassFile>`))
	key := make([]byte, 64)
	f.Fuzz(func(t *testing.T, doc []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, id := range []uint32{2, 3} {
			root, err := parseXML(ctx, doc, innerStream{id: id, key: key})
			if err != nil || root == nil {
				continue
			}
			_ = Options{Notes: true, AllFields: true}.items(root, "fuzz")
		}
		// The inner header parser runs on the same bytes.
		_, _, _ = parseInner(doc)
	})
}
