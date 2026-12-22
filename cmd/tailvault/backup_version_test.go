// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A snapshot whose header declares a newer format version is rejected by the
// CLI as a non-retryable invalid_request (not internal/retryable), with a
// message telling the operator to upgrade.
func TestRestoreNewerFormatVersionCLI(t *testing.T) {
	rel := filepath.Join("..", "..", "internal", "backup", "testdata", "releases")
	ents, err := os.ReadDir(rel)
	if err != nil || len(ents) == 0 {
		t.Fatalf("no release fixtures: %v", err)
	}
	dir := filepath.Join(rel, ents[0].Name())
	snap, err := os.ReadFile(filepath.Join(dir, "snapshot.tvbk"))
	if err != nil {
		t.Fatal(err)
	}
	const magicLen = len("TVBK1\n")
	l := int(binary.BigEndian.Uint32(snap[magicLen:]))
	var h map[string]any
	if err := json.Unmarshal(snap[magicLen+4:magicLen+4+l], &h); err != nil {
		t.Fatal(err)
	}
	h["v"] = 99
	hb, _ := json.Marshal(h)
	out := append([]byte(nil), snap[:magicLen]...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(hb)))
	out = append(out, hb...)
	out = append(out, snap[magicLen+4+l:]...)

	tmp := t.TempDir()
	forged := filepath.Join(tmp, "v99.tvbk")
	if err := os.WriteFile(forged, out, 0o600); err != nil {
		t.Fatal(err)
	}
	kit, _ := filepath.Abs(filepath.Join(dir, "recovery-kit.txt"))
	db := filepath.Join(tmp, "out.db")

	code, stdout, stderr := run("restore", "--json", "--from", forged, "--db", db, "--kit-file", kit)
	all := stdout + stderr
	if code == 0 {
		t.Fatalf("newer-version snapshot restored: %s", all)
	}
	if strings.Contains(all, `"code":"internal"`) || strings.Contains(all, `"retryable":true`) {
		t.Fatalf("reported as internal/retryable: %s", all)
	}
	if !strings.Contains(all, `"code":"invalid_request"`) || !strings.Contains(all, `"retryable":false`) ||
		!strings.Contains(all, "newer") || !strings.Contains(all, "upgrade") {
		t.Fatalf("unclear rejection: %s", all)
	}
	if _, err := os.Stat(db); err == nil {
		t.Fatal("rejected restore published a database")
	}
}
