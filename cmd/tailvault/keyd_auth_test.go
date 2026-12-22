// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"path/filepath"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/keyd"
)

// SEC-1: the backup/restore/recovery commands refuse an unauthenticated keyd.
func TestKeydClientRefusesWithoutWhoIsOrPin(t *testing.T) {
	t.Setenv(contract.EnvTSSocket, filepath.Join(t.TempDir(), "no-tailscaled.sock"))
	t.Setenv(keyd.EnvKeydPin, "")
	if _, err := keydClient("http://100.64.0.1:8443", false); err == nil {
		t.Fatal("keydClient must refuse when neither WhoIs nor a pin is available")
	}
	if c, err := keydClient("http://100.64.0.1:8443", true); err != nil || c == nil {
		t.Fatalf("--insecure-keyd: %v", err)
	}
	if c, err := keydClient("", false); err != nil || c != nil {
		t.Fatalf("empty URL must yield no client: %v %v", c, err)
	}
}

// OSS-5: backup/restore/recovery honour TAILVAULT_TAG_KEYD (env only).
func TestKeydClientHonoursConfiguredTag(t *testing.T) {
	t.Cleanup(func() { contract.SetNetNames(contract.NetNames{}) })
	t.Setenv(keyd.EnvKeydPin, "")
	t.Setenv(contract.EnvTSSocket, filepath.Join(t.TempDir(), "none"))
	t.Setenv(contract.EnvTagKeyd, "tag:example-keyd")
	if _, err := keydClient("http://100.64.0.1:8443", true); err != nil {
		t.Fatal(err)
	}
	if got := contract.KeydTag(); got != "tag:example-keyd" {
		t.Fatalf("keyd tag %q: env not applied", got)
	}
	t.Setenv(contract.EnvTagKeyd, "bad")
	if _, err := keydClient("http://100.64.0.1:8443", true); err == nil {
		t.Fatal("invalid TAILVAULT_TAG_KEYD accepted")
	}
}
