// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// The test-only flags ship in release binaries, so enabling one must log a
// warning, and the default start must stay quiet.
func TestWarnTestOnlyFlags(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))

	warnTestOnlyFlags(log, Options{})
	if buf.Len() != 0 {
		t.Fatalf("default options logged a warning: %q", buf.String())
	}
	warnTestOnlyFlags(log, Options{InsecureKeyd: true})
	if !strings.Contains(buf.String(), "--insecure-keyd") || strings.Contains(buf.String(), "--allow-non-tailnet") {
		t.Fatalf("want only the insecure-keyd warning, got %q", buf.String())
	}
	buf.Reset()
	warnTestOnlyFlags(log, Options{AllowNonTailnet: true})
	if !strings.Contains(buf.String(), "--allow-non-tailnet") || !strings.Contains(buf.String(), "level=WARN") {
		t.Fatalf("want the allow-non-tailnet warning, got %q", buf.String())
	}
	warnTestOnlyFlags(nil, Options{InsecureKeyd: true}) // nil logger must not panic
}
