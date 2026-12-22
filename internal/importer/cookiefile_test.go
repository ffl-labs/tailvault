// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build unix

package importer_test

import (
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/importer"
)

// Session.Sink must refuse a FIFO named by --cookie-file without blocking.
func TestSessionCookieFileRefusesHeldFIFO(t *testing.T) {
	s := importer.Session{
		Getenv:     func(string) string { return "" },
		URL:        "http://127.0.0.1:1",
		CookieFile: heldFIFO(t),
	}
	err := within(t, func() error { _, err := s.Sink(); return err })
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("want a \"not a regular file\" error, got %v", err)
	}
}
