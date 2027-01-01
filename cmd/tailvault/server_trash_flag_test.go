// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// A negative --trash-retention must stop the server before it starts: the
// trash would count as off and the first purge pass would empty it.
func TestServerRefusesNegativeTrashRetention(t *testing.T) {
	t.Cleanup(func() { contract.SetNetNames(contract.NetNames{}) })
	for _, v := range []string{"-1h", "-1ns"} {
		err := runServer(&env{Stderr: &bytes.Buffer{}, Stdout: &bytes.Buffer{}}, []string{"--trash-retention", v})
		p, ok := err.(*contract.Problem)
		if !ok || p.Code != contract.CodeInvalidRequest || !strings.Contains(p.Detail, "trash-retention") {
			t.Fatalf("--trash-retention %s: want invalid_request naming the flag, got %v", v, err)
		}
	}
}
