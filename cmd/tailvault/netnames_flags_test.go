// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/keyd"
)

// `server` and `keyd` validate the tag/prefix flags and env before doing any
// work; a bad value is invalid_request (exit 2) and must not start anything.
func TestServerAndKeydRejectBadNames(t *testing.T) {
	t.Cleanup(func() { contract.SetNetNames(contract.NetNames{}) })
	for _, k := range []string{contract.EnvTagServer, contract.EnvTagKeyd, contract.EnvCapPrefix} {
		t.Setenv(k, "")
	}
	cases := []struct {
		name string
		run  func() error
	}{
		{"server bad flag tag", func() error {
			return runServer(&env{Stderr: &bytes.Buffer{}, Stdout: &bytes.Buffer{}}, []string{"--tag-server", "bad"})
		}},
		{"server bad flag prefix", func() error {
			return runServer(&env{Stderr: &bytes.Buffer{}, Stdout: &bytes.Buffer{}}, []string{"--cap-prefix", "nopath"})
		}},
		{"server equal tags", func() error {
			return runServer(&env{Stderr: &bytes.Buffer{}, Stdout: &bytes.Buffer{}}, []string{"--tag-server", "tag:same", "--tag-keyd", "tag:same"})
		}},
		{"keyd bad flag prefix", func() error {
			return keyd.RunCLI([]string{"--cap-prefix", "nopath"}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
		}},
		{"keyd bad flag tag", func() error {
			return keyd.RunCLI([]string{"--tag-server", "bad"}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.run()
			p, ok := err.(*contract.Problem)
			if !ok || p.Code != contract.CodeInvalidRequest || !(strings.Contains(p.Detail, "tag") || strings.Contains(p.Detail, "prefix")) {
				t.Fatalf("want invalid_request, got %v", err)
			}
		})
	}
	// Env values are validated too, and a flag that disagrees with a valid env
	// value (equal tags) still fails: both sources are merged before validation.
	t.Run("server bad env", func(t *testing.T) {
		t.Setenv(contract.EnvCapPrefix, "nopath")
		if _, ok := runServer(&env{Stderr: &bytes.Buffer{}, Stdout: &bytes.Buffer{}}, nil).(*contract.Problem); !ok {
			t.Fatal("bad env accepted")
		}
	})
	t.Run("keyd bad env", func(t *testing.T) {
		t.Setenv(contract.EnvTagServer, "bad")
		if _, ok := keyd.RunCLI(nil, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}).(*contract.Problem); !ok {
			t.Fatal("bad env accepted")
		}
	})
}
