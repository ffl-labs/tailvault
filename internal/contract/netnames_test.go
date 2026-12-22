// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract

import (
	"encoding/json"
	"flag"
	"testing"
)

func TestNetNamesDefaults(t *testing.T) {
	n := NetNames{}.WithDefaults()
	if n.CapAgent() != CapAgent || n.CapKeyd() != CapKeyd || n.TagServer != TagServer || n.TagKeyd != TagKeyd {
		t.Fatalf("defaults drifted from the frozen names: %+v", n)
	}
	if n.CapNamespace() != "tailvault.local/" {
		t.Fatalf("namespace %q", n.CapNamespace())
	}
}

func TestNetNamesEnvAndFlagPrecedence(t *testing.T) {
	t.Setenv(EnvCapPrefix, "env.example.com/cap")
	t.Setenv(EnvTagServer, "tag:env-vault")
	t.Cleanup(func() { SetNetNames(NetNames{}) })

	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	apply := RegisterNetNameFlags(fs)
	if err := fs.Parse([]string{"--tag-server", "tag:flag-vault"}); err != nil {
		t.Fatal(err)
	}
	n, err := apply()
	if err != nil {
		t.Fatal(err)
	}
	if n.TagServer != "tag:flag-vault" || n.CapPrefix != "env.example.com/cap" || n.TagKeyd != DefaultTagKeyd {
		t.Fatalf("got %+v", n)
	}
	if CapAgentName() != "env.example.com/cap/agent" || ServerTag() != "tag:flag-vault" || KeydTag() != DefaultTagKeyd {
		t.Fatal("accessors do not reflect the installed names")
	}
}

func TestNetNamesValidate(t *testing.T) {
	for _, n := range []NetNames{
		{TagServer: "vault"}, {TagServer: "tag:"}, {TagServer: "tag:1a"}, {TagServer: "tag:a b"},
		{CapPrefix: "nopath"}, {CapPrefix: "a.com/cap/"}, {CapPrefix: "a.com/c ap"},
		{TagServer: "tag:x", TagKeyd: "tag:x"},
	} {
		if err := n.WithDefaults().Validate(); err == nil {
			t.Errorf("%+v: want error", n)
		}
	}
	if err := (NetNames{CapPrefix: "example.com/cap", TagServer: "tag:a-1", TagKeyd: "tag:b"}).Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestCallerHonoursConfiguredCap(t *testing.T) {
	t.Cleanup(func() { SetNetNames(NetNames{}) })
	SetNetNames(NetNames{CapPrefix: "example.com/cap"})
	c := Caller{Caps: map[string][]json.RawMessage{"example.com/cap/agent": {json.RawMessage(`{"profiles":["p"]}`)}}}
	if got := c.GrantedProfiles(); len(got) != 1 || got[0] != "p" {
		t.Fatalf("got %v", got)
	}
	c = Caller{Caps: map[string][]json.RawMessage{CapAgent: {json.RawMessage(`{"profiles":["p"]}`)}}}
	if got := c.GrantedProfiles(); len(got) != 0 {
		t.Fatalf("default cap must not grant under a custom prefix: %v", got)
	}
}
