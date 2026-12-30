// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

func TestDynamicLeaseSecretResolution(t *testing.T) {
	pol := func(a, b string) contract.Policy {
		return contract.Policy{Profiles: map[string]contract.ProfileSpec{
			"p1": {Leases: map[string]contract.LeaseSpec{"pg": {Mode: contract.LeaseDynamic, Secret: a}, "st": {Mode: contract.LeaseStatic, Secret: "s"}}},
			"p2": {Leases: map[string]contract.LeaseSpec{"pg": {Mode: contract.LeaseDynamic, Secret: b}}},
		}}
	}
	if s, ok := dynamicLeaseSecret(pol("db/a", "db/a"), "pg"); !ok || s != "db/a" {
		t.Fatalf("agreeing profiles: %q %v", s, ok)
	}
	// Profiles that disagree on the admin secret must not be guessed at.
	if s, ok := dynamicLeaseSecret(pol("db/a", "db/b"), "pg"); ok {
		t.Fatalf("ambiguous lease resolved to %q", s)
	}
	if _, ok := dynamicLeaseSecret(pol("db/a", "db/a"), "st"); ok {
		t.Fatal("static lease resolved as dynamic")
	}
	if _, ok := dynamicLeaseSecret(pol("db/a", "db/a"), "nope"); ok {
		t.Fatal("unknown lease resolved")
	}
}

func TestOptionsFromEnvDefaultsAndPrecedence(t *testing.T) {
	t.Setenv(contract.EnvData, "/data")
	t.Setenv(contract.EnvOperators, " a@x , b@x,,")
	t.Setenv(EnvListen, ":9443")
	t.Setenv(contract.EnvKeydURL, "https://keyd")
	o := OptionsFromEnv(Options{KeydURL: "https://flag"})
	if o.DataDir != "/data" || o.Listen != ":9443" || o.BrokerHTTP != contract.DefaultBrokerHTTP || o.KeydURL != "https://flag" {
		t.Fatalf("options %+v", o)
	}
	if len(o.Operators) != 2 || o.Operators[0] != "a@x" || o.Operators[1] != "b@x" {
		t.Fatalf("operators %v", o.Operators)
	}
	t.Setenv(EnvListen, "")
	if got := OptionsFromEnv(Options{}).Listen; got != contract.DefaultListen {
		t.Fatalf("default listen %q", got)
	}
}

func TestPortOf(t *testing.T) {
	for in, want := range map[string]string{":8443": "8443", "0.0.0.0:443": "443", "[::]:8443": "8443", "nohost": ""} {
		if got := portOf(in); got != want {
			t.Errorf("portOf(%q)=%q want %q", in, got, want)
		}
	}
}

// The enroll hint: legacy command only for a known granted profile; otherwise the one-request flow.
func TestNotEnrolledNextActionHint(t *testing.T) {
	known := DefaultNextAction(contract.NewProblem(contract.CodeNotEnrolled, ""), "builder")
	if known.Kind != "enroll" || known.Command != "tailvault enroll --profile builder" {
		t.Errorf("granted node: %+v", known)
	}
	unknown := DefaultNextAction(contract.NewProblem(contract.CodeNotEnrolled, ""), "")
	if unknown.Kind != "enroll" || unknown.Command != `tailvault enroll <vault-url> --template builder-namespace-only --reason "..."` {
		t.Errorf("no profile known: %+v", unknown)
	}
}

// Every error code is classified, and every applicable code produces a
// next_action from DefaultNextAction (and every other code produces none).
func TestNextActionTableCoversEveryCode(t *testing.T) {
	for _, c := range contract.ErrorCodes() {
		applies, listed := nextActionApplicable[c]
		if !listed {
			t.Errorf("code %s is not classified in nextActionApplicable", c)
			continue
		}
		got := DefaultNextAction(contract.NewProblem(c, ""), "builder")
		if applies && got == nil {
			t.Errorf("code %s is marked applicable but DefaultNextAction returns nil", c)
		}
		if !applies && got != nil {
			t.Errorf("code %s is marked not applicable but DefaultNextAction returns %+v", c, got)
		}
		if got != nil && !containsStr(NextActionKinds, got.Kind) {
			t.Errorf("code %s: kind %q not in NextActionKinds", c, got.Kind)
		}
	}
	if len(nextActionApplicable) != len(contract.ErrorCodes()) {
		t.Errorf("nextActionApplicable has stale entries")
	}
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
