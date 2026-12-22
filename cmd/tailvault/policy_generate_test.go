// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"bytes"
	"strings"
	"testing"
)

func gen(t *testing.T, args ...string) (string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Main(append([]string{"policy", "generate"}, args...), &out, &errb)
	if code != 0 {
		return errb.String(), code
	}
	return out.String(), code
}

func TestPolicyGenerateDefaults(t *testing.T) {
	for _, k := range []string{"TAILVAULT_TAG_SERVER", "TAILVAULT_TAG_KEYD", "TAILVAULT_CAP_PREFIX", "TAILVAULT_LISTEN", "TAILVAULT_BROKER_HTTP"} {
		t.Setenv(k, "")
	}
	out, code := gen(t)
	if code != 0 {
		t.Fatal(out)
	}
	for _, want := range []string{`"tag:tailvault"`, `"tag:tailvault-keyd"`, `"tailvault.local/cap/agent"`, `"tailvault.local/cap/keyd"`, `"tcp:8443"`, `"tcp:8080"`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in\n%s", want, out)
		}
	}
}

func TestPolicyGenerateEnvAndFlags(t *testing.T) {
	t.Setenv("TAILVAULT_CAP_PREFIX", "env.example.com/cap")
	t.Setenv("TAILVAULT_LISTEN", "100.64.0.5:9443")
	t.Setenv("TAILVAULT_BROKER_HTTP", "off")
	out, code := gen(t, "--vault-tag", "tag:flag-vault")
	if code != 0 {
		t.Fatal(out)
	}
	for _, want := range []string{`"tag:flag-vault"`, `"env.example.com/cap/agent"`, `"tcp:9443"`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in\n%s", want, out)
		}
	}
	if strings.Contains(out, "tcp:8080") {
		t.Error("broker 'off' must drop the broker port")
	}
}

func TestPolicyGenerateRejectsBadInput(t *testing.T) {
	if _, code := gen(t, "--vault-tag", "vault"); code == 0 {
		t.Error("bad tag accepted")
	}
	if _, code := gen(t, "extra"); code == 0 {
		t.Error("positional arg accepted")
	}
}

func TestPolicyGenerateRejectsUnreadableEnv(t *testing.T) {
	for _, tc := range []struct{ k, v string }{
		{"TAILVAULT_LISTEN", ":https"},
		{"TAILVAULT_LISTEN", "junk"},
		{"TAILVAULT_BROKER_HTTP", "junk"},
		{"TAILVAULT_BROKER_HTTP", ":http"},
	} {
		t.Run(tc.k+"="+tc.v, func(t *testing.T) {
			t.Setenv("TAILVAULT_LISTEN", "")
			t.Setenv("TAILVAULT_BROKER_HTTP", "")
			t.Setenv(tc.k, tc.v)
			if out, code := gen(t); code == 0 {
				t.Fatalf("unparsable %s accepted:\n%s", tc.k, out)
			}
		})
	}
	// --port overrides an unreadable TAILVAULT_LISTEN only if it is not consulted.
	t.Setenv("TAILVAULT_LISTEN", ":https")
	t.Setenv("TAILVAULT_BROKER_HTTP", "off")
	if _, code := gen(t, "--port", "9443"); code != 0 {
		t.Fatal("explicit --port must not read TAILVAULT_LISTEN")
	}
}

func TestPolicyGenerateRejectsControlChars(t *testing.T) {
	for _, flagName := range []string{"--profile", "--owner"} {
		for _, v := range []string{"a\tb", "a\x00b", "a\x7fb", "a\nb", `a"b`} {
			if out, code := gen(t, flagName, v); code == 0 {
				t.Errorf("%s %q accepted:\n%s", flagName, v, out)
			}
		}
	}
}

func TestPolicyGenerateEnrollment(t *testing.T) {
	for _, k := range []string{"TAILVAULT_TAG_SERVER", "TAILVAULT_TAG_KEYD", "TAILVAULT_CAP_PREFIX", "TAILVAULT_LISTEN", "TAILVAULT_BROKER_HTTP", "TAILVAULT_ENROLL_TAG"} {
		t.Setenv(k, "")
	}
	out, code := gen(t, "--enrollment")
	if code != 0 {
		t.Fatal(out)
	}
	for _, want := range []string{`"tag:tailvault-agent"`, `{"enroll": true}`, `"tests"`, "WARNING (allow-all)", "WARNING (tag ownership)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in\n%s", want, out)
		}
	}
	// The enrollment tag follows the server's env, like every other name (OSS-5), and the flag wins.
	t.Setenv("TAILVAULT_ENROLL_TAG", "tag:env-enroll")
	if out, _ := gen(t, "--enrollment"); !strings.Contains(out, `"tag:env-enroll"`) {
		t.Errorf("env tag ignored:\n%s", out)
	}
	if out, _ := gen(t, "--enrollment", "--enroll-tag", "tag:flag-enroll"); !strings.Contains(out, `"tag:flag-enroll"`) || strings.Contains(out, "env-enroll") {
		t.Errorf("flag did not win:\n%s", out)
	}
	// Refusals: Headscale, and a knock tag shared with the vault.
	if _, code := gen(t, "--enrollment", "--headscale"); code == 0 {
		t.Error("--enrollment --headscale accepted")
	}
	if _, code := gen(t, "--enrollment", "--enroll-tag", "tag:tailvault"); code == 0 {
		t.Error("knock tag equal to the vault tag accepted")
	}
}
