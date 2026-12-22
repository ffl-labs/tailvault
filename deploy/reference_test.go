// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package deploy_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// refService is the subset of a compose service the reference-variant checks read.
type refService struct {
	Image       string            `yaml:"image"`
	Command     []string          `yaml:"command"`
	NetworkMode string            `yaml:"network_mode"`
	Ports       []any             `yaml:"ports"`
	CapDrop     []string          `yaml:"cap_drop"`
	Ulimits     map[string]any    `yaml:"ulimits"`
	ReadOnly    bool              `yaml:"read_only"`
	User        string            `yaml:"user"`
	Env         map[string]string `yaml:"environment"`
}

// Every compose reference variant: parses, pins the Tailscale image by digest, publishes no
// ports, drops capabilities, disables core dumps and sets the tailnet mode explicitly.
func TestReferenceComposeVariants(t *testing.T) {
	files, err := filepath.Glob("compose/compose*.yaml")
	if err != nil || len(files) < 4 {
		t.Fatalf("want compose, compose.minimal, compose.sidecar and compose.keyd, got %v (%v)", files, err)
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			var c struct {
				Services map[string]refService `yaml:"services"`
			}
			if err := yaml.Unmarshal([]byte(read(t, f)), &c); err != nil {
				t.Fatal(err)
			}
			for name, s := range c.Services {
				if strings.Contains(s.Image, "tailscale/tailscale") && !digestRe.MatchString(s.Image) {
					t.Errorf("%s: tailscale image not digest-pinned: %q", name, s.Image)
				}
				if len(s.Ports) > 0 {
					t.Errorf("%s: publishes ports; the vault is reachable over the tailnet only", name)
				}
				if v, ok := s.Ulimits["core"]; !ok || v != 0 {
					t.Errorf("%s: ulimits.core must be 0", name)
				}
				if strings.HasPrefix(s.Image, "${TAILVAULT_IMAGE") {
					if !has(s.CapDrop, "ALL") || !s.ReadOnly || s.User != "65532:65532" {
						t.Errorf("%s: want cap_drop ALL, read_only and user 65532", name)
					}
					if !strings.Contains(s.Image, ":?") {
						t.Errorf("%s: TAILVAULT_IMAGE must be a required variable", name)
					}
				}
				if len(s.Command) > 0 && s.Command[0] == "server" {
					mode := s.Env["TAILVAULT_TAILNET_MODE"]
					if mode != "tsnet" && mode != "sidecar" {
						t.Errorf("%s: TAILVAULT_TAILNET_MODE must be set explicitly, got %q", name, mode)
					}
					if mode == "tsnet" && s.NetworkMode != "" {
						t.Errorf("%s: tsnet mode needs no shared network namespace", name)
					}
				}
			}
		})
	}
}

// The .env.example holds placeholders only: no value looks like a real key, host or address.
func TestEnvExamplesArePlaceholders(t *testing.T) {
	realKey := regexp.MustCompile(`tskey-(auth|client)-[A-Za-z0-9]{8,}[-A-Za-z0-9]*`)
	for _, f := range []string{"compose/.env.example", "systemd/tailvault.env.example", "systemd/keyd.env.example"} {
		s := read(t, f)
		for _, m := range realKey.FindAllString(s, -1) {
			if !strings.Contains(m, "REPLACE") {
				t.Errorf("%s: %q does not look like a placeholder", f, m)
			}
		}
		for _, ip := range regexp.MustCompile(`\b100\.\d+\.\d+\.\d+\b`).FindAllString(s, -1) {
			if !strings.HasPrefix(ip, "100.64.0.") {
				t.Errorf("%s: tailnet address %s is not the documentation range 100.64.0.x", f, ip)
			}
		}
		if regexp.MustCompile(`[a-z0-9-]+\.ts\.net`).MatchString(s) && !strings.Contains(s, "example") {
			t.Errorf("%s: names a real tailnet", f)
		}
	}
}

// Units: hardening directives present, the env files exist, and systemd accepts the syntax.
func TestSystemdReferenceUnits(t *testing.T) {
	for _, f := range []string{"systemd/tailvault.service", "systemd/tailvault-keyd.service", "systemd/tailvault-backup.service"} {
		u := read(t, f)
		for _, want := range []string{
			"NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes",
			"LimitCORE=0", "CapabilityBoundingSet=\n", "MemoryDenyWriteExecute=yes", "User=tailvault",
			"RestrictAddressFamilies=", "SystemCallFilter=", "UMask=0077",
		} {
			if !strings.Contains(u, want) {
				t.Errorf("%s missing %q", f, want)
			}
		}
		if strings.Contains(u, "User=root") || strings.Contains(u, "0.0.0.0") {
			t.Errorf("%s runs as root or binds all interfaces", f)
		}
	}
	if !strings.Contains(read(t, "systemd/tailvault.service"), "EnvironmentFile=/etc/tailvault/tailvault.env") {
		t.Error("tailvault.service must read /etc/tailvault/tailvault.env")
	}
	if p, err := exec.LookPath("systemd-analyze"); err == nil {
		for _, f := range []string{"tailvault.service", "tailvault-keyd.service", "tailvault-backup.service"} {
			out, _ := exec.Command(p, "verify", "./systemd/"+f).CombinedOutput()
			for _, line := range strings.Split(string(out), "\n") {
				if strings.Contains(line, "Unknown key") || strings.Contains(line, "Unknown section") ||
					strings.Contains(line, "Invalid") || strings.Contains(line, "Failed to parse") {
					t.Errorf("systemd-analyze %s: %s", f, line)
				}
			}
		}
	}
}

// The Helm chart is marked experimental and has the documented values.
func TestHelmChartShape(t *testing.T) {
	if !strings.Contains(strings.ToLower(read(t, "helm/tailvault/Chart.yaml")), "experimental") {
		t.Error("Chart.yaml must say the chart is experimental")
	}
	if !strings.Contains(strings.ToLower(read(t, "helm/README.md")), "experimental") {
		t.Error("helm/README.md must say the chart is experimental")
	}
	var v struct {
		Tags  map[string]string `yaml:"tags"`
		Ports map[string]any    `yaml:"ports"`
		TSNet struct {
			AuthKeySecret map[string]string `yaml:"authKeySecret"`
		} `yaml:"tsnet"`
		Keyd   map[string]string `yaml:"keyd"`
		Backup map[string]any    `yaml:"backup"`
	}
	if err := yaml.Unmarshal([]byte(read(t, "helm/tailvault/values.yaml")), &v); err != nil {
		t.Fatal(err)
	}
	if v.Tags["server"] == "" || v.Tags["keyd"] == "" || len(v.Ports) < 2 || v.TSNet.AuthKeySecret["name"] == "" ||
		v.Keyd["url"] == "" || v.Backup["target"] == nil {
		t.Errorf("values.yaml missing tags, ports, tsnet auth-key secret reference, keyd url or backup target: %+v", v)
	}
	if _, err := os.Stat("helm/tailvault/templates/NOTES.txt"); err != nil {
		t.Error(err)
	}
}
