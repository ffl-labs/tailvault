// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package tailnetpolicy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

var update = os.Getenv("UPDATE_GOLDEN") == "1"

func custom() Params {
	return Params{
		Names:      contract.NetNames{CapPrefix: "example.com/cap", TagServer: "tag:example-vault", TagKeyd: "tag:example-keyd"},
		ClientTags: []string{"tag:ci", "tag:builder"},
		Profile:    "builder",
		Port:       9443,
		BrokerPort: 0,
		KeydPort:   9444,
		Owner:      "group:example-admins",
	}
}

func golden(t *testing.T, name string, p Params) {
	t.Helper()
	got, err := Generate(p)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("testdata", name)
	if update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("%s differs (UPDATE_GOLDEN=1 to regenerate):\n%s", name, got)
	}
}

func TestGoldenDefault(t *testing.T) {
	golden(t, "default.hujson", Params{BrokerPort: DefaultBrokerPort})
}
func TestGoldenCustom(t *testing.T) { golden(t, "custom.hujson", custom()) }
func TestGoldenHeadscale(t *testing.T) {
	golden(t, "headscale.hujson", Params{BrokerPort: DefaultBrokerPort, Headscale: true})
}

// stripHuJSON removes // comments and trailing commas so encoding/json can parse.
func stripHuJSON(s string) string {
	var lines []string
	for _, l := range strings.Split(s, "\n") {
		if i := strings.Index(l, "//"); i >= 0 && strings.Count(l[:i], `"`)%2 == 0 {
			l = l[:i]
		}
		lines = append(lines, l)
	}
	return regexp.MustCompile(`,(\s*[\]}])`).ReplaceAllString(strings.Join(lines, "\n"), "$1")
}

func TestOutputIsValidHuJSON(t *testing.T) {
	for _, p := range []Params{{BrokerPort: 8080}, custom(), {Headscale: true, BrokerPort: 8080}} {
		out, err := Generate(p)
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		if err := json.Unmarshal([]byte(stripHuJSON(out)), &v); err != nil {
			t.Fatalf("not valid HuJSON after stripping: %v\n%s", err, out)
		}
		if _, ok := v["tagOwners"]; !ok {
			t.Error("missing tagOwners")
		}
	}
}

// The generated capability names are exactly what the vault checks.
func TestCapabilitiesMatchChecks(t *testing.T) {
	p := custom()
	out, _ := Generate(p)
	for _, want := range []string{p.Names.CapAgent(), p.Names.CapKeyd()} {
		if !strings.Contains(out, `"`+want+`"`) {
			t.Errorf("missing %s", want)
		}
	}
	def, _ := Generate(Params{})
	for _, want := range []string{contract.CapAgent, contract.CapKeyd, contract.TagServer, contract.TagKeyd} {
		if !strings.Contains(def, `"`+want+`"`) {
			t.Errorf("default output missing %s", want)
		}
	}
}

func TestValidate(t *testing.T) {
	bad := []Params{
		{Names: contract.NetNames{TagServer: "vault"}},
		{Names: contract.NetNames{CapPrefix: "nopath"}},
		{Names: contract.NetNames{TagServer: "tag:a", TagKeyd: "tag:a"}},
		{ClientTags: []string{"agent"}},
		{Port: 70000},
		{Profile: `x"y`},
	}
	for i, p := range bad {
		if _, err := Generate(p); err == nil {
			t.Errorf("case %d: want error", i)
		}
	}
}

func TestPortFromListen(t *testing.T) {
	for in, want := range map[string]int{":8443": 8443, "100.64.0.5:9000": 9000, "off": 0, "": 0, "junk": 0, ":99999": 0} {
		if got := PortFromListen(in); got != want {
			t.Errorf("%q: got %d want %d", in, got, want)
		}
	}
}

// ---- --enrollment (ADR §6.3) ----

func TestGoldenEnrollment(t *testing.T) {
	golden(t, "enrollment.hujson", Params{Enrollment: true, BrokerPort: DefaultBrokerPort})
}
func TestGoldenEnrollmentCustom(t *testing.T) {
	p := custom()
	p.Enrollment, p.EnrollTag = true, "tag:example-enroll"
	golden(t, "enrollment-custom.hujson", p)
}

// The output is the knock grant and nothing wider, with both M4 warnings and the policy tests block.
func TestEnrollmentOutputContent(t *testing.T) {
	out, err := Generate(Params{Enrollment: true, BrokerPort: DefaultBrokerPort})
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(stripHuJSON(out)), &v); err != nil {
		t.Fatalf("not valid HuJSON: %v\n%s", err, out)
	}
	owners := v["tagOwners"].(map[string]any)
	if len(owners) != 1 || owners["tag:tailvault-agent"] == nil {
		t.Fatalf("tagOwners must hold only the enrollment tag: %v", owners)
	}
	grants := v["grants"].([]any)
	if len(grants) != 1 {
		t.Fatalf("want exactly the knock grant, got %d grants", len(grants))
	}
	g := grants[0].(map[string]any)
	if s := g["src"].([]any); len(s) != 1 || s[0] != "tag:tailvault-agent" {
		t.Fatalf("src: %v", s)
	}
	if d := g["dst"].([]any); len(d) != 1 || d[0] != "tag:tailvault" {
		t.Fatalf("dst: %v", d)
	}
	app := g["app"].(map[string]any)
	vals := app["tailvault.local/cap/agent"].([]any)
	if len(app) != 1 || len(vals) != 1 || len(vals[0].(map[string]any)) != 1 || vals[0].(map[string]any)["enroll"] != true {
		t.Fatalf("the grant must carry {\"enroll\": true} and nothing else: %v", app)
	}
	tests := v["tests"].([]any)
	if len(tests) != 1 {
		t.Fatalf("tests: %v", tests)
	}
	tc := tests[0].(map[string]any)
	if tc["src"] != "tag:tailvault-agent" || fmt.Sprint(tc["accept"]) != "[tag:tailvault:8443 tag:tailvault:8080]" || fmt.Sprint(tc["deny"]) != "[tag:tailvault-keyd:8443]" {
		t.Fatalf("policy test: %v", tc)
	}
	for _, want := range []string{"WARNING (allow-all)", `"src": ["*"], "dst": ["*:*"]`, "WARNING (tag ownership)", "owner in any other tagOwners entry"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	// The base snippet does not change when the flag is off.
	base, _ := Generate(Params{BrokerPort: DefaultBrokerPort})
	if strings.Contains(base, "enroll") || strings.Contains(base, `"tests"`) {
		t.Fatal("the base snippet picked up enrollment content")
	}
}

func TestEnrollmentRefusals(t *testing.T) {
	for name, p := range map[string]Params{
		"headscale":              {Enrollment: true, Headscale: true},
		"bad tag":                {Enrollment: true, EnrollTag: "agent"},
		"same as the vault tag":  {Enrollment: true, EnrollTag: "tag:tailvault"},
		"same as the keyd tag":   {Enrollment: true, EnrollTag: "tag:tailvault-keyd"},
		"same as an agent host":  {Enrollment: true, EnrollTag: "tag:agent-example"},
		"same as a listed agent": {Enrollment: true, EnrollTag: "tag:ci", ClientTags: []string{"tag:ci"}},
	} {
		t.Run(name, func(t *testing.T) {
			if out, err := Generate(p); err == nil {
				t.Fatalf("accepted:\n%s", out)
			}
		})
	}
}
