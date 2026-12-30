// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package deploy_test statically checks the packaging artifacts against SPEC §11.
// The live Dokploy deploy cannot run here; see RUNBOOK.md for the human steps.
package deploy_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

var digestRe = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

type compose struct {
	Services map[string]service `yaml:"services"`
	Volumes  map[string]any     `yaml:"volumes"`
}

type service struct {
	Image       string            `yaml:"image"`
	Command     []string          `yaml:"command"`
	NetworkMode string            `yaml:"network_mode"`
	Networks    any               `yaml:"networks"`
	Ports       []any             `yaml:"ports"`
	Expose      []any             `yaml:"expose"`
	Labels      any               `yaml:"labels"`
	Devices     []string          `yaml:"devices"`
	CapAdd      []string          `yaml:"cap_add"`
	CapDrop     []string          `yaml:"cap_drop"`
	SecurityOpt []string          `yaml:"security_opt"`
	Ulimits     map[string]any    `yaml:"ulimits"`
	ReadOnly    bool              `yaml:"read_only"`
	User        string            `yaml:"user"`
	Tmpfs       []string          `yaml:"tmpfs"`
	Volumes     []string          `yaml:"volumes"`
	Restart     string            `yaml:"restart"`
	Env         map[string]string `yaml:"environment"`
	DependsOn   map[string]struct {
		Condition string `yaml:"condition"`
	} `yaml:"depends_on"`
	Healthcheck *struct{} `yaml:"healthcheck"`
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func loadCompose(t *testing.T) compose {
	t.Helper()
	var c compose
	if err := yaml.Unmarshal([]byte(read(t, "compose/compose.sidecar.yaml")), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// SPEC §11: kernel-mode sidecar, no domains/ports, shared netns.
func TestComposeSidecarKernelMode(t *testing.T) {
	c := loadCompose(t)
	ts, ok := c.Services["ts"]
	if !ok {
		t.Fatal("no ts service")
	}
	if ts.Env["TS_USERSPACE"] != "false" {
		t.Errorf("TS_USERSPACE must be \"false\" (kernel mode), got %q", ts.Env["TS_USERSPACE"])
	}
	if !has(ts.Devices, "/dev/net/tun:/dev/net/tun") {
		t.Errorf("ts needs /dev/net/tun, devices=%v", ts.Devices)
	}
	if !has(ts.CapAdd, "NET_ADMIN") {
		t.Errorf("ts needs NET_ADMIN, cap_add=%v", ts.CapAdd)
	}
	if !strings.Contains(ts.Env["TS_EXTRA_ARGS"], "--advertise-tags=${TAILVAULT_TAG_SERVER:-tag:tailvault}") {
		t.Errorf("ts must advertise tag:tailvault, TS_EXTRA_ARGS=%q", ts.Env["TS_EXTRA_ARGS"])
	}
	if ts.Healthcheck == nil {
		t.Error("ts needs a healthcheck (depends_on service_healthy)")
	}
	tv := c.Services["tailvault"]
	if uid := strings.SplitN(tv.User, ":", 2)[0]; uid == "" || ts.Env["TS_PERMIT_CERT_UID"] != uid {
		t.Errorf("ts TS_PERMIT_CERT_UID=%q must equal the vault uid %q", ts.Env["TS_PERMIT_CERT_UID"], uid)
	}
	if strings.Contains(tv.Env["TAILVAULT_KEYD_URL"], "ts.net") {
		t.Error("TAILVAULT_KEYD_URL must use keyd's tailnet IP (accept-dns is off)")
	}
	if tv.NetworkMode != "service:ts" {
		t.Errorf("tailvault network_mode = %q, want service:ts", tv.NetworkMode)
	}
	if tv.DependsOn["ts"].Condition != "service_healthy" {
		t.Errorf("tailvault must wait for ts healthy: %+v", tv.DependsOn)
	}
	if tv.Env["TAILVAULT_TS_SOCKET"] == "" || tv.Env["TAILVAULT_KEYD_URL"] == "" {
		t.Error("tailvault needs TAILVAULT_TS_SOCKET and TAILVAULT_KEYD_URL")
	}
	for _, name := range []string{"ts", "tailvault"} {
		s := c.Services[name]
		if len(s.Ports) > 0 || len(s.Expose) > 0 {
			t.Errorf("%s publishes ports", name)
		}
		if s.Labels != nil {
			t.Errorf("%s has labels (Traefik/Dokploy domain)", name)
		}
		if s.Restart != "unless-stopped" {
			t.Errorf("%s restart = %q", name, s.Restart)
		}
	}
	// network_mode and networks are mutually exclusive (Dokploy issue #663).
	if tv.Networks != nil {
		t.Error("tailvault declares networks alongside network_mode")
	}
	if got := strings.Join(tv.Command, " "); got != "server --listen ${TAILVAULT_LISTEN:-:8443} --broker-http ${TAILVAULT_BROKER_HTTP:-:8080}" {
		t.Errorf("command = %q", got)
	}
}

// SPEC §11: hardened vault container, named volumes.
func TestComposeVaultHardening(t *testing.T) {
	c := loadCompose(t)
	tv := c.Services["tailvault"]
	if !tv.ReadOnly {
		t.Error("read_only must be true")
	}
	if !has(tv.CapDrop, "ALL") || len(tv.CapAdd) != 0 {
		t.Errorf("cap_drop=%v cap_add=%v", tv.CapDrop, tv.CapAdd)
	}
	if !has(tv.SecurityOpt, "no-new-privileges:true") {
		t.Errorf("security_opt = %v", tv.SecurityOpt)
	}
	if tv.User != "65532:65532" {
		t.Errorf("user = %q", tv.User)
	}
	if !has(tv.Tmpfs, "/tmp") {
		t.Errorf("tmpfs = %v", tv.Tmpfs)
	}
	for _, want := range []string{"tailvault-data", "ts-sock", "ts-state"} {
		if _, ok := c.Volumes[want]; !ok {
			t.Errorf("named volume %q missing", want)
		}
	}
	for _, name := range []string{"ts", "tailvault"} {
		for _, v := range c.Services[name].Volumes {
			src := strings.SplitN(v, ":", 2)[0]
			if strings.HasPrefix(src, "/") || strings.HasPrefix(src, ".") {
				t.Errorf("%s uses a bind mount %q, want named volumes", name, v)
			}
			if _, ok := c.Volumes[src]; !ok {
				t.Errorf("%s volume %q is not a declared named volume", name, src)
			}
		}
	}
	// the server must see the sidecar socket and persist its data
	if !has(tv.Volumes, "tailvault-data:/data") || !has(tv.Volumes, "ts-sock:/var/run/tailscale") {
		t.Errorf("tailvault volumes = %v", tv.Volumes)
	}
}

// S20 live check: hourly app-consistent snapshots into the dedicated tailvault-backups volume,
// from a hardened sidecar-network service; only that service mounts the backups volume.
func TestComposeBackupService(t *testing.T) {
	c := loadCompose(t)
	b, ok := c.Services["backup"]
	if !ok {
		t.Fatal("no backup service")
	}
	if got := strings.Join(b.Command, " "); got != "backup --db /data/vault.db --target ${TAILVAULT_BACKUP_TARGET:-dir:/backups} --every 1h" {
		t.Errorf("command = %q", got)
	}
	if b.NetworkMode != "service:ts" || b.DependsOn["ts"].Condition != "service_healthy" {
		t.Errorf("backup must share the ts netns (to reach keyd) and wait for it: %q %+v", b.NetworkMode, b.DependsOn)
	}
	if !b.ReadOnly || !has(b.CapDrop, "ALL") || len(b.CapAdd) != 0 || b.User != "65532:65532" ||
		!has(b.SecurityOpt, "no-new-privileges:true") || !has(b.Tmpfs, "/tmp") || b.Restart != "unless-stopped" {
		t.Errorf("backup hardening lost: %+v", b)
	}
	if len(b.Ports) > 0 || len(b.Expose) > 0 || b.Labels != nil || b.Networks != nil {
		t.Error("backup publishes ports/labels/networks")
	}
	if !strings.Contains(b.Image, "${TAILVAULT_IMAGE:?") {
		t.Errorf("backup image must be the same required, digest-pinned TAILVAULT_IMAGE: %q", b.Image)
	}
	if !has(b.Volumes, "tailvault-data:/data:ro") || !has(b.Volumes, "tailvault-backups:/backups") ||
		!has(b.Volumes, "ts-sock:/var/run/tailscale:ro") || len(b.Volumes) != 3 {
		t.Errorf("backup volumes = %v", b.Volumes)
	}
	if b.Env["TAILVAULT_KEYD_URL"] == "" {
		t.Error("backup needs TAILVAULT_KEYD_URL")
	}
	if _, ok := c.Volumes["tailvault-backups"]; !ok {
		t.Error("named volume tailvault-backups missing")
	}
	for name, s := range c.Services {
		for _, v := range s.Volumes {
			if strings.HasPrefix(v, "tailvault-backups:") && name != "backup" {
				t.Errorf("%s mounts the backups volume", name)
			}
		}
	}
	if !strings.Contains(read(t, "../Dockerfile"), "/out/backups /backups") {
		t.Error("Dockerfile must seed /backups owned by 65532 (named volume ownership)")
	}
}

// Image pinning by digest everywhere (compose and Dockerfile), no :latest.
func TestImagesPinnedByDigest(t *testing.T) {
	c := loadCompose(t)
	ts := c.Services["ts"].Image
	if !digestRe.MatchString(ts) || strings.Contains(ts, ":latest") {
		t.Errorf("ts image not digest-pinned: %q", ts)
	}
	// the tailvault image is operator-supplied; the compose must force it to be set.
	raw := read(t, "compose/compose.sidecar.yaml")
	if !strings.Contains(raw, "${TAILVAULT_IMAGE:?") {
		t.Error("TAILVAULT_IMAGE must be a required variable")
	}
	if !strings.Contains(read(t, "compose/.env.example"), "@sha256:") {
		t.Error("compose/.env.example must show a digest-pinned TAILVAULT_IMAGE")
	}
	df := read(t, "../Dockerfile")
	argRe := regexp.MustCompile(`(?m)^ARG (GO_IMAGE|RUNTIME_IMAGE)=(\S+)$`)
	m := argRe.FindAllStringSubmatch(df, -1)
	if len(m) != 2 {
		t.Fatalf("expected GO_IMAGE and RUNTIME_IMAGE args, got %v", m)
	}
	for _, a := range m {
		if !digestRe.MatchString(a[2]) {
			t.Errorf("%s not digest-pinned: %s", a[1], a[2])
		}
	}
	for _, line := range strings.Split(df, "\n") {
		if strings.HasPrefix(line, "FROM ") && !strings.Contains(line, "${") {
			t.Errorf("FROM must use a pinned ARG: %q", line)
		}
	}
	// The release Dockerfile uses literal image:tag@sha256 FROM lines (so Dependabot can bump them),
	// with the tag repeated in the comment line above.
	lines := strings.Split(read(t, "release/Dockerfile"), "\n")
	n := 0
	for i, line := range lines {
		if !strings.HasPrefix(line, "FROM ") {
			continue
		}
		n++
		fields := strings.Fields(line)
		img := fields[1]
		if strings.HasPrefix(img, "--platform") {
			img = fields[2]
		}
		tag, _, _ := strings.Cut(img, "@")
		if !digestRe.MatchString(img) || !strings.Contains(tag, ":") {
			t.Errorf("release/Dockerfile: FROM must be image:tag@sha256:<digest>: %q", line)
			continue
		}
		if i == 0 || !strings.HasPrefix(lines[i-1], "# "+tag) {
			t.Errorf("release/Dockerfile: FROM %q needs a comment starting %q on the line above", img, "# "+tag)
		}
	}
	if n == 0 {
		t.Error("release/Dockerfile: no FROM lines found")
	}
}

// The release image (built by GoReleaser from prebuilt binaries) stays distroless and non-root,
// shares the runtime base with the root Dockerfile, and is published to ghcr.io/<owner>/tailvault.
func TestReleaseImage(t *testing.T) {
	rel := read(t, "release/Dockerfile")
	for _, want := range []string{
		"gcr.io/distroless/static", "USER 65532:65532", "EXPOSE 8443 8080",
		`ENTRYPOINT ["/usr/local/bin/tailvault"]`, "COPY ${TARGETPLATFORM}/tailvault",
		"COPY --from=seed /seed/download /usr/share/tailvault/download", "sha256sum tailvault-* > SHA256SUMS",
	} {
		if !strings.Contains(rel, want) {
			t.Errorf("release/Dockerfile missing %q", want)
		}
	}
	rootRe := regexp.MustCompile(`(?m)^ARG RUNTIME_IMAGE=(\S+)$`)
	relRe := regexp.MustCompile(`(?m)^FROM (gcr\.io/distroless/\S+)`)
	if a, b := rootRe.FindStringSubmatch(read(t, "../Dockerfile")), relRe.FindStringSubmatch(rel); a == nil || b == nil || a[1] != b[1] {
		t.Errorf("runtime base differs between Dockerfile and release/Dockerfile: %v vs %v", a, b)
	}
	gr := read(t, "../.goreleaser.yaml")
	for _, want := range []string{
		"dockers_v2:", "dockerfile: deploy/release/Dockerfile",
		"ghcr.io/{{ tolower .Env.GITHUB_REPOSITORY_OWNER }}/tailvault",
		"platforms: [linux/amd64, linux/arm64]",
		// The published image serves GET /download/<name> for all six targets.
		"- dist/tailvault_linux_amd64_v1/tailvault\n", "- dist/tailvault_linux_arm64_v8.0/tailvault\n",
		"- dist/tailvault_darwin_amd64_v1/tailvault\n", "- dist/tailvault_darwin_arm64_v8.0/tailvault\n",
		"- dist/tailvault_windows_amd64_v1/tailvault.exe\n", "- dist/tailvault_windows_arm64_v8.0/tailvault.exe\n",
		"org.opencontainers.image.licenses: Apache-2.0",
		"org.opencontainers.image.source", "org.opencontainers.image.version",
		"org.opencontainers.image.revision", "org.opencontainers.image.created",
		"{{ if and (not .IsSnapshot) (not .Prerelease) }}latest{{ end }}",
	} {
		if !strings.Contains(gr, want) {
			t.Errorf(".goreleaser.yaml missing %q", want)
		}
	}
}

// Distroless, non-root, ports 8443/8080 and the server entrypoint.
func TestDockerfile(t *testing.T) {
	df := read(t, "../Dockerfile")
	for _, want := range []string{
		"gcr.io/distroless/static", "USER 65532:65532", "EXPOSE 8443 8080",
		`ENTRYPOINT ["/usr/local/bin/tailvault"]`, "CGO_ENABLED=0",
		`CMD ["server", "--listen", ":8443", "--broker-http", ":8080"]`,
		`org.opencontainers.image.licenses="Apache-2.0"`, // must match LICENSE
	} {
		if !strings.Contains(df, want) {
			t.Errorf("Dockerfile missing %q", want)
		}
	}
	if strings.Contains(df, "EXPOSE 443") || regexp.MustCompile(`EXPOSE.*\b80\b`).MatchString(df) {
		t.Error("privileged ports exposed")
	}
	if strings.Contains(strings.ToLower(df), "latch") {
		t.Error("Dockerfile uses the spec name 'latch'")
	}
}

// The unit must keep keyd restarting and locked down.
func TestKeydUnit(t *testing.T) {
	u := read(t, "systemd/tailvault-keyd.service")
	for _, want := range []string{
		"After=network-online.target tailscaled.service", "Restart=always", "StartLimitIntervalSec=0",
		"User=tailvault-keyd", "NoNewPrivileges=yes", "ProtectSystem=strict", "LimitCORE=0",
		"CapabilityBoundingSet=\n", "StateDirectoryMode=0700", "WantedBy=multi-user.target",
		"/usr/local/bin/tailvault keyd --listen ${KEYD_LISTEN}",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("unit missing %q", want)
		}
	}
	if strings.Contains(u, "User=root") || strings.Contains(u, "0.0.0.0") {
		t.Error("unit runs as root or binds all interfaces")
	}
	if p, err := exec.LookPath("systemd-analyze"); err == nil {
		// binary path doesn't exist on the build host; only syntax problems matter.
		out, _ := exec.Command(p, "verify", "tailvault-keyd.service").CombinedOutput()
		for _, line := range strings.Split(string(out), "\n") {
			if line != "" && !strings.Contains(line, "is not executable") &&
				!strings.Contains(line, "No such file") && !strings.Contains(line, "tailvault-keyd.service:") {
				t.Logf("systemd-analyze: %s", line)
			}
			if strings.Contains(line, "Unknown key") || strings.Contains(line, "Unknown section") ||
				strings.Contains(line, "Invalid") {
				t.Errorf("systemd-analyze: %s", line)
			}
		}
	}
}

// Policy snippet: valid after stripping HuJSON comments/trailing commas, and the
// three SPEC §11 grants carry the right tags, ports and capabilities.
func TestTailnetPolicySnippet(t *testing.T) {
	raw := read(t, "tailnet-policy.hujson")
	var pol struct {
		TagOwners map[string][]string `json:"tagOwners"`
		Grants    []struct {
			Src []string                     `json:"src"`
			Dst []string                     `json:"dst"`
			IP  []string                     `json:"ip"`
			App map[string][]json.RawMessage `json:"app"`
		} `json:"grants"`
	}
	if err := json.Unmarshal([]byte(stripHuJSON(raw)), &pol); err != nil {
		t.Fatalf("policy snippet is not valid HuJSON: %v", err)
	}
	for _, tag := range []string{"tag:tailvault", "tag:tailvault-keyd"} {
		if len(pol.TagOwners[tag]) == 0 {
			t.Errorf("tagOwners missing %s", tag)
		}
	}
	var agent, op, keyd bool
	for _, g := range pol.Grants {
		switch {
		case has(g.Dst, "tag:tailvault") && len(g.Src) == 1 && strings.HasPrefix(g.Src[0], "tag:agent-"):
			agent = has(g.IP, "tcp:8443") && has(g.IP, "tcp:8080") && len(g.IP) == 2 && len(g.App["tailvault.local/cap/agent"]) == 1
		case has(g.Dst, "tag:tailvault") && has(g.Src, "autogroup:member"):
			op = has(g.IP, "tcp:8443") && !has(g.IP, "tcp:8080") && len(g.App) == 0
		case has(g.Dst, "tag:tailvault-keyd") && has(g.Src, "tag:tailvault"):
			keyd = has(g.IP, "tcp:8443") && len(g.App["tailvault.local/cap/keyd"]) == 1 &&
				strings.Contains(string(g.App["tailvault.local/cap/keyd"][0]), `"unwrap"`)
		}
	}
	if !agent || !op || !keyd {
		t.Errorf("grants incomplete: agent=%v operator=%v keyd=%v", agent, op, keyd)
	}
	if strings.Contains(strings.ToLower(raw), "latch") {
		t.Error("policy uses the spec name 'latch'")
	}
}

// stripHuJSON removes // comments (outside strings) and trailing commas.
func stripHuJSON(s string) string {
	var b strings.Builder
	inStr := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inStr:
			b.WriteByte(c)
			if c == '\\' && i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			} else if c == '"' {
				inStr = false
			}
		case c == '"':
			inStr = true
			b.WriteByte(c)
		case c == '/' && i+1 < len(s) && s[i+1] == '/':
			for i < len(s) && s[i] != '\n' {
				i++
			}
			b.WriteByte('\n')
		default:
			b.WriteByte(c)
		}
	}
	return regexp.MustCompile(`,(\s*[}\]])`).ReplaceAllString(b.String(), "$1")
}

// An SBOM is committed and names the main module and its dependencies.
func TestSBOMPresent(t *testing.T) {
	var s struct {
		BOMFormat  string `json:"bomFormat"`
		Components []struct {
			Name string `json:"name"`
		} `json:"components"`
	}
	if err := json.Unmarshal([]byte(read(t, "sbom/tailvault.cdx.json")), &s); err != nil {
		t.Fatal(err)
	}
	if s.BOMFormat != "CycloneDX" || len(s.Components) < 5 {
		t.Errorf("bom=%q components=%d", s.BOMFormat, len(s.Components))
	}
}

// Docs reference every deliverable and use the Tailvault names.
func TestDocsNaming(t *testing.T) {
	for _, f := range []string{"RUNBOOK.md", "KEYD-INSTALL.md", "compose/.env.example", "systemd/keyd.env.example", "compose/compose.sidecar.yaml", "systemd/tailvault-keyd.service"} {
		if strings.Contains(strings.ToLower(read(t, f)), "latch") {
			t.Errorf("%s uses the spec name 'latch'", f)
		}
	}
	if !strings.Contains(read(t, "RUNBOOK.md"), "server --init") {
		t.Error("runbook must document first-boot init")
	}
}

// CRYPTO-7: no core dumps from any compose service (they hold MK or the KEK).
func TestComposeDisablesCoreDumps(t *testing.T) {
	c := loadCompose(t)
	for name, s := range c.Services {
		if v, ok := s.Ulimits["core"]; !ok || fmt.Sprint(v) != "0" {
			t.Errorf("service %s: ulimits.core = %v, want 0", name, s.Ulimits["core"])
		}
	}
}
