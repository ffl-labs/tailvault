# Tailvault supply-chain, build, and deployment findings

> Snapshot at `586e9c1`. Some findings below have since been fixed; see the [remediation status in REPORT.md](REPORT.md#remediation-status-as-of-9f2a993).

Adversarial review of **dependencies, CI, packaging, and runtime/deploy config** at
`586e9c1063594b8d97568054c88cada53223c73c` (docs threat model on top of product
`3518d3bb0adf99354311fc68e172dfcd98257cba`). Hypothesis list:
`docs/security/threat-model.md` §6.13 / §7 last paragraph.

This card does **not** claim product-logic bugs (broker, WhoIs, unseal, keyd crypto).
Those belong to the sibling attack cards. IDs here are `SUPPLY-n`.

No product code was modified.

---

## Tools run

| Tool | Version | What it covered | Result |
|---|---|---|---|
| `govulncheck` | v1.10.0, vuln DB 2026-12-04 21:12 UTC, Go 1.27.4 | `./...` (call-graph) | **No vulnerabilities found** |
| `osv-scanner` | 2.7.1 (osv-scalibr 0.5.3) | `--lockfile go.mod` + `ui/package-lock.json` (62 Go + 284 npm pkgs) | 2 vulns, both `dompurify@3.4.17` |
| `npm audit` | npm 12.2.2 / Node v26.12.1 | `ui/` (lockfile + local `node_modules`) | 2 findings (1 high, 1 moderate), same DOMPurify chain |
| `trivy fs` | 0.77.0, DB v2 | vuln+secret+misconfig, HIGH/CRITICAL | go.mod 0; Dockerfile 0; npm 1 HIGH (`CVE-2026-144292`); k8s testdata 0 |
| `go mod verify` | go 1.27.4 | `go.sum` | all modules verified |
| `gitleaks detect` | v8.30.1 (`github.com/zricethezav/gitleaks/v8`) | 106 commits, ~9.6 MB | 59 hits — **all false positives** (see triage) |
| `gosec` | v2.30.0 (`Version: dev` from `go install @latest`) | `./...`, severity ≥ medium | 101 issues — **all false positive or out of this card’s scope** |
| Registry digest check | `curl` + Docker Hub token / GCR | `golang:1.27.4-bookworm`, `gcr.io/distroless/static-debian13:nonroot`, `tailscale/tailscale:v1.98.10` | **all three committed digests match live manifests** |
| Manual review | — | `.github/workflows/ci.yml`, `Dockerfile`, `deploy/compose.yaml`, systemd unit, env examples, SBOM, lockfiles, telemetry, update path | findings below |
| `semgrep` | **not run** | — | No pip/`ensurepip`, no standalone GitHub asset on `semgrep/semgrep@v1.188.0`. SAST coverage is gosec + trivy misconfig. |

Recursive `osv-scanner scan source -r .` failed (`No package sources found`, walk rooted at `/`) in this git worktree. Lockfile-mode scan is the authoritative OSV result.

---

## Findings

### SUPPLY-1 — Unpinned GitHub Actions and floating `@latest` CI tools

- **Severity:** High
- **Location:** `.github/workflows/ci.yml:10-17`; `Makefile:40`
- **Impact:** A tag move on `actions/checkout`, `actions/setup-go`, or `actions/setup-node`, or a compromised `latest` of `staticcheck`, `govulncheck`, or `@redocly/cli`, executes as the CI identity. Combined with the default `GITHUB_TOKEN` (see SUPPLY-3) that can become a path to rewrite `main` or steal `contents: write`. There is no job-level `permissions:` block and no SHA pin, so the workflow is a classic GitHub Actions supply-chain target.
- **Evidence:**

```yaml
# .github/workflows/ci.yml (entire job)
- uses: actions/checkout@v4
- uses: actions/setup-go@v5
  with:
    go-version: '1.25'
- uses: actions/setup-node@v4
  with:
    node-version: '22'
- run: go install honnef.co/go/tools/cmd/staticcheck@latest && go install golang.org/x/vuln/cmd/govulncheck@latest
- run: make ci
```

```make
openapi-lint:
	npx --yes @redocly/cli@latest lint api/openapi.yaml
```

`--yes` + `@latest` downloads whatever npm currently serves, every CI run, with no hash.

- **Fix:** Pin each action to a full commit SHA (`actions/checkout@<sha> # v4.x.x`). Pin `staticcheck` / `govulncheck` / `@redocly/cli` to a version **and** a module checksum (`go install pkg@vX.Y.Z`, `npx --yes @redocly/cli@1.x.x` with a lock or `package.json` devDep). Add:

```yaml
permissions:
  contents: read
```

- **Triage:** **True positive.** Threat-model §6.13 already hypothesized unpinned actions; confirmed by reading the only workflow.

---

### SUPPLY-2 — Documented CI cannot build this tree

- **Severity:** High
- **Location:** `.github/workflows/ci.yml:13` vs `go.mod:3`
- **Impact:** `go.mod` requires **Go 1.27.4**. CI installs **Go 1.25**. `go build` / `govulncheck` on GHA will refuse the module. The workflow that is supposed to be the integrity gate (`make ci` includes `govulncheck`) is currently a paper gate: it cannot pass on `main`. Local builders using `~/.local/go` 1.27.4 are not the same as GitHub.
- **Evidence:** `go-version: '1.25'` vs `go 1.27.4`. Dockerfile correctly uses `golang:1.27.4-bookworm@sha256:ce59b4…`.
- **Fix:** `go-version-file: go.mod` (or `'1.27.4'`). Fail CI if `go version` ≠ `go.mod`.
- **Triage:** **True positive.** Not a runtime vuln; it is a broken build-integrity control.

---

### SUPPLY-3 — Known-vulnerable `dompurify` shipped in the operator UI

- **Severity:** Medium
- **Location:** `ui/package-lock.json` `node_modules/dompurify` **3.4.17**; pulled by `monaco-editor@0.58.0`; copied into embedded `internal/ui/dist/assets/yaml-editor-D3VNbk_V.js` (DOMPurify `setConfig` / `addHook` / `isValidAttribute` / `Object.isFrozen` present in the minified chunk). Product import: `ui/src/routes/yaml-editor.tsx` (`monaco-editor/editor/editor.api` + YAML).
- **Impact:** `CVE-2026-144292` / `GHSA-hrxw-jjj6-2g2j` (High, fixed in 3.5.0) and `CVE-2026-140391` / `GHSA-qm7q-q8h9-jg8q` (Moderate, fixed in 3.4.18) are **SAFE_FOR_TEMPLATES** bypasses: sanitized HTML reconstitutes `{{…}}` when assigned to `innerHTML` and then compiled by a client template engine (Vue/AngularJS in the advisories). The operator UI is React 19 with CSP `script-src 'self'` (`internal/ui/ui.go:23`) and does not use Vue/Angular. Exploitability against Tailvault is **low** unless monaco actually calls `DOMPurify.sanitize({SAFE_FOR_TEMPLATES:true})` on attacker-controlled markup (policy YAML is not HTML). Residual: any future monaco markdown/hover HTML path, plus the cookie `__Host-tailvault_session` living on that origin.
- **Evidence:**

```
# npm audit
dompurify  <=3.4.18
Severity: high
  monaco-editor  >=0.54.0-dev-20250909
  Depends on vulnerable versions of dompurify
2 vulnerabilities (1 moderate, 1 high)

# osv-scanner
| GHSA-hrxw-jjj6-2g2j | 7.6 | npm | dompurify | 3.4.17 | 3.5.0 | ui/package-lock.json |
| GHSA-qm7q-q8h9-jg8q | 6.1 | npm | dompurify | 3.4.17 | 3.4.18 | ui/package-lock.json |

# trivy fs (HIGH+)
dompurify  CVE-2026-144292  HIGH  3.4.17  fixed in 3.5.0
```

`npm audit` suggests `npm audit fix --force` → `monaco-editor@0.53.0` (semver **major downgrade**), which is not a real fix.

- **Fix:** Wait for / vendor a monaco release that depends on `dompurify>=3.5.0`, or add an npm `overrides: { "dompurify": "3.5.0" }`, rebuild `internal/ui/dist`, and assert `npm audit` clean in CI (SUPPLY-4). Do not force-downgrade monaco.
- **Triage:** **True positive** (vulnerable library is in the lockfile **and** the embedded UI). Not a demonstrated XSS in this app; do not treat as Critical.

---

### SUPPLY-4 — CI never installs, audits, or rebuilds the UI

- **Severity:** Medium
- **Location:** `.github/workflows/ci.yml` (no `npm ci`); `Makefile` `ui` / `ui-test` targets are not part of `make ci`; `internal/ui/dist` is committed (`internal/ui/ui.go:3-5`).
- **Impact:** The operator SPA that holds the session cookie is a **prebuilt blob**. A lockfile change or a compromised `monaco-editor` tarball would not be caught by `make ci`. There is no `git diff --exit-code internal/ui/dist` after a clean rebuild, so the committed dist can drift from `ui/package-lock.json`. SUPPLY-3 exists today and CI would still be green.
- **Evidence:** `make ci` = `fmt-check build vet staticcheck govulncheck test e2e-p95 openapi-lint`. Node is installed in GHA only so `npx @redocly/cli@latest` can run.
- **Fix:** `cd ui && npm ci && npm audit --audit-level=high && npm run build` and fail if `internal/ui/dist` differs. Pin the redocly CLI as a locked devDependency instead of `npx @latest`.
- **Triage:** **True positive** (process / integrity).

---

### SUPPLY-5 — No signed updates; install path is “copy the binary”

- **Severity:** Medium
- **Location:** `deploy/KEYD-INSTALL.md:23-30`; `deploy/RUNBOOK.md:36-43`; no `cosign` / Sigstore / in-toto in the tree (`search` over `*.go`/`*.yml` = 0 hits). There is **no** product auto-update mechanism (sound — see below).
- **Impact:** keyd is installed with `sudo install` of a binary built on the operator laptop or `docker cp`’d out of an image. The runbook says “verify its SHA-256 against the release” but there is no signed release artifact, no checksum file in-repo, and no SBOM attestation bound to that hash (`deploy/sbom/tailvault.cdx.json` is an unsigned CycloneDX dump of whatever was last generated). A substituted `tailvault` binary on node B is full KEK compromise.
- **Evidence:** KEYD-INSTALL step 2: `CGO_ENABLED=0 go build … or copy it from the image (docker create + docker cp), verify its SHA-256 against the release`. No `cosign verify`, no `gh attestation`. Compose requires `TAILVAULT_IMAGE=…@sha256:…` (good) but that pin is only as strong as the registry account that pushed it.
- **Fix:** Sign images and the keyd blob with cosign (keyless or a hardware-backed key), publish the digest + SBOM as a GitHub/Rekor attestation, and make KEYD-INSTALL refuse unsigned binaries. Keep **not** auto-updating.
- **Triage:** **True positive.** Accepted only as “no auto-update”; not accepted as “unsigned is fine for a KEK holder”.

---

### SUPPLY-6 — Tailscale sidecar image lags the Go module by several minors

- **Severity:** Medium
- **Location:** `deploy/compose.yaml:12` `tailscale/tailscale:v1.98.10@sha256:cdf5612…` vs `go.mod` `tailscale.com v1.106.3`
- **Impact:** WhoIs, LocalAPI (`TS_PERMIT_CERT_UID`, userspace vs kernel), and cert fetch are the identity plane. Running an older `containerboot`/`tailscaled` next to a newer `tailscale.com` client library is an untested pairing. Digest is **correct for the tag** (registry `docker-content-digest` = committed sha256) — this is skew, not a bogus pin.
- **Evidence:** Hub HEAD `tailscale/tailscale:v1.98.10` → `sha256:cdf5612ded5be1344f1a704b8c5e53496db97376bb533e5e15f141e48bf60cc0` (match). `go.mod:20` `tailscale.com v1.106.3`.
- **Fix:** Bump the sidecar tag + digest together with the Go module (runbook “Updating pins”), re-run `go test ./deploy/` and a live WhoIs/cert check.
- **Triage:** **True positive** (deploy hygiene). Not a known CVE in 1.98.10 from this scan (no image CVE scan — no Docker daemon).

---

### SUPPLY-7 — keyd default is plaintext HTTP; listen address is unsanitized env

**Status (server side): fixed by SEC-11.** keyd refuses a wildcard, hostname or any `--listen` address that tailscaled (LocalAPI `TailscaleIPs`) does not report as this node's own at start (`ValidateListen`; a bare 100.64/10 address is not enough, ISP CGNAT uses it too), defaults to tailscaled's tailnet IPv4, and offers `--tls-tailscale`. Plain HTTP over the tailnet stays the default; the decision and its reasons are in `deploy/KEYD-INSTALL.md`. The client side was fixed under CRYPTO-1. The text below is the original finding.

- **Severity:** Medium
- **Location:** `deploy/keyd.env.example`; `deploy/tailvault-keyd.service:18-19`; `deploy/KEYD-INSTALL.md:81-85`; compose `TAILVAULT_KEYD_URL: http://100.x.y.z:8443`
- **Impact:** WireGuard is the only confidentiality for MK wrap/unwrap. The unit file forbids a literal `0.0.0.0` in the committed fragment (`deploy/deploy_test.go:285`) but `KEYD_LISTEN` comes from `EnvironmentFile=` and can be set to a wildcard. A LAN-facing HTTP unwrap endpoint plus a WhoIs/source-bind bug (threat-model #3) is an exploit chain. TLS is documented as optional (`--tls-cert`).
- **Evidence:** KEYD-INSTALL: “keyd serves plain HTTP over the tailnet (WireGuard already encrypts and WhoIs gates it).” Unit `ExecStart=… keyd --listen ${KEYD_LISTEN}` with no `--tls-cert`.
- **Fix:** Default to Tailscale certs (`tailscale cert`) or refuse to start without TLS; reject `KEYD_LISTEN` that is not a tailnet unicast address. Keep the unit’s `0.0.0.0` test, but enforce it at process start.
- **Triage:** **True positive** (deploy default). Product-side WhoIs issues stay on the access card.

---

### SUPPLY-8 — `restic` child inherits the full process environment

- **Severity:** Low
- **Location:** `internal/backup/restic.go:19-37`
- **Impact:** Default compose backups are `dir:/backups` (no restic). If an operator uses `restic:` targets, `exec.CommandContext` either uses the default env (`nil` Env) or `append(os.Environ(), r.Env...)`. `TAILVAULT_*`, `TS_AUTHKEY` leftovers, `RESTIC_PASSWORD`, AWS keys, and ntfy/webhook tokens all land in the restic process (and thus in a crash dump / `ps` on some OSes). Threat-model §6.8 already flagged `os.Environ()`.
- **Evidence:**

```go
c := exec.CommandContext(ctx, bin, append([]string{"-r", r.Repo}, args...)...)
if r.Env != nil {
    c.Env = append(os.Environ(), r.Env...)
}
```

- **Fix:** Allow-list env (`RESTIC_*`, `AWS_*` if needed, `PATH`, `HOME`). Never forward `TAILVAULT_*` / `TS_*`.
- **Triage:** **True positive**, limited to the optional restic backend.

---

### SUPPLY-9 — No automated dependency updates; Makefile can skip the scanners

- **Severity:** Low
- **Location:** no Dependabot/Renovate config; `Makefile:18-22`
- **Impact:** `govulncheck` / `staticcheck` are skipped with a warning if the binary is missing. Local `make ci` can go green without the two tools GHA thinks it runs. No bot will bump monaco/DOMPurify (SUPPLY-3) or the Tailscale sidecar (SUPPLY-6).
- **Evidence:** `if command -v govulncheck >/dev/null; then govulncheck ./...; else echo "govulncheck not installed, skipping"; fi` (same for staticcheck). `search` for dependabot = 0 files.
- **Fix:** Fail `make ci` if the tools are absent. Add Dependabot or Renovate for `gomod`, `npm`, GitHub Actions, and Docker tags.
- **Triage:** **True positive** (process).

---

### SUPPLY-10 — Six nested npm packages lack `integrity` in the lockfile

- **Severity:** Low
- **Location:** `ui/package-lock.json` lockfileVersion 3; packages under `node_modules/@tailwindcss/oxide-wasm32-wasi/node_modules/{@emnapi/core,@emnapi/runtime,@emnapi/wasi-threads,@napi-rs/wasm-runtime,@tybys/wasm-util,tslib}`
- **Impact:** npm will not authenticate those tarballs by sri. They are optional WASM/WASI helpers for Tailwind, not the production Go binary. Residual for `npm ci` on a compromised registry.
- **Evidence:** `jq` count of `node_modules` entries with `integrity==null` = **6**, all under `@tailwindcss/oxide-wasm32-wasi`. Direct deps are caret-ranged in `ui/package.json` but the lockfile pins versions for everything else (`monaco-editor` 0.58.0, `dompurify` 3.4.17, `vite` 8.4.1).
- **Fix:** `npm install` with a newer npm that writes nested integrity, or `overrides`. Prefer exact versions in `package.json` for security-sensitive UI deps (`monaco-editor`, `react`).
- **Triage:** **True positive**, low blast radius.

---

## Tool-finding triage (everything the scanners said)

### govulncheck

No Go vulns in the reachable graph (including `golang.org/x/crypto v0.59.0`, `golang-jwt/jwt/v5 v5.3.1` indirect, `modernc.org/sqlite v1.64.0`, `tailscale.com v1.106.3`, `go-webauthn v0.18.2`). **No finding.**

### osv-scanner / npm audit / trivy vulns

Only `dompurify@3.4.17`. Mapped to **SUPPLY-3**. Trivy HIGH+ did not add a second package.

### gitleaks (59) — all false positive

| Rule | Count | Why FP |
|---|---|---|
| `generic-api-key` | 57 | Test canaries (`*-CANARY-*`, `tvcanary_live_API_KEY_…`, `dummy-secret-TVLIVE-…`); policy path `llm/anthropic`; **public** agent-key fingerprints `SHA256:…` in live e2e evidence files (no longer in this repo) (not private keys); minified UI strings. |
| `kubernetes-secret-yaml` | 2 | `internal/importer/testdata/formats/k8s-secret.yaml` fixture (`password: c3VwZXItc2Vj…` = base64 `"super-sec…"`). |

No `AGE-SECRET-KEY-1` live kits, no `tskey-` secrets, no `BEGIN OPENSSH PRIVATE KEY`, no GitHub PATs in git history of this clone (106 commits). The live leak audit already records `tskey-` hits = 0.

### gosec (101) — not supply-chain; none promoted to SUPPLY-*

| Rule | n | Verdict |
|---|---|---|
| G115 int overflow | 34 | Keepass/argon2/tfvars/git index — **possible product bugs**, out of this card. Flag for crypto/importer review, not a dependency CVE. |
| G304 file inclusion | 25 | Operator-chosen paths (`--password-file`, scan roots, backup dir). Expected. |
| G101 hardcoded credentials | 20 | Env **names** (`TAILVAULT_WEBHOOK_SECRET`, `TAILVAULT_NTFY_TOKEN`) and sqlc identifiers. FP. |
| G703 path traversal taint | 7 | CLI/importer/UI `ServeFileFS` after `path.Clean`. UI handler documents `..` stripping (`ui.go:59-60`). FP for this card. |
| G204 subprocess | 4 | `op`, `restic`, `tailvault run` child — intended. |
| G124 cookie flags | 2 | Cookie sets `HttpOnly`, `Secure: !CookieInsecure`, `SameSite: Strict` (`session.go:14-23`). FP (gosec misses the fields). |
| G301/G302/G306 perms | 6 | `SKILL.md` 0644 / dir 0755 — not secret material. |
| G704 SSRF | 2 | Broker/`http.Client.Do` — product confused-deputy (access card), egress guard exists. |
| G118 context | 1 | keyd shutdown goroutine. Not supply-chain. |

### trivy misconfig / secrets

Dockerfile **0** misconfigs (digest-pinned bases, non-root, distroless). Kubernetes testdata **0**. Secret scanner raised nothing at HIGH/CRITICAL.

### Image digest verification (sound)

| Pin | Committed | Registry `docker-content-digest` |
|---|---|---|
| `golang:1.27.4-bookworm` | `sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34` | match |
| `gcr.io/distroless/static-debian13:nonroot` | `sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5` | match |
| `tailscale/tailscale:v1.98.10` | `sha256:cdf5612ded5be1344f1a704b8c5e53496db97376bb533e5e15f141e48bf60cc0` | match |

---

## Areas found sound

- **Go module graph:** pinned versions in `go.mod` + complete `go.sum`; `go mod verify` clean; no `replace` / GOPROXY-insecure; `govulncheck` clean. First-party modules are well-known (`filippo.io/age`, `go-webauthn`, `modernc.org/sqlite`, `tailscale.com`, `go.yaml.in/yaml/v3` — the new yaml import path, not a typosquat).
- **Container runtime:** distroless static, `USER 65532:65532`, `CGO_ENABLED=0`, no secrets in `ARG`/`ENV` of the image, `.dockerignore` drops `.git`. Compose: **no published ports**, `network_mode: service:ts`, `read_only`, `cap_drop: ALL`, `no-new-privileges`, tmpfs `/tmp`, named volumes only, `TS_USERSPACE=false`, `TS_PERMIT_CERT_UID=65532` matches uid. `deploy/deploy_test.go` encodes these as tests. Trivy Dockerfile misconfig = 0.
- **keyd unit hardening:** non-root, `NoNewPrivileges`, `ProtectSystem=strict`, empty `CapabilityBoundingSet`, `LimitCORE=0` (KEK not in coredumps), `DeviceAllow=/dev/tpmrm0`, `UMask=0077`, `StateDirectoryMode=0700`. Does not bind `0.0.0.0` in the committed file.
- **Tailnet policy snippet:** agents get 8443+8080 + cap/agent; operators get 8443 only (not broker 8080); only `tag:tailvault` gets `cap/keyd` with `unwrap`.
- **No product auto-update** to hijack. No phone-home telemetry (`posthog`/`sentry`/`mixpanel` absent). Optional `TAILVAULT_NTFY_*` / `TAILVAULT_WEBHOOK_*` are operator-configured notifiers, not analytics.
- **Default listeners** (`:8443`, `:8080`) are inside the sidecar netns; host `ss -ltn` is documented to show nothing. Compose does not `ports:`/`expose:`.
- **SBOM path exists** (`deploy/sbom.sh` + committed CycloneDX of the Go binary).
- **TS_AUTHKEY handling** is documented (first join only, delete after, `${TS_AUTHKEY:-}`). Residual: a forgetful Dokploy env tab — accepted operational risk, not coded as SUPPLY-* beyond the unsigned-install theme.
- **Backup service** is a second process with keyd URL + `/data` (must unseal to encrypt `.tvbk`). Hardening matches the vault. Accepted extra MK-capable process; Dokploy socket remains spec §4 game-over.

---

## Coverage gaps

- **semgrep** not executed (no Python installer in this environment). gosec + trivy IaC used instead.
- **No container image CVE scan** (no Docker daemon / no pulled `TAILVAULT_IMAGE`). Sidecar and distroless CVEs unknown except digest authenticity.
- **Trufflehog** not installed; gitleaks + pattern grep used.
- **Git history** scanned for this clone only (106 commits).
- **Live Dokploy** not re-probed; packaging tests are static (`go test ./deploy/`).

---

## Suggested fix order (for the consolidator)

1. Pin Actions SHAs, `permissions: contents: read`, Go 1.27.4, stop `@latest` (SUPPLY-1, SUPPLY-2).
2. `overrides` / monaco bump for `dompurify>=3.5.0`, rebuild UI, add `npm audit` to CI (SUPPLY-3, SUPPLY-4).
3. Cosign (or equivalent) for the image and the keyd blob (SUPPLY-5).
4. Align Tailscale sidecar with `tailscale.com` (SUPPLY-6); TLS-default keyd (SUPPLY-7).
5. Restic env allow-list, Dependabot, fail-closed Makefile (SUPPLY-8, SUPPLY-9, SUPPLY-10).
