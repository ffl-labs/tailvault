# OSS-3: Release engineering spec

Status: **Adopted, with two items still open for the user (`<org>` and the signing identity).** No code changes accompany this spec.
**Working rule for downstream cards:** they are not gated on sign-off. They proceed on this spec's **recommendation** for every DECIDE item and
note that in their review handoff. Use placeholders only where the answer is the user's to give: `<org>` (D2, image `ghcr.io/<org>/tailvault`),
the cosign certificate identity (D7, derived from `<org>`) and `<copyright holder>` (D12).
If the user later overrides a recommendation, a follow-up card applies the change. The only hard gates are *publishing* actions (first public tag, making the
repo/package public), which are human steps (section 5).

Already decided by the user (not re-opened here): license **Apache-2.0** and the name **Tailvault**
(`docs/decisions/oss-license-and-name.md`), **fresh squashed public history**, **tsnet as the default** deployment mode, **single-operator v1**.

## Open questions for the user (summary)

### (a) Still open for the user

| # | Item | Needed from the user |
|---|---|---|
| D2 | GitHub org / image name | The `<org>` value (image `ghcr.io/<org>/tailvault`), and whether the Go module path `github.com/ffl-labs/tailvault` is renamed to match (recommended: rename in one dedicated card before the first tag if `<org>` differs) |
| D7 | Signing identity for keyless cosign | Confirm the repo and workflow path the certificate is bound to (`https://github.com/<org>/tailvault/.github/workflows/release.yml@refs/tags/v*`); it follows from `<org>` and changes if the repo is renamed or transferred. Also confirm the private contact published in `SECURITY.md` |

### (b) Adopted (recommendation); rationale in section 4

Downstream cards implement these now. Override only if you disagree.

| # | Item | Adopted |
|---|---|---|
| D0 | Binary layout (see section 2) | Keep one binary; make keyd's TPM import linux-only via build tags so the whole binary builds on windows/darwin |
| D1 | Release tool | goreleaser (OSS) |
| D3 | Code scanning | CodeQL **and** gosec (gosec as SARIF into code scanning) |
| D4 | Semver policy | 0.y.z until the 1.0 criteria below are met; documented breaking-change surface |
| D5 | Conventional-commit enforcement | Yes, PR-title check only (not per-commit) |
| D6 | Changelog tool | goreleaser generates the GitHub release notes; the committed Keep-a-Changelog `CHANGELOG.md` stays hand-curated and `[Unreleased]` is promoted at tag time |
| D8 | SLSA provenance | `actions/attest-build-provenance` |
| D9 | SBOM format | CycloneDX (keep current) and also SPDX only if cheap (see D9) |
| D10 | Reproducible builds | `-trimpath`, `mod_timestamp`, plus a rebuild-and-compare CI job |
| D11 | Homebrew / scoop / deb / rpm | v1: out of scope. Archives + container image only. Revisit tap and deb/rpm after 1.0 |
| D12 | License | **DECIDED: Apache-2.0** (`docs/decisions/oss-license-and-name.md`). Only `<copyright holder>` is a placeholder |

## 1. Current state inventory

### 1.1 Main packages

There is exactly **one** `package main`: `cmd/tailvault/`. CLI, agent, server and keyd are
**subcommands of the same binary**, not separate binaries (`cmd/tailvault/main.go` command table):

| Role | Entry | Version handling |
|---|---|---|
| CLI (operator) | `cmd/tailvault` subcommands (`secret`, `policy`, `import`, `audit`, ...) | shared `main.Version` |
| Agent | `cmd/tailvault` subcommands `enroll`, `whoami`, `services`, `curl`, `run` | shared `main.Version` |
| Server | `tailvault server` -> `cmd/tailvault/server.go` (`o.Version = Version`) | shared `main.Version`, passed to the server options |
| keyd | `tailvault keyd` | shared `main.Version` |

- `cmd/tailvault/main.go:33`: `var Version = "dev"`, overridden with `-ldflags "-X main.Version=..."`.
- `runVersion` prints `tailvault <Version>` or `{"version":"<Version>"}` with `--json`. **No commit, no build date.**
  `runtime/debug.ReadBuildInfo` is not used anywhere. `go install` builds therefore also report `dev`.
- `internal/contract/names.go` holds `BinaryName = "tailvault"`.
- Module path is `github.com/ffl-labs/tailvault` (see D2: confirm it matches the final org).

### 1.2 Dockerfile (repo root)

- Multi-stage. Build stage `golang:1.27.4-bookworm@sha256:ce59b414...`, runtime stage
  `gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87...`. Both **pinned by digest** (bumped together with `deploy/compose.yaml`, see `deploy/RUNBOOK.md`).
- Non-root `USER 65532:65532`; `CGO_ENABLED=0`, `GOFLAGS=-trimpath`, `-ldflags "-s -w -X main.Version=${VERSION}"`; `ARG VERSION=dev`.
- Pre-creates `/data` and `/backups` owned by 65532. `ENTRYPOINT tailvault`, default `CMD server --listen :8443 --broker-http :8080`.
- Single-arch as written; the build stage has no `--platform`/`TARGETARCH` handling. No commit/date build args. Label `org.opencontainers.image.licenses="NOASSERTION"`; no `source`, `version`, `revision`, `created` labels.
- The UI is committed prebuilt in `internal/ui/dist`, so no Node stage.

### 1.3 CI

One workflow: `.github/workflows/ci.yml`. Triggers: push to `main`, `pull_request`. `permissions: contents: read`.
Single job on `ubuntu-latest` only: checkout, setup-go (`go-version-file: go.mod`, `GOTOOLCHAIN=local`),
setup-node 22, then `make ci`. All actions SHA-pinned. `.github/dependabot.yml` exists.

`make ci` = `fmt-check build vet staticcheck govulncheck test e2e-p95 openapi-lint`.
- `test` uses `go test -race` when gcc exists (so tests need cgo, the product does not).
- staticcheck/govulncheck/redocly are pinned in `tools/` (go.mod, package-lock.json).
- **Not run in CI:** `make ui-test` (typecheck, vitest, Playwright e2e, passkey journey). Not in `make ci`.
- **Guard:** `deploy/ci_test.go` fails the build if actions are not SHA-pinned, permissions are not least-privilege,
  the Go version does not come from `go.mod`, tools are installed unpinned, `tools/package-lock.json` lacks integrity,
  or dependabot misses an ecosystem. **Every new workflow in this spec must pass these tests** (SHA pins, explicit per-job `permissions`, no `@latest` installs). Note `deploy/sbom.sh` currently does `go install ...cyclonedx-gomod@latest` if absent: a conflict to resolve (pin it in `tools/`) when it is wired into release.
- No release, publish, scan, macOS or Windows workflow exists. No tags exist. `SECURITY.md`, `CODE_OF_CONDUCT.md` and a hand-maintained Keep-a-Changelog `CHANGELOG.md` (single `[Unreleased]` section) are on `main` (commit 1aa4bd2).

### 1.4 deploy/sbom.sh

- Purpose: CycloneDX SBOM for the binary, plus optionally the image.
- Inputs: env `VERSION` (default `0.0.0-dev`), optional env `IMAGE` (ref, with digest ideally).
- Steps: builds `./cmd/tailvault` with `CGO_ENABLED=0 -trimpath -X main.Version`, runs `cyclonedx-gomod bin -json -licenses=false`
  (installs it with `@latest` if missing), and with `IMAGE` set and `syft` present runs `syft $IMAGE -o cyclonedx-json`.
- Outputs: `deploy/sbom/tailvault.cdx.json` (committed today) and `deploy/sbom/image.cdx.json`.
- Gaps for release: host-arch only, only one binary, `-licenses=false`, a committed generated artifact will go stale, no signing/attachment.

### 1.5 UI test setup

`ui/` (React 19 + Vite). Scripts in `ui/package.json`: `typecheck` (`tsc -b`), `test` (`vitest run`), `e2e` (Playwright),
`e2e:journey` (`playwright.journey.config.ts`, sign-in/passkey). `make ui-test` chains them with `npx playwright install chromium`.
`make ui` builds to `internal/ui/dist`, which is committed. Release must not rebuild the UI: it must verify the committed dist is current (rebuild-and-diff, see 5.4).

### 1.6 OpenAPI

`api/openapi.yaml` (OpenAPI 3.1 source of truth), embedded via `api/spec.go`, plus `api/policy.schema.json`. Linted by `make openapi-lint` (redocly, `redocly.yaml`).
Release should attach `openapi.yaml` as an asset, version-stamped.

### 1.7 Docs-drift tests

`cmd/tailvault/docs_drift_test.go` (plus `docs_test.go`, `docs_help_test.go`, `docs_s29_test.go`) runs in `go test`:
`TestDriftCommandsAreTaughtToAgents`, `TestDriftLLMSHasEveryErrorCode`, `TestDriftEveryRouteIsInOpenAPI`,
`TestDriftReadmeLinksEveryGuide`, `TestDriftNewDocsAreClean`, and flag-help checks. **Consequence:** any new CLI subcommand/flag (e.g. a richer `version`) must keep docs/help in sync, or these fail. Any new doc page must be linked from the README.

### 1.7a Existing OSS-1 gitleaks / denylist check

**Exists on `main`** (commits 096d5c6, 61db95c): workflow `.github/workflows/leak-gate.yml` (job `leak-gate`) running `make leakcheck-test`, `make leakcheck-gitleaks`
(gitleaks pinned in `tools/go.mod`, config `.gitleaks.toml`, full history), `scripts/leak-generic.sh` (generic ts.net/CGNAT check) and `scripts/leak-denylist.sh`
(private denylist, skipped when none is configured; a committed `.leak-denylist` fails). Guard test: `deploy/leakgate_test.go`; docs in `docs/ci.md`.
The release workflow `needs:` this gate (reuse via `workflow_call`, or re-run `make leakcheck`); the CI workflow must not duplicate it.

## 2. Target build matrix

Reality check: since CLI, agent, server and keyd are one binary, "CLI/agent on 3 OSes, server/keyd linux-only" cannot be expressed as separate
artifacts today. Verified with `CGO_ENABLED=0 go build ./cmd/tailvault` (go 1.27.4, linux/amd64 host):

| GOOS/GOARCH | Builds today? |
|---|---|
| linux/amd64, linux/arm64 | yes |
| darwin/amd64, darwin/arm64 | yes |
| windows/amd64, windows/arm64 | **no**: `internal/keyd` -> `go-tpm/tpm2/transport/linuxtpm` and `linuxudstpm` are linux-only |

cgo: **not required** for any target. The product depends on `modernc.org/sqlite` (pure Go), so `CGO_ENABLED=0` cross-compiles everywhere with no C toolchain.
cgo is only needed for `go test -race` (tests, not shipping). Cross-compile is therefore feasible from a single linux runner.
The build-test matrix still needs native runners (macOS, Windows) for `go test`, because cross-compiling does not prove the tests pass there.

### D0: Binary layout (DECIDE)

| Option | Description | Tradeoffs |
|---|---|---|
| **A (recommended)** | Keep one `tailvault` binary. Add `//go:build linux` / `!linux` split in `internal/keyd` so TPM sealing is compiled only on linux; on other OSes `tailvault keyd` and TPM modes return a clear "linux only" error. Ship it for all 6 targets. The server subcommand works wherever it compiles but is **documented and container-supported on linux only**. | Smallest change; one artifact set, one doc story; matches the existing docs and Dockerfile. Windows/darwin users get server code they should not run. |
| B | Split into `tailvault` (CLI+agent, all OSes) and `tailvault-server` (server+keyd, linux). | Honest matrix and smaller client download. Large churn: docs-drift tests, Dockerfile, compose, systemd unit, every doc example, MCP config. Two ldflags targets. |
| C | Ship the single binary for linux only. | No work. Excludes macOS/Windows agent users, which is the stated goal. |

Implementation note for A. **Owner: the goreleaser task.** No keyd card exists and the split is a prerequisite for its acceptance, so it is explicitly permitted
to edit `internal/keyd` **only** for the `//go:build linux` / `!linux` TPM split (a stub returning a clear "linux only" error on other OSes; no behaviour change on linux),
and must do that first, before the goreleaser config. Confirm only `internal/keyd` carries linux-only imports; also run `go vet` with `GOOS=windows` to check file-permission
and unix-socket code in CLI/agent paths. The CI task depends on that change for its windows build jobs; it rebases on it or stubs the windows job until it lands. Archive naming below assumes A.

**How the downstream cards' wording maps onto this:** the cards say "4 binaries; CLI/agent on 3 OSes, server/keyd linux-only". Under A there is **one** binary
(`tailvault`, containing CLI, agent, server and keyd) built for **6 targets**: linux, darwin, windows x amd64, arm64. "All 4 binaries for the full matrix" is satisfied by
6 archives each containing `tailvault` (`tailvault.exe` on windows), plus a snapshot `tailvault version` run on the native-arch artifact. "Server/keyd linux-only" means *supported and documented*
on linux only (container image, systemd unit); on darwin/windows `tailvault keyd` exits with the linux-only error. Under option B the cards would be judged literally (2 binaries); that applies only if the user picks B.

Resulting release artifacts under A:

| Artifact | Targets |
|---|---|
| `tailvault_<version>_<os>_<arch>.tar.gz` (`.zip` on windows) | linux, darwin, windows x amd64, arm64 |
| Container image `ghcr.io/<org>/tailvault:<version>` | linux/amd64 + linux/arm64 multi-arch manifest |
| `checksums.txt` (+ `.sig`/`.pem` or bundle) | all |
| `tailvault_<version>.cdx.json` per archive (and image SBOM) | all |
| `openapi.yaml` | n/a |

## 3. Version output and ldflags (defined, not a DECIDE)

### 3.1 ldflags variables

Keep the current variable and add two, all in `package main` of `cmd/tailvault`:

```
-X main.Version=<semver without leading v>
-X main.Commit=<full git sha>
-X main.Date=<RFC 3339 UTC build date, from commit time for reproducibility>
```

Defaults: `Version="dev"`, `Commit="unknown"`, `Date="unknown"`. Fallback: if `Version=="dev"` and `debug.ReadBuildInfo()` has a
module version (`go install ...@vX.Y.Z`) or `vcs.revision`/`vcs.time`, use those. Standard link flags: `-s -w -trimpath`.
The Dockerfile gets `ARG VERSION COMMIT DATE` and the same three `-X` flags. `deploy/sbom.sh` passes the same.

### 3.2 `tailvault version` output

Human format (one line, stable, greppable):

```
tailvault 0.3.0 (commit 1a2b3c4d5e6f, built 2026-12-01T10:00:00Z, go1.27.4 linux/amd64)
```

- Commit shortened to 12 chars for display; full SHA in JSON. `+dirty` is appended to the commit when `vcs.modified` is true.
- `--json` (superset; the existing `version` key is **kept** for compatibility):

```json
{"version":"0.3.0","commit":"<40-hex>","date":"2026-12-01T10:00:00Z","go":"go1.27.4","os":"linux","arch":"amd64"}
```

- Uses `contract.BinaryName`. The server reports the same struct from its health/info endpoint (if it has one; if the OpenAPI changes, the drift tests require docs to follow).
- Needs an update to `docs` command table and `--help` text; the drift tests catch omissions.

### 3.3 Release trigger

`.github/workflows/release.yml`, `on: push: tags: ['v*']`. A tag filter of `v*` also matches `vbad`; the first job
validates the tag against `^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$` and fails otherwise. Prerelease tags (`-rc.1`) publish as GitHub prereleases and do not move `latest`.
Also: tag must point at a commit reachable from `main`; release `needs:` the full CI (reuse `ci.yml` via `workflow_call`) and the OSS-1 `leak-gate`.
Job-level permissions only (`contents: write`, `packages: write`, `id-token: write`, `attestations: write` granted only on the publish job). Add `workflow_dispatch` with `dry_run` (goreleaser `--snapshot`) for rehearsal.

## 4. DECIDE items

Format: **DECIDE-n**, options, **Recommendation**, tradeoffs. (D0 is in section 2.)

### DECIDE-1: Release tool
| Option | Tradeoffs |
|---|---|
| **goreleaser (recommended)** | One config for cross-build, archives, checksums, SBOM (syft), cosign signing, multi-arch docker, changelog. De facto Go standard; handles `mod_timestamp`. New dependency: pin the action by SHA and the goreleaser version in `tools/`. Docker multi-arch with the repo's digest-pinned distroless needs `dockers_v2`/buildx config; keep the Dockerfile as source of truth and have goreleaser reuse it. |
| Hand-written workflow (matrix + `go build` + `gh release`) | No new tool, fully visible, passes `ci_test.go` trivially. You hand-roll checksums, SBOMs, manifests, and changelog: more code, more bugs. |
| ko / Makefile + docker buildx | Good for image only; does not cover archives. |

### DECIDE-2: GitHub org and image name
Use the placeholder `ghcr.io/<org>/tailvault` everywhere in the spec and templates. Tradeoffs: the Go module path is `github.com/ffl-labs/tailvault`;
if `<org>` differs, either rename the module (large mechanical change, breaks `go install` path until done) or keep the vanity module path and only change the repo/image.
**Recommendation:** decide `<org>` first; if it is not `tailvault`, rename the module in a single dedicated card before the first tag, because renaming after a tag is a breaking change for anyone importing or installing it.
Also confirm repo and package visibility (ghcr packages default private: set public on first push). Image tags: `<version>`, `<major>.<minor>` (stable only), `latest` (stable only), and always pin by digest in docs and compose.

### DECIDE-3: CodeQL vs gosec vs both
| Option | Tradeoffs |
|---|---|
| CodeQL only | Free for public repos, dataflow analysis, native code-scanning UI. Slower (several minutes); Go support good; misses some Go-specific lint rules. Also scans the TS in `ui/`. |
| gosec only | Fast, Go-specific rules, easy. Pattern-based, noisier, no dataflow, no TS. |
| **Both (recommended)** | CodeQL for `go` and `javascript-typescript`; gosec with SARIF upload. Overlap is modest, cost is CI time. Every new finding must be fixed or have a justified suppression; for a secrets vault the extra signal is worth it. staticcheck and govulncheck already run in `make ci`. |

Weekly scheduled run in addition to PR + main. CodeQL actions need SHA pins and `security-events: write` on that job only (satisfies `TestCIPermissionsLeastPrivilege`; verify). Not a release blocker initially (avoid blocking on pre-existing findings): first run triages to zero, then it becomes required.

### DECIDE-4: Semver policy
**Recommendation:** SemVer 2.0.0, tags `vX.Y.Z`.
- **Pre-1.0 (0.y.z):** breaking changes allowed in a **minor** bump only (0.3 -> 0.4), never in a patch; every breaking change is listed under "Breaking" in release notes with migration steps. Patch = fixes only.
- **1.0 criteria:** the surfaces below are documented and tested; on-disk migrations proven by the restore drill; the security review in `docs/security/REPORT.md` has no open critical/high findings; two consecutive minor releases without an unplanned break.
- **What counts as breaking** (after 1.0: major bump; before 1.0: minor bump + notes):
  1. **CLI**: removing/renaming a command or flag, changing a flag's meaning/default, changing exit codes or `--json` field names/types. Adding commands/flags/JSON fields is not breaking.
  2. **HTTP API** (`api/openapi.yaml`): removing/renaming a path, field or error code, tightening validation, changing auth semantics. Adding optional fields/endpoints is not breaking. Error `type` URIs (`https://tailvault/errors/...`) are part of the API.
  3. **Config**: env var (`TAILVAULT_*`) removal/rename or changed default, policy file schema (`api/policy.schema.json`) tightened, compose/systemd contract changes.
  4. **On-disk / data format**: SQLite schema, audit-log chain format and HKDF label (`tailvault/audit/v1`), backup/recovery-kit format, key-wrap formats. **Rule:** a newer version must read data written by every release since the last major (or all 0.x after a 1.0); migrations are forward-only and automatic but must be preceded by an automatic backup; **downgrade is unsupported** unless the notes say otherwise. A change that cannot migrate forward is breaking and needs a major (minor pre-1.0) and a documented manual procedure.
  5. **Not covered by semver:** the embedded UI's visuals, internal Go packages (`internal/`, not importable anyway), log text.
- **Deprecation:** mark deprecated in release notes and `--help`/API `deprecated: true`; emit a warning on use (stderr for CLI, `Deprecation` header for API); keep for at least **2 minor releases (pre-1.0) / 1 major (post-1.0)** before removal; removal is itself listed as breaking. Security fixes may break immediately with an advisory.
- Support: only the latest minor receives fixes pre-1.0. `SECURITY.md` already exists on `main`; before the first tag, check it states this supported-versions policy and that its contact is the real private channel (placeholder until the user supplies it).

### DECIDE-5: Conventional-commit enforcement
| Option | Tradeoffs |
|---|---|
| **PR-title check only (recommended)** | Squash-merge makes the PR title the commit; one lightweight action (SHA-pinned). Contributors are not forced to rewrite local commits. Needs squash-merge as the only merge method. |
| commitlint on every commit | Strict history; annoys first-time contributors, fights rebase workflows. |
| No enforcement | Zero friction, but the changelog (DECIDE-6) degrades. |

Note: the public repository starts from one fresh squashed commit, so the internal `S<n>:`/`SEC-<n>:`/`DOCS-2:` prefixes from AGENTS.md do not appear in public history and need no changelog mapping. Conventional commits apply from the cut-over on, and the changelog starts at the first tag. Only PR titles on `main` are checked.

### DECIDE-6: Changelog tool
| Option | Tradeoffs |
|---|---|
| **goreleaser changelog for release notes + hand-curated `CHANGELOG.md` (recommended)** | Release notes are generated in the release job, grouped by `feat`/`fix`/etc., zero extra tools. The committed `CHANGELOG.md` (Keep a Changelog, already on `main`) stays human-written, because tools cannot judge format/on-disk breaks (D4). |
| git-cliff | Better formatting, writes a committed `CHANGELOG.md`, offline-capable. Extra tool/config to pin. |
| release-please | Opens release PRs, bumps versions, writes CHANGELOG. Powerful but owns the versioning flow and requires strict conventional commits; conflicts with a tag-driven goreleaser flow unless carefully combined. |

**How they coexist (recommended).** `CHANGELOG.md` is the human source of truth and is **not** generated or rewritten by a tool. Contributors add entries under `[Unreleased]`.
At release time the release PR (human, per `docs/RELEASING.md`) renames `[Unreleased]` to `[X.Y.Z] - <date>`, adds a fresh empty `[Unreleased]` and compare links; the tag is cut from that commit.
goreleaser's generated notes (commit-based, conventional groups) form the body of the GitHub release, prefixed (`release.header`) with that version's `CHANGELOG.md` section so breaking changes and migration links
always appear. The release workflow fails if the tag's version has no `CHANGELOG.md` section. The goreleaser task therefore must **not** overwrite `CHANGELOG.md`: it adds the goreleaser `changelog:` config and that check,
and edits `CHANGELOG.md` only to keep its header/links valid. Alternative if the user prefers machine-written files: git-cliff regenerating `CHANGELOG.md` in the release PR, at the cost of the curated breaking-changes narrative.

### DECIDE-7: Keyless cosign via GitHub OIDC
**Recommendation: yes.** Sign `checksums.txt` (blob, bundle format) and the container image digest with cosign keyless (Fulcio cert bound to the workflow identity `https://github.com/<org>/tailvault/.github/workflows/release.yml@refs/tags/v*`, Rekor log). Needs `id-token: write` on the publish job only.
Tradeoffs: no long-lived key to guard or leak (strong fit for a secrets vault) and verifiable by anyone; but it depends on public Sigstore infrastructure availability, and the signed identity is tied to the repo/workflow name (a repo rename or transfer changes it, so document the exact `cosign verify` command with `--certificate-identity-regexp` and `--certificate-oidc-issuer https://token.actions.githubusercontent.com`). Alternative (key-based cosign or GPG) is rejected: requires secret key storage and rotation. Add `docs/VERIFYING.md` (owner: the signing task; link from README to satisfy the drift test).

### DECIDE-8: SLSA provenance
| Option | Tradeoffs |
|---|---|
| **actions/attest-build-provenance (recommended)** | First-party, simple; produces SLSA build provenance attestations stored in GitHub; verify with `gh attestation verify`. Roughly SLSA Build L2 (L3 achievable when built in a reusable workflow). Needs `attestations: write`, `id-token: write`. Ties verification to GitHub. |
| slsa-framework/slsa-github-generator | SLSA L3 with an isolated reusable-workflow builder, `.intoto.jsonl` verified with `slsa-verifier`. Referenced by tag, **not SHA** (builder verification requires the tag) which conflicts with `TestCIActionsPinnedToSHA` and needs a justified exception. Heavier. |
| None | Cosign signatures only. |

Container image gets its own attestation pushed to the registry (`push-to-registry: true`).

### DECIDE-9: SBOM format
| Option | Tradeoffs |
|---|---|
| **CycloneDX (recommended, status quo)** | Already produced by `deploy/sbom.sh` (cyclonedx-gomod) and committed; security-tool friendly (Dependency-Track, grype). |
| SPDX | License-compliance and government/procurement preference; GitHub dependency graph and attest-build-provenance SBOM attestation accept it. |
| Both | goreleaser+syft can emit both cheaply; double the assets. |

**Recommendation:** CycloneDX JSON as the canonical SBOM; add SPDX only if the user has a consumer asking. Generate per-archive and for the image, attach to the release, and also attest (`actions/attest-sbom`). Stop committing `deploy/sbom/tailvault.cdx.json` (it goes stale): generate in CI and keep `deploy/sbom.sh` as the local entry point, with `cyclonedx-gomod` and `syft` pinned (no `@latest`). `-licenses=false` should be revisited so license data is included.

### DECIDE-10: Reproducible builds
**Recommendation:** all three:
1. `CGO_ENABLED=0`, `-trimpath`, `-ldflags "-s -w -buildid= ..."`, `-buildvcs` as default; fixed `GOTOOLCHAIN=local` and Go version pinned from `go.mod` (already enforced in CI).
2. goreleaser `mod_timestamp: "{{ .CommitTimestamp }}"`, archive file mtimes the same, and `Date` ldflag derived from the commit timestamp (never `now`), `SOURCE_DATE_EPOCH` exported to the Docker build with buildx `--output rewrite-timestamp=true`.
3. A `reproduce` job after release: a second runner rebuilds the tag and compares SHA-256 of every binary and the image digest. Fails the workflow (and flags the release) on mismatch. It starts as non-blocking for the first release, then blocking.
> **Note (2026-12-29):** the post-release `reproduce` job (item 3) was removed from `release.yml`; CI's `repro` job already proves reproducible builds on every push, and `scripts/reproduce-release.sh` stays as a manual check of a published release. The release workflow also skips its CI re-run when the tagged commit already passed `ci.yml` as a `push` run on `main` (job `ci-check`, fails closed). See `docs/RELEASING.md`.

Tradeoffs: strong supply-chain claim for a vault; cost is CI time and some friction (the image build must be reproducible too: digest-pinned bases already help, `apt`-free distroless helps). Archive reproducibility (tar/zip ordering, mtime) is goreleaser-handled; Docker layer timestamps are the hardest part and may need to be scoped to binaries only in v1. **Recommendation fallback:** binaries-only comparison in v1, image later.

### DECIDE-11: Packaging scope
| Package | Recommendation | Rationale |
|---|---|---|
| Archives (tar.gz/zip) + checksums | **In** | baseline |
| Container image (ghcr, multi-arch) | **In** | the supported way to run the server |
| Homebrew tap | **Out of v1**, revisit post-1.0 | needs a separate tap repo and token/app; pairs with the CLI/agent audience on macOS. goreleaser can add it later without redesign |
| scoop | **Out of v1** | same as above for Windows; also depends on D0 resolving windows support |
| deb/rpm (nfpm) | **Out of v1** | the server runs from the container or the documented systemd unit (`deploy/tailvault-keyd.service`); distro packages imply a support burden and a postinstall story for keyd |
| `go install` | Supported for the CLI, version via build info fallback | free |

### DECIDE-12: License (DECIDED: Apache-2.0)

**Decided by the user: Apache-2.0**, with the name Tailvault. The decision record is `docs/decisions/oss-license-and-name.md`; this spec does not re-open it.
Downstream cards use `Apache-2.0` as the SPDX id: the Dockerfile/OCI `org.opencontainers.image.licenses` label, goreleaser metadata, SBOM metadata and README.
A small follow-up card adds `LICENSE` and `NOTICE` (plus a third-party notices file, for bundled dependencies). The only placeholder is `<copyright holder>`, to be supplied by the user. Adding `LICENSE` is **not** a gate for the implementation cards; it must exist before the first public tag.

## 5. Implementation plan for downstream cards

Dependencies: none on sign-off (cards proceed on recommendations, see the top). Mapping of the work onto the real board cards:

| Card | Scope (from this spec) |
|---|---|
| **goreleaser** + version + changelog | (1) **First:** the `internal/keyd` linux-only build-tag split (D0=A) and `go vet` for all six GOOS/GOARCH. (2) Version plumbing: `Version`, `Commit`, `Date` ldflags, `version` output and `--json` (section 3), `ReadBuildInfo` fallback, unit test, Dockerfile `ARG`s for the same flags, `deploy/sbom.sh` pass-through, drift/help updates. (3) `.goreleaser.yaml`: one build id `tailvault`, 6 targets, `CGO_ENABLED=0`, `-trimpath`, `mod_timestamp`, archives (zip on windows), `checksums.txt`, `openapi.yaml` asset, goreleaser changelog config plus the `CHANGELOG.md` section check (D6; do not overwrite `CHANGELOG.md`), goreleaser pinned in `tools/`. (4) `docs/RELEASING.md` (semver D4, release steps incl. promoting `[Unreleased]`), commit-convention section in `CONTRIBUTING.md`, PR-title check (D5), local snapshot target. No signing, no image publish. |
| **container** | Multi-arch (linux/amd64, arm64) image to `ghcr.io/<org>/tailvault`, OCI labels (`source`, `version`, `revision`, `created`; `licenses` = `Apache-2.0`, replacing the current `NOASSERTION`), digest-pinned bases kept, tag scheme from D2. |
| **signing**, SLSA, SBOM | `release.yml` trigger and tag validation per 3.3 (this card owns the workflow file; the goreleaser task only supplies `.goreleaser.yaml`), cosign keyless (D7), `actions/attest-build-provenance` (D8), SBOM generation and attestation with pinned `cyclonedx-gomod`/`syft` (D9), reproduce job (D10), `docs/VERIFYING.md` with README link. |
| **CI** | OS matrix (ubuntu, macos, windows) for `go build`/`go test` (no `-race` where cgo is missing), six-target cross-compile check, `make ui-test` job (single Chromium), CodeQL + gosec (D3), release-time re-run of the existing `leak-gate` (OSS-1, already on `main`). Every workflow must keep `deploy/ci_test.go` green. Windows jobs depend on the keyd split in the goreleaser task. |
| Follow-up cards (not yet created) | `LICENSE`/`NOTICE` (Apache-2.0, `<copyright holder>`); module path rename if `<org>` differs from `tailvault` (D2); packaging only after 1.0 (D11). |
| Human steps | Rehearsal tag (`v0.0.0-rc.1` style) on a private fork or test repo: check artifacts, `cosign verify`, `gh attestation verify`, image digest, reproduce job. GitHub settings: tag protection for `v*`, required checks, ghcr visibility, squash-merge only, environment protection on the publish job. Confirm `<org>`, the cosign identity (D7) and the `SECURITY.md` contact. |

## 6. Constraints and hygiene

- No real hostnames, IPs, tailnet names, secret names/values in any release file, doc, or test fixture. Use `<org>` and, for tailnet examples, only `example.ts.net` and `100.64.0.x` (what `scripts/leak-generic.sh` and the leak gate allow). Release notes are generated from commit messages. The public repo starts from a squashed tree, so the commit-subject scan applies only to commits made after the cut-over.
- The release workflow must never print secrets and uses only `GITHUB_TOKEN` and OIDC, so no repository secrets are required (a deliberate property; Homebrew/scoop would add a token, another reason to defer D11).
- Never skip or weaken existing guards (`deploy/ci_test.go`, docs-drift tests, `securityaudit` PoCs).
- **tsnet default and single-operator v1 change nothing in this spec.** tsnet runs inside the same `tailvault` binary, so the build matrix, archives, image contents, entrypoint and default `CMD` are unchanged, and the supported-on-linux roles (server, keyd) are as in section 2. The checked-in `deploy/compose.yaml` still uses a Tailscale sidecar; this spec's cards only update the image reference there, and any compose change for tsnet belongs to the card that owns the deployment docs. Single-operator scope affects docs and support wording, not release artifacts.
