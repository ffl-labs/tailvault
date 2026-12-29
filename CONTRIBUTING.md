# Contributing to Tailvault

Thanks for helping. AI coding agents should also read [`AGENTS.md`](AGENTS.md).

## Reporting vulnerabilities

Do not open public issues for security problems. Follow [`SECURITY.md`](SECURITY.md)
for private disclosure.

## Prerequisites

- Go: the version in [`go.mod`](go.mod) (`go` directive) or newer.
- `make`, `git`, `gofmt`.
- `gcc` (optional): needed for `go test -race`. Without it `make test` runs without `-race`.
- Node and npm: only for `ui/`, OpenAPI linting and UI tests. `make ui-test` also downloads Chromium
  through Playwright.
- Tailscale: only for the live tailnet integration tests (two tailnet nodes; see below).

## Build and test

```sh
make build        # go build ./...
make test         # go test -race ./...
make ci           # everything CI runs: fmt-check, license-check, leakcheck, build, vet,
                  # staticcheck, govulncheck, test, e2e-p95, openapi-lint
make ui           # rebuild the embedded UI (internal/ui/dist is committed)
make ui-test      # UI typecheck, unit tests, Playwright e2e and sign-in/passkey journey
```

Offline `govulncheck`: `make govulncheck GOVULNCHECK_DB=file://<unzipped vulndb>`.

### CI jobs

CI runs on every pull request and on pushes to `main`. All actions are pinned to commit SHAs
(`deploy/ci_test.go` enforces it), every workflow's top-level `permissions` is `contents: read`, and the
exceptions are an explicit per-workflow, per-job allow-list in `deploy/ci_test.go` (code-scanning jobs
`security-events: write`, dependency-submission jobs `contents: write`, `pr-title` `pull-requests: read`,
the `release` job `contents`, `packages`, `id-token` and `attestations: write`), and Go modules are cached by `setup-go`.

| Workflow / job | What it runs | Fails when | Local |
|---|---|---|---|
| `ci` / `lint` | gofmt, SPDX license headers, staticcheck | unformatted code, a missing license header or a staticcheck finding | `make fmt-check license-check staticcheck` |
| `ci` / `govulncheck` | govulncheck (pinned in `tools/`) | a reachable known vulnerability | `make govulncheck` |
| `ci` / `test` | `CGO_ENABLED=1 go test -race -timeout 30m ./...` against a `postgres:18.3` service container (`TAILVAULT_TEST_PG_DSN`, used by `internal/lease/pg`), then the p95 broker-overhead gate | a test fails or a data race | `make test e2e-p95` |
| `ci` / `docs-drift` | the `TestDrift*` doc-drift tests | docs disagree with commands, error codes or OpenAPI routes | `go test -run '^TestDrift' ./cmd/tailvault` |
| `ci` / `build` | `go build` and `go vet` on ubuntu and Windows, amd64 | code that does not compile or vet on one OS | `GOOS=windows go vet ./...` |
| `ci-macos` / `build-macos` | `go build` and `go vet` on `macos-latest` with `GOARCH=amd64`; a separate workflow that is not a release gate and not called by `release` | code that does not compile or vet on macOS | `GOOS=darwin GOARCH=amd64 go vet ./...` |
| `ci` / `cross-build` | builds `cmd/tailvault` for linux, darwin and windows on amd64 and arm64 | a target does not compile | |
| `ci` / `ui` | `make ui-test`: typecheck, vitest, Playwright e2e, passkey journey (needs Go as well as Node: the journey runs `go run`) | any UI test fails | `make ui-test` |
| `ci` / `openapi` | redocly lint of `api/openapi.yaml` | a lint error | `make openapi-lint` |
| `ci` / `repro` | `scripts/repro-build.sh`: two `goreleaser build`s (the release flags, incl. commit and date) from two worktrees with separate build caches; compares sha256. A negative control (`REPRO_PERTURB=1`) must be detected. | hashes differ, or the control is not detected | `make repro` |
| `ci` / `ci` | Gate job: needs every other `ci` job and succeeds only if all of them succeeded. It is the required status check on `main`. | any `ci` job failed, was skipped or was cancelled | `make ci` |
| `leak-gate` | gitleaks over full history, generic `*.ts.net`/CGNAT check, private denylist hook ([`docs/ci.md`](docs/ci.md)) | a secret or homelab identifier is committed | `make leakcheck` |
| `dependency-submission` | submits the selected Go module versions to GitHub's dependency graph on pushes to `main` | tool error | |
| `code-scanning` / `codeql` | CodeQL for `go` and `javascript-typescript`; also weekly | tool error (findings go to the Security tab) | |
| `code-scanning` / `gosec` | gosec (pinned in `tools/`), SARIF uploaded to code scanning | tool error (findings go to the Security tab) | `make gosec` |
| `pr-title` | Conventional Commits check of the PR title (reads the event only) | the title is not conventional | |
| `release` | tag-gated release, see [`docs/RELEASING.md`](docs/RELEASING.md): tag format, tag reachable from `main`, `ci` and `leak-gate` green on the tagged commit (`ci` is skipped when that commit already passed `ci` on `main`, checked by the `ci-check` job); then GoReleaser, signing, attestations, image. A manual run is a dry run (`--snapshot`). | a bad tag, a commit outside `main`, a red `ci` or `leak-gate` | `make snapshot` |

The `ci` and `leak-gate` are also callable workflows: the `release` workflow runs both on the tagged commit before it publishes anything. The `leak-gate` denylist reads patterns from the `LEAK_DENYLIST` repository secret or an untracked
`.leak-denylist` file, never from committed values. The two code-scanning jobs are not blocking on
findings until the first triage reaches zero; then make them required checks in branch protection.
CodeQL and gosec upload SARIF, which needs a write token, so they are skipped on pull requests from
forks.

### Integration tests

Plain `go test ./...` runs the in-process suite, including `e2e/suite`, with fakes standing in for the
tailnet. Most tests that need real infrastructure are skipped unless enabled (see the table). Two
exceptions:

- **Postgres leases** (`internal/lease/pg`) download an embedded Postgres on first run, so a plain
  `go test ./...` needs network access (or a cached download) and **fails**, not skips, without it.
  Set `TAILVAULT_TEST_PG_DSN` to use your own disposable server instead, or `TAILVAULT_TEST_PG_SKIP=1`
  to skip these tests (e.g. offline).
- **SSH CA leases** (`internal/lease/sshca`) run a real `sshd` automatically when `sshd`, `ssh` and
  `ssh-keygen` are installed.

Gated tests:

| Test | Needs | Enable |
|---|---|---|
| tailnet WhoIs (`internal/identity`) | a real tailnet, node tagged for the test | `TAILVAULT_E2E_TAILNET=1` plus the `TAILVAULT_E2E_*_ADDR` variables described in the test |
| live two-node test (`TestLiveTwoNode` in `e2e/suite`) | deployed vault and a second tagged tailnet node | `TAILVAULT_E2E_LIVE_URL` (and `TAILVAULT_E2E_LIVE_PROFILE`); see [`e2e/README.md`](e2e/README.md) |
| TPM keyd (`internal/keyd`) | a real TPM2, or a software TPM (swtpm) | `TAILVAULT_E2E_TPM=1 go test ./internal/keyd -run TPM`; for swtpm also set `TAILVAULT_TPM_DEVICE` (see `e2e/tpm/swtpm-live.sh`) |
| security PoCs | nothing | `go test -tags securityaudit -run 'SecurityAudit|TestAudit' ./...` (fail while a finding is open) |

Use throwaway tailnets, databases and keys for these. Never point tests at production.

## Repository layout

| Path | Contents |
|---|---|
| `cmd/tailvault/` | the single binary: server, keyd and CLI subcommands |
| `internal/contract/` | frozen interfaces, shared types, error codes |
| `internal/fakes/` | in-memory fakes of the contract interfaces |
| `internal/<module>/` | one package per module (identity, authn, policy, crypto, store, broker, egress, lease, approval, audit, api, mcp, keyd, cli, backup, importer, ...) |
| `api/openapi.yaml` | OpenAPI 3.1 source of truth |
| `ui/` | React + Vite console; built output is committed in `internal/ui/dist` |
| `deploy/` | compose files, systemd units, tailnet policy snippet |
| `e2e/` | cross-module e2e and attack suite |
| `docs/` | [spec](docs/SPEC.md), addenda, security review, guides |
| `tools/`, `scripts/` | pinned build tools; helper scripts |

Each module owns its package. Keep changes inside the module you are changing, depend on
`internal/contract` interfaces, and test against `internal/fakes`. Changing a contract, the OpenAPI
document or an error code is allowed but must be minimal and explained in the commit message.

## Commits and pull requests

- Small, focused commits with an imperative subject, prefixed by the area, e.g.
  `broker: redact injected secret in error bodies`. Explain the why in the body.
- Commits that close a security finding name its ID from [`docs/security/REPORT.md`](docs/security/REPORT.md).
- Rebase on `main` before opening a PR; keep history linear.
- Before opening a PR, run `go build ./... && go vet ./... && go test -race ./...` (and `make ui-test`
  for `ui/` changes; `make ci` for broad changes).
- Fill in the [pull request template](.github/PULL_REQUEST_TEMPLATE.md).
- Never include secrets, real hostnames, IPs or tailnet names in code, tests, logs, issues or PRs.

## Changelog

User-visible changes (features, behaviour changes, fixes, security fixes, config or API changes) need
an entry under the `## [Unreleased]` heading of [`CHANGELOG.md`](CHANGELOG.md) (Keep a Changelog
format: Added, Changed, Fixed, Security, ...), in the same PR.

## Sign-off and license headers

Tailvault is licensed under the [Apache License 2.0](LICENSE) (`SPDX-License-Identifier: Apache-2.0`).
By contributing you agree that your contribution is licensed under the same terms (inbound = outbound,
Apache-2.0 section 5). There is no CLA.

**DCO.** Every commit must carry a `Signed-off-by:` line certifying the
[Developer Certificate of Origin](https://developercertificate.org/). Use `git commit -s`; to fix
earlier commits, `git rebase --signoff main`.

**License headers.** Every first-party `.go`, shell and Dockerfile source starts with:

```
// SPDX-License-Identifier: Apache-2.0
// Copyright <year> The Tailvault Authors
```

(`#` comments for shell and Dockerfiles). Run `make license-add` to add missing headers and
`make license-check` to verify; `make ci` and CI run the check. Generated files (for example sqlc
output), `testdata/`, vendored code and `internal/ui/dist` are exempt.
