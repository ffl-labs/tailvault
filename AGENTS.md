# AGENTS.md — guidance for AI coding agents

Tailvault is a broker-first secrets vault for AI agents that runs on a Tailscale network. Design:
[`docs/SPEC.md`](docs/SPEC.md). Human contributor guide: [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Build and test

Go version is pinned in `go.mod`. Node is only needed for `ui/`.

```sh
make build            # go build ./...
make vet              # go vet ./...
make fmt-check        # gofmt -l cmd internal e2e
make test             # go test -race ./... (falls back to no -race without gcc)
make ci               # fmt-check, license-check, leakcheck, build, vet, staticcheck, govulncheck, test, e2e-p95, openapi-lint
make ui               # rebuild the embedded UI into internal/ui/dist (commit the result)
make ui-test          # typecheck, unit, Playwright e2e and the sign-in/passkey journey
```

Minimum before handing work off: `go build ./... && go vet ./... && go test -race ./...`
(plus `make ui-test` for changes under `ui/`).

Memory-friendly settings on small machines: `export GOFLAGS=-p=2 GOMAXPROCS=2`. Run at most one
Playwright/Chromium instance at a time.

Build-path tools (staticcheck, govulncheck, redocly) are pinned in `tools/`. Run them through
`make`; do not `go install` them.

## Layout

```
cmd/tailvault/        single binary: server, keyd, CLI subcommands
internal/contract/    frozen interfaces, shared types, error-code enum
internal/fakes/       in-memory fakes of every contract interface
internal/<module>/    identity authn policy crypto store broker egress lease approval audit api mcp
                      keyd cli backup importer secretwrite unseal ui ...
api/openapi.yaml      OpenAPI 3.1 source of truth
ui/                   React + Vite app, built into internal/ui/dist and embedded with go:embed
deploy/               compose, systemd units, Helm chart, tailnet policy snippet, runbooks
e2e/                  cross-module e2e and attack suite
docs/                 spec, addenda, security review, guides
tools/                pinned build-tool module
scripts/              restore-drill.sh, leak-check scripts (`make leakcheck`), license helpers
```

Each module owns its own package directory. Don't reach into another module's internals; depend on
the interfaces in `internal/contract` and test against `internal/fakes`. If a contract, the OpenAPI
document or an error code must change, make the minimal change and explain it in the commit message.

## Code style and lint

- Idiomatic Go; `gofmt` clean; `go vet` and `staticcheck` clean.
- No CGO in the product (`modernc.org/sqlite`); the shipped binary builds with `CGO_ENABLED=0`.
  (`-race` in tests does need cgo and gcc.)
- Crypto uses the Go standard library and `golang.org/x/crypto` only, plus `filippo.io/age` for the
  recovery kit and `go-tpm` for keyd. Don't add other crypto dependencies.
- Errors returned to clients use the codes in `internal/contract` (RFC 9457-style problem bodies).
- `internal/ui/dist` is committed. After changing `ui/`, run `make ui` and commit the output.
- CI workflows are SHA-pinned; keep `deploy/ci_test.go` passing when editing `.github/`.
- New .go, shell and Dockerfile files need the SPDX header (`make license-add`); commits need DCO sign-off (`git commit -s`).

## Testing expectations

- Every behaviour change comes with a test. Prefer table tests; use the fakes for interfaces you
  don't own.
- Tests that need real infrastructure (a second tailnet node, Postgres, a TPM, sshd, Docker) must be
  gated behind a build tag or environment variable (for example `TAILVAULT_E2E_TAILNET=1`,
  `TAILVAULT_TEST_PG_DSN`, `TAILVAULT_E2E_TPM=1`). Never fake a pass; skip with a clear message.
- `zz_audit_fuzz_test.go` harnesses run in plain `go test` and must pass.
- `//go:build securityaudit` proofs of concept (`go test -tags securityaudit -run 'SecurityAudit|TestAudit' ./...`)
  fail while their finding is open. A change that closes a finding must make its PoC pass. Never weaken or
  delete a PoC.

## Secrets never appear in logs or tests

- Never log, print, or put in an error message a secret value, token, key, signature, cookie or
  recovery material. Log identifiers and fingerprints instead.
- Never commit real credentials, hostnames, IPs, tailnet names or secret names. Test data uses
  obviously fake values (`example-secret`, `vault.example.ts.net`, `100.64.0.1`).
- Tests that exercise redaction use a canary value and assert it is absent from every output channel,
  including the audit log.
- Secrets are not placed in command-line arguments or in MCP/`--json` output; leases return metadata,
  not values.

## Commits

Short imperative subject, optionally prefixed with the area (`broker: ...`). See `CONTRIBUTING.md`.
