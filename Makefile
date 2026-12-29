SHELL := /bin/bash
export PATH := $(HOME)/.local/go/bin:$(HOME)/go/bin:$(PATH)

.PHONY: gosec repro leakcheck leakcheck-gitleaks leakcheck-test drill ui ui-test ci build fmt-check vet staticcheck govulncheck test openapi-lint license-check license-add headscale-test \
	goreleaser-check snapshot release-tools release-local-verify

ci: fmt-check license-check leakcheck build vet staticcheck govulncheck test e2e-p95 openapi-lint

build:
	go build ./...

fmt-check:
	@out="$$(gofmt -l cmd internal e2e 2>/dev/null)"; \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	go vet ./...

# Build-path tools are pinned in tools/go.mod (+ go.sum) and run from the module
# cache; no unpinned installs, and a tool that cannot run FAILS the build (SUPPLY-1, SUPPLY-9).
# SPDX header check (addlicense, pinned in tools/go.mod). `make license-add` writes missing headers.
license-check:
	scripts/license-files.sh --check

license-add:
	scripts/license-files.sh

staticcheck:
	go tool -modfile=tools/go.mod staticcheck ./...

# govulncheck honours only -db (not GOVULNDB); use file://<unzipped vulndb.zip> for offline runs.
GOVULNCHECK_DB ?= https://vuln.go.dev
govulncheck:
	go tool -modfile=tools/go.mod govulncheck -db $(GOVULNCHECK_DB) ./...

# -race needs cgo + a C compiler; use it when gcc is present.
test:
	@if command -v gcc >/dev/null; then CGO_ENABLED=1 go test -race -timeout 30m ./...; else echo "gcc not found: running tests without -race"; go test -timeout 30m ./...; fi

# SPEC §16 p95 broker overhead; measured without -race (the race detector inflates latency).
e2e-p95:
	go test -count=1 -run TestBrokerOverheadP95 ./e2e/suite/

# Rebuild the embedded UI (internal/ui/dist is committed so `go build` needs no Node).
ui:
	cd ui && npm ci && npm run build

ui-test:
	cd ui && npm ci && npm run typecheck && npm test && npx playwright install chromium && npm run e2e && npm run e2e:journey

# @redocly/cli is an exact-version, lockfile-pinned devDependency of tools/.
openapi-lint:
	npm ci --prefix tools --ignore-scripts
	tools/node_modules/.bin/redocly lint api/openapi.yaml

# Quarterly restore drill (SPEC §14); see scripts/restore-drill.sh for live-target mode.
drill:
	scripts/restore-drill.sh

# goreleaser, cosign, syft and cyclonedx-gomod are pinned in tools/go.mod (+ go.sum), like the other
# build tools. The release repo comes from GITHUB_REPOSITORY (GitHub Actions sets it; the defaults
# only make `check` and `snapshot` work on a clone without a GitHub remote).
GORELEASER_ENV = GITHUB_REPOSITORY=$${GITHUB_REPOSITORY:-example/tailvault} GITHUB_REPOSITORY_OWNER=$${GITHUB_REPOSITORY_OWNER:-example}

goreleaser-check:
	$(GORELEASER_ENV) go tool -modfile=tools/go.mod goreleaser check

# Builds the pinned cosign and syft (tools/go.mod) into bin/ for goreleaser's `signs:` and
# `sboms:` steps, which call them by name; bin/ goes on PATH for the targets below (release.yml does
# the same).
release-tools:
	go build -modfile=tools/go.mod -o bin/ github.com/sigstore/cosign/v3/cmd/cosign github.com/anchore/syft/cmd/syft

# Local release rehearsal: builds all six targets, archives, checksums and SBOMs into dist/ without
# tagging, publishing, signing or building the image (those need GitHub or docker; see
# docs/RELEASING.md). Works on a clean host: the pinned syft is built first.
snapshot: release-tools
	PATH="$(CURDIR)/bin:$$PATH" $(GORELEASER_ENV) go tool -modfile=tools/go.mod goreleaser release --snapshot --clean --skip=docker,sign,publish

# Local, offline rehearsal of the supply-chain artifacts: snapshot build (no docker, no
# publish), SBOMs, a throwaway-key signature standing in for keyless OIDC, then the verify
# commands. Does not prove the GitHub workflow; see docs/VERIFYING.md.
release-local-verify: release-tools
	PATH="$(CURDIR)/bin:$$PATH" scripts/release-local-verify.sh

# Leak gate (docs/ci.md). Part of `ci`, and also runs in its own workflow.
# gitleaks is pinned in tools/go.mod; the denylist step skips when no denylist is configured.
# Runs all three checks even if one fails; fails if any failed.
leakcheck:
	@rc=0; scripts/leak-gitleaks.sh || rc=1; scripts/leak-generic.sh || rc=1; scripts/leak-denylist.sh || rc=1; exit $$rc

# `leakcheck` (and so `ci`) scans the tracked tree with gitleaks, so it stays green on a
# repo whose old history predates the cleanup. The leak-gate workflow runs this target,
# the FULL-history scan.
leakcheck-gitleaks:
	scripts/leak-gitleaks.sh --history

leakcheck-test:
	scripts/leak-test.sh

# Headscale compatibility harness (docs/headscale.md): runs a pinned, checksummed Headscale and
# tests WhoIs, tags, ACLs and grants against it. Not part of `ci` (it downloads a release).
.PHONY: headscale-test
headscale-test:
	test/headscale/run.sh

# gosec is pinned in tools/go.mod. CI runs it with -no-fail and uploads SARIF (codeql.yml);
# locally it exits non-zero on findings.
gosec:
	go tool -modfile=tools/go.mod gosec -exclude-generated ./...

# Reproducible-build check (scripts/repro-build.sh): two goreleaser builds (the release flags) from two
# worktrees with separate build caches must give identical binaries. REPRO_PERTURB=1 is the negative control.
repro:
	TARGETS="linux/amd64 darwin/amd64 windows/amd64" scripts/repro-build.sh
