SHELL := /bin/bash
export PATH := $(HOME)/.local/go/bin:$(HOME)/go/bin:$(PATH)

.PHONY: leakcheck leakcheck-gitleaks leakcheck-test drill ui ui-test ci build fmt-check vet staticcheck govulncheck test openapi-lint license-check license-add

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
