#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Generate the CycloneDX SBOM for the tailvault binary (Go module graph read from its
# build info, so it works in git worktrees and CI alike) and, when syft is available,
# for the built image. Output: deploy/sbom/.
#   deploy/sbom.sh                                                   # binary SBOM
#   IMAGE=ghcr.io/you/tailvault:1.0.0@sha256:... deploy/sbom.sh      # + image SBOM
# VERSION (default 0.0.0-dev) labels the main component; COMMIT and DATE are stamped into the binary.
#
# cyclonedx-gomod is pinned in tools/go.mod (+ go.sum) like the other build tools: nothing is
# fetched at a floating version and no unpinned binary is taken from PATH.
#
# Release SBOMs are NOT produced by this script: goreleaser (`sboms:` in .goreleaser.yaml) runs
# the pinned syft per archive, and release.yml attests the image SBOM (docs/VERIFYING.md).
# This script stays as the local, host-arch cyclonedx-gomod entry point.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"
out=deploy/sbom
mkdir -p "$out"
bin="$(mktemp)"
trap 'rm -f "$bin"' EXIT
CGO_ENABLED=0 go build -trimpath -ldflags "-X main.Version=${VERSION:-0.0.0-dev} -X main.Commit=${COMMIT:-unknown} -X main.Date=${DATE:-unknown}" -o "$bin" ./cmd/tailvault
go tool -modfile=tools/go.mod cyclonedx-gomod bin -json -licenses -version "${VERSION:-0.0.0-dev}" -output "$out/tailvault.cdx.json" "$bin"
echo "wrote $out/tailvault.cdx.json"
if [ -n "${IMAGE:-}" ]; then
  if command -v syft >/dev/null; then
    syft "$IMAGE" -o cyclonedx-json="$out/image.cdx.json"
    echo "wrote $out/image.cdx.json"
  else
    echo "syft not installed: skipping image SBOM (make release-tools builds the pinned one into bin/)" >&2
  fi
fi
