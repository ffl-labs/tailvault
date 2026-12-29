#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Writes the CHANGELOG.md section for a version to .release-header.md, the
# prefix of the GitHub release notes (.goreleaser.yaml, release.header).
#
#   scripts/release-header.sh <version> [--require]
#
# --require (used for real releases): fail when CHANGELOG.md has no
# "## [<version>]" section. Without it (snapshots) a missing section yields an
# empty header. A pre-release (X.Y.Z-rc.N) falls back to the X.Y.Z section.
# CHANGELOG.md is hand-curated and never modified here.
set -euo pipefail
cd "$(dirname "$0")/.."

version="${1:?usage: release-header.sh <version> [--require]}"
version="${version#v}"
require="${2:-}"
out=.release-header.md

# Print the lines between "## [<version>]..." and the next "## [" heading.
section="$(awk -v v="$version" '
  /^## \[/ { if (on) exit; if (index($0, "## [" v "]") == 1) { on = 1; next } }
  on { print }
' CHANGELOG.md)"

# A release candidate (X.Y.Z-rc.N) without its own section uses the X.Y.Z
# section it is rehearsing, so the notes match what the final tag will ship.
base="${version%%-*}"
if [ -z "$(printf '%s' "$section" | tr -d '[:space:]')" ] && [ "$base" != "$version" ]; then
  section="$(awk -v v="$base" '
    /^## \[/ { if (on) exit; if (index($0, "## [" v "]") == 1) { on = 1; next } }
    on { print }
  ' CHANGELOG.md)"
fi

if [ -z "$(printf '%s' "$section" | tr -d '[:space:]')" ]; then
  if [ "$require" = "--require" ]; then
    echo "release-header: CHANGELOG.md has no non-empty '## [$version]' section; promote [Unreleased] first (docs/RELEASING.md)" >&2
    exit 1
  fi
  : >"$out"
  exit 0
fi
printf '%s\n' "$section" >"$out"
echo "wrote $out"
