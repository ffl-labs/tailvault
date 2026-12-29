#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Reproducible-build check: build the release binary twice with the RELEASE build
# configuration (`goreleaser build`, so the same flags, ldflags and -X stamps incl. Commit
# and Date as a release) from two separate worktrees of HEAD, each with its own empty Go
# build cache, then compare SHA-256. Exit 1 on any mismatch.
#
#   scripts/repro-build.sh                                   # linux/amd64
#   TARGETS="linux/amd64 windows/amd64" scripts/repro-build.sh
#   REPRO_PERTURB=1 scripts/repro-build.sh                   # negative control: must FAIL
#
# Only committed content is built (HEAD). goreleaser is pinned in tools/go.mod and built once;
# the Go toolchain is the one on PATH (CI pins it from go.mod with GOTOOLCHAIN=local).
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

TARGETS=${TARGETS:-linux/amd64}
repo=$PWD
# goreleaser renders release.github from these even for `build`; GitHub Actions sets them.
export GITHUB_REPOSITORY=${GITHUB_REPOSITORY:-example/tailvault} GITHUB_REPOSITORY_OWNER=${GITHUB_REPOSITORY_OWNER:-example}

work=$(mktemp -d)
cleanup() {
  cd "$repo"
  for d in "$work"/src-*; do [ -d "$d" ] && git worktree remove --force "$d" 2>/dev/null || true; done
  chmod -R u+w "$work" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

# goreleaser itself is not under test: build it once with the normal cache.
go build -modfile=tools/go.mod -o "$work/goreleaser" github.com/goreleaser/goreleaser/v2

build() { # build <label> <target> <perturb>
  local label=$1 target=$2 perturb=$3
  local goos=${target%/*} goarch=${target#*/}
  local src="$work/src-$label-${goos}-${goarch}"
  git worktree add --detach -q "$src" HEAD
  (
    cd "$src"
    # Separate, empty build cache per build; the module cache is shared (go.sum verifies it).
    export GOCACHE="$work/gocache-$label-${goos}-${goarch}" GOOS=$goos GOARCH=$goarch
    mkdir -p "$work/out-$label-${goos}-${goarch}"
    [ "$perturb" = 1 ] && export GOFLAGS="${GOFLAGS:-} -gcflags=all=-N"
    "$work/goreleaser" build --snapshot --clean --single-target --skip=before --id tailvault \
      --output "$work/out-$label-${goos}-${goarch}/tailvault" >"$work/log-$label-${goos}-${goarch}" 2>&1 \
      || { cat "$work/log-$label-${goos}-${goarch}" >&2; exit 1; }
  )
  git worktree remove --force "$src"
}

rc=0
for t in $TARGETS; do
  slug=${t%/*}-${t#*/}
  build a "$t" 0
  build b "$t" "${REPRO_PERTURB:-0}"
  fa=$(ls "$work"/out-a-"$slug"/tailvault*)
  fb=$(ls "$work"/out-b-"$slug"/tailvault*)
  ha=$(sha256sum "$fa" | cut -d' ' -f1)
  hb=$(sha256sum "$fb" | cut -d' ' -f1)
  if [ "$ha" = "$hb" ]; then
    echo "repro: $t ok sha256=$ha"
  else
    echo "repro: $t MISMATCH a=$ha b=$hb" >&2
    rc=1
  fi
done
exit $rc
