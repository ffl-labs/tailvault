#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Headscale compatibility harness (docs/headscale.md). Downloads a pinned Headscale
# release, verifies its SHA-256, and runs the build-tagged tests in
# internal/tailnet/headscale_test.go against a throwaway Headscale on 127.0.0.1.
# No docker, root or real tailnet is needed, and nothing leaves the machine apart
# from the one release download.
#
#   test/headscale/run.sh                 run everything, print the MATRIX lines
#   HEADSCALE_BIN=/path/to/headscale ...  use your own binary instead (pin check skipped)
#   TAILSCALED=/path TAILSCALE=/path ...  override the sidecar-mode binaries
#
# Sidecar-mode checks run when tailscaled and tailscale are on PATH (userspace
# networking, unprivileged); otherwise they are skipped with a message.
set -euo pipefail
cd "$(dirname "$0")/../.."
export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"
here=test/headscale
# shellcheck source=test/headscale/version.env
. "$here/version.env"

bin="${HEADSCALE_BIN:-}"
if [[ -z "$bin" ]]; then
  case "$(uname -s)/$(uname -m)" in
    Linux/x86_64) asset=linux_amd64 want=$HEADSCALE_SHA256_LINUX_AMD64 ;;
    Linux/aarch64 | Linux/arm64) asset=linux_arm64 want=$HEADSCALE_SHA256_LINUX_ARM64 ;;
    *) echo "headscale harness: no pinned binary for $(uname -sm); set HEADSCALE_BIN" >&2; exit 2 ;;
  esac
  cache="$here/.cache"
  bin="$cache/headscale_${HEADSCALE_VERSION}_${asset}"
  mkdir -p "$cache"
  if [[ ! -x "$bin" ]] || ! echo "$want  $bin" | sha256sum -c --status -; then
    echo "== downloading Headscale v$HEADSCALE_VERSION ($asset)"
    curl -fsSL -o "$bin.part" "https://github.com/juanfont/headscale/releases/download/v${HEADSCALE_VERSION}/headscale_${HEADSCALE_VERSION}_${asset}"
    if ! echo "$want  $bin.part" | sha256sum -c --status -; then
      rm -f "$bin.part"
      echo "headscale harness: SHA-256 mismatch for the downloaded binary; refusing to run it" >&2
      exit 1
    fi
    mv "$bin.part" "$bin"
    chmod +x "$bin"
  fi
fi

bin="$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")" # tests run from the package directory
export TAILVAULT_TEST_HEADSCALE_BIN="$bin"
tsd="${TAILSCALED:-$(command -v tailscaled || true)}"
tsc="${TAILSCALE:-$(command -v tailscale || true)}"
if [[ -n "$tsd" && -n "$tsc" ]]; then
  export TAILVAULT_TEST_TAILSCALED="$tsd" TAILVAULT_TEST_TAILSCALE="$tsc"
else
  echo "== tailscaled/tailscale not found: sidecar-mode checks will be skipped"
fi

echo "== $("$bin" version | head -1)"
go test -tags headscale -count=1 -timeout 15m -run 'TestHeadscale' -v ./internal/tailnet 2>&1 |
  tee "$here/.last-run.log" |
  grep -E 'MATRIX|^(---|ok|FAIL|PASS)|SKIP|rror' |
  sed -E 's/^ +[a-z_]+\.go:[0-9]+: //; s/MATRIX headscale version //'
exit "${PIPESTATUS[0]}"
