#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Installs a `go` wrapper for the dependency-submission workflow.
#
#   scripts/go-mod-graph-shim.sh <dir>     (then put <dir> first in PATH)
#
# `go mod graph` lists the Go version itself as "go@1.x" and "toolchain@go1.x".
# actions/go-dependency-submission looks those up by bare name, matches every module
# whose path ends in /go, and stops when there is more than one. The wrapper drops
# those lines, which are not modules; every other go command passes through unchanged.
set -euo pipefail

dir="${1:?usage: go-mod-graph-shim.sh <dir>}"
real="$(command -v go)"
mkdir -p "$dir"
cat > "$dir/go" <<EOF
#!/usr/bin/env bash
set -euo pipefail
if [ "\$*" = "mod graph" ]; then
  "$real" mod graph | awk '\$2 !~ /^(go|toolchain)@/'
else
  exec "$real" "\$@"
fi
EOF
chmod +x "$dir/go"
