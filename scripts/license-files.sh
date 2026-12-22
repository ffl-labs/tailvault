#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors
#
# Add (default) or check (--check) the SPDX license header on first-party Go, shell and Dockerfile
# sources. Generated files ("Code generated ... DO NOT EDIT"), testdata, vendored code, node_modules
# and the embedded UI build output are skipped.
set -euo pipefail
cd "$(dirname "$0")/.."
mode=()
[ "${1:-}" = "--check" ] && mode=(-check)
exec go tool -modfile=tools/go.mod addlicense "${mode[@]}" \
  -f scripts/license-header.tmpl -c "The Tailvault Authors" -y 2026 \
  -ignore '**/testdata/**' -ignore '**/node_modules/**' -ignore 'vendor/**' \
  -ignore 'internal/ui/dist/**' -ignore 'ui/**' -ignore 'tools/**' \
  -ignore '**/*.yaml' -ignore '**/*.yml' -ignore '**/*.json' -ignore '**/*.md' \
  -ignore '**/*.txt' -ignore '**/*.py' -ignore '**/*.sql' -ignore '**/*.golden' \
  -ignore '**/*.service' -ignore '**/*.conf' -ignore '**/*.kdbx' -ignore '**/*.toml' \
  .
