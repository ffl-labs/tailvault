#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Private denylist check. The patterns are the operator's real identifiers (tailnet
# name, tailnet IPs, username, home path, project/secret names, Dokploy compose id),
# so they are NEVER committed. They come from:
#   - $LEAK_DENYLIST  (CI secret; newline-separated PCRE regexes)
#   - .leak-denylist  (local, gitignored; same format; '#' comments allowed)
# Absent => skip with a warning (forks, contributors). Hits print file:line only,
# never the matched value or the pattern. Matching is case-insensitive.
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2
. scripts/leak-lib.sh
check_denylist_untracked || exit 1
pats=$(mktemp) || exit 2
chmod 600 "$pats"
trap 'rm -f "$pats" "$pats.clean"' EXIT
[ -n "${LEAK_DENYLIST:-}" ] && printf '%s\n' "$LEAK_DENYLIST" >>"$pats"
[ -f .leak-denylist ] && cat .leak-denylist >>"$pats"
# Drop comments/blank lines and CRs so an empty secret counts as absent.
tr -d '\r' <"$pats" | grep -Ev '^[[:space:]]*(#|$)' >"$pats.clean"
mv "$pats.clean" "$pats"
if [ ! -s "$pats" ]; then
  echo "leak-denylist: WARNING: no denylist configured (LEAK_DENYLIST unset, .leak-denylist missing); skipping" >&2
  [ -n "${GITHUB_ACTIONS:-}" ] && echo "::warning::leak-denylist skipped: no LEAK_DENYLIST secret"
  exit 0
fi
scan_patterns "$pats" "leak-denylist"
rc=$?
if [ "$rc" -eq 1 ]; then
  echo "leak-denylist: FAIL: homelab-identifying string committed (values intentionally not shown)." >&2
elif [ "$rc" -eq 0 ]; then
  echo "leak-denylist: ok"
fi
exit "$rc"
