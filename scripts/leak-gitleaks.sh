#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Runs gitleaks and prints a redacted list (never the secret value). Exit 0 clean,
# 1 findings, 2 error.
#
#   leak-gitleaks.sh            scan the tracked tree (what `git archive` would publish).
#                               Used by `make leakcheck` / `make ci`: it does not depend on
#                               pre-cutover history, so it stays green on the private repo.
#   leak-gitleaks.sh --history  scan the FULL git history (`gitleaks git`). Used by the
#                               leak-gate workflow (`make leakcheck-gitleaks`); expected
#                               red on a repo whose history predates the cleanup.
set -u
mode=tree
case "${1:-}" in
  "") ;;
  --history) mode=history ;;
  --tree) mode=tree ;;
  *) echo "usage: leak-gitleaks.sh [--tree|--history]" >&2; exit 2 ;;
esac
cd "$(git rev-parse --show-toplevel)" || exit 2
rep=$(mktemp) || exit 2
snap=
trap 'rm -f "$rep"; [ -n "$snap" ] && rm -rf "$snap"' EXIT
gl() { go tool -modfile=tools/go.mod gitleaks "$@"; }

if [ "$mode" = history ]; then
  gl git --config .gitleaks.toml --redact --no-banner \
    --report-format json --report-path "$rep" . >/dev/null 2>&1
  rc=$?
else
  # Snapshot of the tracked files in the working tree (ignored/untracked files such as
  # node_modules or .env are not part of what is published, so they are not scanned).
  snap=$(mktemp -d) || exit 2
  git ls-files -z | tar --null -T - --ignore-failed-read -cf - 2>/dev/null | tar -xf - -C "$snap" || exit 2
  gl dir --config .gitleaks.toml --redact --no-banner \
    --report-format json --report-path "$rep" "$snap" >/dev/null 2>&1
  rc=$?
fi
if [ "$rc" -eq 0 ]; then echo "leak-gitleaks ($mode): ok"; exit 0; fi
if [ "$rc" -ne 1 ] || [ ! -s "$rep" ]; then echo "leak-gitleaks: error running gitleaks (rc=$rc)" >&2; exit 2; fi
if [ "$mode" = history ]; then
  jq -r '.[] | "leak-gitleaks: \(.RuleID) \(.File):\(.StartLine) \(.Commit[0:12])"' "$rep" | sort -u
else
  jq -r --arg s "$snap/" '.[] | "leak-gitleaks: \(.RuleID) \(.File | ltrimstr($s)):\(.StartLine)"' "$rep" | sort -u
fi
echo "leak-gitleaks ($mode): FAIL: $(jq length "$rep") finding(s); values redacted" >&2
exit 1
