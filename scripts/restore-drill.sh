#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Tailvault restore drill (SPEC §14) — run quarterly, and in CI.
#
# Mode 1 (default, no infrastructure): runs the automated drill suite. It builds
#   a real vault + keyd, snapshots it, then restores (a) with keyd and (b) with
#   the recovery kit only after keyd is "destroyed", verifying audit and secrets.
#
# Mode 2 (live): restores the newest real snapshot into a scratch directory and
#   checks it, proving the backups you actually have are restorable.
#     TV_DRILL_TARGET=s3://bucket/prefix?endpoint=...   (or dir:/path, restic:repo)
#     TV_DRILL_KIT_FILE=/path/to/kit.txt                (kit-only path; recommended)
#     TV_DRILL_KEYD=https://keyd...                     (keyd path; optional)
#     TV_DRILL_MAX_AGE_HOURS=3                          (fail if newest snapshot is older)
#   S3 credentials / RESTIC_PASSWORD come from the environment as usual.
#
# Exit status 0 = drill passed.
set -euo pipefail
export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"
cd "$(dirname "$0")/.."

if [[ -z "${TV_DRILL_TARGET:-}" ]]; then
  echo "== restore drill (self-contained) =="
  go test -race -count=1 -v ./internal/backup/ ./cmd/tailvault/ \
    -run 'TestRestoreNewVMWithKeyd|TestRestoreRecoveryKitOnlyKeydDestroyed|TestRestoreKitThenRewrapToNewKeyd|TestRestoreRejectsTamperedAuditChain|TestBackupRestoreCLI'
  echo "== drill passed =="
  exit 0
fi

echo "== restore drill (live target) =="
if [[ -z "${TV_DRILL_KIT_FILE:-}" && -z "${TV_DRILL_KEYD:-}" ]]; then
  echo "set TV_DRILL_KIT_FILE and/or TV_DRILL_KEYD" >&2; exit 2
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
bin="$work/tailvault"
go build -o "$bin" ./cmd/tailvault

args=(restore --json --from "$TV_DRILL_TARGET" --db "$work/restored.db")
[[ -n "${TV_DRILL_KEYD:-}" ]] && args+=(--keyd "$TV_DRILL_KEYD")
[[ -n "${TV_DRILL_KIT_FILE:-}" ]] && args+=(--kit-file "$TV_DRILL_KIT_FILE")
out="$(TAILVAULT_KEYD_URL= "$bin" "${args[@]}")" || { rc=$?; echo "DRILL FAILED: restore exited $rc: $out" >&2; exit "$rc"; }
echo "$out"

grep -q '"audit_verified":true' <<<"$out" || { echo "DRILL FAILED: audit did not verify" >&2; exit 1; }

snap="$(sed -n 's/.*"snapshot_time":"\([^"]*\)".*/\1/p' <<<"$out")"
max_h="${TV_DRILL_MAX_AGE_HOURS:-3}"
age_h=$(( ( $(date +%s) - $(date -d "$snap" +%s) ) / 3600 ))
if (( age_h > max_h )); then
  echo "DRILL FAILED: newest snapshot is ${age_h}h old (limit ${max_h}h) — hourly backups are not running" >&2
  exit 1
fi

if [[ -n "${TV_DRILL_KIT_FILE:-}" ]]; then
  "$bin" recovery verify --db "$work/restored.db" --kit-file "$TV_DRILL_KIT_FILE" >/dev/null \
    || { echo "DRILL FAILED: recovery kit does not open the restored vault" >&2; exit 1; }
fi
echo "== drill passed (snapshot $snap, ${age_h}h old) =="
