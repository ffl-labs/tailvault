#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# One-time join of the emulated node B to the tailnet as tag:tailvault-keyd.
# Reads TS_DEPLOY_AUTHKEY_TAILVAULT_KEYD from $KEYFILE (a shell env file, default
# ~/.config/tailvault-e2e/deploy-authkeys.env). The key never appears on a command line:
# it is handed to tailscale as a 0600 root-owned file and shredded afterwards.
set -euo pipefail
KEYFILE="${KEYFILE:-$HOME/.config/tailvault-e2e/deploy-authkeys.env}"
SOCK=/run/tv-nodeb/tailscaled.sock
D=/var/lib/tv-nodeb-ts
S="sudo -n"
key="$(set +x; . "$KEYFILE" >/dev/null 2>&1; printf %s "${TS_DEPLOY_AUTHKEY_TAILVAULT_KEYD:-}")"
[[ -n $key ]] || { echo "TS_DEPLOY_AUTHKEY_TAILVAULT_KEYD not set in $KEYFILE" >&2; exit 1; }
trap '$S shred -u $D/join.key 2>/dev/null || true' EXIT
printf %s "$key" | $S tee $D/join.key >/dev/null
unset key
$S chmod 600 $D/join.key
$S ip netns exec tv-nodeb tailscale --socket=$SOCK up --auth-key=file:$D/join.key \
  --hostname=tailvault-keyd --accept-dns=false 2>&1 | sed -E 's/tskey-[A-Za-z0-9_?=&-]+/tskey-REDACTED/g'
$S tailscale --socket=$SOCK ip -4
