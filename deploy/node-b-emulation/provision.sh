#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Provision the emulated node B's keyd: env file, KEK sealed to the swtpm, start keyd.
# Run after install.sh and join.sh. Idempotent (init is skipped when a KEK blob exists).
set -euo pipefail
S="sudo -n"
SOCK=/run/tv-nodeb/tailscaled.sock
IP="$($S tailscale --socket=$SOCK ip -4)"
D=/var/lib/tailvault-keyd
TMP="$(mktemp)"
printf 'KEYD_LISTEN=%s:8443\nTAILVAULT_TS_SOCKET=%s\n' "$IP" "$SOCK" >"$TMP"
$S install -m 0644 "$TMP" /etc/tailvault/keyd.env
rm -f "$TMP"
$S install -d -o tailvault-keyd -g tailvault-keyd -m 0700 $D
if ! $S test -e $D/kek.tpm.json; then
  $S -u tailvault-keyd /usr/local/bin/tailvault keyd init --kek-backend tpm2 \
    --tpm-device /run/tv-vtpm-dev/tpmrm0 --data $D
fi
$S systemctl daemon-reload
$S systemctl enable --now tailvault-keyd
sleep 2
$S journalctl -u tailvault-keyd -n 5 --no-pager
