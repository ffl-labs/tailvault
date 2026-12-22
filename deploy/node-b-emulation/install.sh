#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Installs the node-B emulation on the build host (run from the repo root, as a user with
# sudo). Emulation only: a real node B follows deploy/KEYD-INSTALL.md and needs none of this.
# Requires: swtpm, python3, tailscaled/tailscale, iptables, and a built binary at $BIN.
set -euo pipefail
E=deploy/node-b-emulation
BIN="${BIN:-./tailvault}"
S="sudo -n"
[[ -x $BIN ]] || { echo "build first: CGO_ENABLED=0 go build -trimpath -o tailvault ./cmd/tailvault" >&2; exit 1; }
$S install -m 0755 "$BIN" /usr/local/bin/tailvault
id tailvault-keyd >/dev/null 2>&1 ||
  $S useradd --system --home /var/lib/tailvault-keyd --shell /usr/sbin/nologin tailvault-keyd
$S install -d /usr/local/lib/tailvault-nodeb /etc/tailvault
$S install -m 0755 $E/netns.sh $E/vtpm-bridge.py /usr/local/lib/tailvault-nodeb/
$S install -m 0644 $E/tv-*.service /etc/systemd/system/
$S install -m 0644 deploy/systemd/tailvault-keyd.service /etc/systemd/system/
$S install -d /etc/systemd/system/tailvault-keyd.service.d
$S install -m 0644 $E/keyd-emulation.conf /etc/systemd/system/tailvault-keyd.service.d/emulation.conf
$S systemctl daemon-reload
$S systemctl enable --now tv-nodeb-netns tv-nodeb-tailscaled tv-vtpm-swtpm tv-vtpm-bridge
