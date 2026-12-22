#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Always-on leak check: patterns that must never appear in this repo, whatever the
# operator's private denylist says. Reports file:line only.
#   1. Any *.ts.net host other than example.ts.net (and its subdomains) and the
#      reviewed fake tailnet names below.
#   2. Any CGNAT (100.64.0.0/10) address outside the documentation range
#      100.64.0.0/24 and the reviewed fake addresses below.
#   3. Any Tailscale IPv6 host address (fd7a:115c:a1e0::/48). The bare prefix
#      "fd7a:115c:a1e0::" and "fd7a:115c:a1e0::/48" are documented placeholders.
# MagicDNS short names (host.<tailnet> without .ts.net) cannot be recognised
# generically; put the tailnet name in the private denylist (see leak-denylist.sh).
#
# Reviewed allowlist. Product code and tests name the CGNAT ranges and use fake
# tailnet names. Each entry is a value that is not a real address or tailnet; the
# list is the only thing that makes the scan skip a hit, and every addition is a
# reviewed change to this file. The private denylist has NO allowlist, so a real
# value is still caught wherever it appears.
ALLOW_TAILNETS='example|example-tailnet|my-tailnet|tailnet|tail|tail1234|tv|x'
ALLOW_IPS='100\.64\.9\.9|100\.64\.1\.2|100\.100\.100\.(?:0|100|200)|100\.100\.99\.1|100\.127\.255\.(?:1|255)'
# Tailscale IPv6 values after the "fd7a:115c:a1e0:" prefix: ::1 ::2 ::5 are fakes, ::53 is the public quad-100 DNS service.
ALLOW_IP6='(?:1|2|5|53)'
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2
. scripts/leak-lib.sh
pats=$(mktemp) || exit 2
trap 'rm -f "$pats"' EXIT
cat >"$pats" <<PATS
(?<![a-z0-9-])(?:[a-z0-9-]+\.)*(?!(?:$ALLOW_TAILNETS)\.ts\.net(?![a-z0-9-]))[a-z0-9-]+\.ts\.net(?![a-z0-9-])
(?<![0-9.])(?!(?:100\.64\.0\.\d{1,3}|$ALLOW_IPS)(?![0-9]))100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.\d{1,3}\.\d{1,3}(?![0-9])
(?<![0-9a-f:])fd7a:115c:a1e0:(?!:(?:/48(?![0-9])|[^0-9a-f:]|$|$ALLOW_IP6(?![0-9a-f:])))[0-9a-f:]*[0-9a-f]
PATS
scan_patterns "$pats" "leak-generic"
rc=$?
if [ "$rc" -eq 1 ]; then
  echo "leak-generic: FAIL: a tailnet hostname, CGNAT address or Tailscale IPv6 address is committed. Use example.ts.net / 100.64.0.x placeholders." >&2
elif [ "$rc" -eq 0 ]; then
  echo "leak-generic: ok"
fi
exit "$rc"
