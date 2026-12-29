#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Reproducibility check against a PUBLISHED release (spec D10.3). Run manually; no workflow
# calls it (CI's `repro` job covers reproducible builds on every push).
#
#   scripts/reproduce-release.sh <published-dir> <rebuilt-dist>
#
# <published-dir> holds the files downloaded from the GitHub release (checksums.txt and the
# archives); <rebuilt-dist> is the dist/ of a fresh rebuild of the same tag
# (`goreleaser release --clean --skip=publish,sign,docker,sbom`). Fails unless:
#   1. every published archive hashes to what the published checksums.txt says,
#   2. the rebuilt archive set is the published one,
#   3. each rebuilt archive has the same SHA-256 as the published archive, and
#   4. the tailvault binary inside each pair of archives has the same SHA-256.
set -euo pipefail

pub=${1:?usage: reproduce-release.sh <published-dir> <rebuilt-dist>}
new=${2:?usage: reproduce-release.sh <published-dir> <rebuilt-dist>}
for d in "$pub" "$new"; do [ -f "$d/checksums.txt" ] || { echo "no checksums.txt in $d" >&2; exit 2; }; done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rc=0
fail() { echo "MISMATCH: $*" >&2; rc=1; }

# 1. The published files are what the published checksums.txt claims.
(cd "$pub" && sha256sum -c checksums.txt >/dev/null) || fail "published archives do not match the published checksums.txt"

# 2. Same archive set.
list() { awk '{print $2}' "$1/checksums.txt" | sort; }
if ! diff <(list "$pub") <(list "$new") >/dev/null; then
  fail "archive lists differ"
  diff <(list "$pub") <(list "$new") >&2 || true
fi
n=$(list "$pub" | wc -l)
[ "$n" -eq 6 ] || fail "expected 6 archives in the published checksums.txt, found $n"

# 3 and 4. Hash the published and the rebuilt archive files, and the binaries inside them.
extract() { # extract <archive> <dir>
  mkdir -p "$2"
  case "$1" in
    *.tar.gz) tar -xzf "$1" -C "$2" tailvault ;;
    *.zip) unzip -qo "$1" tailvault.exe -d "$2" ;;
  esac
}
while read -r a; do
  [ -f "$pub/$a" ] && [ -f "$new/$a" ] || { fail "$a missing from the published or the rebuilt set"; continue; }
  hp=$(sha256sum "$pub/$a" | cut -d' ' -f1)
  hn=$(sha256sum "$new/$a" | cut -d' ' -f1)
  if [ "$hp" = "$hn" ]; then echo "archive ok   $a $hp"; else fail "archive $a published=$hp rebuilt=$hn"; fi
  extract "$pub/$a" "$tmp/p/$a"
  extract "$new/$a" "$tmp/n/$a"
  bp=$(sha256sum "$tmp"/p/"$a"/* | cut -d' ' -f1)
  bn=$(sha256sum "$tmp"/n/"$a"/* | cut -d' ' -f1)
  if [ "$bp" = "$bn" ]; then echo "binary ok    $a $bp"; else fail "binary in $a published=$bp rebuilt=$bn"; fi
done < <(list "$pub")

if [ "$rc" -eq 0 ]; then echo "reproduce: all $n published archives and binaries rebuilt bit for bit"; fi
exit "$rc"
