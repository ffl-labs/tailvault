#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Offline rehearsal of the release supply-chain artifacts (docs/VERIFYING.md).
#
#   make release-local-verify          # builds the pinned cosign/syft, then runs this
#   REUSE_DIST=1 scripts/release-local-verify.sh   # reuse an existing dist/ (needs cosign, syft on PATH)
#
# It runs a goreleaser snapshot (no docker, no publish, no signing), generates a CycloneDX
# SBOM per archive with syft, signs checksums.txt with a THROWAWAY KEY (a stand-in for keyless
# OIDC, which only exists inside the GitHub release workflow) and then runs the verification
# commands from docs/VERIFYING.md in their --key form.
#
# What this does NOT prove: the Fulcio certificate identity, the Rekor entry, the image
# signature/attestation and the GitHub provenance attestation. Those need a real run of
# .github/workflows/release.yml on a test tag.
set -euo pipefail
cd "$(dirname "$0")/.."

for c in cosign syft jq sha256sum; do
  command -v "$c" >/dev/null || { echo "missing $c on PATH (make release-tools puts cosign and syft in bin/)" >&2; exit 2; }
done

if [ "${REUSE_DIST:-0}" != 1 ]; then
  GITHUB_REPOSITORY="${GITHUB_REPOSITORY:-example/tailvault}" GITHUB_REPOSITORY_OWNER="${GITHUB_REPOSITORY_OWNER:-example}" \
    go tool -modfile=tools/go.mod goreleaser release --snapshot --clean --skip=docker,sign,publish
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd dist

# 1. checksums.txt must list every archive (goreleaser wrote it).
archives=(tailvault_*.tar.gz tailvault_*.zip)
[ "${#archives[@]}" -eq 6 ] || { echo "expected 6 archives, found ${#archives[@]}" >&2; exit 1; }
for a in "${archives[@]}"; do
  grep -q "  $a\$" checksums.txt || { echo "checksums.txt does not list $a" >&2; exit 1; }
done

# 2. One SBOM per archive (goreleaser `sboms:` does this in the real run; the snapshot here
#    skips nothing, but REUSE_DIST dists may predate it, so fill gaps with the same command).
for a in "${archives[@]}"; do
  [ -s "$a.cdx.json" ] || syft scan "file:$a" --output "cyclonedx-json=$a.cdx.json"
  jq -e '.bomFormat == "CycloneDX" and (.components | length) > 0' "$a.cdx.json" >/dev/null \
    || { echo "$a.cdx.json is not a non-empty CycloneDX document" >&2; exit 1; }
done

# 3. Sign checksums.txt with a throwaway key; no tlog (there is no Rekor here).
export COSIGN_PASSWORD=
(cd "$tmp" && cosign generate-key-pair >/dev/null 2>&1)
cosign sign-blob --yes --key "$tmp/cosign.key" --use-signing-config=false --tlog-upload=false \
  --bundle checksums.txt.sigstore.json checksums.txt >/dev/null 2>&1

# 4. The verification commands (key form of docs/VERIFYING.md).
sha256sum -c checksums.txt
cosign verify-blob --key "$tmp/cosign.pub" --bundle checksums.txt.sigstore.json \
  --rekor-threshold=0 checksums.txt

# 5. A tampered archive must fail the checksum, and a tampered checksums.txt the signature.
cp "${archives[0]}" "$tmp/orig"
printf x >>"${archives[0]}"
if sha256sum -c checksums.txt >/dev/null 2>&1; then echo "tampered archive passed sha256sum -c" >&2; exit 1; fi
cp "$tmp/orig" "${archives[0]}"
cp checksums.txt "$tmp/checksums.orig"
echo "0000  evil.tar.gz" >>checksums.txt
if cosign verify-blob --key "$tmp/cosign.pub" --bundle checksums.txt.sigstore.json \
  --rekor-threshold=0 checksums.txt >/dev/null 2>&1; then
  echo "tampered checksums.txt passed verify-blob" >&2; exit 1
fi
cp "$tmp/checksums.orig" checksums.txt
sha256sum -c checksums.txt >/dev/null

echo "local supply-chain rehearsal OK (key-based stand-in for keyless; see header for the gaps)"
