# Verifying a Tailvault release

Every tagged release is built by `.github/workflows/release.yml` on GitHub Actions and ships
these supply-chain artifacts. No long-lived signing key exists anywhere: signatures are
[Sigstore](https://www.sigstore.dev/) keyless signatures bound to the workflow's GitHub OIDC
identity and recorded in the public Rekor transparency log.

| Artifact | What it is | How to check it |
|---|---|---|
| `checksums.txt` | SHA-256 of every archive | [step 1](#1-check-the-archive-checksum) |
| `checksums.txt.sigstore.json` | cosign keyless signature bundle (signature, Fulcio certificate, Rekor entry) for `checksums.txt` | [step 2](#2-verify-the-checksums-signature) |
| container image `ghcr.io/<org>/tailvault` | multi-arch, signed by digest with cosign keyless | [step 4](#4-verify-the-container-image) |
| SLSA build provenance | GitHub attestation for every archive and for the image | [step 3](#3-verify-the-slsa-build-provenance) |
| `tailvault_<version>_<os>_<arch>.<ext>.cdx.json` | CycloneDX SBOM per archive, with its own `.sigstore.json` signature bundle | [step 5](#5-inspect-the-sbom) |
| image SBOM | CycloneDX SBOM, attached to the image as a cosign attestation and to the release as `tailvault_<version>_image.cdx.json` | [step 5](#5-inspect-the-sbom) |

Replace `<org>` with the GitHub organisation or user that owns the repository, and `<version>`
with the release version without the leading `v` (for example `0.3.0`). Pre-release versions
look like `0.3.0-rc.1`.

You need [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) v3 (the
signature bundle uses the Sigstore bundle format), for step 3 the
[GitHub CLI](https://cli.github.com/) (`gh`), and [`jq`](https://jqlang.org/) for the offline
attestation route in step 3 and the no-Docker digest in step 4. Step 4 needs either Docker or `curl`.

All commands below set the same two variables; set them once.

```sh
export ORG='<org>'
export VERSION='<version>'                 # no leading "v"
export TAG="v${VERSION}"

# Only a build of this repository's release workflow, at a version tag, is accepted.
export CERT_IDENTITY_RE="^https://github\.com/${ORG}/tailvault/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?\$"
export CERT_OIDC_ISSUER='https://token.actions.githubusercontent.com'
```

The repository must be named `tailvault`: GoReleaser publishes to `$GITHUB_REPOSITORY` of the release
workflow, and the identity above contains that name.

If you fork the project, `ORG` is your fork's owner and the identity is that of your fork's
workflow. A repository rename or transfer changes the identity; verify against the name the
release was built under.

## 1. Check the archive checksum

Download the archive for your platform and `checksums.txt` from the release page, then:

```sh
ARCHIVE="tailvault_${VERSION}_linux_amd64.tar.gz"     # or _darwin_arm64.tar.gz, _windows_amd64.zip, ...
curl -fsSLO "https://github.com/${ORG}/tailvault/releases/download/${TAG}/${ARCHIVE}"
curl -fsSLO "https://github.com/${ORG}/tailvault/releases/download/${TAG}/checksums.txt"
sha256sum -c checksums.txt --ignore-missing
```

Expected output: `tailvault_<version>_linux_amd64.tar.gz: OK`. On macOS without GNU coreutils use
`shasum -a 256 -c checksums.txt --ignore-missing`. A checksum alone only detects corruption;
step 2 proves who produced `checksums.txt`.

## 2. Verify the checksums signature

```sh
curl -fsSLO "https://github.com/${ORG}/tailvault/releases/download/${TAG}/checksums.txt.sigstore.json"
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp "$CERT_IDENTITY_RE" \
  --certificate-oidc-issuer "$CERT_OIDC_ISSUER" \
  checksums.txt
```

Expected output: `Verified OK`. This succeeds only if `checksums.txt` was signed by a
certificate issued to this repository's `release.yml` workflow at a `v*` tag. Run step 1 and
step 2 together: step 2 vouches for `checksums.txt`, which in turn vouches for every archive.

## 3. Verify the SLSA build provenance

The workflow publishes SLSA build provenance with `actions/attest-build-provenance`; the
attestations are stored by GitHub. The check also pins the workflow that built the artifact.

```sh
# Archive (run from the directory holding the downloaded archive)
gh attestation verify "$ARCHIVE" \
  --repo "${ORG}/tailvault" \
  --signer-workflow "${ORG}/tailvault/.github/workflows/release.yml"

# Container image (needs `docker login ghcr.io` or a public package)
gh attestation verify "oci://ghcr.io/${ORG}/tailvault:${VERSION}" \
  --repo "${ORG}/tailvault" \
  --signer-workflow "${ORG}/tailvault/.github/workflows/release.yml"
```

`gh attestation verify` needs a signed-in `gh` (`gh auth login`, any GitHub account). Without
one, fetch the attestation bundle from the public API and verify it locally; the checks are
the same:

```sh
SUBJECT="sha256:$(sha256sum "$ARCHIVE" | cut -d' ' -f1)"   # for the image, use the image digest from step 4
curl -fsSL "https://api.github.com/repos/${ORG}/tailvault/attestations/${SUBJECT}" \
  | jq -c '.attestations[].bundle' > attestation.jsonl
GH_TOKEN=unused gh attestation verify "$ARCHIVE" --bundle attestation.jsonl \
  --repo "${ORG}/tailvault" \
  --signer-workflow "${ORG}/tailvault/.github/workflows/release.yml"
```

Expected result: exit code 0 (check with `echo $?`). Some `gh` versions print `Verification succeeded!`
and the matched attestation, others print nothing on success. Add `--format json` to
see the predicate (builder, source repository, commit and tag). The generator is
`actions/attest-build-provenance`, not `slsa-github-generator`, so use `gh attestation verify`;
`slsa-verifier` does not apply to these attestations.

## 4. Verify the container image

Always verify and pull by digest, never by tag. Resolve the digest of the version you want,
then verify the signature on that digest:

```sh
IMAGE="ghcr.io/${ORG}/tailvault"
DIGEST="$(docker buildx imagetools inspect "${IMAGE}:${VERSION}" --format '{{json .Manifest.Digest}}' | tr -d '"')"
echo "$DIGEST"        # sha256:<64 hex digits>; pin this in your compose file or Helm values
```

No Docker? Ask the registry for the digest of the multi-arch index with `curl` and `jq`
(anonymous pull token, public package):

```sh
IMAGE="ghcr.io/${ORG}/tailvault"
TOKEN="$(curl -fsSL "https://ghcr.io/token?scope=repository:${ORG}/tailvault:pull" | jq -r .token)"
DIGEST="$(curl -fsSI -H "Authorization: Bearer ${TOKEN}" \
  -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json' \
  "https://ghcr.io/v2/${ORG}/tailvault/manifests/${VERSION}" | tr -d '\r' | awk 'tolower($1)=="docker-content-digest:" {print $2}')"
echo "$DIGEST"
```

Then verify that digest:

```sh
cosign verify \
  --certificate-identity-regexp "$CERT_IDENTITY_RE" \
  --certificate-oidc-issuer "$CERT_OIDC_ISSUER" \
  "${IMAGE}@${DIGEST}"
```

Expected output: the checks that were performed, then a JSON array whose
`critical.image.docker-manifest-digest` equals `$DIGEST`. Then run exactly that digest:
`docker run --rm "${IMAGE}@${DIGEST}" version`.

## 5. Inspect the SBOM

Every archive has a CycloneDX JSON SBOM next to it on the release page. The image SBOM is a
signed cosign attestation (it is also attached to the release as
`tailvault_<version>_image.cdx.json`).

```sh
# Archive SBOM
curl -fsSLO "https://github.com/${ORG}/tailvault/releases/download/${TAG}/${ARCHIVE}.cdx.json"
jq -r '.bomFormat, .specVersion' "${ARCHIVE}.cdx.json"                    # CycloneDX, then the spec version
jq -r '.components[] | "\(.name)\t\(.version)"' "${ARCHIVE}.cdx.json"     # every dependency and its version

# The SBOMs are signed one by one (they are not listed in checksums.txt): check the bundle
curl -fsSLO "https://github.com/${ORG}/tailvault/releases/download/${TAG}/${ARCHIVE}.cdx.json.sigstore.json"
cosign verify-blob --bundle "${ARCHIVE}.cdx.json.sigstore.json" \
  --certificate-identity-regexp "$CERT_IDENTITY_RE" \
  --certificate-oidc-issuer "$CERT_OIDC_ISSUER" \
  "${ARCHIVE}.cdx.json"

# Image SBOM: verify the attestation signature, then extract the predicate
cosign verify-attestation --type cyclonedx \
  --certificate-identity-regexp "$CERT_IDENTITY_RE" \
  --certificate-oidc-issuer "$CERT_OIDC_ISSUER" \
  "${IMAGE}@${DIGEST}" \
  | jq -r '.payload' | base64 -d | jq '.predicate' > image.cdx.json
jq -r '.components | length' image.cdx.json
```

To scan an SBOM for known vulnerabilities, feed it to a scanner such as
[`grype`](https://github.com/anchore/grype) (`grype sbom:./image.cdx.json`) or import it into
Dependency-Track.

## If verification fails

Do not run the artifact. Re-download it (a truncated download fails step 1). If step 2, 3 or 4
fails with an identity or issuer mismatch, the artifact was not produced by this repository's
release workflow. Report it privately as described in [`SECURITY.md`](../SECURITY.md).

## For maintainers

- The signing identity is the `release.yml` workflow path at the tag ref; see
  [RELEASING.md](RELEASING.md) and the design in
  [`design/oss-3-release-engineering.md`](design/oss-3-release-engineering.md) (D7 to D9).
- `make release-local-verify` rehearses checksums, SBOMs and the `sha256sum`/`cosign verify-blob`
  commands offline, with a throwaway key instead of OIDC. It cannot prove the certificate
  identity, the Rekor entry, the image steps or the provenance attestation; only a run of the
  workflow on a release candidate tag (for example `vX.Y.Z-rc.1`) does. Run every command in this
  page against that run before the final tag.
