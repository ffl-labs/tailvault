# syntax=docker/dockerfile:1.7
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

#
# Release image, built by GoReleaser (`dockers_v2` in .goreleaser.yaml) from the already-built
# static binaries; nothing is compiled here. The build context holds
# `linux/amd64/tailvault` and `linux/arm64/tailvault`, plus the six CLI binaries under `dist/`
# (`extra_files` in .goreleaser.yaml). Distroless, non-root (65532).
# OCI labels (source, version, revision, created) are added by GoReleaser.
#
# Base images are pinned as `image:tag@sha256:...` (tag repeated in the comment above each
# FROM) so Dependabot bumps tag and digest together. Keep the runtime digest in step with the
# root Dockerfile.

# busybox:1.37.0-musl (creates empty directories and the download set; runs on the build host, never on the target arch)
FROM --platform=$BUILDPLATFORM busybox:1.38.0-musl@sha256:d08c8fa1bd2ff48a2e28bab531d5076edf66eed42730a526557206210ebe529c AS seed
COPY dist /dist
# CLI matrix served unauthenticated at GET /download/<name>, as in the root Dockerfile.
# Names must match api.DownloadFiles; SHA256SUMS lists every binary.
RUN mkdir -p /seed/data /seed/backups /seed/download \
 && cd /seed/download \
 && for os in linux darwin windows; do for arch in amd64_v1 arm64_v8.0; do \
      ext=; [ "$os" != windows ] || ext=.exe; \
      cp "/dist/tailvault_${os}_${arch}/tailvault${ext}" "tailvault-${os}-${arch%%_*}" || exit 1; \
    done; done \
 && sha256sum tailvault-* > SHA256SUMS \
 && chmod 0444 ./*

# gcr.io/distroless/static-debian13:nonroot
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG TARGETPLATFORM
COPY ${TARGETPLATFORM}/tailvault /usr/local/bin/tailvault
COPY --from=seed /seed/download /usr/share/tailvault/download
# Seeds the named volumes with directories the nonroot user owns (deploy/compose.yaml).
COPY --from=seed --chown=65532:65532 /seed/data /data
COPY --from=seed --chown=65532:65532 /seed/backups /backups
ENV TAILVAULT_DATA=/data
USER 65532:65532
EXPOSE 8443 8080
ENTRYPOINT ["/usr/local/bin/tailvault"]
CMD ["server", "--listen", ":8443", "--broker-http", ":8080"]
