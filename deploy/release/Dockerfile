# syntax=docker/dockerfile:1.7
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

#
# Release image, built by GoReleaser (`dockers_v2` in .goreleaser.yaml) from the already-built
# static binaries; nothing is compiled here. The build context holds
# `linux/amd64/tailvault` and `linux/arm64/tailvault`. Distroless, non-root (65532).
# OCI labels (source, version, revision, created) are added by GoReleaser.
#
# Base images are pinned as `image:tag@sha256:...` (tag repeated in the comment above each
# FROM) so Dependabot bumps tag and digest together. Keep the runtime digest in step with the
# root Dockerfile.

# busybox:1.37.0-musl (only creates empty directories; runs on the build host, never on the target arch)
FROM --platform=$BUILDPLATFORM busybox:1.37.0-musl@sha256:f6a95d611e0a8780fabdb2aec43e31275b2720dfefa3e41b16835bfc42454478 AS seed
RUN mkdir -p /seed/data /seed/backups

# gcr.io/distroless/static-debian13:nonroot
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG TARGETPLATFORM
COPY ${TARGETPLATFORM}/tailvault /usr/local/bin/tailvault
# Seeds the named volumes with directories the nonroot user owns (deploy/compose.yaml).
COPY --from=seed --chown=65532:65532 /seed/data /data
COPY --from=seed --chown=65532:65532 /seed/backups /backups
ENV TAILVAULT_DATA=/data
USER 65532:65532
EXPOSE 8443 8080
ENTRYPOINT ["/usr/local/bin/tailvault"]
CMD ["server", "--listen", ":8443", "--broker-http", ":8080"]
