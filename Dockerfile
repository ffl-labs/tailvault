# syntax=docker/dockerfile:1.7
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

#
# Tailvault server image: static Go binary on distroless, non-root (65532).
# The release image published to GHCR uses deploy/release/Dockerfile (prebuilt binaries).
# Both base images are pinned by digest; bump them together with deploy/compose/compose.sidecar.yaml
# (see deploy/RUNBOOK.md "Updating pins"). The UI is committed prebuilt in
# internal/ui/dist, so no Node stage is needed.

ARG GO_IMAGE=golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=unknown
ARG DATE=unknown
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
RUN go build -ldflags "-s -w -X main.Version=${VERSION} -X main.Commit=${COMMIT} -X main.Date=${DATE}" -o /out/tailvault ./cmd/tailvault \
 && mkdir -p /out/data /out/backups
# CLI matrix served unauthenticated at GET /download/<name> (agents fetch their
# binary from the vault they will talk to; see internal/api/download.go).
# Names must match api.DownloadFiles; SHA256SUMS lists every binary.
RUN mkdir -p /out/download \
 && for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do \
      GOOS=${t%/*} GOARCH=${t#*/} go build -ldflags "-s -w -X main.Version=${VERSION} -X main.Commit=${COMMIT} -X main.Date=${DATE}" \
        -o /out/download/tailvault-${t%/*}-${t#*/} ./cmd/tailvault || exit 1; \
    done \
 && cd /out/download && sha256sum tailvault-* > SHA256SUMS \
 && chmod 0444 /out/download/*

FROM ${RUNTIME_IMAGE}
ARG VERSION=dev
ARG COMMIT=unknown
ARG DATE=unknown
ARG SOURCE=
LABEL org.opencontainers.image.title="tailvault" \
      org.opencontainers.image.description="Tailscale-native secrets vault broker for AI agents" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="${SOURCE}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${DATE}"
COPY --from=build /out/tailvault /usr/local/bin/tailvault
COPY --from=build /out/download /usr/share/tailvault/download
# Seeds the named volume with a directory the nonroot user owns.
COPY --from=build --chown=65532:65532 /out/data /data
# Same for the tailvault-backups volume of the `backup` service (deploy/compose/compose.sidecar.yaml).
COPY --from=build --chown=65532:65532 /out/backups /backups
ENV TAILVAULT_DATA=/data
USER 65532:65532
EXPOSE 8443 8080
ENTRYPOINT ["/usr/local/bin/tailvault"]
CMD ["server", "--listen", ":8443", "--broker-http", ":8080"]
