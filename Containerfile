# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN git config --global --add safe.directory /src && \
    CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -trimpath \
      -ldflags "-s -w -X github.com/mikomiel/review-guard/internal/buildinfo.versionOverride=${VERSION}" \
      -o /out/review-guard ./cmd/review-guard

FROM docker.io/library/alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS git-rootfs
RUN set -eu; \
    apk add --no-cache git ca-certificates; \
    mkdir -p /rootfs/tmp /rootfs/etc/ssl/certs /rootfs/usr/bin /rootfs/usr/libexec; \
    chmod 1777 /rootfs/tmp; \
    printf 'nonroot:x:65532:65532:nonroot:/nonexistent:/sbin/nologin\n' > /rootfs/etc/passwd; \
    printf 'nonroot:x:65532:\n' > /rootfs/etc/group; \
    cp -aL /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt; \
    ln -s /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/cert.pem; \
    cp -a /usr/bin/git /rootfs/usr/bin/git; \
    cp -a /usr/libexec/git-core /rootfs/usr/libexec/git-core; \
    if [ -d /usr/share/git-core/templates ]; then \
      mkdir -p /rootfs/usr/share/git-core; \
      cp -a /usr/share/git-core/templates /rootfs/usr/share/git-core/templates; \
    fi; \
    for f in /rootfs/usr/libexec/git-core/*; do \
      if [ -f "$f" ] && [ ! -L "$f" ]; then \
        sig="$(head -c 2 "$f" | tr -d '\0' || true)"; \
        if [ "$sig" = '#!' ]; then rm -f "$f"; fi; \
      fi; \
    done; \
    for f in /rootfs/usr/libexec/git-core/*; do \
      if [ -L "$f" ] && [ ! -e "$f" ]; then rm -f "$f"; fi; \
    done; \
    { \
      ldd /rootfs/usr/bin/git 2>/dev/null || true; \
      for f in /rootfs/usr/libexec/git-core/*; do \
        if [ -f "$f" ] && [ ! -L "$f" ]; then \
          ldd "$f" 2>/dev/null || true; \
        fi; \
      done; \
    } | awk '{for (i=1; i<=NF; i++) if ($i ~ /^\//) print $i}' | sort -u | while IFS= read -r lib; do \
      mkdir -p "/rootfs$(dirname "$lib")"; \
      cp -aL "$lib" "/rootfs$lib"; \
    done

FROM scratch
LABEL org.opencontainers.image.title="review-guard" \
      org.opencontainers.image.description="Confined, exact-head code review evidence CLI, MCP server, poller, and webhook server." \
      org.opencontainers.image.source="https://github.com/mikomiel/review-guard" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=git-rootfs /rootfs /
COPY --from=build /src/LICENSE /licenses/LICENSE
COPY --from=build /out/review-guard /usr/local/bin/review-guard
ENV PATH="/usr/local/bin:/usr/bin" \
    SSL_CERT_FILE="/etc/ssl/certs/ca-certificates.crt" \
    TMPDIR="/tmp" \
    HOME="/tmp"
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/review-guard"]
