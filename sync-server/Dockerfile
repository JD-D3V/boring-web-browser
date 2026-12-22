# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder

WORKDIR /src

# Download dependencies first so layer caching survives code-only edits.
COPY go.mod go.sum ./
RUN go mod download

COPY main.go ./
COPY protocol ./protocol
COPY server ./server
COPY store ./store

ARG TARGETOS
ARG TARGETARCH

RUN set -eux; \
    GOOS="${TARGETOS:-linux}"; \
    export CGO_ENABLED=0 GOOS; \
    if [ -n "${TARGETARCH:-}" ]; then export GOARCH="${TARGETARCH}"; fi; \
    go build -trimpath -ldflags="-s -w" -o /out/sync-server .

# Prepare a minimal non-root passwd/group entry and writable /data directory
# for the scratch runtime stage (UID/GID 65532 matches distroless nonroot).
RUN mkdir -p /out/etc /out/data && \
    printf 'nonroot:x:65532:65532:nonroot:/nonexistent:/sbin/nologin\n' > /out/etc/passwd && \
    printf 'nonroot:x:65532:\n' > /out/etc/group && \
    chmod 0700 /out/data && \
    chown 65532:65532 /out/data

FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/etc/passwd /etc/passwd
COPY --from=builder /out/etc/group /etc/group
COPY --from=builder /out/sync-server /sync-server
COPY --from=builder --chown=65532:65532 /out/data /data

USER 65532:65532

ENV SYNC_ADDR=0.0.0.0:8295 \
    SYNC_DATA_DIR=/data

EXPOSE 8295
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/sync-server", "--healthcheck"]

ENTRYPOINT ["/sync-server"]
