# syntax=docker/dockerfile:1

# -----------------------------------------------------------------------------
# Stage 1: Build React + Vite frontend into /src/internal/web/dist
# -----------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM node:22-alpine AS web-builder

WORKDIR /src/web

COPY web/package*.json ./
RUN npm ci

COPY web/ ./
RUN npm run build

# -----------------------------------------------------------------------------
# Stage 2: Build static Go binary with embedded frontend assets
# (Matches `go 1.26.0` in go.mod)
# -----------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS go-builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY --from=web-builder /src/internal/web/dist ./internal/web/dist

ARG TARGETOS
ARG TARGETARCH
ARG APP_VERSION=v2.1.0
ARG APP_COMMIT=dev
ARG APP_BUILD_DATE=""

RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} go build \
    -trimpath \
    -ldflags="-s -w -X securedns/internal/version.Version=${APP_VERSION} -X securedns/internal/version.Commit=${APP_COMMIT} -X securedns/internal/version.BuildDate=${APP_BUILD_DATE}" \
    -o /out/securedns \
    ./cmd/securedns

# -----------------------------------------------------------------------------
# Stage 3: Minimal hardened non-root runtime image
# -----------------------------------------------------------------------------
FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata tini \
    && addgroup -g 1000 -S securedns \
    && adduser -u 1000 -S -G securedns -h /data -s /sbin/nologin securedns \
    && mkdir -p /data \
    && chown -R 1000:1000 /data

COPY --from=go-builder /out/securedns /usr/local/bin/securedns

WORKDIR /data
USER 1000:1000

EXPOSE 8080 853
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/securedns"]
