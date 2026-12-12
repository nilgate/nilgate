# syntax=docker/dockerfile:1.7

# Tầng biên dịch đa nền trên $BUILDPLATFORM — ghim digest SHA-256 cố định, không gọi apk add.
FROM --platform=$BUILDPLATFORM golang:1.26.0-alpine@sha256:d4c4845f5d60c6a974c6000ce58ae079328d03ab7f721a0734277e69905473e5 AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
ARG COMMIT=none
ARG SOURCE_DATE_EPOCH=0

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN set -eu; \
    BUILD_DATE="$(date -u -d "@${SOURCE_DATE_EPOCH}" +%Y-%m-%dT%H:%M:%SZ)"; \
    mkdir -p /rootfs/etc/ssl/certs /rootfs/usr/local/bin; \
    printf 'nilgate:x:10001:10001:nilgate:/nonexistent:/sbin/nologin\n' > /rootfs/etc/passwd; \
    printf 'nilgate:x:10001:\n' > /rootfs/etc/group; \
    cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt; \
    CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build \
      -trimpath \
      -tags timetzdata \
      -buildvcs=false \
      -ldflags="-s -w -X github.com/nilgate/nilgate/internal/version.Version=${VERSION} -X github.com/nilgate/nilgate/internal/version.Commit=${COMMIT} -X github.com/nilgate/nilgate/internal/version.Date=${BUILD_DATE} -X github.com/nilgate/nilgate/internal/version.BuiltBy=docker" \
      -o /rootfs/usr/local/bin/nilgate ./cmd/nilgate; \
    chmod 0644 /rootfs/etc/passwd /rootfs/etc/group /rootfs/etc/ssl/certs/ca-certificates.crt; \
    chmod 0555 /rootfs/usr/local/bin/nilgate; \
    find /rootfs -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

# Tầng runtime tối giản: 0 shell, 0 tiện ích OS, chỉ chạy với uid/gid 10001.
FROM scratch

COPY --from=builder /rootfs /

ENV TZ=Asia/Ho_Chi_Minh
USER 10001:10001

ENTRYPOINT ["/usr/local/bin/nilgate"]
