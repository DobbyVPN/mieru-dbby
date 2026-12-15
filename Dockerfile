# syntax=docker/dockerfile:1

# Pin the multi-architecture index; refresh alongside Go security updates.
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY . .

ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT

ARG VERSION=dev
ARG COMMIT=unknown
ARG DATE=unknown
ARG SOURCE_DATE_EPOCH

RUN go version > /out-toolchain.txt

RUN set -eu; \
    if [ "$TARGETARCH" = "arm" ]; then \
      test "$TARGETVARIANT" = "v7"; \
      export GOARM=7; \
    fi; \
    CGO_ENABLED=0 \
    GOOS="$TARGETOS" \
    GOARCH="$TARGETARCH" \
    go build \
      -trimpath \
      -buildvcs=false \
      -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
      -o /out/mieru-dbby \
      ./cmd/mieru-dbby

FROM scratch

ARG VERSION=dev
ARG COMMIT=unknown
ARG DATE=unknown

LABEL org.opencontainers.image.source="https://github.com/DobbyVPN/mieru-dbby" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${DATE}" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=build /etc/ssl/certs/ca-certificates.crt \
     /etc/ssl/certs/ca-certificates.crt

COPY --from=build /out-toolchain.txt /usr/share/mieru-dbby/toolchain.txt
COPY --from=build /src/LICENSE /src/UPSTREAM.json /usr/share/mieru-dbby/

COPY --from=build --chmod=0555 /out/mieru-dbby \
     /usr/local/bin/mieru-dbby

USER 65532:65532

ENTRYPOINT ["/usr/local/bin/mieru-dbby"]
CMD ["server", "-config", "/etc/mieru-dbby/server.json"]
