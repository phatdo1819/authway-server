# Authway Server: build the web UI, then the server with the UI inside, then a small image with the tools it calls.
# The first two stages run on the machine that builds, for any target: Go cross-compiles, only the last stage is of
# the target. docker buildx build --platform linux/amd64,linux/arm64 .
# Pin base images by SHA-256 digest via scripts/pin-images.sh or --build-arg before production builds.
ARG NODE_IMAGE=node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400
ARG GOLANG_IMAGE=golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa
ARG ALPINE_IMAGE=alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS ui
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM ${GOLANG_IMAGE} AS server
WORKDIR /src
COPY go.mod go.sum ./
# a module that go.mod replaces with a folder of the source: needed before the download
COPY third_party ./third_party
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY --from=ui /src/internal/admin/ui/dist ./internal/admin/ui/dist
ARG TARGETOS
ARG TARGETARCH
# empty: the version of the source, in cmd/authway-server/main.go. Set it to tell builds apart: 0.6.0+abc1234
ARG VERSION=
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags "-s -w ${VERSION:+-X main.version=$VERSION}" -o /out/authway-server ./cmd/authway-server

FROM ${ALPINE_IMAGE}
# iproute2 and nftables are needed; conntrack forgets the redirected connections at login; wg is only for looking
# at the tunnels: docker exec authway-server wg show
RUN apk add --no-cache iproute2 nftables conntrack-tools wireguard-tools-wg ca-certificates tzdata
COPY --from=server /out/authway-server /usr/local/bin/authway-server
ENV AUTHWAY_DATA=/data
VOLUME /data
EXPOSE 51820/udp 8443/tcp
# /healthz of the web UI: unhealthy when the configuration isn't applied, WireGuard can't be read, the database
# doesn't answer or the loop of the sessions is stuck. docker ps shows it
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 CMD ["/usr/local/bin/authway-server", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/authway-server"]
