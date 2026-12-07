# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS TARGETARCH VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/alertmux ./cmd/alertmux \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12
ENV DATA_DIR=/data \
    HTTP_PORT=8080 \
    SMTP_PORT=25
COPY --from=build /out/alertmux /alertmux
# uid/gid 1000 matches the earlier Node.js image's "node" user, so existing /data volumes stay writable.
COPY --from=build --chown=1000:1000 /out/data /data
# Docker lets unprivileged users bind ports < 1024 inside the container (ip_unprivileged_port_start=0),
# so port 25 works without root. On Kubernetes, listen on 2525 and map 25 → 2525 in the Service.
USER 1000:1000
VOLUME ["/data"]
EXPOSE 25 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/alertmux", "healthcheck"]
ENTRYPOINT ["/alertmux"]
