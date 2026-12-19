# The Vigrix agent for Docker hosts. Reads the host at /host (read-only),
# the host's processes (--pid host) and sockets (--network host). Keeps its
# device secret in the volume at /var/lib/vigrix.
#
#   docker run -d --name vigrix-agent --restart unless-stopped \
#     --pid host --network host --cap-drop ALL --cap-add SYS_PTRACE --cap-add DAC_READ_SEARCH \
#     -v /:/host:ro -v vigrix-agent:/var/lib/vigrix \
#     -e VIGRIX_SERVER=https://vigrix.kern.awagenta.ai -e VIGRIX_TOKEN=vgen_… \
#     ghcr.io/solactivy/vigrix-agent:<version>
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
WORKDIR /src
COPY . .
ARG VERSION=0.0.0
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/solactivy/vigrix-agent/internal/version.Version=${VERSION}" \
      -o /out/vigrix-agent ./cmd/vigrix-agent

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/vigrix-agent /vigrix-agent
LABEL org.opencontainers.image.source=https://github.com/solactivy/vigrix-agent \
      org.opencontainers.image.description="Vigrix agent: read-only security checks for Docker hosts"
VOLUME /var/lib/vigrix
ENTRYPOINT ["/vigrix-agent"]
CMD ["run", "--container"]
