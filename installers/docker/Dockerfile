# AEROLITH server image. Build from the repository root:  docker build -f installers/docker/Dockerfile -t aerolith .
# Status: built, started and queried (DNS over UDP and TCP, web API, non-root user, health check) by the
# "docker" job of the project's CI on an Ubuntu runner. Not yet exercised on every kind of Docker host.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p aerolith-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates iputils-tracepath && rm -rf /var/lib/apt/lists/* \
 && useradd --system --home /var/lib/aerolith --shell /usr/sbin/nologin aerolith && mkdir -p /var/lib/aerolith /etc/aerolith && chown aerolith /var/lib/aerolith
COPY --from=build /src/target/release/aerolithd /usr/local/bin/aerolithd
COPY installers/docker/aerolith.toml /etc/aerolith/aerolith.toml
USER aerolith
EXPOSE 53/udp 53/tcp 8053/tcp
VOLUME /var/lib/aerolith
# Healthy when the web/API port answers (200, or a redirect to https when TLS is on). Uses only bash.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD bash -c 'exec 3<>/dev/tcp/127.0.0.1/8053 && printf "GET /api/v1/health HTTP/1.0\r\n\r\n" >&3 && head -n1 <&3 | grep -Eq "HTTP/1\.[01] (200|30[0-9])"' || exit 1
ENTRYPOINT ["aerolithd", "--config", "/etc/aerolith/aerolith.toml"]
