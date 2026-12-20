# AEROLITH server image. Build from the repository root:  docker build -f installers/docker/Dockerfile -t aerolith .
# Status: written but NOT yet built or run by the maintainers; report problems as issues.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p aerolith-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates iputils-tracepath && rm -rf /var/lib/apt/lists/* \
 && useradd --system --home /var/lib/aerolith --shell /usr/sbin/nologin aerolith && mkdir -p /var/lib/aerolith /etc/aerolith && chown aerolith /var/lib/aerolith
COPY --from=build /src/target/release/aerolithd /usr/local/bin/aerolithd
COPY installers/docker/aerolith.toml /etc/aerolith/aerolith.toml
USER aerolith
EXPOSE 53/udp 53/tcp 8053/tcp
VOLUME /var/lib/aerolith
ENTRYPOINT ["aerolithd", "--config", "/etc/aerolith/aerolith.toml"]
