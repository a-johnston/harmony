# syntax=docker/dockerfile:1
#
# Harmony server + coturn TURN relay in one container.
#
# Two processes share this container: coturn relays media for hard-NAT peers
# and harmony-server runs the application. They authenticate to each other
# with one shared TURN secret, generated once into the data volume so it
# survives restarts.

# ---------- Build stage: compile the server ----------
FROM rust:slim AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p harmony-server

# ---------- Runtime stage ----------
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends coturn bash \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /src/target/release/harmony-server /usr/local/bin/harmony-server
COPY deploy/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh && mkdir -p /data

# The data volume holds the SQLite database and the generated TURN secret.
VOLUME /data

# 8080: harmony WebSocket. 3478: TURN listener. 49152-49200/udp: relay range.
EXPOSE 8080/tcp 3478/udp 3478/tcp 49152-49200/udp

ENTRYPOINT ["/entrypoint.sh"]