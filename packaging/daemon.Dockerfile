# The daemon as a container, for Docker Desktop, whose containers run in a virtual machine that nothing can be
# installed in. Used by packaging/docker-desktop.sh.
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p netfence && strip target/release/netfence

FROM debian:bookworm-slim
# netbase has /etc/protocols, without which nft does not know ipv6-icmp.
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 netbase nftables wireguard-tools \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/netfence /usr/local/bin/netfence
# Keeps the daemon off its own map.
LABEL app.netfence.daemon=""
CMD ["netfence", "daemon", "--docker", "/var/run/docker.sock", "--docker-desktop"]
