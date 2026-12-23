FROM rust:1-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml ./
COPY part1-crypto-core ./part1-crypto-core
COPY part2-volatile-relay ./part2-volatile-relay
COPY part4-edge-deployment ./part4-edge-deployment
RUN CARGO_BUILD_JOBS=2 cargo build --release --bin aegis-relay --bin aegis-watchdog
FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* && groupadd --gid 10001 aegis && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin aegis
COPY --from=builder /src/target/release/aegis-relay /usr/local/bin/aegis-relay
COPY --from=builder /src/target/release/aegis-watchdog /usr/local/bin/aegis-watchdog
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/aegis-relay /usr/local/bin/aegis-watchdog /usr/local/bin/docker-entrypoint.sh
USER 10001:10001
ENV PORT=8443
ENV AEGIS_VAULT_DIR=/dev/shm/aegis-vault
ENV AEGIS_IPC_SOCKET=/dev/shm/aegis-vault/watchdog.sock
ENV AEGIS_DEV_MODE=1
EXPOSE 8443
ENTRYPOINT ["/bin/bash", "/usr/local/bin/docker-entrypoint.sh"]
