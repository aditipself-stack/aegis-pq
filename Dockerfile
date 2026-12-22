==============================================================================
Aegis-PQ — Hardened Zero-Disk Container Image (Step 1 Relay + Step 2 Watchdog)

- Multi-stage build using official Rust toolchain -> minimal Debian Bookworm slim
- Stores ALL volatile ciphertexts & IPC sockets strictly in RAM (/dev/shm)
- Runs strictly as unprivileged UID 10001 (aegis) with zero persistent volumes
==============================================================================
FROM rust:1-slim-bookworm AS builder
WORKDIR /src
Copy full workspace (Parts 1, 2, and 4)
COPY Cargo.toml ./
COPY part1-crypto-core ./part1-crypto-core
COPY part2-volatile-relay ./part2-volatile-relay
COPY part4-edge-deployment ./part4-edge-deployment
Build release binaries for Step 1 Relay, Step 2 Watchdog, and Provisioning CLI
RUN cargo build --release 
--bin aegis-relay 
--bin aegis-watchdog 
--bin aegis-keygen 
--bin aegis-attest
--- Minimal Hardened Runtime Stage ---
FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends 
ca-certificates 
&& rm -rf /var/lib/apt/lists/* 
&& groupadd --gid 10001 aegis 
&& useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin aegis
COPY --from=builder /src/target/release/aegis-relay /usr/local/bin/aegis-relay
COPY --from=builder /src/target/release/aegis-watchdog /usr/local/bin/aegis-watchdog
COPY --from=builder /src/target/release/aegis-keygen /usr/local/bin/aegis-keygen
COPY --from=builder /src/target/release/aegis-attest /usr/local/bin/aegis-attest
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/aegis-relay 
/usr/local/bin/aegis-watchdog 
/usr/local/bin/aegis-keygen 
/usr/local/bin/aegis-attest 
/usr/local/bin/docker-entrypoint.sh
USER 10001:10001
PaaS platforms (Render / Fly.io) inject $PORT automatically; defaults to 8443
ENV PORT=8443
ENV AEGIS_VAULT_DIR=/dev/shm/aegis-vault
ENV AEGIS_IPC_SOCKET=/dev/shm/aegis-vault/watchdog.sock
Default to 1 for unprivileged PaaS containers lacking CAP_IPC_LOCK;
set to 0 on root VPS / Docker with --cap-add=IPC_LOCK and swap disabled.
ENV AEGIS_DEV_MODE=1
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
