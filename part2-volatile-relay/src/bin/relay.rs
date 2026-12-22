use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use aegis_volatile_relay::hardening::{HardeningProfile, enforce_process_hardening};
use aegis_volatile_relay::protocol::TwoUserAllowlist;
use aegis_volatile_relay::relay::{RelayConfig, RelayState};
use aegis_volatile_relay::vault::VolatileVault;

/// Standalone **Step 1 Zero-Disk WebSocket Relay** (`aegis-relay`).
///
/// Binds strictly to loopback (`127.0.0.1:8443` by default) behind your Tor v3 Onion Service
/// with X25519 Client Authorization or Hybrid PQ TLS 1.3 reverse proxy.
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind_addr: SocketAddr = env::var("AEGIS_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8443".into())
        .parse()?;
    let vault_dir =
        PathBuf::from(env::var("AEGIS_VAULT_DIR").unwrap_or_else(|_| "/mnt/aegis-tmpfs".into()));
    let ipc_socket = PathBuf::from(
        env::var("AEGIS_IPC_SOCKET").unwrap_or_else(|_| "/mnt/aegis-tmpfs/watchdog.sock".into()),
    );
    let allowlist_path = PathBuf::from(
        env::var("AEGIS_ALLOWLIST_PATH").unwrap_or_else(|_| "/etc/aegis/allowlist.json".into()),
    );
    let profile = if env::var("AEGIS_DEV_MODE").as_deref() == Ok("1") {
        HardeningProfile::LocalTest
    } else {
        HardeningProfile::StrictProduction
    };

    // 1. Enforce zero-disk OS hardening (mlockall, no swap, no core dumps, TMPFS_MAGIC check)
    enforce_process_hardening(&vault_dir, profile)?;

    // 2. Load pinned two-user public identities & IPC secret
    let allowlist_raw = std::fs::read_to_string(&allowlist_path)?;
    let allowlist: TwoUserAllowlist = serde_json::from_str(&allowlist_raw)?;
    let ipc_secret = parse_secret_32(&env::var("AEGIS_IPC_SECRET_HEX")?)?;

    let vault = VolatileVault::open(&vault_dir)?;
    let config = RelayConfig::strict_defaults(ipc_socket, ipc_secret);
    let state = RelayState::new(vault, allowlist, config);

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    // 3. Start mutual-heartbeat Watchdog supervisor (fail-closed until Watchdog ACKs)
    let supervisor_state = Arc::clone(&state);
    let supervisor_rx = shutdown_rx.clone();
    let supervisor_handle = tokio::spawn(async move {
        supervisor_state.run_watchdog_supervisor(supervisor_rx).await;
    });

    // 4. Bind WebSocket Relay server
    let router = Arc::clone(&state).build_router();
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    eprintln!("[aegis-relay] Step-1 zero-disk relay listening on {bind_addr} (fail-closed until Watchdog armed).");

    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = shutdown_tx.send(true);
        })
        .await?;

    state
        .enter_fail_closed_lockdown("Graceful server shutdown")
        .await;
    let _ = supervisor_handle.await;
    eprintln!("[aegis-relay] RAM & tmpfs scrubbed cleanly. Exiting.");
    Ok(())
}

fn parse_secret_32(hex: &str) -> Result<[u8; 32], &'static str> {
    if hex.len() != 64 {
        return Err("AEGIS_IPC_SECRET_HEX must be exactly 64 hex characters (32 bytes)");
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for i in 0..32 {
        let hi = nibble(bytes[i * 2])?;
        let lo = nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn nibble(b: u8) -> Result<u8, &'static str> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex character in AEGIS_IPC_SECRET_HEX"),
    }
}
