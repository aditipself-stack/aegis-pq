use std::env;
use std::path::PathBuf;

use aegis_volatile_relay::hardening::{HardeningProfile, enforce_process_hardening};
use aegis_volatile_relay::protocol::TwoUserAllowlist;
use aegis_volatile_relay::vault::VolatileVault;
use aegis_volatile_relay::watchdog::{WatchdogConfig, WatchdogDaemon};

/// Standalone **Step 2 Independent Watchdog Daemon** (`aegis-watchdog`).
///
/// Environment variables:
/// - `AEGIS_VAULT_DIR`: Path to Linux `tmpfs` mount (e.g., `/mnt/aegis-tmpfs`)
/// - `AEGIS_IPC_SOCKET`: Path to Unix Domain Socket inside `tmpfs` (e.g., `/mnt/aegis-tmpfs/wd.sock`)
/// - `AEGIS_ALLOWLIST_PATH`: Path to read-only JSON containing pinned UserA & UserB public keys
/// - `AEGIS_IPC_SECRET_HEX`: 64-char hex per-boot 32-byte IPC MAC secret (shared with Relay)
/// - `AEGIS_DEV_MODE`: Set to `"1"` ONLY for local testing outside strict Linux tmpfs/no-swap
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let vault_dir = PathBuf::from(env::var("AEGIS_VAULT_DIR").unwrap_or_else(|_| "/mnt/aegis-tmpfs".into()));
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

    // 3. Open volatile tmpfs vault & wipe any residual bytes from prior runs
    let vault = VolatileVault::open(&vault_dir)?;
    let _ = vault.secure_wipe_entire_vault();

    let config = WatchdogConfig::strict_defaults(ipc_socket, ipc_secret);
    let daemon = WatchdogDaemon::new(vault, allowlist, config);

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
    });

    // Notice: Zero user/IP/message logging by design!
    eprintln!("[aegis-watchdog] Step-2 independent daemon armed (zero-disk mode).");
    daemon.run(shutdown_rx).await?;
    eprintln!("[aegis-watchdog] Vault scrubbed cleanly. Exiting.");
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
