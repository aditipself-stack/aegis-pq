use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, mpsc};
use zeroize::Zeroizing;

use crate::protocol::{
    AuthenticatedIpcEnvelope, RelayToWatchdog, TwoUserAllowlist, WatchdogToRelay, now_unix_ms,
};
use crate::vault::VolatileVault;

/// Timing & fail-closed thresholds for the independent Watchdog daemon (Step 2).
#[derive(Debug, Clone)]
pub struct WatchdogConfig {
    /// Local Unix socket path shared with the Relay for mutual heartbeats & deletion proofs
    pub ipc_socket_path: PathBuf,
    /// Shared per-boot 32-byte IPC authentication key
    pub ipc_secret: Zeroizing<[u8; 32]>,
    /// Grace window after a text message is fetched before Watchdog force-scrubs (default: 30s)
    pub fetched_text_grace_ms: u64,
    /// Grace window after a media-linked message is fetched before Watchdog force-scrubs (default: 180s)
    pub fetched_media_grace_ms: u64,
    /// Absolute maximum lifespan for an offline unread message (default: 12 hours)
    pub hard_offline_ttl_ms: u64,
    /// Grace window for unreferenced uploaded media chunks before orphan sweep (default: 5 min)
    pub orphan_blob_grace_ms: u64,
    /// How frequently the Watchdog audits `tmpfs` and checks Relay liveness (default: 1s)
    pub audit_interval_ms: u64,
    /// If Relay misses heartbeats longer than this window, Watchdog triggers FULL VAULT WIPE
    pub relay_heartbeat_timeout_ms: u64,
}

impl WatchdogConfig {
    pub fn strict_defaults(ipc_socket_path: PathBuf, ipc_secret: [u8; 32]) -> Self {
        Self {
            ipc_socket_path,
            ipc_secret: Zeroizing::new(ipc_secret),
            fetched_text_grace_ms: 30_000,
            fetched_media_grace_ms: 180_000,
            hard_offline_ttl_ms: 12 * 60 * 60 * 1_000,
            orphan_blob_grace_ms: 5 * 60 * 1_000,
            audit_interval_ms: 1_000,
            relay_heartbeat_timeout_ms: 5_000,
        }
    }
}

/// Live telemetry exposed strictly in-process (for tests & clean shutdown reporting).
#[derive(Debug, Default)]
pub struct WatchdogMetrics {
    pub verified_step1_proofs: AtomicU64,
    pub forced_step2_erasures: AtomicU64,
    pub orphan_blobs_swept: AtomicU64,
    pub emergency_vault_wipes: AtomicU64,
    pub relay_connected: AtomicBool,
}

/// Independent Step-2 Failsafe Watchdog Daemon.
///
/// Cross-checks Step 1 (the Main Relay) on four independent axes:
/// 1. **Deletion Proof Audit:** Independently verifies the recipient's hybrid `SignedSeenAck`
///    AND verifies zero bytes remain on `tmpfs` (if Step 1 missed anything, Step 2 finishes the wipe).
/// 2. **Fetched Grace Timeout:** If Step 1 delivered a message but never erased it (e.g., client
///    crashed before sending `SEEN_ACK` or Relay ACK handler failed), Step 2 force-scrubs `tmpfs`
///    and commands Relay to evict RAM.
/// 3. **Hard Offline TTL & Orphan Sweeper:** Enforces absolute max lifetime & wipes orphaned media.
/// 4. **Mutual Heartbeat Failsafe:** If the Relay hangs or dies (`SIGKILL`), Watchdog detects
///    the missed heartbeat and executes `secure_wipe_entire_vault()` across all of `tmpfs`.
pub struct WatchdogDaemon {
    vault: VolatileVault,
    allowlist: TwoUserAllowlist,
    config: WatchdogConfig,
    metrics: Arc<WatchdogMetrics>,
    /// Tracks whether Relay has ever connected (prevents wiping before first boot handshake)
    relay_ever_connected: AtomicBool,
    last_relay_heartbeat_ms: AtomicU64,
    /// Outbound channel to send `WatchdogToRelay` commands to the currently connected Relay
    relay_tx: Mutex<Option<mpsc::UnboundedSender<WatchdogToRelay>>>,
    /// Replay filter of recently audited deletion proof message UUIDs
    verified_uuids: Mutex<HashSet<[u8; 16]>>,
}

impl WatchdogDaemon {
    pub fn new(
        vault: VolatileVault,
        allowlist: TwoUserAllowlist,
        config: WatchdogConfig,
    ) -> Arc<Self> {
        Arc::new(Self {
            vault,
            allowlist,
            config,
            metrics: Arc::new(WatchdogMetrics::default()),
            relay_ever_connected: AtomicBool::new(false),
            last_relay_heartbeat_ms: AtomicU64::new(0),
            relay_tx: Mutex::new(None),
            verified_uuids: Mutex::new(HashSet::new()),
        })
    }

    pub fn metrics(&self) -> Arc<WatchdogMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Run the Watchdog IPC listener and background `tmpfs` audit loop until `shutdown_rx` fires.
    pub async fn run(
        self: Arc<Self>,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), std::io::Error> {
        // Remove stale socket file inside tmpfs/run dir before binding
        if self.config.ipc_socket_path.exists() {
            let _ = std::fs::remove_file(&self.config.ipc_socket_path);
        }

        let listener = UnixListener::bind(&self.config.ipc_socket_path)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                &self.config.ipc_socket_path,
                std::fs::Permissions::from_mode(0o600),
            );
        }

        // Spawn independent periodic tmpfs + Relay-liveness auditor
        let audit_self = Arc::clone(&self);
        let mut audit_shutdown = shutdown_rx.clone();
        let audit_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(
                audit_self.config.audit_interval_ms.max(20),
            ));
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        audit_self.run_audit_cycle().await;
                    }
                    _ = audit_shutdown.changed() => {
                        if *audit_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        // Accept authenticated Relay IPC connections
        loop {
            tokio::select! {
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _addr)) => {
                            let wd = Arc::clone(&self);
                            let conn_shutdown = shutdown_rx.clone();
                            tokio::spawn(async move {
                                wd.handle_relay_connection(stream, conn_shutdown).await;
                            });
                        }
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }

        audit_handle.abort();
        // Clean shutdown always scrubs the entire volatile vault
        let _ = self.vault.secure_wipe_entire_vault();
        let _ = std::fs::remove_file(&self.config.ipc_socket_path);
        Ok(())
    }

    async fn handle_relay_connection(
        self: Arc<Self>,
        stream: UnixStream,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        let (read_half, mut write_half) = stream.into_split();
        let (tx, mut rx) = mpsc::unbounded_channel::<WatchdogToRelay>();

        {
            let mut slot = self.relay_tx.lock().await;
            *slot = Some(tx);
        }

        self.relay_ever_connected.store(true, Ordering::SeqCst);
        self.metrics.relay_connected.store(true, Ordering::SeqCst);
        self.last_relay_heartbeat_ms
            .store(now_unix_ms(), Ordering::SeqCst);

        // Writer task: seals every outbound WatchdogToRelay command with the IPC MAC
        let secret_w = *self.config.ipc_secret;
        let writer_task = tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                if let Ok(env) = AuthenticatedIpcEnvelope::seal(cmd, &secret_w) {
                    if let Ok(mut line) = serde_json::to_string(&env) {
                        line.push('\n');
                        if write_half.write_all(line.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        // Reader loop: verifies IPC MAC on every message from Relay
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        let mut graceful_stop = false;
        loop {
            if *shutdown_rx.borrow() {
                graceful_stop = true;
                break;
            }
            line.clear();
            tokio::select! {
                read_res = reader.read_line(&mut line) => {
                    match read_res {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            let env: AuthenticatedIpcEnvelope<RelayToWatchdog> =
                                match serde_json::from_str(trimmed) {
                                    Ok(e) => e,
                                    Err(_) => {
                                        // Malformed IPC triggers fail-closed lockdown & wipe
                                        self.trigger_emergency_wipe("malformed IPC frame from Relay")
                                            .await;
                                        break;
                                    }
                                };

                            let valid_mac = env.verify(&self.config.ipc_secret).unwrap_or(false);
                            if !valid_mac {
                                self.trigger_emergency_wipe("invalid IPC MAC — possible local spoofing")
                                    .await;
                                break;
                            }

                            self.process_relay_message(env.payload).await;
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        graceful_stop = true;
                        break;
                    }
                }
            }
        }

        writer_task.abort();
        let _ = writer_task.await;
        drop(reader);
        self.metrics.relay_connected.store(false, Ordering::SeqCst);
        {
            let mut slot = self.relay_tx.lock().await;
            *slot = None;
        }

        // Relay IPC dropped unexpectedly — immediately fail-closed & scrub all tmpfs data!
        if !graceful_stop {
            self.trigger_emergency_wipe("Relay IPC connection dropped — fail-closed wipe")
                .await;
        }
    }

    async fn process_relay_message(&self, msg: RelayToWatchdog) {
        match msg {
            RelayToWatchdog::Heartbeat { seq, .. } => {
                self.last_relay_heartbeat_ms
                    .store(now_unix_ms(), Ordering::SeqCst);
                self.send_to_relay(WatchdogToRelay::HeartbeatAck {
                    seq,
                    watchdog_healthy: true,
                    forced_erasures_total: self.metrics.forced_step2_erasures.load(Ordering::SeqCst),
                })
                .await;
            }
            RelayToWatchdog::ItemStored { .. } | RelayToWatchdog::ItemFetched { .. } => {
                // Metadata is authoritatively read from tmpfs during audit cycles;
                // receiving this notification refreshes Relay liveness.
                self.last_relay_heartbeat_ms
                    .store(now_unix_ms(), Ordering::SeqCst);
            }
            RelayToWatchdog::DeletionProof {
                message_uuid,
                linked_blob_uuid,
                recipient,
                seen_ack,
                ..
            } => {
                self.last_relay_heartbeat_ms
                    .store(now_unix_ms(), Ordering::SeqCst);

                // STEP 2 INDEPENDENT AUDIT OF STEP 1:
                // 1. Independently verify the recipient's hybrid Ed25519 + ML-DSA-87 signature
                let expected_id = self.allowlist.identity_for(recipient);
                if seen_ack.verify(expected_id).is_err()
                    || seen_ack.payload.message_uuid != message_uuid
                {
                    // Relay submitted a forged or mismatched deletion proof!
                    self.trigger_emergency_wipe("Step 1 submitted invalid SEEN_ACK deletion proof")
                        .await;
                    return;
                }

                // 2. Verify physically that ZERO bytes remain in tmpfs for this message or blob.
                //    If Step 1 missed any file (partial wipe/bug), Step 2 immediately finishes the scrub!
                let frame_still_there = self.vault.frame_exists(&message_uuid);
                let blob_still_there = linked_blob_uuid
                    .map(|b| self.vault.blob_exists(&b))
                    .unwrap_or(false);

                if frame_still_there || blob_still_there {
                    let _ = self
                        .vault
                        .secure_wipe_message(&message_uuid, linked_blob_uuid);
                    self.metrics
                        .forced_step2_erasures
                        .fetch_add(1, Ordering::SeqCst);
                    self.send_to_relay(WatchdogToRelay::ForceEvict {
                        message_uuid,
                        linked_blob_uuid,
                        reason: "Step 1 left residual tmpfs bytes after SEEN_ACK; Step 2 scrubbed"
                            .into(),
                    })
                    .await;
                } else {
                    self.metrics
                        .verified_step1_proofs
                        .fetch_add(1, Ordering::SeqCst);
                }

                let mut seen = self.verified_uuids.lock().await;
                if seen.len() > 4096 {
                    seen.clear();
                }
                seen.insert(message_uuid);
            }
        }
    }

    /// Periodic independent audit executed every `audit_interval_ms` regardless of Relay state.
    pub async fn run_audit_cycle(&self) {
        let now = now_unix_ms();

        // 1. Mutual Heartbeat Cross-Check: Did the Relay freeze or get killed?
        if self.relay_ever_connected.load(Ordering::SeqCst) {
            let last_hb = self.last_relay_heartbeat_ms.load(Ordering::SeqCst);
            if now.saturating_sub(last_hb) > self.config.relay_heartbeat_timeout_ms {
                self.trigger_emergency_wipe("Relay heartbeat timeout exceeded")
                    .await;
                return;
            }
        }

        // 2. Audit every stored message frame directly in `tmpfs`
        if let Ok(metas) = self.vault.list_all_frame_metas() {
            for meta in metas {
                let mut evict_reason: Option<&'static str> = None;

                // Rule A: Fetched grace period expired (Step 1 never received/processed SEEN_ACK)
                if let Some(fetched_at) = meta.fetched_at_ms {
                    let grace = if meta.has_media {
                        self.config.fetched_media_grace_ms
                    } else {
                        self.config.fetched_text_grace_ms
                    };
                    if now.saturating_sub(fetched_at) >= grace {
                        evict_reason = Some("Step 2 fetched grace timeout expired without SEEN_ACK");
                    }
                }

                // Rule B: Hard offline TTL expired (recipient offline too long)
                if evict_reason.is_none()
                    && now.saturating_sub(meta.created_at_ms) >= self.config.hard_offline_ttl_ms
                {
                    evict_reason = Some("Step 2 absolute hard offline TTL expired");
                }

                if let Some(reason) = evict_reason {
                    if let Ok(wiped) = self
                        .vault
                        .secure_wipe_message(&meta.message_uuid, meta.linked_blob_uuid)
                    {
                        if wiped {
                            self.metrics
                                .forced_step2_erasures
                                .fetch_add(1, Ordering::SeqCst);
                            self.send_to_relay(WatchdogToRelay::ForceEvict {
                                message_uuid: meta.message_uuid,
                                linked_blob_uuid: meta.linked_blob_uuid,
                                reason: reason.to_string(),
                            })
                            .await;
                        }
                    }
                }
            }
        }

        // 3. Sweep orphaned media chunks left behind by interrupted uploads
        if let Ok(orphans) = self
            .vault
            .sweep_orphaned_blobs(self.config.orphan_blob_grace_ms)
        {
            if orphans > 0 {
                self.metrics
                    .orphan_blobs_swept
                    .fetch_add(orphans as u64, Ordering::SeqCst);
            }
        }
    }

    async fn trigger_emergency_wipe(&self, reason: &str) {
        let _ = self.vault.secure_wipe_entire_vault();
        self.metrics
            .emergency_vault_wipes
            .fetch_add(1, Ordering::SeqCst);
        self.send_to_relay(WatchdogToRelay::EmergencyLockdown {
            reason: reason.to_string(),
        })
        .await;
    }

    async fn send_to_relay(&self, cmd: WatchdogToRelay) {
        let slot = self.relay_tx.lock().await;
        if let Some(tx) = slot.as_ref() {
            let _ = tx.send(cmd);
        }
    }
}
