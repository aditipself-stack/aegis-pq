use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use aegis_pq_core::UserRole;
use axum::Router;
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{Mutex, OwnedSemaphorePermit, RwLock, Semaphore, mpsc};
use zeroize::Zeroizing;

use crate::protocol::{
    AuthenticatedIpcEnvelope, ClientToRelay, ErasureActor, RelayToClient, RelayToWatchdog,
    TwoUserAllowlist, WatchdogToRelay, now_unix_ms,
};
use crate::vault::{VaultError, VolatileVault};

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub watchdog_socket_path: PathBuf,
    pub ipc_secret: Zeroizing<[u8; 32]>,
    pub heartbeat_interval_ms: u64,
    pub watchdog_ack_timeout_ms: u64,
    /// 1 MiB ceiling safely covers Base64-encoded 256 KiB media chunks (~350 KiB JSON)
    pub max_ws_message_bytes: usize,
}

impl RelayConfig {
    pub fn strict_defaults(watchdog_socket_path: PathBuf, ipc_secret: [u8; 32]) -> Self {
        Self {
            watchdog_socket_path,
            ipc_secret: Zeroizing::new(ipc_secret),
            heartbeat_interval_ms: 2_000,
            watchdog_ack_timeout_ms: 5_000,
            max_ws_message_bytes: 1_048_576,
        }
    }
}

struct ActiveConn {
    conn_id: u64,
    tx: mpsc::UnboundedSender<RelayToClient>,
}

pub struct RelayState {
    vault: VolatileVault,
    allowlist: TwoUserAllowlist,
    config: RelayConfig,
    connections: RwLock<HashMap<UserRole, ActiveConn>>,
    next_conn_id: AtomicU64,
    /// Strict concurrency cap (max 4 pending unauthenticated handshakes) against DoS scans
    unauth_semaphore: Arc<Semaphore>,
    watchdog_tx: Mutex<Option<mpsc::UnboundedSender<RelayToWatchdog>>>,
    locked_down: AtomicBool,
    last_watchdog_ack_ms: AtomicU64,
    heartbeat_seq: AtomicU64,
}

impl RelayState {
    pub fn new(
        vault: VolatileVault,
        allowlist: TwoUserAllowlist,
        config: RelayConfig,
    ) -> Arc<Self> {
        Arc::new(Self {
            vault,
            allowlist,
            config,
            connections: RwLock::new(HashMap::with_capacity(2)),
            next_conn_id: AtomicU64::new(1),
            unauth_semaphore: Arc::new(Semaphore::new(4)),
            watchdog_tx: Mutex::new(None),
            locked_down: AtomicBool::new(true),
            last_watchdog_ack_ms: AtomicU64::new(0),
            heartbeat_seq: AtomicU64::new(0),
        })
    }

    pub fn is_locked_down(&self) -> bool {
        self.locked_down.load(Ordering::SeqCst)
    }

    pub fn build_router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/ws", get(ws_upgrade_handler))
            .route("/health", get(health_handler))
            .with_state(self)
    }

    pub async fn run_watchdog_supervisor(
        self: Arc<Self>,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            match UnixStream::connect(&self.config.watchdog_socket_path).await {
                Ok(stream) => {
                    self.run_connected_watchdog_session(stream, &mut shutdown_rx)
                        .await;
                }
                Err(_) => {
                    self.enter_fail_closed_lockdown("Watchdog daemon unreachable")
                        .await;
                }
            }

            if *shutdown_rx.borrow() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(
                (self.config.heartbeat_interval_ms / 2).max(50),
            ))
            .await;
        }

        let _ = self.vault.secure_wipe_entire_vault();
    }

    async fn run_connected_watchdog_session(
        &self,
        stream: UnixStream,
        shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
    ) {
        let (read_half, mut write_half) = stream.into_split();
        let (tx, mut rx) = mpsc::unbounded_channel::<RelayToWatchdog>();

        {
            let mut slot = self.watchdog_tx.lock().await;
            *slot = Some(tx.clone());
        }

        let secret_w = *self.config.ipc_secret;
        let writer_task = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if let Ok(env) = AuthenticatedIpcEnvelope::seal(msg, &secret_w) {
                    if let Ok(mut line) = serde_json::to_string(&env) {
                        line.push('\n');
                        if write_half.write_all(line.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let initial_seq = self.heartbeat_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = tx.send(RelayToWatchdog::Heartbeat {
            seq: initial_seq,
            timestamp_ms: now_unix_ms(),
            active_connections: self.connections.read().await.len() as u8,
        });
        let connected_at = now_unix_ms();

        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        let mut hb_ticker = tokio::time::interval(Duration::from_millis(
            self.config.heartbeat_interval_ms.max(20),
        ));

        loop {
            line.clear();
            tokio::select! {
                read_res = reader.read_line(&mut line) => {
                    match read_res {
                        Ok(0) | Err(_) => {
                            self.enter_fail_closed_lockdown("Watchdog IPC disconnected").await;
                            break;
                        }
                        Ok(_) => {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            let env: AuthenticatedIpcEnvelope<WatchdogToRelay> = match serde_json::from_str(trimmed) {
                                Ok(e) => e,
                                Err(_) => {
                                    self.enter_fail_closed_lockdown("corrupted Watchdog IPC message").await;
                                    break;
                                }
                            };
                            if !env.verify(&self.config.ipc_secret).unwrap_or(false) {
                                self.enter_fail_closed_lockdown("invalid Watchdog IPC MAC").await;
                                break;
                            }
                            self.handle_watchdog_command(env.payload).await;
                        }
                    }
                }
                _ = hb_ticker.tick() => {
                    let now = now_unix_ms();
                    let last_ack = self.last_watchdog_ack_ms.load(Ordering::SeqCst);
                    let reference_ts = if last_ack == 0 { connected_at } else { last_ack };

                    if now.saturating_sub(reference_ts) > self.config.watchdog_ack_timeout_ms {
                        self.enter_fail_closed_lockdown("Watchdog heartbeat ACK timeout exceeded").await;
                        break;
                    }

                    let seq = self.heartbeat_seq.fetch_add(1, Ordering::SeqCst) + 1;
                    let active = self.connections.read().await.len() as u8;
                    if tx.send(RelayToWatchdog::Heartbeat {
                        seq,
                        timestamp_ms: now,
                        active_connections: active,
                    }).is_err() {
                        self.enter_fail_closed_lockdown("Watchdog IPC write channel closed").await;
                        break;
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }

        writer_task.abort();
        {
            let mut slot = self.watchdog_tx.lock().await;
            *slot = None;
        }
    }

    async fn handle_watchdog_command(&self, cmd: WatchdogToRelay) {
        match cmd {
            WatchdogToRelay::HeartbeatAck {
                watchdog_healthy, ..
            } => {
                if watchdog_healthy {
                    self.last_watchdog_ack_ms
                        .store(now_unix_ms(), Ordering::SeqCst);
                    self.locked_down.store(false, Ordering::SeqCst);
                } else {
                    self.enter_fail_closed_lockdown("Watchdog reported unhealthy status")
                        .await;
                }
            }
            WatchdogToRelay::ForceEvict {
                message_uuid,
                linked_blob_uuid,
                ..
            } => {
                let _ = self
                    .vault
                    .secure_wipe_message(&message_uuid, linked_blob_uuid);
                self.broadcast_to_users(RelayToClient::DeletionConfirmed {
                    message_uuid,
                    erased_by: ErasureActor::WatchdogStep2Failsafe,
                })
                .await;
            }
            WatchdogToRelay::EmergencyLockdown { reason } => {
                self.enter_fail_closed_lockdown(&reason).await;
            }
        }
    }

    pub async fn enter_fail_closed_lockdown(&self, reason: &str) {
        let was_locked = self.locked_down.swap(true, Ordering::SeqCst);
        let _ = self.vault.secure_wipe_entire_vault();

        let mut conns = self.connections.write().await;
        if !conns.is_empty() || !was_locked {
            for (_role, conn) in conns.drain() {
                let _ = conn.tx.send(RelayToClient::SystemLockedDown {
                    reason: reason.to_string(),
                });
            }
        }
    }

    async fn send_to_watchdog(&self, msg: RelayToWatchdog) -> bool {
        let slot = self.watchdog_tx.lock().await;
        match slot.as_ref() {
            Some(tx) => tx.send(msg).is_ok(),
            None => false,
        }
    }

    async fn send_to_user(&self, role: UserRole, msg: RelayToClient) -> bool {
        let conns = self.connections.read().await;
        match conns.get(&role) {
            Some(conn) => conn.tx.send(msg).is_ok(),
            None => false,
        }
    }

    async fn broadcast_to_users(&self, msg: RelayToClient) {
        let conns = self.connections.read().await;
        for conn in conns.values() {
            let _ = conn.tx.send(msg.clone());
        }
    }

    async fn handle_authenticated_message(
        &self,
        sender: UserRole,
        msg: ClientToRelay,
        reply_tx: &mpsc::UnboundedSender<RelayToClient>,
    ) {
        if self.is_locked_down() {
            let _ = reply_tx.send(RelayToClient::SystemLockedDown {
                reason: "Relay is in fail-closed lockdown awaiting Watchdog".into(),
            });
            return;
        }

        let peer = sender.peer();

        match msg {
            ClientToRelay::AuthResponse { .. } => {
                let _ = reply_tx.send(RelayToClient::Error {
                    code: "ALREADY_AUTHENTICATED".into(),
                });
            }
            ClientToRelay::RequestHandshake => {
                let _ = self
                    .send_to_user(peer, RelayToClient::PeerRequestedHandshake)
                    .await;
            }
            ClientToRelay::RelayHandshakeInit { init } => {
                if !self
                    .send_to_user(peer, RelayToClient::DeliverHandshakeInit { init })
                    .await
                {
                    let _ = reply_tx.send(RelayToClient::Error {
                        code: "PEER_OFFLINE_FOR_HANDSHAKE".into(),
                    });
                }
            }
            ClientToRelay::RelayHandshakeResp { resp } => {
                if !self
                    .send_to_user(peer, RelayToClient::DeliverHandshakeResp { resp })
                    .await
                {
                    let _ = reply_tx.send(RelayToClient::Error {
                        code: "PEER_OFFLINE_FOR_HANDSHAKE".into(),
                    });
                }
            }
            ClientToRelay::UploadMediaChunk {
                blob_uuid,
                chunk_index,
                total_chunks,
                ciphertext,
            } => {
                let ct = Zeroizing::new(ciphertext);
                match self
                    .vault
                    .store_media_chunk(&blob_uuid, chunk_index, total_chunks, &ct)
                {
                    Ok(()) => {
                        let _ = reply_tx.send(RelayToClient::MediaChunkStored {
                            blob_uuid,
                            chunk_index,
                        });
                    }
                    Err(VaultError::VaultQuotaExceeded) => {
                        let _ = reply_tx.send(RelayToClient::Error {
                            code: "VAULT_QUOTA_EXCEEDED".into(),
                        });
                    }
                    Err(_) => {
                        let _ = reply_tx.send(RelayToClient::Error {
                            code: "INVALID_MEDIA_CHUNK".into(),
                        });
                    }
                }
            }
            ClientToRelay::SendWireFrame {
                frame,
                linked_blob_uuid,
            } => {
                if frame.header.sender_role != sender {
                    let _ = reply_tx.send(RelayToClient::Error {
                        code: "SENDER_ROLE_MISMATCH".into(),
                    });
                    return;
                }

                let meta = match self
                    .vault
                    .store_frame(&frame, sender, peer, linked_blob_uuid)
                {
                    Ok(m) => m,
                    Err(VaultError::VaultQuotaExceeded) => {
                        let _ = reply_tx.send(RelayToClient::Error {
                            code: "VAULT_QUOTA_EXCEEDED".into(),
                        });
                        return;
                    }
                    Err(_) => {
                        let _ = reply_tx.send(RelayToClient::Error {
                            code: "INVALID_FRAME_PADDING".into(),
                        });
                        return;
                    }
                };

                let message_uuid = meta.message_uuid;
                self.send_to_watchdog(RelayToWatchdog::ItemStored { meta })
                    .await;

                let delivered = self
                    .send_to_user(
                        peer,
                        RelayToClient::DeliverWireFrame {
                            frame,
                            linked_blob_uuid,
                        },
                    )
                    .await;

                if delivered {
                    let fetched_at_ms = now_unix_ms();
                    let _ = self.vault.mark_frame_fetched(&message_uuid, fetched_at_ms);
                    self.send_to_watchdog(RelayToWatchdog::ItemFetched {
                        message_uuid,
                        fetched_at_ms,
                    })
                    .await;
                }

                let _ = reply_tx.send(RelayToClient::MessageBuffered {
                    message_uuid,
                    delivered_immediately: delivered,
                });
            }
            ClientToRelay::RequestMediaChunk {
                blob_uuid,
                chunk_index,
            } => match self.vault.load_media_chunk(&blob_uuid, chunk_index) {
                Ok(ciphertext) => {
                    let _ = reply_tx.send(RelayToClient::DeliverMediaChunk {
                        blob_uuid,
                        chunk_index,
                        ciphertext: ciphertext.to_vec(),
                    });
                }
                Err(_) => {
                    let _ = reply_tx.send(RelayToClient::Error {
                        code: "MEDIA_CHUNK_NOT_FOUND".into(),
                    });
                }
            },
            ClientToRelay::SubmitSeenAck { ack } => {
                let signer_identity = self.allowlist.identity_for(sender);
                if ack.verify(signer_identity).is_err() {
                    let _ = reply_tx.send(RelayToClient::Error {
                        code: "INVALID_SEEN_ACK_SIGNATURE".into(),
                    });
                    return;
                }

                let message_uuid = ack.payload.message_uuid;
                let meta = match self.vault.read_frame_meta(&message_uuid) {
                    Ok(m) => m,
                    Err(_) => {
                        let _ = reply_tx.send(RelayToClient::DeletionConfirmed {
                            message_uuid,
                            erased_by: ErasureActor::WatchdogStep2Failsafe,
                        });
                        return;
                    }
                };

                if meta.recipient != sender {
                    let _ = reply_tx.send(RelayToClient::Error {
                        code: "UNAUTHORIZED_SEEN_ACK_RECIPIENT".into(),
                    });
                    return;
                }

                let linked_blob = meta.linked_blob_uuid;
                if self
                    .vault
                    .secure_wipe_message(&message_uuid, linked_blob)
                    .is_err()
                {
                    let _ = reply_tx.send(RelayToClient::Error {
                        code: "ERASE_FAILED_WATCHDOG_ESCALATION".into(),
                    });
                    return;
                }

                let proof_sent = self
                    .send_to_watchdog(RelayToWatchdog::DeletionProof {
                        message_uuid,
                        linked_blob_uuid: linked_blob,
                        recipient: sender,
                        seen_ack: ack,
                        wiped_at_ms: now_unix_ms(),
                    })
                    .await;

                if !proof_sent {
                    self.enter_fail_closed_lockdown("failed to deliver DeletionProof to Watchdog")
                        .await;
                    return;
                }

                self.broadcast_to_users(RelayToClient::DeletionConfirmed {
                    message_uuid,
                    erased_by: ErasureActor::RelayStep1,
                })
                .await;
            }
        }
    }

    async fn flush_pending_on_connect(
        &self,
        recipient: UserRole,
        tx: &mpsc::UnboundedSender<RelayToClient>,
    ) {
        if let Ok(pending) = self.vault.list_pending_for_recipient(recipient) {
            for meta in pending {
                if let Ok((_, frame)) = self.vault.load_frame(&meta.message_uuid) {
                    if tx
                        .send(RelayToClient::DeliverWireFrame {
                            frame,
                            linked_blob_uuid: meta.linked_blob_uuid,
                        })
                        .is_ok()
                    {
                        let fetched_at_ms = now_unix_ms();
                        let _ = self
                            .vault
                            .mark_frame_fetched(&meta.message_uuid, fetched_at_ms);
                        self.send_to_watchdog(RelayToWatchdog::ItemFetched {
                            message_uuid: meta.message_uuid,
                            fetched_at_ms,
                        })
                        .await;
                    }
                }
            }
        }
    }
}

async fn health_handler(State(state): State<Arc<RelayState>>) -> impl IntoResponse {
    let status = if state.is_locked_down() {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    (
        status,
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
        ],
        if state.is_locked_down() {
            "LOCKED_DOWN"
        } else {
            "OPERATIONAL"
        },
    )
}

async fn ws_upgrade_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<RelayState>>,
) -> impl IntoResponse {
    if state.is_locked_down() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
            "LOCKED_DOWN",
        )
            .into_response();
    }

    let permit = match Arc::clone(&state.unauth_semaphore).try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                "RATE_LIMITED",
            )
                .into_response();
        }
    };

    let max_size = state.config.max_ws_message_bytes;
    ws.max_message_size(max_size)
        .max_frame_size(max_size)
        .on_upgrade(move |socket| handle_ws_connection(socket, state, permit))
}

async fn handle_ws_connection(
    socket: WebSocket,
    state: Arc<RelayState>,
    unauth_permit: OwnedSemaphorePermit,
) {
    let (mut ws_sink, mut ws_stream) = socket.split();

    let mut challenge_nonce = [0u8; 32];
    if getrandom::getrandom(&mut challenge_nonce).is_err() {
        return;
    }

    let challenge_json = match serde_json::to_string(&RelayToClient::AuthChallenge {
        nonce: challenge_nonce,
    }) {
        Ok(s) => s,
        Err(_) => return,
    };
    if ws_sink.send(Message::Text(challenge_json.into())).await.is_err() {
        return;
    }

    let auth_frame = match tokio::time::timeout(Duration::from_secs(10), ws_stream.next()).await {
        Ok(Some(Ok(Message::Text(txt)))) => txt,
        _ => return,
    };

    let authed_role = match serde_json::from_str::<ClientToRelay>(auth_frame.as_str()) {
        Ok(ClientToRelay::AuthResponse { role, signature }) => {
            if state
                .allowlist
                .verify_login(role, &challenge_nonce, &signature)
                .is_ok()
            {
                role
            } else {
                let _ = ws_sink
                    .send(Message::Text(
                        r#"{"type":"Error","code":"AUTH_FAILED"}"#.into(),
                    ))
                    .await;
                return;
            }
        }
        _ => return,
    };

    // Auth succeeded — release unauthenticated handshake slot immediately
    drop(unauth_permit);

    if state.is_locked_down() {
        return;
    }

    let my_conn_id = state.next_conn_id.fetch_add(1, Ordering::SeqCst);
    let (tx, mut rx) = mpsc::unbounded_channel::<RelayToClient>();
    let peer_online = {
        let mut conns = state.connections.write().await;
        // Replacing any stale connection drops its sender, closing the old socket cleanly
        conns.insert(
            authed_role,
            ActiveConn {
                conn_id: my_conn_id,
                tx: tx.clone(),
            },
        );
        conns.contains_key(&authed_role.peer())
    };

    let _ = tx.send(RelayToClient::AuthOk { peer_online });
    if peer_online {
        state
            .send_to_user(authed_role.peer(), RelayToClient::PeerStatus { online: true })
            .await;
    }

    state.flush_pending_on_connect(authed_role, &tx).await;

    // Writer task with 25-second WebSocket Ping keepalive to prevent proxy/NAT timeouts
    let writer_task = tokio::spawn(async move {
        let mut ping_ticker = tokio::time::interval(Duration::from_secs(25));
        ping_ticker.tick().await;
        loop {
            tokio::select! {
                maybe_msg = rx.recv() => {
                    let Some(msg) = maybe_msg else {
                        let _ = ws_sink.close().await;
                        break;
                    };
                    let is_lockdown = matches!(msg, RelayToClient::SystemLockedDown { .. });
                    if let Ok(json) = serde_json::to_string(&msg) {
                        if ws_sink.send(Message::Text(json.into())).await.is_err() {
                            break;
                        }
                    }
                    if is_lockdown {
                        let _ = ws_sink.close().await;
                        break;
                    }
                }
                _ = ping_ticker.tick() => {
                    if ws_sink.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    while let Some(Ok(frame)) = ws_stream.next().await {
        if state.is_locked_down() {
            break;
        }
        match frame {
            Message::Text(txt) => {
                if let Ok(client_msg) = serde_json::from_str::<ClientToRelay>(txt.as_str()) {
                    state
                        .handle_authenticated_message(authed_role, client_msg, &tx)
                        .await;
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    writer_task.abort();

    // Only remove connection & notify peer if THIS connection is still the active one
    let removed_active = {
        let mut conns = state.connections.write().await;
        if conns
            .get(&authed_role)
            .is_some_and(|c| c.conn_id == my_conn_id)
        {
            conns.remove(&authed_role);
            true
        } else {
            false
        }
    };
    if removed_active {
        state
            .send_to_user(
                authed_role.peer(),
                RelayToClient::PeerStatus { online: false },
            )
            .await;
    }
}
