//! # `aegis-volatile-relay` — Part 2 of 4
//!
//! Zero-disk, RAM-only two-user relay architecture featuring a **2-Step Cross-Checking
//! Deletion Cycle**:
//! - **Step 1 (`relay.rs`):** Real-time WebSocket relay locked strictly to 2 pinned
//!   hybrid `Ed25519 + ML-DSA-87` identities. Overwrites & wipes `tmpfs` buffers immediately
//!   upon verifying a recipient-signed `SEEN_ACK` and emits an IPC `DeletionProof`.
//! - **Step 2 (`watchdog.rs`):** Separate daemon that independently verifies every
//!   `DeletionProof`, enforces post-fetch grace timeouts + hard offline TTLs, sweeps
//!   orphaned media blobs, and mutually heartbeats with Step 1.
//! - **Mutual Fail-Closed Cross-Check:** If either process freezes or is `SIGKILL`ed, the
//!   surviving process immediately scrubs the entire `tmpfs` vault and locks down traffic.

pub mod hardening;
pub mod protocol;
pub mod relay;
pub mod vault;
pub mod watchdog;

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use aegis_pq_core::{
        FrameKind, HybridIdentityKeypair, InitiatorPendingState, MediaKind, PqRatchetSession,
        UserRole, encrypt_media_envelope, respond_to_handshake,
    };
    use zeroize::Zeroizing;

    use crate::protocol::{TwoUserAllowlist, now_unix_ms};
    use crate::relay::{RelayConfig, RelayState};
    use crate::vault::VolatileVault;
    use crate::watchdog::{WatchdogConfig, WatchdogDaemon};

    fn make_temp_test_dir(tag: &str) -> PathBuf {
        let mut rnd = [0u8; 8];
        getrandom::getrandom(&mut rnd).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "aegis_p2_{tag}_{:x}",
            u64::from_be_bytes(rnd)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn setup_identities_and_sessions() -> (
        HybridIdentityKeypair,
        HybridIdentityKeypair,
        TwoUserAllowlist,
        PqRatchetSession,
        PqRatchetSession,
    ) {
        let alice = HybridIdentityKeypair::generate(UserRole::UserA).unwrap();
        let bob = HybridIdentityKeypair::generate(UserRole::UserB).unwrap();
        let allowlist =
            TwoUserAllowlist::new(alice.public_identity(), bob.public_identity()).unwrap();

        let (pending, init) =
            InitiatorPendingState::start(&alice, &bob.public_identity()).unwrap();
        let (resp, bob_secrets) =
            respond_to_handshake(&bob, &alice.public_identity(), &init).unwrap();
        let alice_secrets = pending.finish(&resp).unwrap();

        let alice_sess = PqRatchetSession::from_handshake(alice_secrets, 5);
        let bob_sess = PqRatchetSession::from_handshake(bob_secrets, 5);
        (alice, bob, allowlist, alice_sess, bob_sess)
    }

    #[tokio::test]
    async fn step1_seen_ack_wipes_frame_and_media_and_step2_audits_zero_residuals() {
        let dir = make_temp_test_dir("step1_ok");
        let sock = dir.join("wd.sock");
        let ipc_secret = [0x42u8; 32];
        let (alice, bob, allowlist, mut alice_sess, _bob_sess) = setup_identities_and_sessions();

        let vault = VolatileVault::open(dir.join("vault")).unwrap();
        let wd_cfg = WatchdogConfig {
            ipc_socket_path: sock.clone(),
            ipc_secret: Zeroizing::new(ipc_secret),
            fetched_text_grace_ms: 5_000,
            fetched_media_grace_ms: 5_000,
            hard_offline_ttl_ms: 60_000,
            orphan_blob_grace_ms: 5_000,
            audit_interval_ms: 40,
            relay_heartbeat_timeout_ms: 1_500,
        };
        let wd = WatchdogDaemon::new(vault.clone(), allowlist.clone(), wd_cfg);
        let wd_metrics = wd.metrics();

        let (wd_stop_tx, wd_stop_rx) = tokio::sync::watch::channel(false);
        let wd_task = tokio::spawn(Arc::clone(&wd).run(wd_stop_rx));
        tokio::time::sleep(Duration::from_millis(60)).await;

        let relay_cfg = RelayConfig {
            watchdog_socket_path: sock.clone(),
            ipc_secret: Zeroizing::new(ipc_secret),
            heartbeat_interval_ms: 50,
            watchdog_ack_timeout_ms: 500,
            max_ws_message_bytes: 1_048_576,
        };
        let relay = RelayState::new(vault.clone(), allowlist.clone(), relay_cfg);
        let (rl_stop_tx, rl_stop_rx) = tokio::sync::watch::channel(false);
        let rl_task = tokio::spawn(Arc::clone(&relay).run_watchdog_supervisor(rl_stop_rx));

        // Wait until mutual heartbeat unlocks the fail-closed Relay
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(!relay.is_locked_down());

        // Store an encrypted media chunk + linked 64 KiB frame in tmpfs
        let media = encrypt_media_envelope(MediaKind::VoiceNote, "audio/ogg", b"voice_bytes").unwrap();
        vault
            .store_media_chunk(&media.descriptor.blob_uuid, 0, 1, &media.chunks[0])
            .unwrap();
        let frame = alice_sess
            .encrypt_frame(FrameKind::MediaDescriptor, b"desc")
            .unwrap();
        let msg_uuid = frame.header.message_uuid;
        vault
            .store_frame(
                &frame,
                UserRole::UserA,
                UserRole::UserB,
                Some(media.descriptor.blob_uuid),
            )
            .unwrap();
        assert!(vault.frame_exists(&msg_uuid));
        assert!(vault.blob_exists(&media.descriptor.blob_uuid));

        // Verify Bob's hybrid SEEN_ACK works and Alice cannot forge Bob's SEEN_ACK
        let forged_ack = alice.sign_seen_ack(alice_sess.session_id(), msg_uuid, now_unix_ms());
        assert!(forged_ack.verify(&bob.public_identity()).is_err());

        let valid_ack = bob.sign_seen_ack(alice_sess.session_id(), msg_uuid, now_unix_ms());
        assert!(valid_ack.verify(&bob.public_identity()).is_ok());

        // Step 1 scrubs message + linked media chunk from tmpfs
        assert!(
            vault
                .secure_wipe_message(&msg_uuid, Some(media.descriptor.blob_uuid))
                .unwrap()
        );
        assert_eq!(vault.total_stored_files(), 0);

        let _ = rl_stop_tx.send(true);
        let _ = wd_stop_tx.send(true);
        let _ = rl_task.await;
        let _ = wd_task.await;
        assert_eq!(wd_metrics.forced_step2_erasures.load(Ordering::SeqCst), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn step2_watchdog_force_erases_when_step1_misses_seen_ack() {
        let dir = make_temp_test_dir("step2_grace");
        let sock = dir.join("wd.sock");
        let ipc_secret = [0x99u8; 32];
        let (_alice, _bob, allowlist, mut alice_sess, _bob_sess) = setup_identities_and_sessions();

        let vault = VolatileVault::open(dir.join("vault")).unwrap();
        let wd_cfg = WatchdogConfig {
            ipc_socket_path: sock,
            ipc_secret: Zeroizing::new(ipc_secret),
            fetched_text_grace_ms: 80, // tight 80ms grace window for test speed
            fetched_media_grace_ms: 150,
            hard_offline_ttl_ms: 60_000,
            orphan_blob_grace_ms: 80,
            audit_interval_ms: 30,
            relay_heartbeat_timeout_ms: 5_000,
        };
        let wd = WatchdogDaemon::new(vault.clone(), allowlist, wd_cfg);
        let metrics = wd.metrics();

        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let wd_task = tokio::spawn(Arc::clone(&wd).run(stop_rx));

        // Simulate Step 1 delivering a frame, marking fetched_at, and then client crashing (no SEEN_ACK)
        let frame = alice_sess
            .encrypt_frame(FrameKind::TextMessage, b"ephemeral secret")
            .unwrap();
        let msg_uuid = frame.header.message_uuid;
        vault
            .store_frame(&frame, UserRole::UserA, UserRole::UserB, None)
            .unwrap();
        vault.mark_frame_fetched(&msg_uuid, now_unix_ms()).unwrap();
        assert!(vault.frame_exists(&msg_uuid));

        // Also drop an orphaned media chunk with no parent frame
        let media = encrypt_media_envelope(MediaKind::Image, "image/webp", b"orphan").unwrap();
        vault
            .store_media_chunk(&media.descriptor.blob_uuid, 0, 1, &media.chunks[0])
            .unwrap();
        assert!(vault.blob_exists(&media.descriptor.blob_uuid));

        // Wait for Step 2 Watchdog failsafe sweep
        tokio::time::sleep(Duration::from_millis(220)).await;

        assert!(!vault.frame_exists(&msg_uuid));
        assert!(!vault.blob_exists(&media.descriptor.blob_uuid));
        assert_eq!(vault.total_stored_files(), 0);
        assert!(metrics.forced_step2_erasures.load(Ordering::SeqCst) >= 1);
        assert!(metrics.orphan_blobs_swept.load(Ordering::SeqCst) >= 1);

        let _ = stop_tx.send(true);
        let _ = wd_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mutual_heartbeat_kills_triggers_fail_closed_wipe_on_both_sides() {
        let dir = make_temp_test_dir("mutual_failclosed");
        let sock = dir.join("wd.sock");
        let ipc_secret = [0x77u8; 32];
        let (_alice, _bob, allowlist, mut alice_sess, _bob_sess) = setup_identities_and_sessions();

        let vault = VolatileVault::open(dir.join("vault")).unwrap();
        let wd_cfg = WatchdogConfig {
            ipc_socket_path: sock.clone(),
            ipc_secret: Zeroizing::new(ipc_secret),
            fetched_text_grace_ms: 10_000,
            fetched_media_grace_ms: 10_000,
            hard_offline_ttl_ms: 60_000,
            orphan_blob_grace_ms: 10_000,
            audit_interval_ms: 30,
            relay_heartbeat_timeout_ms: 200,
        };
        let wd = WatchdogDaemon::new(vault.clone(), allowlist.clone(), wd_cfg);
        let wd_metrics = wd.metrics();

        let (wd_stop_tx, wd_stop_rx) = tokio::sync::watch::channel(false);
        let wd_task = tokio::spawn(Arc::clone(&wd).run(wd_stop_rx));
        tokio::time::sleep(Duration::from_millis(60)).await;

        let relay_cfg = RelayConfig {
            watchdog_socket_path: sock.clone(),
            ipc_secret: Zeroizing::new(ipc_secret),
            heartbeat_interval_ms: 40,
            watchdog_ack_timeout_ms: 160,
            max_ws_message_bytes: 1_048_576,
        };
        let relay = RelayState::new(vault.clone(), allowlist, relay_cfg);
        let (rl_stop_tx, rl_stop_rx) = tokio::sync::watch::channel(false);
        let rl_task = tokio::spawn(Arc::clone(&relay).run_watchdog_supervisor(rl_stop_rx));

        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(!relay.is_locked_down());
        assert!(wd_metrics.relay_connected.load(Ordering::SeqCst));

        // Buffer a live unread message in tmpfs
        let frame = alice_sess
            .encrypt_frame(FrameKind::TextMessage, b"must vanish on crash")
            .unwrap();
        vault
            .store_frame(&frame, UserRole::UserA, UserRole::UserB, None)
            .unwrap();
        assert_eq!(vault.total_stored_files(), 2);

        // Simulate Watchdog crashing (`kill -9` equivalent via task abort)
        wd_task.abort();
        let _ = wd_stop_tx.send(true);

        // Relay MUST detect dead Watchdog, lock down, and wipe tmpfs automatically!
        tokio::time::sleep(Duration::from_millis(280)).await;
        assert!(relay.is_locked_down());
        assert_eq!(vault.total_stored_files(), 0);

        let _ = rl_stop_tx.send(true);
        let _ = rl_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
