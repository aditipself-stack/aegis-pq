use aegis_pq_core::{
    CryptoError, EncryptedWireFrame, HandshakeInitMessage, HandshakeRespMessage,
    HybridPublicIdentity, HybridSignature, SignedSeenAck, UserRole,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;

/// Domain context string for WebSocket hybrid challenge-response login.
pub const AUTH_CHALLENGE_CONTEXT: &[u8] = b"AEGIS-RELAY-AUTH-CHALLENGE-V1";

/// Static two-user allowlist pinned into BOTH the Relay and the Watchdog.
/// There is no user database, no signup flow, and no third user slot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TwoUserAllowlist {
    pub user_a: HybridPublicIdentity,
    pub user_b: HybridPublicIdentity,
}

impl TwoUserAllowlist {
    /// Construct and validate that UserA and UserB carry distinct roles and identities.
    pub fn new(
        user_a: HybridPublicIdentity,
        user_b: HybridPublicIdentity,
    ) -> Result<Self, CryptoError> {
        if user_a.role != UserRole::UserA || user_b.role != UserRole::UserB {
            return Err(CryptoError::UnauthorizedPeer);
        }
        if user_a.ct_equals(&user_b) {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self { user_a, user_b })
    }

    pub fn identity_for(&self, role: UserRole) -> &HybridPublicIdentity {
        match role {
            UserRole::UserA => &self.user_a,
            UserRole::UserB => &self.user_b,
        }
    }

    /// Build canonical challenge bytes signed by the client during WebSocket login.
    pub fn build_auth_challenge_bytes(role: UserRole, nonce: &[u8; 32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 32);
        out.push(role as u8);
        out.extend_from_slice(nonce);
        out
    }

    /// Verify a client's hybrid Ed25519 + ML-DSA-87 authentication signature.
    pub fn verify_login(
        &self,
        role: UserRole,
        nonce: &[u8; 32],
        signature: &HybridSignature,
    ) -> Result<(), CryptoError> {
        let id = self.identity_for(role);
        let msg = Self::build_auth_challenge_bytes(role, nonce);
        id.verify(AUTH_CHALLENGE_CONTEXT, &msg, signature)
    }
}

/// Identifies which actor in the 2-Step Cross-Checking Deletion Cycle permanently
/// scrubbed a message and its linked media blobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErasureActor {
    /// Step 1: Main Relay verified the recipient's `SignedSeenAck` and actively wiped RAM + tmpfs.
    RelayStep1,
    /// Step 2: Independent Watchdog detected timeout, orphan, or Step-1 failure and force-wiped.
    WatchdogStep2Failsafe,
    /// Emergency fail-closed sweep triggered by mutual heartbeat failure.
    EmergencyLockdownWipe,
}

/// Messages sent from an authenticated client (`UserA` or `UserB`) to the Relay over WSS.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ClientToRelay {
    /// Hybrid signature over server's fresh 32-byte login challenge nonce
    AuthResponse {
        role: UserRole,
        signature: HybridSignature,
    },
    /// Pass-through authenticated PQ handshake init (opaque to server)
    RelayHandshakeInit { init: HandshakeInitMessage },
    /// Pass-through authenticated PQ handshake response (opaque to server)
    RelayHandshakeResp { resp: HandshakeRespMessage },
    /// Upload one uniform 256 KiB AES-256-GCM encrypted media chunk into volatile tmpfs
    UploadMediaChunk {
        blob_uuid: [u8; 16],
        chunk_index: u32,
        total_chunks: u32,
        ciphertext: Vec<u8>,
    },
    /// Send one uniform 64 KiB AES-256-GCM encrypted wire frame (text, media descriptor, or chaff)
    SendWireFrame {
        frame: EncryptedWireFrame,
        /// Optional pointer to pre-uploaded media chunks so Step 1 & Step 2 wipe them atomically
        linked_blob_uuid: Option<[u8; 16]>,
    },
    /// Fetch one encrypted media chunk from volatile tmpfs before decryption
    RequestMediaChunk {
        blob_uuid: [u8; 16],
        chunk_index: u32,
    },
    /// Cryptographically signed "Seen" receipt triggering Step 1 erasure + Step 2 audit proof
    SubmitSeenAck { ack: SignedSeenAck },
}

/// Messages pushed from the Relay to a connected client over WSS.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum RelayToClient {
    AuthChallenge {
        nonce: [u8; 32],
    },
    AuthOk {
        peer_online: bool,
    },
    PeerStatus {
        online: bool,
    },
    DeliverHandshakeInit {
        init: HandshakeInitMessage,
    },
    DeliverHandshakeResp {
        resp: HandshakeRespMessage,
    },
    DeliverWireFrame {
        frame: EncryptedWireFrame,
        linked_blob_uuid: Option<[u8; 16]>,
    },
    MediaChunkStored {
        blob_uuid: [u8; 16],
        chunk_index: u32,
    },
    DeliverMediaChunk {
        blob_uuid: [u8; 16],
        chunk_index: u32,
        ciphertext: Vec<u8>,
    },
    MessageBuffered {
        message_uuid: [u8; 16],
        delivered_immediately: bool,
    },
    DeletionConfirmed {
        message_uuid: [u8; 16],
        erased_by: ErasureActor,
    },
    Error {
        code: String,
    },
    SystemLockedDown {
        reason: String,
    },
}

/// Metadata written to `tmpfs` alongside every encrypted frame so the independent
/// Watchdog process can audit deadlines even if the Relay crashes (`SIGKILL`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultMessageMeta {
    pub message_uuid: [u8; 16],
    pub sender: UserRole,
    pub recipient: UserRole,
    pub linked_blob_uuid: Option<[u8; 16]>,
    pub created_at_ms: u64,
    /// Set the instant the Relay pushes the frame to the recipient's WebSocket.
    /// Starts Step 2's strict grace-period countdown.
    pub fetched_at_ms: Option<u64>,
    /// True if this frame references a media blob (grants media playback grace window).
    pub has_media: bool,
}

/// Authenticated IPC envelope exchanged over local Unix Domain Socket between
/// the Relay (Step 1) and the Watchdog Daemon (Step 2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedIpcEnvelope<T> {
    pub payload: T,
    /// Keyed SHA-512 MAC authenticating the local IPC message against spoofing
    pub mac: [u8; 64],
}

impl<T: Serialize> AuthenticatedIpcEnvelope<T> {
    pub fn seal(payload: T, ipc_secret: &[u8; 32]) -> Result<Self, serde_json::Error> {
        let bytes = serde_json::to_vec(&payload)?;
        let mac = compute_ipc_mac(ipc_secret, &bytes);
        Ok(Self { payload, mac })
    }

    pub fn verify(&self, ipc_secret: &[u8; 32]) -> Result<bool, serde_json::Error> {
        let bytes = serde_json::to_vec(&self.payload)?;
        let expected = compute_ipc_mac(ipc_secret, &bytes);
        Ok(bool::from(expected.ct_eq(&self.mac)))
    }
}

/// Keyed hash MAC (`SHA-512(domain || key || data || key)`) for local Unix socket IPC.
fn compute_ipc_mac(secret: &[u8; 32], data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(b"AEGIS-IPC-MAC-V1::");
    h.update(secret);
    h.update(data);
    h.update(secret);
    h.finalize().into()
}

/// IPC notifications sent from the Relay (Step 1) to the Watchdog (Step 2).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ipc")]
pub enum RelayToWatchdog {
    Heartbeat {
        seq: u64,
        timestamp_ms: u64,
        active_connections: u8,
    },
    ItemStored {
        meta: VaultMessageMeta,
    },
    ItemFetched {
        message_uuid: [u8; 16],
        fetched_at_ms: u64,
    },
    /// Proof emitted by Step 1 immediately after scrubbing RAM + tmpfs for a seen message.
    /// Step 2 independently verifies `seen_ack` AND verifies zero bytes remain in tmpfs.
    DeletionProof {
        message_uuid: [u8; 16],
        linked_blob_uuid: Option<[u8; 16]>,
        recipient: UserRole,
        seen_ack: SignedSeenAck,
        wiped_at_ms: u64,
    },
}

/// IPC commands sent from the Watchdog (Step 2) back to the Relay (Step 1).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ipc")]
pub enum WatchdogToRelay {
    HeartbeatAck {
        seq: u64,
        watchdog_healthy: bool,
        forced_erasures_total: u64,
    },
    /// Command sent whenever Step 2 force-scrubs an expired/stalled item from tmpfs,
    /// instructing the Relay to zeroize any cached references and notify clients.
    ForceEvict {
        message_uuid: [u8; 16],
        linked_blob_uuid: Option<[u8; 16]>,
        reason: String,
    },
    /// Watchdog detected a severe integrity anomaly; Relay must wipe RAM and lock down.
    EmergencyLockdown {
        reason: String,
    },
}

/// Return current Unix timestamp in milliseconds.
pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Hex-encode a 16-byte UUID cleanly without external crate dependencies.
pub fn uuid_to_hex(uuid: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in uuid {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Parse a 32-char lowercase hex string back into a 16-byte UUID.
pub fn hex_to_uuid(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 16];
    for i in 0..16 {
        let hi = from_hex_nibble(bytes[i * 2])?;
        let lo = from_hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn from_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
