use aegis_pq_core::{
    CryptoError, EncryptedWireFrame, HandshakeInitMessage, HandshakeRespMessage,
    HybridPublicIdentity, HybridSignature, SignedSeenAck, UserRole,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use subtle::ConstantTimeEq;

pub const AUTH_CHALLENGE_CONTEXT: &[u8] = b"AEGIS-RELAY-AUTH-CHALLENGE-V1";

type HmacSha512 = Hmac<Sha512>;

mod serde_arr64 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        bytes.as_slice().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let v = Vec::<u8>::deserialize(d)?;
        v.try_into()
            .map_err(|_| D::Error::custom("expected exactly 64 bytes"))
    }
}

mod serde_b64 {
    use super::STANDARD;
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(d)?;
        STANDARD.decode(&encoded).map_err(D::Error::custom)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TwoUserAllowlist {
    pub user_a: HybridPublicIdentity,
    pub user_b: HybridPublicIdentity,
}

impl TwoUserAllowlist {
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

    pub fn build_auth_challenge_bytes(role: UserRole, nonce: &[u8; 32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 32);
        out.push(role as u8);
        out.extend_from_slice(nonce);
        out
    }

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErasureActor {
    RelayStep1,
    WatchdogStep2Failsafe,
    EmergencyLockdownWipe,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ClientToRelay {
    AuthResponse {
        role: UserRole,
        signature: HybridSignature,
    },
    RequestHandshake,
    RelayHandshakeInit {
        init: HandshakeInitMessage,
    },
    RelayHandshakeResp {
        resp: HandshakeRespMessage,
    },
    UploadMediaChunk {
        blob_uuid: [u8; 16],
        chunk_index: u32,
        total_chunks: u32,
        #[serde(with = "serde_b64")]
        ciphertext: Vec<u8>,
    },
    SendWireFrame {
        frame: EncryptedWireFrame,
        linked_blob_uuid: Option<[u8; 16]>,
    },
    RequestMediaChunk {
        blob_uuid: [u8; 16],
        chunk_index: u32,
    },
    SubmitSeenAck {
        ack: SignedSeenAck,
    },
}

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
    PeerRequestedHandshake,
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
        #[serde(with = "serde_b64")]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultMessageMeta {
    pub message_uuid: [u8; 16],
    pub sender: UserRole,
    pub recipient: UserRole,
    pub linked_blob_uuid: Option<[u8; 16]>,
    pub created_at_ms: u64,
    pub fetched_at_ms: Option<u64>,
    pub has_media: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedIpcEnvelope<T> {
    pub payload: T,
    #[serde(with = "serde_arr64")]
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

/// Standard RFC 2104 HMAC-SHA-512 over domain-separated IPC payload bytes.
fn compute_ipc_mac(secret: &[u8; 32], data: &[u8]) -> [u8; 64] {
    let mut mac = HmacSha512::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(b"AEGIS-IPC-HMAC-V2::");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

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
    DeletionProof {
        message_uuid: [u8; 16],
        linked_blob_uuid: Option<[u8; 16]>,
        recipient: UserRole,
        seen_ack: SignedSeenAck,
        wiped_at_ms: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ipc")]
pub enum WatchdogToRelay {
    HeartbeatAck {
        seq: u64,
        watchdog_healthy: bool,
        forced_erasures_total: u64,
    },
    ForceEvict {
        message_uuid: [u8; 16],
        linked_blob_uuid: Option<[u8; 16]>,
        reason: String,
    },
    EmergencyLockdown {
        reason: String,
    },
}

pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn uuid_to_hex(uuid: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in uuid {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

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
