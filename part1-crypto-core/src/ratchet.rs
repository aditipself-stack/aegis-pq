use std::collections::HashMap;

use aes_gcm::{
    Aes256Gcm, Key, KeyInit as AesKeyInit, Nonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use ml_kem::{
    Ciphertext, DecapsulationKey1024, EncapsulationKey1024, KeyExport, MlKem1024, TryKeyInit,
    kem::{Decapsulate, Encapsulate, Kem},
};
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CryptoError, fill_csprng};
use crate::handshake::HandshakeSecrets;
use crate::identity::UserRole;

/// Exact fixed plaintext container size prior to AES-256-GCM encryption: 64 KiB.
/// Every encrypted frame on the wire (text, receipt, media descriptor, or chaff)
/// produces an identical ciphertext length (65,536 + 16-byte GCM tag = 65,552 bytes),
/// defeating traffic-size analysis by the relay server or network observers.
pub const UNIFORM_FRAME_PLAINTEXT_SIZE: usize = 65_536;

/// Header bytes inside the uniform plaintext container:
/// [1 byte FrameKind] [4 bytes big-endian payload length]
const INNER_HEADER_LEN: usize = 5;

/// Maximum user payload inside a single uniform 64 KiB frame.
pub const MAX_FRAME_PAYLOAD_LEN: usize = UNIFORM_FRAME_PLAINTEXT_SIZE - INNER_HEADER_LEN;

/// Maximum skipped message keys held in RAM to prevent memory exhaustion DoS.
const MAX_SKIPPED_KEYS: usize = 256;

/// Maximum allowed forward jump in message counter within a single epoch.
const MAX_COUNTER_SKIP: u64 = 128;

/// High-level semantic kind stored *inside* the encrypted 64 KiB payload
/// (completely invisible to the server).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum FrameKind {
    /// UTF-8 conversation text message
    TextMessage = 0x01,
    /// Encrypted MediaDescriptor JSON (key, IV, chunk count, SHA-512 hash, blob UUID)
    MediaDescriptor = 0x02,
    /// Encrypted inner copy of a read/seen notification
    SeenNotice = 0x03,
    /// Constant-rate cover traffic (chaff) — decrypted and silently discarded by peer
    CoverChaff = 0xFF,
}

impl TryFrom<u8> for FrameKind {
    type Error = CryptoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(FrameKind::TextMessage),
            0x02 => Ok(FrameKind::MediaDescriptor),
            0x03 => Ok(FrameKind::SeenNotice),
            0xFF => Ok(FrameKind::CoverChaff),
            _ => Err(CryptoError::InvalidFrame),
        }
    }
}

/// Optional Post-Quantum + X25519 ratchet update attached to a frame header
/// whenever a fresh Post-Compromise Security (PCS) epoch step occurs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqRatchetUpdate {
    /// Sender's newly generated ephemeral X25519 PK for DH against peer's advertised ratchet PK
    pub sender_x25519_pk: [u8; 32],
    /// ML-KEM-1024 ciphertext encapsulated to peer's advertised ratchet EK
    pub mlkem1024_ct: Vec<u8>,
    /// Sender's freshly advertised next-epoch X25519 PK (so peer can ratchet back)
    pub next_x25519_pk: [u8; 32],
    /// Sender's freshly advertised next-epoch ML-KEM-1024 EK
    pub next_mlkem1024_ek: Vec<u8>,
}

/// Authenticated (but unencrypted) wire header bound into AES-256-GCM AAD.
/// Modifying any field causes instant AEAD authentication failure.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireFrameHeader {
    pub session_id: [u8; 32],
    pub sender_role: UserRole,
    pub epoch: u64,
    pub msg_num: u64,
    pub prev_chain_len: u64,
    pub message_uuid: [u8; 16],
    pub pq_ratchet: Option<PqRatchetUpdate>,
}

impl WireFrameHeader {
    /// Canonical byte serialization used directly as AES-256-GCM Associated Data (AAD).
    pub fn aad_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(b"AEGIS-PQ-V1-FRAME-AAD::");
        out.extend_from_slice(&self.session_id);
        out.push(self.sender_role as u8);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.msg_num.to_be_bytes());
        out.extend_from_slice(&self.prev_chain_len.to_be_bytes());
        out.extend_from_slice(&self.message_uuid);
        match &self.pq_ratchet {
            None => out.push(0),
            Some(r) => {
                out.push(1);
                out.extend_from_slice(&r.sender_x25519_pk);
                out.extend_from_slice(&(r.mlkem1024_ct.len() as u32).to_be_bytes());
                out.extend_from_slice(&r.mlkem1024_ct);
                out.extend_from_slice(&r.next_x25519_pk);
                out.extend_from_slice(&(r.next_mlkem1024_ek.len() as u32).to_be_bytes());
                out.extend_from_slice(&r.next_mlkem1024_ek);
            }
        }
        out
    }
}

/// Wire packet transmitted over WebSocket (or Tor Onion relay).
/// `ciphertext` is ALWAYS exactly `UNIFORM_FRAME_PLAINTEXT_SIZE + 16` = 65,552 bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedWireFrame {
    pub header: WireFrameHeader,
    pub ciphertext: Vec<u8>,
}

/// Decrypted inner application message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedFrame {
    pub message_uuid: [u8; 16],
    pub epoch: u64,
    pub msg_num: u64,
    pub kind: FrameKind,
    pub payload: Vec<u8>,
}

/// Single-use per-message AES-256-GCM key + 96-bit nonce. Zeroized immediately on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
struct MessageKeyMaterial {
    aes_key: [u8; 32],
    nonce: [u8; 12],
}

/// Active two-user **Continuous Post-Quantum Double Ratchet** session.
///
/// Security properties:
/// 1. **Per-message Forward Secrecy:** Every frame derives a single-use AES-256-GCM key
///    and 96-bit nonce via HKDF-SHA-512, then immediately wipes the previous chain key.
/// 2. **Post-Compromise Security (Self-Healing):** Whenever `pq_ratchet_interval` messages
///    have been sent and peer ratchet keys are available, the session performs a fresh
///    `X25519 + ML-KEM-1024` ratchet step, mixing new quantum-resistant entropy into `root_key`.
/// 3. **Traffic-Size Uniformity:** Every encrypted ciphertext is strictly 65,552 bytes.
/// 4. **Memory Hygiene:** All secrets live exclusively in volatile RAM and zeroize on drop.
pub struct PqRatchetSession {
    session_id: [u8; 32],
    local_role: UserRole,
    root_key: Zeroizing<[u8; 32]>,
    send_chain_key: Zeroizing<[u8; 32]>,
    recv_chain_key: Zeroizing<[u8; 32]>,
    send_epoch: u64,
    recv_epoch: u64,
    send_msg_num: u64,
    recv_msg_num: u64,
    prev_send_chain_len: u64,
    /// Number of messages before forcing a fresh X25519 + ML-KEM-1024 ratchet step
    pq_ratchet_interval: u64,
    /// Our advertised local ratchet private keys awaiting peer's next PQ ratchet step
    local_ratchet_x25519: Option<X25519Secret>,
    local_ratchet_mlkem_dk: Option<DecapsulationKey1024>,
    /// Peer's advertised ratchet public keys for our next outbound PQ ratchet step
    peer_ratchet_x25519_pk: Option<[u8; 32]>,
    peer_ratchet_mlkem_ek: Option<Vec<u8>>,
    /// Bounded cache of out-of-order skipped message keys: `(epoch, msg_num) -> key`
    skipped_keys: HashMap<(u64, u64), MessageKeyMaterial>,
}

impl Drop for PqRatchetSession {
    fn drop(&mut self) {
        self.skipped_keys.clear();
        self.local_ratchet_x25519 = None;
        self.local_ratchet_mlkem_dk = None;
        if let Some(ref mut pk) = self.peer_ratchet_x25519_pk {
            pk.zeroize();
        }
        if let Some(ref mut ek) = self.peer_ratchet_mlkem_ek {
            ek.zeroize();
        }
    }
}

impl PqRatchetSession {
    /// Initialize a new Continuous PQ Ratchet session from completed handshake secrets.
    ///
    /// `pq_ratchet_interval` controls how many messages can be sent on a symmetric chain
    /// before triggering a fresh `X25519 + ML-KEM-1024` ratchet step (minimum 1; recommended 10).
    pub fn from_handshake(mut secrets: HandshakeSecrets, pq_ratchet_interval: u64) -> Self {
        let interval = pq_ratchet_interval.max(1);
        Self {
            session_id: secrets.session_id,
            local_role: secrets.local_role,
            root_key: Zeroizing::new(secrets.root_key),
            send_chain_key: Zeroizing::new(secrets.send_chain_key),
            recv_chain_key: Zeroizing::new(secrets.recv_chain_key),
            send_epoch: 0,
            recv_epoch: 0,
            send_msg_num: 0,
            recv_msg_num: 0,
            prev_send_chain_len: 0,
            pq_ratchet_interval: interval,
            local_ratchet_x25519: secrets.initial_local_ratchet_x25519.take(),
            local_ratchet_mlkem_dk: secrets.initial_local_ratchet_mlkem_dk.take(),
            peer_ratchet_x25519_pk: secrets.initial_peer_ratchet_x25519_pk.take(),
            peer_ratchet_mlkem_ek: secrets.initial_peer_ratchet_mlkem_ek.take(),
            skipped_keys: HashMap::new(),
        }
    }

    pub fn session_id(&self) -> [u8; 32] {
        self.session_id
    }

    pub fn send_epoch(&self) -> u64 {
        self.send_epoch
    }

    pub fn recv_epoch(&self) -> u64 {
        self.recv_epoch
    }

    /// Encrypt a plaintext payload into a fixed-size **64 KiB** AES-256-GCM wire frame.
    ///
    /// Automatically performs a fresh `X25519 + ML-KEM-1024` ratchet step when eligible.
    pub fn encrypt_frame(
        &mut self,
        kind: FrameKind,
        payload: &[u8],
    ) -> Result<EncryptedWireFrame, CryptoError> {
        if payload.len() > MAX_FRAME_PAYLOAD_LEN {
            return Err(CryptoError::PayloadTooLarge {
                max: MAX_FRAME_PAYLOAD_LEN,
            });
        }

        // Check if we should perform a continuous Post-Quantum ratchet step on this frame
        let should_pq_ratchet = self.peer_ratchet_x25519_pk.is_some()
            && self.peer_ratchet_mlkem_ek.is_some()
            && (self.send_msg_num == 0 && self.send_epoch == 0
                || self.send_msg_num >= self.pq_ratchet_interval);

        let pq_ratchet = if should_pq_ratchet {
            Some(self.perform_outbound_pq_ratchet()?)
        } else {
            None
        };

        // Advance symmetric sending chain key (Forward Secrecy)
        let (next_chain, msg_key) = kdf_chain_step(&self.send_chain_key)?;
        self.send_chain_key = next_chain;

        let msg_num = self.send_msg_num;
        self.send_msg_num = self
            .send_msg_num
            .checked_add(1)
            .ok_or(CryptoError::InvalidState("message counter exhausted"))?;

        let mut message_uuid = [0u8; 16];
        fill_csprng(&mut message_uuid)?;

        let header = WireFrameHeader {
            session_id: self.session_id,
            sender_role: self.local_role,
            epoch: self.send_epoch,
            msg_num,
            prev_chain_len: self.prev_send_chain_len,
            message_uuid,
            pq_ratchet,
        };

        // Build 64 KiB padded plaintext buffer filled with random padding bytes
        let padded = Zeroizing::new(pack_uniform_frame(kind, payload)?);
        let aad = header.aad_bytes();

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&msg_key.aes_key));
        let nonce = Nonce::from_slice(&msg_key.nonce);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: padded.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;

        Ok(EncryptedWireFrame { header, ciphertext })
    }

    /// Generate a constant-rate encrypted cover-traffic (chaff) frame indistinguishable
    /// from a real message on the wire.
    pub fn encrypt_cover_chaff(&mut self) -> Result<EncryptedWireFrame, CryptoError> {
        let mut dummy = Zeroizing::new([0u8; 64]);
        fill_csprng(&mut *dummy)?;
        self.encrypt_frame(FrameKind::CoverChaff, &*dummy)
    }

    /// Decrypt and authenticate a received 64 KiB wire frame.
    ///
    /// Supports out-of-order messages within `MAX_COUNTER_SKIP`, executes inbound
    /// `X25519 + ML-KEM-1024` ratchet steps, and rejects replays or tampered headers.
    pub fn decrypt_frame(
        &mut self,
        frame: &EncryptedWireFrame,
    ) -> Result<DecryptedFrame, CryptoError> {
        if frame.header.session_id != self.session_id {
            return Err(CryptoError::InvalidState("session ID mismatch"));
        }
        if frame.header.sender_role != self.local_role.peer() {
            return Err(CryptoError::UnauthorizedPeer);
        }
        if frame.ciphertext.len() != UNIFORM_FRAME_PLAINTEXT_SIZE + 16 {
            return Err(CryptoError::InvalidFrame);
        }

        let aad = frame.header.aad_bytes();

        // 1. Check skipped message key cache first (out-of-order delivery)
        let key_id = (frame.header.epoch, frame.header.msg_num);
        if let Some(skipped_key) = self.skipped_keys.remove(&key_id) {
            return decrypt_with_key(&frame.header, &frame.ciphertext, &aad, &skipped_key);
        }

        // 2. If this frame initiates a new Post-Quantum ratchet epoch, advance RootKey first
        if let Some(ref ratchet_update) = frame.header.pq_ratchet {
            if frame.header.epoch != self.recv_epoch + 1 {
                return Err(CryptoError::ReplayOrOutOfWindow);
            }
            // Save any remaining skipped keys from the closing receiving epoch
            self.cache_skipped_keys(frame.header.prev_chain_len)?;
            self.apply_inbound_pq_ratchet(ratchet_update)?;
            self.recv_epoch = frame.header.epoch;
            self.recv_msg_num = 0;
        } else if frame.header.epoch != self.recv_epoch {
            return Err(CryptoError::ReplayOrOutOfWindow);
        }

        // 3. Reject replayed counters
        if frame.header.msg_num < self.recv_msg_num {
            return Err(CryptoError::ReplayOrOutOfWindow);
        }

        // 4. Advance receiving chain to target msg_num, caching any skipped keys safely
        self.cache_skipped_keys(frame.header.msg_num)?;

        let (next_chain, msg_key) = kdf_chain_step(&self.recv_chain_key)?;
        // Decrypt BEFORE committing state advancement so a forged frame cannot desync the chain
        let decrypted = decrypt_with_key(&frame.header, &frame.ciphertext, &aad, &msg_key)?;

        self.recv_chain_key = next_chain;
        self.recv_msg_num = frame.header.msg_num + 1;

        Ok(decrypted)
    }

    fn perform_outbound_pq_ratchet(&mut self) -> Result<PqRatchetUpdate, CryptoError> {
        let peer_x_bytes = self
            .peer_ratchet_x25519_pk
            .take()
            .ok_or(CryptoError::InvalidState("missing peer ratchet X25519 key"))?;
        let peer_mlkem_ek_bytes = self
            .peer_ratchet_mlkem_ek
            .take()
            .ok_or(CryptoError::InvalidState("missing peer ratchet ML-KEM key"))?;

        // Ephemeral X25519 DH
        let mut x_seed = Zeroizing::new([0u8; 32]);
        fill_csprng(&mut *x_seed)?;
        let eph_x_sk = X25519Secret::from(*x_seed);
        let sender_x25519_pk = X25519PublicKey::from(&eph_x_sk).to_bytes();
        let x25519_ss = Zeroizing::new(
            eph_x_sk
                .diffie_hellman(&X25519PublicKey::from(peer_x_bytes))
                .to_bytes(),
        );
        if x25519_ss.iter().all(|&b| b == 0) {
            return Err(CryptoError::InvalidKey);
        }

        // Fresh ML-KEM-1024 Encapsulation
        let peer_ek = EncapsulationKey1024::new_from_slice(&peer_mlkem_ek_bytes)
            .map_err(|_| CryptoError::InvalidKey)?;
        let (ct, mlkem_ss) = peer_ek.encapsulate();
        let mlkem_ss = Zeroizing::new(mlkem_ss);
        let mlkem1024_ct = ct.as_slice().to_vec();

        // Advance RootKey and derive brand-new Sending ChainKey
        let (new_root, new_send_chain) =
            kdf_root_pq_step(&self.root_key, &*x25519_ss, mlkem_ss.as_slice())?;
        self.root_key = new_root;
        self.send_chain_key = new_send_chain;
        self.prev_send_chain_len = self.send_msg_num;
        self.send_epoch += 1;
        self.send_msg_num = 0;

        // Advertise fresh local ratchet keys so the peer can ratchet back on their next turn
        let mut next_x_seed = Zeroizing::new([0u8; 32]);
        fill_csprng(&mut *next_x_seed)?;
        let next_x_sk = X25519Secret::from(*next_x_seed);
        let next_x25519_pk = X25519PublicKey::from(&next_x_sk).to_bytes();
        let (next_mlkem_dk, next_mlkem_ek_obj) = MlKem1024::generate_keypair();
        let next_mlkem1024_ek = next_mlkem_ek_obj.to_bytes().as_slice().to_vec();

        self.local_ratchet_x25519 = Some(next_x_sk);
        self.local_ratchet_mlkem_dk = Some(next_mlkem_dk);

        Ok(PqRatchetUpdate {
            sender_x25519_pk,
            mlkem1024_ct,
            next_x25519_pk,
            next_mlkem1024_ek,
        })
    }

    fn apply_inbound_pq_ratchet(
        &mut self,
        update: &PqRatchetUpdate,
    ) -> Result<(), CryptoError> {
        // Validate peer's newly advertised next-epoch ML-KEM key before mutating state
        let _ = EncapsulationKey1024::new_from_slice(&update.next_mlkem1024_ek)
            .map_err(|_| CryptoError::InvalidKey)?;

        let local_x_sk = self
            .local_ratchet_x25519
            .take()
            .ok_or(CryptoError::InvalidState("missing local ratchet X25519 key"))?;
        let local_mlkem_dk = self
            .local_ratchet_mlkem_dk
            .take()
            .ok_or(CryptoError::InvalidState("missing local ratchet ML-KEM key"))?;

        // 1. Classical X25519 DH
        let x25519_ss = Zeroizing::new(
            local_x_sk
                .diffie_hellman(&X25519PublicKey::from(update.sender_x25519_pk))
                .to_bytes(),
        );
        if x25519_ss.iter().all(|&b| b == 0) {
            return Err(CryptoError::InvalidKey);
        }

        // 2. Post-Quantum ML-KEM-1024 Decapsulation
        let ct = Ciphertext::<MlKem1024>::try_from(update.mlkem1024_ct.as_slice())
            .map_err(|_| CryptoError::InvalidCiphertext)?;
        let mlkem_ss = Zeroizing::new(local_mlkem_dk.decapsulate(&ct));

        // 3. Advance RootKey and derive brand-new Receiving ChainKey
        let (new_root, new_recv_chain) =
            kdf_root_pq_step(&self.root_key, &*x25519_ss, mlkem_ss.as_slice())?;
        self.root_key = new_root;
        self.recv_chain_key = new_recv_chain;

        // Store peer's newly advertised keys for our next outbound PQ ratchet step
        self.peer_ratchet_x25519_pk = Some(update.next_x25519_pk);
        self.peer_ratchet_mlkem_ek = Some(update.next_mlkem1024_ek.clone());

        Ok(())
    }

    fn cache_skipped_keys(&mut self, until_msg_num: u64) -> Result<(), CryptoError> {
        if until_msg_num <= self.recv_msg_num {
            return Ok(());
        }
        let skip_count = until_msg_num - self.recv_msg_num;
        if skip_count > MAX_COUNTER_SKIP {
            return Err(CryptoError::ReplayOrOutOfWindow);
        }
        if self.skipped_keys.len() + (skip_count as usize) > MAX_SKIPPED_KEYS {
            return Err(CryptoError::ReplayOrOutOfWindow);
        }

        while self.recv_msg_num < until_msg_num {
            let (next_chain, msg_key) = kdf_chain_step(&self.recv_chain_key)?;
            self.recv_chain_key = next_chain;
            self.skipped_keys
                .insert((self.recv_epoch, self.recv_msg_num), msg_key);
            self.recv_msg_num += 1;
        }
        Ok(())
    }
}

/// Pack payload into an exact 64 KiB plaintext buffer with random trailing padding.
fn pack_uniform_frame(kind: FrameKind, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if payload.len() > MAX_FRAME_PAYLOAD_LEN {
        return Err(CryptoError::PayloadTooLarge {
            max: MAX_FRAME_PAYLOAD_LEN,
        });
    }
    let mut buf = vec![0u8; UNIFORM_FRAME_PLAINTEXT_SIZE];
    buf[0] = kind as u8;
    buf[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    buf[5..5 + payload.len()].copy_from_slice(payload);

    // Fill unused tail bytes with CSPRNG noise
    if 5 + payload.len() < UNIFORM_FRAME_PLAINTEXT_SIZE {
        fill_csprng(&mut buf[5 + payload.len()..])?;
    }
    Ok(buf)
}

fn unpack_uniform_frame(padded: &[u8]) -> Result<(FrameKind, Vec<u8>), CryptoError> {
    if padded.len() != UNIFORM_FRAME_PLAINTEXT_SIZE {
        return Err(CryptoError::InvalidFrame);
    }
    let kind = FrameKind::try_from(padded[0])?;
    let len = u32::from_be_bytes([padded[1], padded[2], padded[3], padded[4]]) as usize;
    if len > MAX_FRAME_PAYLOAD_LEN {
        return Err(CryptoError::InvalidFrame);
    }
    Ok((kind, padded[5..5 + len].to_vec()))
}

fn decrypt_with_key(
    header: &WireFrameHeader,
    ciphertext: &[u8],
    aad: &[u8],
    key: &MessageKeyMaterial,
) -> Result<DecryptedFrame, CryptoError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key.aes_key));
    let nonce = Nonce::from_slice(&key.nonce);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );

    let (kind, payload) = unpack_uniform_frame(&plaintext)?;
    Ok(DecryptedFrame {
        message_uuid: header.message_uuid,
        epoch: header.epoch,
        msg_num: header.msg_num,
        kind,
        payload,
    })
}

/// Symmetric chain ratchet step:
/// `(next_chain_key, aes256_key, gcm_nonce_96)` derived via HKDF-SHA-512.
fn kdf_chain_step(
    chain_key: &[u8; 32],
) -> Result<(Zeroizing<[u8; 32]>, MessageKeyMaterial), CryptoError> {
    let hk = Hkdf::<Sha512>::new(Some(b"AEGIS-PQ-V1-CHAIN-SALT"), chain_key);

    let mut next_chain = Zeroizing::new([0u8; 32]);
    let mut aes_key = [0u8; 32];
    let mut nonce = [0u8; 12];

    hk.expand(b"AEGIS-PQ-V1-NEXT-CHAIN", &mut *next_chain)
        .map_err(|_| CryptoError::KdfFailed)?;
    hk.expand(b"AEGIS-PQ-V1-MSG-AES256-KEY", &mut aes_key)
        .map_err(|_| CryptoError::KdfFailed)?;
    hk.expand(b"AEGIS-PQ-V1-MSG-GCM-NONCE", &mut nonce)
        .map_err(|_| CryptoError::KdfFailed)?;

    Ok((next_chain, MessageKeyMaterial { aes_key, nonce }))
}

/// Hybrid Post-Quantum Root Key ratchet step:
/// Mixes fresh `X25519_SS || MLKEM1024_SS` into `root_key` via HKDF-SHA-512.
fn kdf_root_pq_step(
    root_key: &[u8; 32],
    x25519_ss: &[u8; 32],
    mlkem_ss: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), CryptoError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 + mlkem_ss.len()));
    ikm.extend_from_slice(x25519_ss);
    ikm.extend_from_slice(mlkem_ss);

    let hk = Hkdf::<Sha512>::new(Some(root_key), &ikm);

    let mut new_root = Zeroizing::new([0u8; 32]);
    let mut new_chain = Zeroizing::new([0u8; 32]);

    hk.expand(b"AEGIS-PQ-V1-RATCHET-ROOT", &mut *new_root)
        .map_err(|_| CryptoError::KdfFailed)?;
    hk.expand(b"AEGIS-PQ-V1-RATCHET-CHAIN", &mut *new_chain)
        .map_err(|_| CryptoError::KdfFailed)?;

    Ok((new_root, new_chain))
}
