use std::collections::HashMap;

use aes_gcm::{
    Aes256Gcm, Key, KeyInit as AesKeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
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

pub const UNIFORM_FRAME_PLAINTEXT_SIZE: usize = 65_536;
const INNER_HEADER_LEN: usize = 5;
pub const MAX_FRAME_PAYLOAD_LEN: usize = UNIFORM_FRAME_PLAINTEXT_SIZE - INNER_HEADER_LEN;
const MAX_SKIPPED_KEYS: usize = 256;
const MAX_COUNTER_SKIP: u64 = 128;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum FrameKind {
    TextMessage = 0x01,
    MediaDescriptor = 0x02,
    SeenNotice = 0x03,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqRatchetUpdate {
    pub sender_x25519_pk: [u8; 32],
    #[serde(with = "serde_b64")]
    pub mlkem1024_ct: Vec<u8>,
    pub next_x25519_pk: [u8; 32],
    #[serde(with = "serde_b64")]
    pub next_mlkem1024_ek: Vec<u8>,
}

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedWireFrame {
    pub header: WireFrameHeader,
    #[serde(with = "serde_b64")]
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedFrame {
    pub message_uuid: [u8; 16],
    pub epoch: u64,
    pub msg_num: u64,
    pub kind: FrameKind,
    pub payload: Vec<u8>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct MessageKeyMaterial {
    aes_key: [u8; 32],
    nonce: [u8; 12],
}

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
    pq_ratchet_interval: u64,
    local_ratchet_x25519: Option<X25519Secret>,
    local_ratchet_mlkem_dk: Option<DecapsulationKey1024>,
    peer_ratchet_x25519_pk: Option<[u8; 32]>,
    peer_ratchet_mlkem_ek: Option<Vec<u8>>,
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

        let should_pq_ratchet = self.peer_ratchet_x25519_pk.is_some()
            && self.peer_ratchet_mlkem_ek.is_some()
            && ((self.send_msg_num == 0 && self.send_epoch == 0)
                || self.send_msg_num >= self.pq_ratchet_interval);

        let pq_ratchet = if should_pq_ratchet {
            Some(self.perform_outbound_pq_ratchet()?)
        } else {
            None
        };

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

    pub fn encrypt_cover_chaff(&mut self) -> Result<EncryptedWireFrame, CryptoError> {
        let mut dummy = Zeroizing::new([0u8; 64]);
        fill_csprng(&mut *dummy)?;
        self.encrypt_frame(FrameKind::CoverChaff, &*dummy)
    }

    /// Decrypt and authenticate a received 64 KiB wire frame ATOMICALLY.
    ///
    /// Security guarantee: ZERO session keys, ratchet private keys, counters, or
    /// skipped-key entries are mutated until AES-256-GCM authentication succeeds.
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

        // 1. Check skipped message key cache (non-destructively until AEAD passes)
        let key_id = (frame.header.epoch, frame.header.msg_num);
        if let Some(skipped_key) = self.skipped_keys.get(&key_id) {
            let decrypted = decrypt_with_key(&frame.header, &frame.ciphertext, &aad, skipped_key)?;
            self.skipped_keys.remove(&key_id);
            return Ok(decrypted);
        }

        // 2. Candidate PQ Ratchet Epoch Advance (non-mutating until AEAD succeeds)
        if let Some(ref ratchet_update) = frame.header.pq_ratchet {
            if frame.header.epoch != self.recv_epoch + 1 {
                return Err(CryptoError::ReplayOrOutOfWindow);
            }

            let closing_skip = frame.header.prev_chain_len.saturating_sub(self.recv_msg_num);
            let new_epoch_skip = frame.header.msg_num;
            if closing_skip > MAX_COUNTER_SKIP || new_epoch_skip > MAX_COUNTER_SKIP {
                return Err(CryptoError::ReplayOrOutOfWindow);
            }
            let total_new_skipped = (closing_skip as usize).saturating_add(new_epoch_skip as usize);
            if self.skipped_keys.len().saturating_add(total_new_skipped) > MAX_SKIPPED_KEYS {
                return Err(CryptoError::ReplayOrOutOfWindow);
            }

            // Compute candidate keys using &self without consuming local ratchet secrets yet
            let (cand_root, cand_recv_start) = self.compute_inbound_pq_ratchet(ratchet_update)?;

            // Advance candidate receiving chain to frame.header.msg_num
            let (cand_skipped_new, cand_next_chain, target_key) =
                simulate_chain_advance(&cand_recv_start, 0, frame.header.msg_num)?;

            // Verify AES-256-GCM authentication tag BEFORE committing ANY state changes!
            let decrypted = decrypt_with_key(&frame.header, &frame.ciphertext, &aad, &target_key)?;

            // Authentication succeeded — atomically commit closing skipped keys & new epoch state
            let (closing_skipped, _, _) =
                simulate_chain_advance(&self.recv_chain_key, self.recv_msg_num, frame.header.prev_chain_len)?;
            for (idx, mk) in closing_skipped {
                self.skipped_keys.insert((self.recv_epoch, idx), mk);
            }
            for (idx, mk) in cand_skipped_new {
                self.skipped_keys.insert((frame.header.epoch, idx), mk);
            }

            // Consume & zeroize old local ratchet private keys now that epoch advance is authentic
            self.local_ratchet_x25519 = None;
            self.local_ratchet_mlkem_dk = None;
            self.root_key = cand_root;
            self.recv_epoch = frame.header.epoch;
            self.recv_chain_key = cand_next_chain;
            self.recv_msg_num = frame.header.msg_num + 1;
            self.peer_ratchet_x25519_pk = Some(ratchet_update.next_x25519_pk);
            self.peer_ratchet_mlkem_ek = Some(ratchet_update.next_mlkem1024_ek.clone());

            return Ok(decrypted);
        }

        // 3. Same-Epoch Frame (non-mutating until AEAD succeeds)
        if frame.header.epoch != self.recv_epoch || frame.header.msg_num < self.recv_msg_num {
            return Err(CryptoError::ReplayOrOutOfWindow);
        }

        let skip_count = frame.header.msg_num - self.recv_msg_num;
        if skip_count > MAX_COUNTER_SKIP {
            return Err(CryptoError::ReplayOrOutOfWindow);
        }
        if self.skipped_keys.len().saturating_add(skip_count as usize) > MAX_SKIPPED_KEYS {
            return Err(CryptoError::ReplayOrOutOfWindow);
        }

        let (cand_skipped, cand_next_chain, target_key) =
            simulate_chain_advance(&self.recv_chain_key, self.recv_msg_num, frame.header.msg_num)?;

        let decrypted = decrypt_with_key(&frame.header, &frame.ciphertext, &aad, &target_key)?;

        for (idx, mk) in cand_skipped {
            self.skipped_keys.insert((self.recv_epoch, idx), mk);
        }
        self.recv_chain_key = cand_next_chain;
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

        let peer_ek = EncapsulationKey1024::new_from_slice(&peer_mlkem_ek_bytes)
            .map_err(|_| CryptoError::InvalidKey)?;
        let (ct, mlkem_ss) = peer_ek.encapsulate();
        let mlkem_ss = Zeroizing::new(mlkem_ss);
        let mlkem1024_ct = ct.as_slice().to_vec();

        let (new_root, new_send_chain) =
            kdf_root_pq_step(&self.root_key, &*x25519_ss, mlkem_ss.as_slice())?;
        self.root_key = new_root;
        self.send_chain_key = new_send_chain;
        self.prev_send_chain_len = self.send_msg_num;
        self.send_epoch += 1;
        self.send_msg_num = 0;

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

    /// Non-mutating calculation of inbound PQ ratchet candidate keys.
    fn compute_inbound_pq_ratchet(
        &self,
        update: &PqRatchetUpdate,
    ) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), CryptoError> {
        let _ = EncapsulationKey1024::new_from_slice(&update.next_mlkem1024_ek)
            .map_err(|_| CryptoError::InvalidKey)?;

        let local_x_sk = self
            .local_ratchet_x25519
            .as_ref()
            .ok_or(CryptoError::InvalidState("missing local ratchet X25519 key"))?;
        let local_mlkem_dk = self
            .local_ratchet_mlkem_dk
            .as_ref()
            .ok_or(CryptoError::InvalidState("missing local ratchet ML-KEM key"))?;

        let x25519_ss = Zeroizing::new(
            local_x_sk
                .diffie_hellman(&X25519PublicKey::from(update.sender_x25519_pk))
                .to_bytes(),
        );
        if x25519_ss.iter().all(|&b| b == 0) {
            return Err(CryptoError::InvalidKey);
        }

        let ct = Ciphertext::<MlKem1024>::try_from(update.mlkem1024_ct.as_slice())
            .map_err(|_| CryptoError::InvalidCiphertext)?;
        let mlkem_ss = Zeroizing::new(local_mlkem_dk.decapsulate(&ct));

        kdf_root_pq_step(&self.root_key, &*x25519_ss, mlkem_ss.as_slice())
    }
}

/// Non-destructively advance a chain key from `start_idx` through `target_idx`,
/// returning `(skipped_keys_before_target, next_chain_after_target, target_msg_key)`.
fn simulate_chain_advance(
    start_chain: &[u8; 32],
    start_idx: u64,
    target_idx: u64,
) -> Result<(Vec<(u64, MessageKeyMaterial)>, Zeroizing<[u8; 32]>, MessageKeyMaterial), CryptoError> {
    let mut cur_chain = Zeroizing::new(*start_chain);
    let mut skipped = Vec::new();
    let mut idx = start_idx;
    while idx < target_idx {
        let (next_c, mk) = kdf_chain_step(&cur_chain)?;
        cur_chain = next_c;
        skipped.push((idx, mk));
        idx += 1;
    }
    let (final_next, target_mk) = kdf_chain_step(&cur_chain)?;
    Ok((skipped, final_next, target_mk))
}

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
