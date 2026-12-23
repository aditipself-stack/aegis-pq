pub mod error;
pub mod handshake;
pub mod identity;
pub mod media;
pub mod ratchet;
pub mod vault_pass;

pub use error::CryptoError;
pub use handshake::{
    HandshakeInitMessage, HandshakeRespMessage, HandshakeSecrets, InitiatorPendingState,
    respond_to_handshake,
};
pub use identity::{
    HybridIdentityKeypair, HybridPublicIdentity, HybridSignature, SeenAckPayload, SignedSeenAck,
    UserRole, compute_safety_number,
};
pub use media::{
    EncryptedMediaBundle, MEDIA_CHUNK_PLAINTEXT_SIZE, MediaDescriptor, MediaKind,
    decrypt_media_envelope, encrypt_media_envelope,
};
pub use ratchet::{
    DecryptedFrame, EncryptedWireFrame, FrameKind, MAX_FRAME_PAYLOAD_LEN, PqRatchetSession,
    PqRatchetUpdate, UNIFORM_FRAME_PLAINTEXT_SIZE, WireFrameHeader,
};
pub use vault_pass::{
    EncryptedPassVault, PassVaultPayload, VAULT_PLAINTEXT_SIZE, VaultPack, seal_pass_vault,
    try_open_vault_pack,
};

#[cfg(feature = "wasm")]
pub mod wasm_api {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Serialize};
    use wasm_bindgen::prelude::*;
    use zeroize::Zeroizing;

    const AUTH_CHALLENGE_CONTEXT: &[u8] = b"AEGIS-RELAY-AUTH-CHALLENGE-V1";

    #[derive(Deserialize)]
    struct OfflineUserBundle {
        role: UserRole,
        hybrid_identity_seed_hex: String,
        pinned_peer_public_identity: HybridPublicIdentity,
        #[serde(default)]
        relay_ws_url: Option<String>,
    }

    #[derive(Serialize)]
    struct DecryptedFrameDto {
        message_uuid: [u8; 16],
        epoch: u64,
        msg_num: u64,
        kind: u8,
        payload: Vec<u8>,
    }

    #[wasm_bindgen]
    pub struct WasmIdentity {
        inner: HybridIdentityKeypair,
        pinned_peer: Option<HybridPublicIdentity>,
        relay_ws_url: Option<String>,
    }

    #[wasm_bindgen]
    impl WasmIdentity {
        #[wasm_bindgen(constructor)]
        pub fn generate(is_user_a: bool) -> Result<WasmIdentity, JsValue> {
            let role = if is_user_a {
                UserRole::UserA
            } else {
                UserRole::UserB
            };
            let inner = HybridIdentityKeypair::generate(role)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(Self {
                inner,
                pinned_peer: None,
                relay_ws_url: None,
            })
        }

        /// Unlock Person A or Person B directly from `vaults.json` using Argon2id + AES-256-GCM.
        pub fn from_vault_pack(pack_json: &str, passphrase: &str) -> Result<WasmIdentity, JsValue> {
            let payload = try_open_vault_pack(pack_json, passphrase)
                .map_err(|_| JsValue::from_str("Invalid passphrase"))?;
            let seed = Zeroizing::new(
                parse_hex_64(&payload.hybrid_identity_seed_hex)
                    .map_err(|e| JsValue::from_str(e))?,
            );
            let inner = HybridIdentityKeypair::from_seed(payload.role, &seed)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;

            if payload.pinned_peer_public_identity.role == payload.role {
                return Err(JsValue::from_str("Corrupted vault role"));
            }

            Ok(Self {
                inner,
                pinned_peer: Some(payload.pinned_peer_public_identity.clone()),
                relay_ws_url: Some(payload.relay_ws_url.clone()),
            })
        }

        pub fn from_bundle_json(bundle_json: &str) -> Result<WasmIdentity, JsValue> {
            let bundle: OfflineUserBundle = serde_json::from_str(bundle_json)
                .map_err(|_| JsValue::from_str("Invalid key bundle JSON file"))?;
            let seed = Zeroizing::new(
                parse_hex_64(&bundle.hybrid_identity_seed_hex)
                    .map_err(|e| JsValue::from_str(e))?,
            );
            let inner = HybridIdentityKeypair::from_seed(bundle.role, &seed)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;

            if bundle.pinned_peer_public_identity.role == bundle.role {
                return Err(JsValue::from_str("Corrupted bundle role"));
            }

            Ok(Self {
                inner,
                pinned_peer: Some(bundle.pinned_peer_public_identity),
                relay_ws_url: bundle.relay_ws_url,
            })
        }

        pub fn role_str(&self) -> String {
            match self.inner.role() {
                UserRole::UserA => "UserA".to_string(),
                UserRole::UserB => "UserB".to_string(),
            }
        }

        pub fn relay_ws_url(&self) -> Option<String> {
            self.relay_ws_url.clone()
        }

        pub fn safety_number(&self) -> Result<String, JsValue> {
            let peer = self
                .pinned_peer
                .as_ref()
                .ok_or_else(|| JsValue::from_str("No pinned peer identity"))?;
            Ok(compute_safety_number(&self.inner.public_identity(), peer))
        }

        pub fn sign_auth_response_json(&self, nonce: &[u8]) -> Result<String, JsValue> {
            if nonce.len() != 32 {
                return Err(JsValue::from_str("Nonce must be 32 bytes"));
            }
            let mut challenge = Vec::with_capacity(33);
            challenge.push(self.inner.role() as u8);
            challenge.extend_from_slice(nonce);

            let signature = self.inner.sign(AUTH_CHALLENGE_CONTEXT, &challenge);
            let msg = serde_json::json!({
                "type": "AuthResponse",
                "role": self.inner.role(),
                "signature": signature,
            });
            serde_json::to_string(&msg).map_err(|e| JsValue::from_str(&e.to_string()))
        }

        pub fn sign_seen_ack_json(
            &self,
            session_id: &[u8],
            message_uuid: &[u8],
            seen_unix_ms: f64,
        ) -> Result<String, JsValue> {
            let sid: [u8; 32] = session_id
                .try_into()
                .map_err(|_| JsValue::from_str("session_id must be 32 bytes"))?;
            let uuid: [u8; 16] = message_uuid
                .try_into()
                .map_err(|_| JsValue::from_str("message_uuid must be 16 bytes"))?;

            let ack = self.inner.sign_seen_ack(sid, uuid, seen_unix_ms as u64);
            let msg = serde_json::json!({
                "type": "SubmitSeenAck",
                "ack": ack,
            });
            serde_json::to_string(&msg).map_err(|e| JsValue::from_str(&e.to_string()))
        }

        pub fn start_handshake(&self) -> Result<WasmPendingHandshake, JsValue> {
            let peer = self
                .pinned_peer
                .as_ref()
                .ok_or_else(|| JsValue::from_str("No pinned peer identity"))?;
            let (pending, init_msg) = InitiatorPendingState::start(&self.inner, peer)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let init_msg_json = serde_json::to_string(&init_msg)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(WasmPendingHandshake {
                pending: Some(pending),
                init_msg_json,
            })
        }

        pub fn respond_handshake(&self, init_json: &str) -> Result<WasmResponderResult, JsValue> {
            let peer = self
                .pinned_peer
                .as_ref()
                .ok_or_else(|| JsValue::from_str("No pinned peer identity"))?;
            let init_msg: HandshakeInitMessage = serde_json::from_str(init_json)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let (resp_msg, secrets) = respond_to_handshake(&self.inner, peer, &init_msg)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let resp_msg_json = serde_json::to_string(&resp_msg)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let session = PqRatchetSession::from_handshake(secrets, 5);
            Ok(WasmResponderResult {
                resp_msg_json,
                session: Some(WasmRatchetSession { inner: session }),
            })
        }
    }

    #[wasm_bindgen]
    pub struct WasmPendingHandshake {
        pending: Option<InitiatorPendingState>,
        init_msg_json: String,
    }

    #[wasm_bindgen]
    impl WasmPendingHandshake {
        pub fn init_message_json(&self) -> String {
            self.init_msg_json.clone()
        }

        pub fn finish(&mut self, resp_json: &str) -> Result<WasmRatchetSession, JsValue> {
            let pending = self
                .pending
                .take()
                .ok_or_else(|| JsValue::from_str("Handshake already finalized"))?;
            let resp: HandshakeRespMessage = serde_json::from_str(resp_json)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let secrets = pending
                .finish(&resp)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(WasmRatchetSession {
                inner: PqRatchetSession::from_handshake(secrets, 5),
            })
        }
    }

    #[wasm_bindgen]
    pub struct WasmResponderResult {
        resp_msg_json: String,
        session: Option<WasmRatchetSession>,
    }

    #[wasm_bindgen]
    impl WasmResponderResult {
        pub fn resp_message_json(&self) -> String {
            self.resp_msg_json.clone()
        }

        pub fn take_session(&mut self) -> Result<WasmRatchetSession, JsValue> {
            self.session
                .take()
                .ok_or_else(|| JsValue::from_str("Session already taken"))
        }
    }

    #[wasm_bindgen]
    pub struct WasmRatchetSession {
        inner: PqRatchetSession,
    }

    #[wasm_bindgen]
    impl WasmRatchetSession {
        pub fn session_id_bytes(&self) -> Vec<u8> {
            self.inner.session_id().to_vec()
        }

        pub fn send_epoch(&self) -> u32 {
            self.inner.send_epoch() as u32
        }

        pub fn recv_epoch(&self) -> u32 {
            self.inner.recv_epoch() as u32
        }

        pub fn encrypt_frame_json(&mut self, kind: u8, payload: &[u8]) -> Result<String, JsValue> {
            let frame_kind =
                FrameKind::try_from(kind).map_err(|e| JsValue::from_str(&e.to_string()))?;
            let wire = self
                .inner
                .encrypt_frame(frame_kind, payload)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            serde_json::to_string(&wire).map_err(|e| JsValue::from_str(&e.to_string()))
        }

        pub fn encrypt_cover_chaff_json(&mut self) -> Result<String, JsValue> {
            let wire = self
                .inner
                .encrypt_cover_chaff()
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            serde_json::to_string(&wire).map_err(|e| JsValue::from_str(&e.to_string()))
        }

        pub fn decrypt_frame_json(&mut self, frame_json: &str) -> Result<String, JsValue> {
            let wire: EncryptedWireFrame = serde_json::from_str(frame_json)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let dec = self
                .inner
                .decrypt_frame(&wire)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let dto = DecryptedFrameDto {
                message_uuid: dec.message_uuid,
                epoch: dec.epoch,
                msg_num: dec.msg_num,
                kind: dec.kind as u8,
                payload: dec.payload,
            };
            serde_json::to_string(&dto).map_err(|e| JsValue::from_str(&e.to_string()))
        }
    }

    #[wasm_bindgen]
    pub struct WasmEncryptedMedia {
        descriptor_json: String,
        blob_uuid: [u8; 16],
        chunks: Vec<Vec<u8>>,
    }

    #[wasm_bindgen]
    impl WasmEncryptedMedia {
        pub fn encrypt(
            kind_str: &str,
            mime_type: &str,
            plaintext: &[u8],
        ) -> Result<WasmEncryptedMedia, JsValue> {
            let kind = match kind_str {
                "Image" => MediaKind::Image,
                "Video" => MediaKind::Video,
                "VoiceNote" => MediaKind::VoiceNote,
                _ => return Err(JsValue::from_str("Unsupported MediaKind")),
            };
            let bundle = encrypt_media_envelope(kind, mime_type, plaintext)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let descriptor_json = serde_json::to_string(&bundle.descriptor)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(Self {
                descriptor_json,
                blob_uuid: bundle.descriptor.blob_uuid,
                chunks: bundle.chunks,
            })
        }

        pub fn descriptor_json(&self) -> String {
            self.descriptor_json.clone()
        }

        pub fn blob_uuid_bytes(&self) -> Vec<u8> {
            self.blob_uuid.to_vec()
        }

        pub fn chunk_count(&self) -> u32 {
            self.chunks.len() as u32
        }

        pub fn chunk_b64(&self, index: u32) -> Result<String, JsValue> {
            let bytes = self
                .chunks
                .get(index as usize)
                .ok_or_else(|| JsValue::from_str("Chunk index out of bounds"))?;
            Ok(STANDARD.encode(bytes))
        }
    }

    #[wasm_bindgen]
    pub struct WasmMediaAssembler {
        descriptor: MediaDescriptor,
        chunks: Vec<Vec<u8>>,
    }

    #[wasm_bindgen]
    impl WasmMediaAssembler {
        #[wasm_bindgen(constructor)]
        pub fn new(descriptor_json: &str) -> Result<WasmMediaAssembler, JsValue> {
            let descriptor: MediaDescriptor = serde_json::from_str(descriptor_json)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let cap = descriptor.total_chunks as usize;
            Ok(Self {
                descriptor,
                chunks: Vec::with_capacity(cap),
            })
        }

        pub fn push_chunk_b64(&mut self, chunk_b64: &str) -> Result<(), JsValue> {
            let bytes = STANDARD
                .decode(chunk_b64)
                .map_err(|_| JsValue::from_str("Invalid Base64 media chunk"))?;
            self.chunks.push(bytes);
            Ok(())
        }

        pub fn finalize(&self) -> Result<Vec<u8>, JsValue> {
            let plain = decrypt_media_envelope(&self.descriptor, &self.chunks)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(plain.to_vec())
        }
    }

    fn parse_hex_64(hex: &str) -> Result<[u8; 64], &'static str> {
        let trimmed = hex.trim();
        if trimmed.len() != 128 {
            return Err("Seed must be 128 hex characters");
        }
        let bytes = trimmed.as_bytes();
        let mut out = [0u8; 64];
        for i in 0..64 {
            let hi = hex_nibble(bytes[i * 2])?;
            let lo = hex_nibble(bytes[i * 2 + 1])?;
            out[i] = (hi << 4) | lo;
        }
        Ok(out)
    }

    fn hex_nibble(b: u8) -> Result<u8, &'static str> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err("Invalid hex character"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_ratchet_atomic_aead_rejects_tampered_ratchet_without_desync() {
        let alice = HybridIdentityKeypair::generate(UserRole::UserA).unwrap();
        let bob = HybridIdentityKeypair::generate(UserRole::UserB).unwrap();
        let a_pub = alice.public_identity();
        let b_pub = bob.public_identity();

        let (pending, init) = InitiatorPendingState::start(&alice, &b_pub).unwrap();
        let (resp, bob_sec) = respond_to_handshake(&bob, &a_pub, &init).unwrap();
        let alice_sec = pending.finish(&resp).unwrap();

        let mut a_sess = PqRatchetSession::from_handshake(alice_sec, 2);
        let mut b_sess = PqRatchetSession::from_handshake(bob_sec, 2);

        // First frame carries a PQ ratchet update
        let genuine_frame = a_sess
            .encrypt_frame(FrameKind::TextMessage, b"authentic pq message")
            .unwrap();
        assert!(genuine_frame.header.pq_ratchet.is_some());

        // Attacker tampers with 1 byte of ciphertext
        let mut tampered = genuine_frame.clone();
        tampered.ciphertext[0] ^= 0xFF;
        assert!(b_sess.decrypt_frame(&tampered).is_err());

        // Session MUST NOT be corrupted — genuine frame must still decrypt cleanly!
        let dec = b_sess.decrypt_frame(&genuine_frame).unwrap();
        assert_eq!(dec.payload, b"authentic pq message");
    }

    #[test]
    fn argon2id_pass_vault_unlocks_correct_role_and_rejects_wrong_pass() {
        let alice = HybridIdentityKeypair::generate(UserRole::UserA).unwrap();
        let bob = HybridIdentityKeypair::generate(UserRole::UserB).unwrap();

        let va = seal_pass_vault(
            &PassVaultPayload {
                role: UserRole::UserA,
                hybrid_identity_seed_hex: "aa".repeat(64),
                pinned_peer_public_identity: bob.public_identity(),
                relay_ws_url: "wss://example.onrender.com/ws".into(),
            },
            "correct-horse-alpha-99",
        )
        .unwrap();
        let vb = seal_pass_vault(
            &PassVaultPayload {
                role: UserRole::UserB,
                hybrid_identity_seed_hex: "bb".repeat(64),
                pinned_peer_public_identity: alice.public_identity(),
                relay_ws_url: "wss://example.onrender.com/ws".into(),
            },
            "correct-horse-bravo-77",
        )
        .unwrap();

        assert_eq!(va.ciphertext_b64.len(), vb.ciphertext_b64.len());
        let pack_json = serde_json::to_string(&VaultPack {
            version: 1,
            vaults: vec![vb, va],
        })
        .unwrap();

        let opened_a = try_open_vault_pack(&pack_json, "correct-horse-alpha-99").unwrap();
        assert_eq!(opened_a.role, UserRole::UserA);

        let opened_b = try_open_vault_pack(&pack_json, "correct-horse-bravo-77").unwrap();
        assert_eq!(opened_b.role, UserRole::UserB);

        assert!(try_open_vault_pack(&pack_json, "wrong-passphrase-00").is_err());
    }
}
