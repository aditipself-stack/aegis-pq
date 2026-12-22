```rust
use hkdf::Hkdf;
use ml_kem::{
    Ciphertext, DecapsulationKey1024, EncapsulationKey1024, KeyExport, MlKem1024, TryKeyInit,
    kem::{Decapsulate, Encapsulate, Kem},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::{CryptoError, fill_csprng};
use crate::identity::{HybridIdentityKeypair, HybridPublicIdentity, HybridSignature, UserRole};

const HANDSHAKE_INIT_CONTEXT: &[u8] = b"HANDSHAKE_INIT_V1";
const HANDSHAKE_RESP_CONTEXT: &[u8] = b"HANDSHAKE_RESP_V1";
const TRANSCRIPT_DOMAIN: &[u8] = b"AEGIS-PQ-V1-HANDSHAKE-TRANSCRIPT::";

/// Message 1: Initiator (User A) -> Responder (User B).
/// Contains fresh ephemeral X25519 + ML-KEM-1024 public keys signed by User A's hybrid identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeInitMessage {
    pub protocol_version: u16,
    pub initiator_role: UserRole,
    pub initiator_nonce: [u8; 32],
    pub eph_x25519_pk: [u8; 32],
    /// 1568-byte ML-KEM-1024 encapsulation key
    pub eph_mlkem1024_ek: Vec<u8>,
    pub signature: HybridSignature,
}

impl HandshakeInitMessage {
    fn signable_bytes(
        protocol_version: u16,
        initiator_role: UserRole,
        initiator_nonce: &[u8; 32],
        eph_x25519_pk: &[u8; 32],
        eph_mlkem1024_ek: &[u8],
        initiator_id: &HybridPublicIdentity,
        responder_id: &HybridPublicIdentity,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(2 + 1 + 32 + 32 + 4 + eph_mlkem1024_ek.len() + 128);
        buf.extend_from_slice(&protocol_version.to_be_bytes());
        buf.push(initiator_role as u8);
        buf.extend_from_slice(initiator_nonce);
        buf.extend_from_slice(eph_x25519_pk);
        buf.extend_from_slice(&(eph_mlkem1024_ek.len() as u32).to_be_bytes());
        buf.extend_from_slice(eph_mlkem1024_ek);
        buf.extend_from_slice(&initiator_id.fingerprint());
        buf.extend_from_slice(&responder_id.fingerprint());
        buf
    }
}

/// Message 2: Responder (User B) -> Initiator (User A).
/// Contains Responder's ephemeral X25519 PK, ML-KEM-1024 ciphertext, and a next-epoch PQ EK
/// so the continuous ratchet is immediately primed, all signed over the full transcript.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeRespMessage {
    pub protocol_version: u16,
    pub responder_role: UserRole,
    pub responder_nonce: [u8; 32],
    pub eph_x25519_pk: [u8; 32],
    /// 1568-byte ML-KEM-1024 ciphertext encapsulated to Initiator's EK
    pub mlkem1024_ct: Vec<u8>,
    /// Responder's initial ratchet X25519 public key for epoch 1
    pub next_ratchet_x25519_pk: [u8; 32],
    /// Responder's initial ratchet ML-KEM-1024 encapsulation key for epoch 1
    pub next_ratchet_mlkem1024_ek: Vec<u8>,
    pub signature: HybridSignature,
}

impl HandshakeRespMessage {
    #[allow(clippy::too_many_arguments)]
    fn signable_bytes(
        protocol_version: u16,
        responder_role: UserRole,
        initiator_nonce: &[u8; 32],
        responder_nonce: &[u8; 32],
        init_x25519_pk: &[u8; 32],
        init_mlkem_ek: &[u8],
        resp_x25519_pk: &[u8; 32],
        mlkem1024_ct: &[u8],
        next_ratchet_x25519_pk: &[u8; 32],
        next_ratchet_mlkem1024_ek: &[u8],
        initiator_id: &HybridPublicIdentity,
        responder_id: &HybridPublicIdentity,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(512 + init_mlkem_ek.len() + mlkem1024_ct.len());
        buf.extend_from_slice(&protocol_version.to_be_bytes());
        buf.push(responder_role as u8);
        buf.extend_from_slice(initiator_nonce);
        buf.extend_from_slice(responder_nonce);
        buf.extend_from_slice(init_x25519_pk);
        buf.extend_from_slice(init_mlkem_ek);
        buf.extend_from_slice(resp_x25519_pk);
        buf.extend_from_slice(mlkem1024_ct);
        buf.extend_from_slice(next_ratchet_x25519_pk);
        buf.extend_from_slice(next_ratchet_mlkem1024_ek);
        buf.extend_from_slice(&initiator_id.fingerprint());
        buf.extend_from_slice(&responder_id.fingerprint());
        buf
    }
}

/// Output of a completed authenticated Hybrid Post-Quantum Handshake.
/// Immediately consumed to initialize `PqRatchetSession` and then zeroized.
#[derive(ZeroizeOnDrop)]
pub struct HandshakeSecrets {
    pub session_id: [u8; 32],
    pub root_key: [u8; 32],
    pub send_chain_key: [u8; 32],
    pub recv_chain_key: [u8; 32],
    #[zeroize(skip)]
    pub local_role: UserRole,
    /// Responder's first ratchet keypair (if local is Responder)
    pub initial_local_ratchet_x25519: Option<X25519Secret>,
    pub initial_local_ratchet_mlkem_dk: Option<DecapsulationKey1024>,
    /// Peer's first ratchet public keys (if local is Initiator)
    #[zeroize(skip)]
    pub initial_peer_ratchet_x25519_pk: Option<[u8; 32]>,
    #[zeroize(skip)]
    pub initial_peer_ratchet_mlkem_ek: Option<Vec<u8>>,
}

/// Ephemeral initiator state held strictly in RAM while awaiting `HandshakeRespMessage`.
#[derive(ZeroizeOnDrop)]
pub struct InitiatorPendingState {
    protocol_version: u16,
    initiator_nonce: [u8; 32],
    eph_x25519_sk: X25519Secret,
    eph_x25519_pk: [u8; 32],
    eph_mlkem1024_dk: DecapsulationKey1024,
    eph_mlkem1024_ek: Vec<u8>,
    #[zeroize(skip)]
    local_public_id: HybridPublicIdentity,
    #[zeroize(skip)]
    pinned_peer_id: HybridPublicIdentity,
}

impl InitiatorPendingState {
    /// Step 1 (Initiator): Generate ephemeral X25519 + ML-KEM-1024 keys and sign the init payload.
    pub fn start(
        local_id: &HybridIdentityKeypair,
        pinned_peer_id: &HybridPublicIdentity,
    ) -> Result<(Self, HandshakeInitMessage), CryptoError> {
        if local_id.role() == pinned_peer_id.role {
            return Err(CryptoError::UnauthorizedPeer);
        }

        let protocol_version: u16 = 1;
        let mut initiator_nonce = [0u8; 32];
        fill_csprng(&mut initiator_nonce)?;

        let mut x_seed = Zeroizing::new([0u8; 32]);
        fill_csprng(&mut *x_seed)?;
        let eph_x25519_sk = X25519Secret::from(*x_seed);
        let eph_x25519_pk = X25519PublicKey::from(&eph_x25519_sk).to_bytes();

        let (eph_mlkem1024_dk, eph_mlkem1024_ek_obj) = MlKem1024::generate_keypair();
        let eph_mlkem1024_ek = eph_mlkem1024_ek_obj.to_bytes().as_slice().to_vec();

        let local_public_id = local_id.public_identity();
        let signable = HandshakeInitMessage::signable_bytes(
            protocol_version,
            local_id.role(),
            &initiator_nonce,
            &eph_x25519_pk,
            &eph_mlkem1024_ek,
            &local_public_id,
            pinned_peer_id,
        );
        let signature = local_id.sign(HANDSHAKE_INIT_CONTEXT, &signable);

        let msg = HandshakeInitMessage {
            protocol_version,
            initiator_role: local_id.role(),
            initiator_nonce,
            eph_x25519_pk,
            eph_mlkem1024_ek: eph_mlkem1024_ek.clone(),
            signature,
        };

        let pending = Self {
            protocol_version,
            initiator_nonce,
            eph_x25519_sk,
            eph_x25519_pk,
            eph_mlkem1024_dk,
            eph_mlkem1024_ek,
            local_public_id,
            pinned_peer_id: pinned_peer_id.clone(),
        };

        Ok((pending, msg))
    }

    /// Step 3 (Initiator): Verify Responder's hybrid signature, perform X25519 + ML-KEM-1024
    /// decapsulation, and derive synchronized session keys. Consumes & wipes pending state.
    pub fn finish(self, resp: &HandshakeRespMessage) -> Result<HandshakeSecrets, CryptoError> {
        if resp.protocol_version != self.protocol_version {
            return Err(CryptoError::InvalidState("protocol version mismatch"));
        }
        if resp.responder_role != self.pinned_peer_id.role {
            return Err(CryptoError::UnauthorizedPeer);
        }

        // Verify Responder's hybrid signature over full handshake transcript
        let signable = HandshakeRespMessage::signable_bytes(
            resp.protocol_version,
            resp.responder_role,
            &self.initiator_nonce,
            &resp.responder_nonce,
            &self.eph_x25519_pk,
            &self.eph_mlkem1024_ek,
            &resp.eph_x25519_pk,
            &resp.mlkem1024_ct,
            &resp.next_ratchet_x25519_pk,
            &resp.next_ratchet_mlkem1024_ek,
            &self.local_public_id,
            &self.pinned_peer_id,
        );
        self.pinned_peer_id
            .verify(HANDSHAKE_RESP_CONTEXT, &signable, &resp.signature)?;

        // Validate Responder's initial ratchet ML-KEM-1024 public key eagerly
        let _ = EncapsulationKey1024::new_from_slice(&resp.next_ratchet_mlkem1024_ek)
            .map_err(|_| CryptoError::InvalidKey)?;

        // 1. Classical X25519 DH
        let peer_x_pk = X25519PublicKey::from(resp.eph_x25519_pk);
        let x25519_ss = Zeroizing::new(self.eph_x25519_sk.diffie_hellman(&peer_x_pk).to_bytes());
        // Reject all-zero low-order Curve25519 points
        if x25519_ss.iter().all(|&b| b == 0) {
            return Err(CryptoError::InvalidKey);
        }

        // 2. Post-Quantum ML-KEM-1024 Decapsulation
        let ct = Ciphertext::<MlKem1024>::try_from(resp.mlkem1024_ct.as_slice())
            .map_err(|_| CryptoError::InvalidCiphertext)?;
        let mlkem_ss = Zeroizing::new(self.eph_mlkem1024_dk.decapsulate(&ct));

        // 3. Derive RootKey, SessionID, and directional ChainKeys
        let transcript_hash = compute_transcript_hash(&signable);
        let (session_id, root_key, a_to_b_chain, b_to_a_chain) =
            derive_handshake_keys(&*x25519_ss, mlkem_ss.as_slice(), &transcript_hash)?;

        Ok(HandshakeSecrets {
            session_id,
            root_key,
            send_chain_key: a_to_b_chain,
            recv_chain_key: b_to_a_chain,
            local_role: self.local_public_id.role,
            initial_local_ratchet_x25519: None,
            initial_local_ratchet_mlkem_dk: None,
            initial_peer_ratchet_x25519_pk: Some(resp.next_ratchet_x25519_pk),
            initial_peer_ratchet_mlkem_ek: Some(resp.next_ratchet_mlkem1024_ek.clone()),
        })
    }
}

/// Step 2 (Responder): Verify Initiator's hybrid signature against the hardcoded pinned key,
/// perform X25519 + ML-KEM-1024 encapsulation, sign the response, and derive session keys.
pub fn respond_to_handshake(
    local_id: &HybridIdentityKeypair,
    pinned_peer_id: &HybridPublicIdentity,
    init: &HandshakeInitMessage,
) -> Result<(HandshakeRespMessage, HandshakeSecrets), CryptoError> {
    if init.protocol_version != 1 {
        return Err(CryptoError::InvalidState("unsupported protocol version"));
    }
    if init.initiator_role != pinned_peer_id.role || local_id.role() == pinned_peer_id.role {
        return Err(CryptoError::UnauthorizedPeer);
    }

    let local_public_id = local_id.public_identity();

    // Verify Initiator's hybrid signature
    let init_signable = HandshakeInitMessage::signable_bytes(
        init.protocol_version,
        init.initiator_role,
        &init.initiator_nonce,
        &init.eph_x25519_pk,
        &init.eph_mlkem1024_ek,
        pinned_peer_id,
        &local_public_id,
    );
    pinned_peer_id.verify(HANDSHAKE_INIT_CONTEXT, &init_signable, &init.signature)?;

    // Generate Responder nonce & ephemeral X25519 keypair
    let mut responder_nonce = [0u8; 32];
    fill_csprng(&mut responder_nonce)?;

    let mut x_seed = Zeroizing::new([0u8; 32]);
    fill_csprng(&mut *x_seed)?;
    let resp_x_sk = X25519Secret::from(*x_seed);
    let resp_x_pk = X25519PublicKey::from(&resp_x_sk).to_bytes();

    // 1. Classical X25519 DH
    let peer_x_pk = X25519PublicKey::from(init.eph_x25519_pk);
    let x25519_ss = Zeroizing::new(resp_x_sk.diffie_hellman(&peer_x_pk).to_bytes());
    if x25519_ss.iter().all(|&b| b == 0) {
        return Err(CryptoError::InvalidKey);
    }

    // 2. Post-Quantum ML-KEM-1024 Encapsulation
    let init_ek = EncapsulationKey1024::new_from_slice(&init.eph_mlkem1024_ek)
        .map_err(|_| CryptoError::InvalidKey)?;
    let (ct, mlkem_ss) = init_ek.encapsulate();
    let mlkem_ss = Zeroizing::new(mlkem_ss);
    let mlkem1024_ct = ct.as_slice().to_vec();

    // Generate Responder's initial continuous-ratchet keypairs for Epoch 1
    let mut ratchet_x_seed = Zeroizing::new([0u8; 32]);
    fill_csprng(&mut *ratchet_x_seed)?;
    let next_ratchet_x_sk = X25519Secret::from(*ratchet_x_seed);
    let next_ratchet_x_pk = X25519PublicKey::from(&next_ratchet_x_sk).to_bytes();
    let (next_ratchet_mlkem_dk, next_ratchet_mlkem_ek_obj) = MlKem1024::generate_keypair();
    let next_ratchet_mlkem_ek = next_ratchet_mlkem_ek_obj.to_bytes().as_slice().to_vec();

    // Sign complete response transcript
    let resp_signable = HandshakeRespMessage::signable_bytes(
        init.protocol_version,
        local_id.role(),
        &init.initiator_nonce,
        &responder_nonce,
        &init.eph_x25519_pk,
        &init.eph_mlkem1024_ek,
        &resp_x_pk,
        &mlkem1024_ct,
        &next_ratchet_x_pk,
        &next_ratchet_mlkem_ek,
        pinned_peer_id,
        &local_public_id,
    );
    let signature = local_id.sign(HANDSHAKE_RESP_CONTEXT, &resp_signable);

    let transcript_hash = compute_transcript_hash(&resp_signable);
    let (session_id, root_key, a_to_b_chain, b_to_a_chain) =
        derive_handshake_keys(&*x25519_ss, mlkem_ss.as_slice(), &transcript_hash)?;

    let resp_msg = HandshakeRespMessage {
        protocol_version: init.protocol_version,
        responder_role: local_id.role(),
        responder_nonce,
        eph_x25519_pk: resp_x_pk,
        mlkem1024_ct,
        next_ratchet_x25519_pk: next_ratchet_x_pk,
        next_ratchet_mlkem1024_ek: next_ratchet_mlkem_ek,
        signature,
    };

    // Note: Responder sends on b_to_a_chain and receives on a_to_b_chain
    let secrets = HandshakeSecrets {
        session_id,
        root_key,
        send_chain_key: b_to_a_chain,
        recv_chain_key: a_to_b_chain,
        local_role: local_id.role(),
        initial_local_ratchet_x25519: Some(next_ratchet_x_sk),
        initial_local_ratchet_mlkem_dk: Some(next_ratchet_mlkem_dk),
        initial_peer_ratchet_x25519_pk: None,
        initial_peer_ratchet_mlkem_ek: None,
    };

    Ok((resp_msg, secrets))
}

fn compute_transcript_hash(transcript: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(TRANSCRIPT_DOMAIN);
    h.update(transcript);
    h.finalize().into()
}

/// Hybrid combiner using HKDF-SHA-512:
/// `IKM = X25519_SS || MLKEM1024_SS`, `Salt = SHA512(Transcript)`.
/// Secure as long as *either* X25519 or ML-KEM-1024 remains unbroken.
fn derive_handshake_keys(
    x25519_ss: &[u8; 32],
    mlkem_ss: &[u8],
    transcript_hash: &[u8; 64],
) -> Result<([u8; 32], [u8; 32], [u8; 32], [u8; 32]), CryptoError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 + mlkem_ss.len()));
    ikm.extend_from_slice(x25519_ss);
    ikm.extend_from_slice(mlkem_ss);

    let hk = Hkdf::<Sha512>::new(Some(transcript_hash), &ikm);

    let mut session_id = [0u8; 32];
    let mut root_key = Zeroizing::new([0u8; 32]);
    let mut init_to_resp = Zeroizing::new([0u8; 32]);
    let mut resp_to_init = Zeroizing::new([0u8; 32]);

    hk.expand(b"AEGIS-PQ-V1-SESSION-ID", &mut session_id)
        .map_err(|_| CryptoError::KdfFailed)?;
    hk.expand(b"AEGIS-PQ-V1-ROOT-KEY", &mut *root_key)
        .map_err(|_| CryptoError::KdfFailed)?;
    hk.expand(b"AEGIS-PQ-V1-CHAIN-INIT-TO-RESP", &mut *init_to_resp)
        .map_err(|_| CryptoError::KdfFailed)?;
    hk.expand(b"AEGIS-PQ-V1-CHAIN-RESP-TO-INIT", &mut *resp_to_init)
        .map_err(|_| CryptoError::KdfFailed)?;

    Ok((session_id, *root_key, *init_to_resp, *resp_to_init))
}
```
