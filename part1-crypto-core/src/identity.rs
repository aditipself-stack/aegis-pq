```rust
use ed25519_dalek::{
    Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey,
    Verifier as EdVerifier, VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    Generate, KeyExport, KeyInit as MlDsaKeyInit, Keypair, MlDsa87, Signature as MlDsaSignature,
    SignatureEncoding, Signer as MlDsaSigner, SigningKey as MlDsaSigningKey,
    Verifier as MlDsaVerifier, VerifyingKey as MlDsaVerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CryptoError, fill_csprng};

/// Domain separator prefix for all hybrid signatures in this protocol.
const SIG_DOMAIN_PREFIX: &[u8] = b"AEGIS-PQ-V1-HYBRID-SIG::";
const SAFETY_NUMBER_DOMAIN: &[u8] = b"AEGIS-PQ-V1-SAFETY-NUMBER::";

/// Static two-user role identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum UserRole {
    UserA = 0x01,
    UserB = 0x02,
}

impl UserRole {
    pub fn peer(self) -> Self {
        match self {
            UserRole::UserA => UserRole::UserB,
            UserRole::UserB => UserRole::UserA,
        }
    }
}

/// Public hybrid identity key (Ed25519 + ML-DSA-87).
///
/// Only the two pre-generated `HybridPublicIdentity` instances (User A and User B)
/// are pinned into the client builds and server allowlist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPublicIdentity {
    pub role: UserRole,
    /// 32-byte Ed25519 verifying key
    pub ed25519_pk: [u8; 32],
    /// 2592-byte ML-DSA-87 (NIST FIPS 204 Category 5) verifying key
    pub mldsa87_pk: Vec<u8>,
}

impl HybridPublicIdentity {
    /// Compute canonical deterministic byte encoding for transcript binding & hashing.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 32 + 4 + self.mldsa87_pk.len());
        out.push(self.role as u8);
        out.extend_from_slice(&self.ed25519_pk);
        out.extend_from_slice(&(self.mldsa87_pk.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.mldsa87_pk);
        out
    }

    /// SHA-512 identity fingerprint (used for server allowlisting and constant-time checks).
    pub fn fingerprint(&self) -> [u8; 64] {
        let mut hasher = Sha512::new();
        hasher.update(b"AEGIS-PQ-V1-ID-FP::");
        hasher.update(self.canonical_bytes());
        hasher.finalize().into()
    }

    /// Constant-time equality check against a pinned public identity.
    pub fn ct_equals(&self, other: &Self) -> bool {
        self.fingerprint().ct_eq(&other.fingerprint()).into()
    }

    /// Verify a hybrid signature: BOTH Ed25519 AND ML-DSA-87 must verify.
    pub fn verify(
        &self,
        context: &[u8],
        message: &[u8],
        signature: &HybridSignature,
    ) -> Result<(), CryptoError> {
        let domain_msg = build_domain_message(context, message);

        // 1. Classical Ed25519 verification
        let ed_vk =
            EdVerifyingKey::from_bytes(&self.ed25519_pk).map_err(|_| CryptoError::InvalidKey)?;
        let ed_sig = EdSignature::from_bytes(&signature.ed25519_sig);
        let ed_ok = ed_vk.verify(&domain_msg, &ed_sig).is_ok();

        // 2. Post-Quantum ML-DSA-87 verification
        let pq_vk = MlDsaVerifyingKey::<MlDsa87>::new_from_slice(&self.mldsa87_pk)
            .map_err(|_| CryptoError::InvalidKey)?;
        let pq_sig = MlDsaSignature::<MlDsa87>::try_from(signature.mldsa87_sig.as_slice())
            .map_err(|_| CryptoError::InvalidSignature)?;
        let pq_ok = pq_vk.verify(&domain_msg, &pq_sig).is_ok();

        if ed_ok && pq_ok {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature)
        }
    }
}

/// Dual signature combining Ed25519 (64 bytes) and ML-DSA-87 (4627 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSignature {
    pub ed25519_sig: [u8; 64],
    pub mldsa87_sig: Vec<u8>,
}

/// Private hybrid identity keypair.
///
/// Automatically zeroizes all secret key material in RAM when dropped.
/// In production (Part 4), the 64-byte seed should be sealed inside a hardware
/// security module / Secure Enclave / YubiKey rather than stored on disk.
#[derive(ZeroizeOnDrop)]
pub struct HybridIdentityKeypair {
    #[zeroize(skip)]
    role: UserRole,
    ed25519_sk: EdSigningKey,
    mldsa87_sk: MlDsaSigningKey<MlDsa87>,
}

impl HybridIdentityKeypair {
    /// Generate a brand-new hybrid identity keypair using OS CSPRNG.
    pub fn generate(role: UserRole) -> Result<Self, CryptoError> {
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        fill_csprng(&mut *ed_seed)?;

        let ed25519_sk = EdSigningKey::from_bytes(&ed_seed);
        let mldsa87_sk = MlDsaSigningKey::<MlDsa87>::generate();

        Ok(Self {
            role,
            ed25519_sk,
            mldsa87_sk,
        })
    }

    /// Deterministically reconstruct a keypair from a 64-byte secret seed
    /// (32-byte Ed25519 seed || 32-byte ML-DSA-87 FIPS-204 seed).
    pub fn from_seed(role: UserRole, seed_64: &[u8; 64]) -> Result<Self, CryptoError> {
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        ed_seed.copy_from_slice(&seed_64[..32]);
        let ed25519_sk = EdSigningKey::from_bytes(&ed_seed);

        let mldsa87_sk = MlDsaSigningKey::<MlDsa87>::new_from_slice(&seed_64[32..64])
            .map_err(|_| CryptoError::InvalidKey)?;

        Ok(Self {
            role,
            ed25519_sk,
            mldsa87_sk,
        })
    }

    /// Export the compact 64-byte seed wrapped in `Zeroizing` for encrypted backup / HSM sealing.
    pub fn export_seed(&self) -> Zeroizing<[u8; 64]> {
        let mut seed = Zeroizing::new([0u8; 64]);
        seed[..32].copy_from_slice(&self.ed25519_sk.to_bytes());
        let pq_seed = self.mldsa87_sk.to_bytes();
        seed[32..64].copy_from_slice(pq_seed.as_slice());
        seed
    }

    /// Return the corresponding public hybrid identity.
    pub fn public_identity(&self) -> HybridPublicIdentity {
        let ed25519_pk = self.ed25519_sk.verifying_key().to_bytes();
        let mldsa87_pk = self
            .mldsa87_sk
            .verifying_key()
            .to_bytes()
            .as_slice()
            .to_vec();

        HybridPublicIdentity {
            role: self.role,
            ed25519_pk,
            mldsa87_pk,
        }
    }

    pub fn role(&self) -> UserRole {
        self.role
    }

    /// Produce a hybrid Ed25519 + ML-DSA-87 signature with strict domain separation.
    pub fn sign(&self, context: &[u8], message: &[u8]) -> HybridSignature {
        let domain_msg = build_domain_message(context, message);

        let ed25519_sig = self.ed25519_sk.sign(&domain_msg).to_bytes();
        let mldsa87_sig = self
            .mldsa87_sk
            .sign(&domain_msg)
            .to_bytes()
            .as_slice()
            .to_vec();

        HybridSignature {
            ed25519_sig,
            mldsa87_sig,
        }
    }

    /// Create a cryptographically signed `SEEN_ACK` receipt for Part 2's
    /// 2-Step Cross-Checking Deletion Cycle on the server.
    pub fn sign_seen_ack(
        &self,
        session_id: [u8; 32],
        message_uuid: [u8; 16],
        seen_unix_ms: u64,
    ) -> SignedSeenAck {
        let payload = SeenAckPayload {
            session_id,
            message_uuid,
            signer_role: self.role,
            seen_unix_ms,
        };
        let bytes = payload.canonical_bytes();
        let signature = self.sign(b"SEEN_ACK_V1", &bytes);
        SignedSeenAck { payload, signature }
    }
}

/// Signed receipt sent by the recipient only after decryption & viewport rendering.
/// Verified independently by both the Relay (Step 1) and Watchdog (Step 2) before
/// confirming permanent RAM erasure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeenAckPayload {
    pub session_id: [u8; 32],
    pub message_uuid: [u8; 16],
    pub signer_role: UserRole,
    pub seen_unix_ms: u64,
}

impl SeenAckPayload {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + 16 + 1 + 8);
        out.extend_from_slice(&self.session_id);
        out.extend_from_slice(&self.message_uuid);
        out.push(self.signer_role as u8);
        out.extend_from_slice(&self.seen_unix_ms.to_be_bytes());
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSeenAck {
    pub payload: SeenAckPayload,
    pub signature: HybridSignature,
}

impl SignedSeenAck {
    /// Verify that the `SEEN_ACK` was genuinely signed by the expected pinned user.
    pub fn verify(&self, expected_signer: &HybridPublicIdentity) -> Result<(), CryptoError> {
        if self.payload.signer_role != expected_signer.role {
            return Err(CryptoError::UnauthorizedPeer);
        }
        expected_signer.verify(b"SEEN_ACK_V1", &self.payload.canonical_bytes(), &self.signature)
    }
}

/// Compute a symmetric, out-of-band **60-digit Safety Number** (12 groups of 5 digits)
/// from both users' hybrid public identities.
///
/// Because inputs are canonically sorted by fingerprint, User A and User B compute the
/// exact same string regardless of argument order. Comparing this once in person or via
/// voice permanently eliminates server-side MITM attacks.
pub fn compute_safety_number(
    id_one: &HybridPublicIdentity,
    id_two: &HybridPublicIdentity,
) -> String {
    let fp1 = id_one.fingerprint();
    let fp2 = id_two.fingerprint();

    let (first, second) = if fp1 <= fp2 { (fp1, fp2) } else { (fp2, fp1) };

    // Iterated SHA-512 stretching (5200 rounds) to raise offline preimage resistance
    let mut digest = [0u8; 64];
    {
        let mut h = Sha512::new();
        h.update(SAFETY_NUMBER_DOMAIN);
        h.update(first);
        h.update(second);
        digest.copy_from_slice(&h.finalize());
    }
    for round in 0u32..5200 {
        let mut h = Sha512::new();
        h.update(digest);
        h.update(round.to_be_bytes());
        h.update(first);
        h.update(second);
        digest.copy_from_slice(&h.finalize());
    }

    // Format 12 groups of 5 decimal digits using 5 bytes per group (60 bytes total)
    let mut groups = Vec::with_capacity(12);
    for chunk in digest[..60].chunks_exact(5) {
        let val = ((chunk[0] as u64) << 32)
            | ((chunk[1] as u64) << 24)
            | ((chunk[2] as u64) << 16)
            | ((chunk[3] as u64) << 8)
            | (chunk[4] as u64);
        groups.push(format!("{:05}", val % 100_000));
    }

    // Wipe intermediate digest
    digest.zeroize();
    groups.join(" ")
}

fn build_domain_message(context: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIG_DOMAIN_PREFIX.len() + 4 + context.len() + 4 + message.len());
    out.extend_from_slice(SIG_DOMAIN_PREFIX);
    out.extend_from_slice(&(context.len() as u32).to_be_bytes());
    out.extend_from_slice(context);
    out.extend_from_slice(&(message.len() as u32).to_be_bytes());
    out.extend_from_slice(message);
    out
}
```
