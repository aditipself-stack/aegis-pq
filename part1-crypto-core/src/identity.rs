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

const SIG_DOMAIN_PREFIX: &[u8] = b"AEGIS-PQ-V1-HYBRID-SIG::";
const SAFETY_NUMBER_DOMAIN: &[u8] = b"AEGIS-PQ-V1-SAFETY-NUMBER::";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HybridPublicIdentity {
    pub role: UserRole,
    pub ed25519_pk: [u8; 32],
    pub mldsa87_pk: Vec<u8>,
}

impl HybridPublicIdentity {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 32 + 4 + self.mldsa87_pk.len());
        out.push(self.role as u8);
        out.extend_from_slice(&self.ed25519_pk);
        out.extend_from_slice(&(self.mldsa87_pk.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.mldsa87_pk);
        out
    }

    pub fn fingerprint(&self) -> [u8; 64] {
        let mut hasher = Sha512::new();
        hasher.update(b"AEGIS-PQ-V1-ID-FP::");
        hasher.update(self.canonical_bytes());
        hasher.finalize().into()
    }

    pub fn ct_equals(&self, other: &Self) -> bool {
        self.fingerprint().ct_eq(&other.fingerprint()).into()
    }

    pub fn verify(
        &self,
        context: &[u8],
        message: &[u8],
        signature: &HybridSignature,
    ) -> Result<(), CryptoError> {
        let domain_msg = build_domain_message(context, message);

        let ed_vk =
            EdVerifyingKey::from_bytes(&self.ed25519_pk).map_err(|_| CryptoError::InvalidKey)?;
        let ed_sig = EdSignature::from_bytes(&signature.ed25519_sig);
        let ed_ok = ed_vk.verify(&domain_msg, &ed_sig).is_ok();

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

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HybridSignature {
    #[serde(with = "serde_arr64")]
    pub ed25519_sig: [u8; 64],
    pub mldsa87_sig: Vec<u8>,
}

#[derive(ZeroizeOnDrop)]
pub struct HybridIdentityKeypair {
    #[zeroize(skip)]
    role: UserRole,
    ed25519_sk: EdSigningKey,
    mldsa87_sk: MlDsaSigningKey<MlDsa87>,
}

impl HybridIdentityKeypair {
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

    pub fn export_seed(&self) -> Zeroizing<[u8; 64]> {
        let mut seed = Zeroizing::new([0u8; 64]);
        seed[..32].copy_from_slice(&self.ed25519_sk.to_bytes());
        let pq_seed = self.mldsa87_sk.to_bytes();
        seed[32..64].copy_from_slice(pq_seed.as_slice());
        seed
    }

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

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SignedSeenAck {
    pub payload: SeenAckPayload,
    pub signature: HybridSignature,
}

impl SignedSeenAck {
    pub fn verify(&self, expected_signer: &HybridPublicIdentity) -> Result<(), CryptoError> {
        if self.payload.signer_role != expected_signer.role {
            return Err(CryptoError::UnauthorizedPeer);
        }
        expected_signer.verify(b"SEEN_ACK_V1", &self.payload.canonical_bytes(), &self.signature)
    }
}

pub fn compute_safety_number(
    id_one: &HybridPublicIdentity,
    id_two: &HybridPublicIdentity,
) -> String {
    let fp1 = id_one.fingerprint();
    let fp2 = id_two.fingerprint();

    let (first, second) = if fp1 <= fp2 { (fp1, fp2) } else { (fp2, fp1) };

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

    let mut groups = Vec::with_capacity(12);
    for chunk in digest[..60].chunks_exact(5) {
        let val = ((chunk[0] as u64) << 32)
            | ((chunk[1] as u64) << 24)
            | ((chunk[2] as u64) << 16)
            | ((chunk[3] as u64) << 8)
            | (chunk[4] as u64);
        groups.push(format!("{:05}", val % 100_000));
    }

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
