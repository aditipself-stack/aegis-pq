use aes_gcm::{
    Aes256Gcm, Key, KeyInit as AesKeyInit, Nonce,
    aead::{Aead, Payload},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CryptoError, fill_csprng};

/// Uniform plaintext chunk size for encrypted media (images, videos, voice notes): 256 KiB.
/// Every chunk is padded to this exact size before AES-256-GCM encryption so the relay server
/// only ever observes uniform-sized ciphertext blobs in `tmpfs`.
pub const MEDIA_CHUNK_PLAINTEXT_SIZE: usize = 262_144;
const CHUNK_LEN_PREFIX: usize = 4;
pub const MAX_MEDIA_DATA_PER_CHUNK: usize = MEDIA_CHUNK_PLAINTEXT_SIZE - CHUNK_LEN_PREFIX;

/// Media category transmitted inside the E2EE `MediaDescriptor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MediaKind {
    Image,
    Video,
    VoiceNote,
}

/// Secret descriptor transmitted *exclusively* inside the ratcheted 64 KiB E2EE channel
/// (never visible to the relay server).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct MediaDescriptor {
    /// Random UUID pointing to the ephemeral ciphertext blob in the server's RAM/tmpfs store
    pub blob_uuid: [u8; 16],
    #[zeroize(skip)]
    pub kind: MediaKind,
    #[zeroize(skip)]
    pub mime_type: String,
    /// Single-use 256-bit AES-GCM key for this specific media object
    pub aes256_key: [u8; 32],
    /// Random 96-bit base nonce; chunk `i` derives its unique nonce via XOR with `i`
    pub base_nonce: [u8; 12],
    pub total_chunks: u32,
    pub original_plaintext_bytes: u64,
    /// SHA-512 hash over the concatenation of all encrypted chunks (verifies complete integrity)
    pub ciphertext_sha512: [u8; 64],
}

/// Output of encrypting an entire media buffer into uniform AES-256-GCM chunks.
pub struct EncryptedMediaBundle {
    pub descriptor: MediaDescriptor,
    /// Encrypted chunks ready for upload to the volatile server `tmpfs` store.
    /// Every chunk is strictly `MEDIA_CHUNK_PLAINTEXT_SIZE + 16` = 262,160 bytes.
    pub chunks: Vec<Vec<u8>>,
}

/// Encrypt an image, video, or voice note (already stripped of EXIF/container metadata in Part 3)
/// into uniform chunked AES-256-GCM ciphertexts with an authenticated `MediaDescriptor`.
pub fn encrypt_media_envelope(
    kind: MediaKind,
    mime_type: impl Into<String>,
    plaintext: &[u8],
) -> Result<EncryptedMediaBundle, CryptoError> {
    let mut blob_uuid = [0u8; 16];
    let mut aes256_key = [0u8; 32];
    let mut base_nonce = [0u8; 12];
    fill_csprng(&mut blob_uuid)?;
    fill_csprng(&mut aes256_key)?;
    fill_csprng(&mut base_nonce)?;

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&aes256_key));

    let total_chunks: u32 = if plaintext.is_empty() {
        1
    } else {
        plaintext
            .len()
            .div_ceil(MAX_MEDIA_DATA_PER_CHUNK)
            .try_into()
            .map_err(|_| CryptoError::InvalidState("media exceeds max chunk count"))?
    };

    let mut chunks = Vec::with_capacity(total_chunks as usize);
    let mut integrity_hasher = Sha512::new();
    integrity_hasher.update(b"AEGIS-PQ-V1-MEDIA-INTEGRITY::");
    integrity_hasher.update(blob_uuid);

    for chunk_idx in 0..total_chunks {
        let start = (chunk_idx as usize) * MAX_MEDIA_DATA_PER_CHUNK;
        let end = (start + MAX_MEDIA_DATA_PER_CHUNK).min(plaintext.len());
        let slice = if start < plaintext.len() {
            &plaintext[start..end]
        } else {
            &[]
        };

        // Pack chunk to exact uniform size with random padding tail
        let mut padded = Zeroizing::new(vec![0u8; MEDIA_CHUNK_PLAINTEXT_SIZE]);
        padded[..4].copy_from_slice(&(slice.len() as u32).to_be_bytes());
        padded[4..4 + slice.len()].copy_from_slice(slice);
        if 4 + slice.len() < MEDIA_CHUNK_PLAINTEXT_SIZE {
            fill_csprng(&mut padded[4 + slice.len()..])?;
        }

        let is_final = chunk_idx + 1 == total_chunks;
        let aad = build_media_chunk_aad(&blob_uuid, chunk_idx, total_chunks, is_final);
        let chunk_nonce = derive_chunk_nonce(&base_nonce, chunk_idx);

        let ct = cipher
            .encrypt(
                Nonce::from_slice(&chunk_nonce),
                Payload {
                    msg: padded.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;

        integrity_hasher.update(&ct);
        chunks.push(ct);
    }

    let ciphertext_sha512: [u8; 64] = integrity_hasher.finalize().into();

    let descriptor = MediaDescriptor {
        blob_uuid,
        kind,
        mime_type: mime_type.into(),
        aes256_key,
        base_nonce,
        total_chunks,
        original_plaintext_bytes: plaintext.len() as u64,
        ciphertext_sha512,
    };

    Ok(EncryptedMediaBundle { descriptor, chunks })
}

/// Verify the full SHA-512 ciphertext digest in constant time and decrypt all uniform chunks
/// strictly in RAM. Rejects reordered, truncated, substituted, or tampered chunks.
pub fn decrypt_media_envelope(
    descriptor: &MediaDescriptor,
    chunks: &[Vec<u8>],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if chunks.len() != descriptor.total_chunks as usize {
        return Err(CryptoError::MediaIntegrityMismatch);
    }

    // 1. Verify full-blob SHA-512 digest BEFORE decrypting any bytes
    let mut integrity_hasher = Sha512::new();
    integrity_hasher.update(b"AEGIS-PQ-V1-MEDIA-INTEGRITY::");
    integrity_hasher.update(descriptor.blob_uuid);
    for ct in chunks {
        if ct.len() != MEDIA_CHUNK_PLAINTEXT_SIZE + 16 {
            return Err(CryptoError::InvalidFrame);
        }
        integrity_hasher.update(ct);
    }
    let computed: [u8; 64] = integrity_hasher.finalize().into();
    if !bool::from(computed.ct_eq(&descriptor.ciphertext_sha512)) {
        return Err(CryptoError::MediaIntegrityMismatch);
    }

    // 2. Decrypt each chunk with index-bound AAD & unique derived nonce
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&descriptor.aes256_key));
    let mut output = Zeroizing::new(Vec::with_capacity(
        descriptor.original_plaintext_bytes as usize,
    ));

    for (idx, ct) in chunks.iter().enumerate() {
        let chunk_idx = idx as u32;
        let is_final = chunk_idx + 1 == descriptor.total_chunks;
        let aad = build_media_chunk_aad(
            &descriptor.blob_uuid,
            chunk_idx,
            descriptor.total_chunks,
            is_final,
        );
        let chunk_nonce = derive_chunk_nonce(&descriptor.base_nonce, chunk_idx);

        let padded = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&chunk_nonce),
                    Payload { msg: ct, aad: &aad },
                )
                .map_err(|_| CryptoError::DecryptionFailed)?,
        );

        let data_len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
        if data_len > MAX_MEDIA_DATA_PER_CHUNK {
            return Err(CryptoError::InvalidFrame);
        }
        output.extend_from_slice(&padded[4..4 + data_len]);
    }

    if output.len() as u64 != descriptor.original_plaintext_bytes {
        return Err(CryptoError::MediaIntegrityMismatch);
    }

    Ok(output)
}

fn derive_chunk_nonce(base_nonce: &[u8; 12], chunk_idx: u32) -> [u8; 12] {
    let mut nonce = *base_nonce;
    let idx_bytes = chunk_idx.to_be_bytes();
    for i in 0..4 {
        nonce[8 + i] ^= idx_bytes[i];
    }
    nonce
}

fn build_media_chunk_aad(
    blob_uuid: &[u8; 16],
    chunk_idx: u32,
    total_chunks: u32,
    is_final: bool,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48);
    aad.extend_from_slice(b"AEGIS-PQ-V1-MEDIA-CHUNK::");
    aad.extend_from_slice(blob_uuid);
    aad.extend_from_slice(&chunk_idx.to_be_bytes());
    aad.extend_from_slice(&total_chunks.to_be_bytes());
    aad.push(u8::from(is_final));
    aad
}
