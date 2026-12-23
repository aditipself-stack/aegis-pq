use aes_gcm::{
    Aes256Gcm, Key, KeyInit as AesKeyInit, Nonce,
    aead::{Aead, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CryptoError, fill_csprng};
use crate::identity::{HybridPublicIdentity, UserRole};

/// Uniform padded plaintext size (16 KiB) so Vault A and Vault B always produce
/// bit-for-bit identical ciphertext lengths on public GitHub Pages.
pub const VAULT_PLAINTEXT_SIZE: usize = 16_384;

/// Default Argon2id parameters tuned for Android mobile Chrome WASM while resisting GPU cracking:
/// 32 MiB memory-hard RAM, 4 iterations, 1 lane (exceeds OWASP Argon2id guidelines).
pub const DEFAULT_ARGON2_M_KIB: u32 = 32_768;
pub const DEFAULT_ARGON2_T_COST: u32 = 4;
pub const DEFAULT_ARGON2_P_COST: u32 = 1;

const VAULT_AAD_PREFIX: &[u8] = b"AEGIS-PQ-PASS-VAULT-V1::";

/// Secret payload encrypted inside each user's AES-256-GCM pass vault.
/// Decrypted strictly into volatile RAM after the user enters their passphrase.
#[derive(Clone, Serialize, Deserialize)]
pub struct PassVaultPayload {
    pub role: UserRole,
    pub hybrid_identity_seed_hex: String,
    pub pinned_peer_public_identity: HybridPublicIdentity,
    pub relay_ws_url: String,
}

impl Drop for PassVaultPayload {
    fn drop(&mut self) {
        self.hybrid_identity_seed_hex.zeroize();
    }
}

/// Publicly hostable Argon2id + AES-256-GCM encrypted vault blob for one user.
/// Reveals zero information about which role (`UserA` vs `UserB`) or server URL is inside.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedPassVault {
    pub version: u8,
    pub kdf: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Shuffled pair of encrypted vaults stored in `vaults.json` on GitHub Pages.
/// Entering Pass A unlocks Person A; entering Pass B unlocks Person B.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultPack {
    pub version: u8,
    pub vaults: Vec<EncryptedPassVault>,
}

/// Encrypt a user's `PassVaultPayload` under a strong passphrase using
/// Argon2id + AES-256-GCM with uniform 16 KiB random-tail padding.
pub fn seal_pass_vault(
    payload: &PassVaultPayload,
    passphrase: &str,
) -> Result<EncryptedPassVault, CryptoError> {
    if passphrase.len() < 8 {
        return Err(CryptoError::InvalidKey);
    }

    let raw_json = Zeroizing::new(
        serde_json::to_vec(payload).map_err(|_| CryptoError::SerializationError)?,
    );
    if raw_json.len() + 4 > VAULT_PLAINTEXT_SIZE {
        return Err(CryptoError::PayloadTooLarge {
            max: VAULT_PLAINTEXT_SIZE - 4,
        });
    }

    let mut salt = [0u8; 32];
    let mut nonce = [0u8; 12];
    fill_csprng(&mut salt)?;
    fill_csprng(&mut nonce)?;

    let key = derive_argon2id_key(
        passphrase,
        &salt,
        DEFAULT_ARGON2_M_KIB,
        DEFAULT_ARGON2_T_COST,
        DEFAULT_ARGON2_P_COST,
    )?;

    let mut padded = Zeroizing::new(vec![0u8; VAULT_PLAINTEXT_SIZE]);
    padded[..4].copy_from_slice(&(raw_json.len() as u32).to_be_bytes());
    padded[4..4 + raw_json.len()].copy_from_slice(&raw_json);
    if 4 + raw_json.len() < VAULT_PLAINTEXT_SIZE {
        fill_csprng(&mut padded[4 + raw_json.len()..])?;
    }

    let aad = build_vault_aad(
        1,
        DEFAULT_ARGON2_M_KIB,
        DEFAULT_ARGON2_T_COST,
        DEFAULT_ARGON2_P_COST,
        &salt,
    );

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*key));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: padded.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    Ok(EncryptedPassVault {
        version: 1,
        kdf: "argon2id".to_string(),
        m_cost_kib: DEFAULT_ARGON2_M_KIB,
        t_cost: DEFAULT_ARGON2_T_COST,
        p_cost: DEFAULT_ARGON2_P_COST,
        salt_b64: STANDARD.encode(salt),
        nonce_b64: STANDARD.encode(nonce),
        ciphertext_b64: STANDARD.encode(ciphertext),
    })
}

/// Attempt to unlock one vault inside a `VaultPack` JSON using `passphrase`.
/// Blindly tries every vault slot and returns the matching `PassVaultPayload`
/// (Person A or Person B) or `Err(CryptoError::DecryptionFailed)` on mismatch.
pub fn try_open_vault_pack(
    pack_json: &str,
    passphrase: &str,
) -> Result<PassVaultPayload, CryptoError> {
    if passphrase.is_empty() {
        return Err(CryptoError::DecryptionFailed);
    }

    let pack: VaultPack =
        serde_json::from_str(pack_json).map_err(|_| CryptoError::SerializationError)?;
    if pack.version != 1 || pack.vaults.is_empty() || pack.vaults.len() > 4 {
        return Err(CryptoError::InvalidFrame);
    }

    for vault in &pack.vaults {
        if let Ok(payload) = try_open_single_vault(vault, passphrase) {
            return Ok(payload);
        }
    }

    Err(CryptoError::DecryptionFailed)
}

fn try_open_single_vault(
    vault: &EncryptedPassVault,
    passphrase: &str,
) -> Result<PassVaultPayload, CryptoError> {
    if vault.version != 1 || vault.kdf != "argon2id" {
        return Err(CryptoError::InvalidFrame);
    }
    // Sanity bounds to prevent a tampered vault file from freezing the browser tab
    if vault.m_cost_kib < 4_096
        || vault.m_cost_kib > 131_072
        || vault.t_cost == 0
        || vault.t_cost > 16
        || vault.p_cost == 0
        || vault.p_cost > 4
    {
        return Err(CryptoError::InvalidFrame);
    }

    let salt = STANDARD
        .decode(&vault.salt_b64)
        .map_err(|_| CryptoError::InvalidFrame)?;
    if salt.len() != 32 {
        return Err(CryptoError::InvalidFrame);
    }

    let nonce = STANDARD
        .decode(&vault.nonce_b64)
        .map_err(|_| CryptoError::InvalidFrame)?;
    if nonce.len() != 12 {
        return Err(CryptoError::InvalidFrame);
    }

    let ciphertext = STANDARD
        .decode(&vault.ciphertext_b64)
        .map_err(|_| CryptoError::InvalidCiphertext)?;
    if ciphertext.len() != VAULT_PLAINTEXT_SIZE + 16 {
        return Err(CryptoError::InvalidCiphertext);
    }

    let key = derive_argon2id_key(
        passphrase,
        &salt,
        vault.m_cost_kib,
        vault.t_cost,
        vault.p_cost,
    )?;

    let aad = build_vault_aad(
        vault.version,
        vault.m_cost_kib,
        vault.t_cost,
        vault.p_cost,
        &salt,
    );

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*key));
    let padded = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );

    let json_len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if json_len == 0 || json_len + 4 > VAULT_PLAINTEXT_SIZE {
        return Err(CryptoError::InvalidFrame);
    }

    let payload: PassVaultPayload = serde_json::from_slice(&padded[4..4 + json_len])
        .map_err(|_| CryptoError::SerializationError)?;
    Ok(payload)
}

fn derive_argon2id_key(
    passphrase: &str,
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let params =
        Params::new(m_cost_kib, t_cost, p_cost, Some(32)).map_err(|_| CryptoError::KdfFailed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(|_| CryptoError::KdfFailed)?;
    Ok(key)
}

fn build_vault_aad(version: u8, m_cost_kib: u32, t_cost: u32, p_cost: u32, salt: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(VAULT_AAD_PREFIX.len() + 1 + 12 + salt.len());
    aad.extend_from_slice(VAULT_AAD_PREFIX);
    aad.push(version);
    aad.extend_from_slice(&m_cost_kib.to_be_bytes());
    aad.extend_from_slice(&t_cost.to_be_bytes());
    aad.extend_from_slice(&p_cost.to_be_bytes());
    aad.extend_from_slice(salt);
    aad
}
