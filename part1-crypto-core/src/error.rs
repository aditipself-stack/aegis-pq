```rust
use thiserror::Error;

/// Opaque cryptographic error type.
///
/// Intentionally avoids leaking internal oracle details, key material,
/// or plaintext offsets in Display/Debug output.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("cryptographic RNG unavailable")]
    RngFailure,

    #[error("invalid cryptographic key encoding or length")]
    InvalidKey,

    #[error("invalid ciphertext or encapsulated key length")]
    InvalidCiphertext,

    #[error("hybrid signature verification failed")]
    InvalidSignature,

    #[error("peer identity does not match hardcoded pinned public key")]
    UnauthorizedPeer,

    #[error("AEAD authentication or decryption failed")]
    DecryptionFailed,

    #[error("key derivation failed")]
    KdfFailed,

    #[error("plaintext exceeds uniform frame capacity ({max} bytes)")]
    PayloadTooLarge { max: usize },

    #[error("malformed or corrupted uniform frame")]
    InvalidFrame,

    #[error("message replay or out-of-window counter detected")]
    ReplayOrOutOfWindow,

    #[error("protocol state violation: {0}")]
    InvalidState(&'static str),

    #[error("media ciphertext integrity digest mismatch")]
    MediaIntegrityMismatch,

    #[error("serialization error")]
    SerializationError,
}

/// Fill a byte slice directly from the operating system CSPRNG (or WebCrypto in WASM).
pub(crate) fn fill_csprng(dest: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::getrandom(dest).map_err(|_| CryptoError::RngFailure)
}
```
