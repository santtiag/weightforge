use thiserror::Error;
use wf_schema::SchemaError;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("schema/canonicalization error: {0}")]
    Schema(#[from] SchemaError),

    #[error("invalid base64 encoding: {0}")]
    InvalidBase64(#[from] base64::DecodeError),

    #[error("invalid public key length: expected 32 bytes, got {0}")]
    InvalidKeyLength(usize),

    #[error("invalid Ed25519 public key: {0}")]
    InvalidPublicKey(String),

    #[error("invalid Ed25519 signature length: expected 64 bytes, got {0}")]
    InvalidSignatureLength(usize),

    #[error("payloadType mismatch: expected '{expected}', got '{actual}'")]
    PayloadTypeMismatch { expected: String, actual: String },

    #[error("envelope contains no signatures")]
    NoSignatures,

    #[error("no valid signature matched any trusted key")]
    VerificationFailed,

    #[error("OS CSPRNG error: {0}")]
    Rng(String),

    #[error("invalid keyfile: {0}")]
    InvalidKeyFile(String),

    #[error("digest mismatch ({algorithm}): expected {expected}, got {actual}")]
    DigestMismatch {
        algorithm: &'static str,
        expected: String,
        actual: String,
    },

    #[error("trust document expired at {0}")]
    TrustDocExpired(String),

    #[error("no active non-revoked signing keys available in trust document")]
    NoActiveTrustedKeys,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
