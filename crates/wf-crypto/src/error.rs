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
}
