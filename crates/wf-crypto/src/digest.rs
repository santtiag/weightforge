use crate::CryptoError;
use sha2::{Digest as _, Sha256};
use wf_schema::{ModelManifestV1, jcs};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DualDigest {
    pub blake3: String,
    pub sha256: String,
}

/// Computes lowercase 64-char hex BLAKE3 digest of `data`.
pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// Computes lowercase 64-char hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

/// Computes both BLAKE3 and SHA-256 digests of `data`.
pub fn dual_digest(data: &[u8]) -> DualDigest {
    DualDigest {
        blake3: blake3_hex(data),
        sha256: sha256_hex(data),
    }
}

/// Computes the canonical `manifest_digest` (`blake3:<64-hex>`) over RFC 8785 JCS bytes.
pub fn manifest_digest(manifest: &ModelManifestV1) -> Result<String, CryptoError> {
    let canonical = jcs::to_canonical_bytes(manifest)?;
    Ok(format!("blake3:{}", blake3_hex(&canonical)))
}
