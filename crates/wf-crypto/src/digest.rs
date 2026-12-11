use crate::CryptoError;
use sha2::{Digest as _, Sha256};
use std::fs::File;
use std::io::{BufReader, Read as _};
use std::path::Path;
use wf_schema::{ModelManifestV1, jcs};

const STREAM_BUF_SIZE: usize = 1024 * 1024; // 1 MiB streaming buffer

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

/// Streams a file once through both BLAKE3 and SHA-256 hashers in 1 MiB chunks.
pub fn hash_file_dual(path: &Path) -> Result<(DualDigest, u64), CryptoError> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(STREAM_BUF_SIZE, file);
    let mut b3 = blake3::Hasher::new();
    let mut s256 = Sha256::new();
    let mut buf = vec![0u8; STREAM_BUF_SIZE];
    let mut total_bytes = 0u64;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        b3.update(chunk);
        s256.update(chunk);
        total_bytes += n as u64;
    }

    Ok((
        DualDigest {
            blake3: b3.finalize().to_hex().to_string(),
            sha256: hex::encode(s256.finalize()),
        },
        total_bytes,
    ))
}

/// Verifies a file on disk against both expected lowercase 64-hex BLAKE3 and SHA-256 digests.
pub fn verify_file_dual(
    path: &Path,
    expected_blake3: &str,
    expected_sha256: &str,
) -> Result<u64, CryptoError> {
    let (actual, size) = hash_file_dual(path)?;
    if actual.blake3 != expected_blake3 {
        return Err(CryptoError::DigestMismatch {
            algorithm: "blake3",
            expected: expected_blake3.to_string(),
            actual: actual.blake3,
        });
    }
    if actual.sha256 != expected_sha256 {
        return Err(CryptoError::DigestMismatch {
            algorithm: "sha256",
            expected: expected_sha256.to_string(),
            actual: actual.sha256,
        });
    }
    Ok(size)
}

/// Computes the canonical `manifest_digest` (`blake3:<64-hex>`) over RFC 8785 JCS bytes.
pub fn manifest_digest(manifest: &ModelManifestV1) -> Result<String, CryptoError> {
    let canonical = jcs::to_canonical_bytes(manifest)?;
    Ok(format!("blake3:{}", blake3_hex(&canonical)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn streaming_dual_hash_and_verify_roundtrip() {
        let mut tmp = tempfile::NamedTempFile::new().expect("temp file");
        let payload = b"weightforge-streaming-dual-hash-test-payload";
        tmp.write_all(payload).expect("write");

        let expected = dual_digest(payload);
        let (streamed, len) = hash_file_dual(tmp.path()).expect("hash file");
        assert_eq!(len, payload.len() as u64);
        assert_eq!(streamed, expected);

        verify_file_dual(tmp.path(), &expected.blake3, &expected.sha256).expect("verify ok");

        let err = verify_file_dual(tmp.path(), &"0".repeat(64), &expected.sha256)
            .expect_err("wrong blake3 must fail");
        assert!(matches!(
            err,
            CryptoError::DigestMismatch {
                algorithm: "blake3",
                ..
            }
        ));
    }
}
