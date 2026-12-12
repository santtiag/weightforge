//! Proof-of-Availability (PoA) challenge hashing and 64 KiB BLAKE3 chunk Merkle verification.

use crate::CryptoError;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::Path;

/// Default 64 KiB chunk size matching `bao_chunk_group_log = 6` in `manifest.v1.schema.json`.
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;

/// Computes `BLAKE3(b"weightforge.poa.v1:" || nonce_hex_bytes || slice)` as 64 lowercase hex chars.
pub fn compute_poa_proof(slice: &[u8], nonce_hex: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"weightforge.poa.v1:");
    hasher.update(nonce_hex.as_bytes());
    hasher.update(b":");
    hasher.update(slice);
    hasher.finalize().to_hex().to_string()
}

/// Answers a Proof-of-Availability byte-range challenge in O(1) disk seek without reading the whole file.
pub fn answer_poa_challenge_file(
    path: &Path,
    byte_offset: u64,
    byte_length: u32,
    nonce_hex: &str,
) -> Result<String, CryptoError> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(byte_offset))?;
    let mut buf = vec![0u8; byte_length as usize];
    file.read_exact(&mut buf)?;
    Ok(compute_poa_proof(&buf, nonce_hex))
}

fn hash_chunk_leaf(chunk_index: u64, bytes: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"\x00");
    h.update(&chunk_index.to_be_bytes());
    h.update(bytes);
    *h.finalize().as_bytes()
}

/// Splits a file into fixed `chunk_size` chunks, returning `(merkle_root_hex, chunk_hashes_hex)`.
pub fn compute_chunk_merkle_root(
    path: &Path,
    chunk_size: usize,
) -> Result<(String, Vec<String>), CryptoError> {
    let step = chunk_size.max(1024);
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; step];
    let mut leaves: Vec<[u8; 32]> = Vec::new();
    let mut chunk_hashes = Vec::new();
    let mut idx = 0u64;

    loop {
        let mut read_total = 0usize;
        while read_total < step {
            let n = file.read(&mut buf[read_total..])?;
            if n == 0 {
                break;
            }
            read_total += n;
        }
        if read_total == 0 {
            break;
        }
        let leaf = hash_chunk_leaf(idx, &buf[..read_total]);
        chunk_hashes.push(hex::encode(leaf));
        leaves.push(leaf);
        idx += 1;
        if read_total < step {
            break;
        }
    }

    if leaves.is_empty() {
        let empty = blake3::hash(b"weightforge.chunks.empty/v1");
        return Ok((empty.to_hex().to_string(), vec![]));
    }

    let mut level = leaves;
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                let mut h = blake3::Hasher::new();
                h.update(b"\x01");
                h.update(&pair[0]);
                h.update(&pair[1]);
                next.push(*h.finalize().as_bytes());
            } else {
                next.push(pair[0]);
            }
        }
        level = next;
    }

    Ok((hex::encode(level[0]), chunk_hashes))
}

/// Verifies a single downloaded chunk immediately against its expected BLAKE3 leaf hash.
pub fn verify_chunk(chunk_index: u64, bytes: &[u8], expected_chunk_hash: &str) -> bool {
    let actual = hex::encode(hash_chunk_leaf(chunk_index, bytes));
    actual == expected_chunk_hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn poa_challenge_is_deterministic_and_nonce_sensitive() {
        let mut tmp = tempfile::NamedTempFile::new().expect("tmp");
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        tmp.write_all(&data).expect("write");

        let p1 = answer_poa_challenge_file(tmp.path(), 1024, 512, "deadbeef").expect("poa");
        let p2 = compute_poa_proof(&data[1024..1536], "deadbeef");
        assert_eq!(p1, p2);

        let wrong_nonce =
            answer_poa_challenge_file(tmp.path(), 1024, 512, "cafebabe").expect("poa");
        assert_ne!(p1, wrong_nonce);
    }

    #[test]
    fn chunk_merkle_tree_detects_single_bit_flip_in_chunk() {
        let mut tmp = tempfile::NamedTempFile::new().expect("tmp");
        let data: Vec<u8> = (0..(DEFAULT_CHUNK_SIZE * 2 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        tmp.write_all(&data).expect("write");

        let (root, chunks) =
            compute_chunk_merkle_root(tmp.path(), DEFAULT_CHUNK_SIZE).expect("merkle");
        assert_eq!(root.len(), 64);
        assert_eq!(chunks.len(), 3);
        assert!(verify_chunk(0, &data[..DEFAULT_CHUNK_SIZE], &chunks[0]));
        assert!(verify_chunk(2, &data[DEFAULT_CHUNK_SIZE * 2..], &chunks[2]));

        let mut tampered = data[..DEFAULT_CHUNK_SIZE].to_vec();
        tampered[42] ^= 0x01;
        assert!(!verify_chunk(0, &tampered, &chunks[0]));
    }
}
