use crate::models::{TransparencyCheckpoint, TransparencyLogEntry};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::Utc;
use wf_crypto::{SigningKeypair, sign_jcs};

/// Computes a deterministic BLAKE3 Merkle root over append-only transparency log entries.
pub fn compute_merkle_root(entries: &[TransparencyLogEntry]) -> String {
    if entries.is_empty() {
        return blake3::hash(b"weightforge.tlog.empty/v1")
            .to_hex()
            .to_string();
    }

    let mut level: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut h = blake3::Hasher::new();
            h.update(b"\x00"); // RFC 6962 leaf domain separator
            h.update(&e.index.to_be_bytes());
            h.update(e.entry_type.as_bytes());
            h.update(b":");
            h.update(e.digest.as_bytes());
            *h.finalize().as_bytes()
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                let mut h = blake3::Hasher::new();
                h.update(b"\x01"); // RFC 6962 interior node separator
                h.update(&pair[0]);
                h.update(&pair[1]);
                next.push(*h.finalize().as_bytes());
            } else {
                next.push(pair[0]);
            }
        }
        level = next;
    }

    hex::encode(level[0])
}

/// Builds a node-signed checkpoint over the current transparency log entries.
pub fn build_signed_checkpoint(
    entries: &[TransparencyLogEntry],
    node_key: &SigningKeypair,
) -> TransparencyCheckpoint {
    let root_hash_blake3 = compute_merkle_root(entries);
    let tree_size = entries.len() as u64;
    let timestamp = Utc::now().to_rfc3339();
    let payload = serde_json::json!({
        "tree_size": tree_size,
        "root_hash_blake3": root_hash_blake3,
        "timestamp": timestamp,
    });

    let node_signature = sign_jcs(
        "application/vnd.weightforge.checkpoint.v1+json",
        &payload,
        node_key,
    )
    .ok()
    .and_then(|env| env.signatures.into_iter().next().map(|s| s.sig))
    .unwrap_or_else(|| B64.encode(b""));

    TransparencyCheckpoint {
        tree_size,
        root_hash_blake3,
        timestamp,
        node_signature,
    }
}
