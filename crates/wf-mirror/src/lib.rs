//! WeightForge Mirror Node daemon and Proof-of-Availability (PoA) challenge verifier.
//!
//! Stage 4 implements selective replication, BitTorrent auto-seeding, HTTP Range serving,
//! and randomized BLAKE3 chunk challenge-response verification.

/// Lightweight Proof-of-Availability challenge issued by the Mirror Coordinator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoaChallenge {
    pub challenge_id: String,
    pub artifact_blake3: String,
    pub byte_offset: u64,
    pub byte_length: u32,
    pub nonce_hex: String,
}
