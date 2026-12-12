use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoaChallenge {
    pub challenge_id: String,
    pub artifact_blake3: String,
    pub byte_offset: u64,
    pub byte_length: u32,
    pub nonce_hex: String,
    pub issued_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoaChallengeResponse {
    pub challenge_id: String,
    pub mirror_id: String,
    pub proof_blake3: String,
    pub responder_key_id: String,
    pub signature_b64: String,
    pub served_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MirrorStatus {
    Healthy,
    Degraded,
    Suspended,
}

impl MirrorStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            MirrorStatus::Healthy => "healthy",
            MirrorStatus::Degraded => "degraded",
            MirrorStatus::Suspended => "suspended",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MirrorScore {
    pub uptime_score: f64,
    pub poa_score: f64,
    pub avg_rtt_ms: f64,
    pub passed_challenges: u64,
    pub failed_challenges: u64,
    pub corruption_count: u64,
    pub status: MirrorStatus,
}

impl Default for MirrorScore {
    fn default() -> Self {
        Self {
            uptime_score: 1.0,
            poa_score: 1.0,
            avg_rtt_ms: 50.0,
            passed_challenges: 0,
            failed_challenges: 0,
            corruption_count: 0,
            status: MirrorStatus::Healthy,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoaOutcome {
    Passed { rtt_ms: u64 },
    FailedProof,
    TimedOut,
    Unreachable,
}

#[derive(Debug, Clone)]
pub struct PoaVerifier {
    client: reqwest::Client,
}

impl Default for PoaVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl PoaVerifier {
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::builder()
                .user_agent(concat!("weightforge-poa/", env!("CARGO_PKG_VERSION")))
                .build()
                .expect("poa reqwest client"),
        }
    }

    /// Generates an unpredictable random `(byte_offset, byte_length, nonce)` PoA challenge.
    pub fn issue_challenge(
        &self,
        artifact_blake3: &str,
        total_size: u64,
        slice_len: u32,
    ) -> PoaChallenge {
        let mut rng_bytes = [0u8; 24];
        let _ = getrandom::fill(&mut rng_bytes);

        let effective_len = (slice_len as u64).min(total_size).max(1) as u32;
        let max_offset = total_size.saturating_sub(effective_len as u64);
        let rand_u64 = u64::from_le_bytes(rng_bytes[0..8].try_into().unwrap());
        let byte_offset = if max_offset == 0 {
            0
        } else {
            rand_u64 % (max_offset + 1)
        };
        let nonce_hex = hex::encode(&rng_bytes[8..24]);

        PoaChallenge {
            challenge_id: Uuid::new_v4().to_string(),
            artifact_blake3: artifact_blake3.to_string(),
            byte_offset,
            byte_length: effective_len,
            nonce_hex,
            issued_at: Utc::now(),
        }
    }

    /// Sends a PoA challenge to a mirror node and verifies both cryptographic proof and RTT deadline.
    pub async fn challenge_mirror(
        &self,
        mirror_base_url: &str,
        challenge: &PoaChallenge,
        expected_proof: &str,
        max_rtt_ms: u64,
    ) -> PoaOutcome {
        let url = format!("{}/v1/mirror/poa", mirror_base_url.trim_end_matches('/'));
        let started = Instant::now();

        let resp = match self
            .client
            .post(&url)
            .timeout(Duration::from_millis(max_rtt_ms.max(100)))
            .json(challenge)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) if e.is_timeout() => return PoaOutcome::TimedOut,
            Err(_) => return PoaOutcome::Unreachable,
        };

        let rtt_ms = started.elapsed().as_millis() as u64;
        if !resp.status().is_success() {
            return PoaOutcome::Unreachable;
        }

        let Ok(parsed) = resp.json::<PoaChallengeResponse>().await else {
            return PoaOutcome::FailedProof;
        };

        if parsed.challenge_id != challenge.challenge_id || parsed.proof_blake3 != expected_proof {
            return PoaOutcome::FailedProof;
        }
        if rtt_ms > max_rtt_ms {
            return PoaOutcome::TimedOut;
        }

        PoaOutcome::Passed { rtt_ms }
    }

    /// Updates a mirror's reputation score based on a PoA outcome.
    ///
    /// A single `FailedProof` immediately suspends the mirror with `poa_score = 0.0`.
    pub fn update_score(score: &mut MirrorScore, outcome: &PoaOutcome, target_rtt_ms: u64) {
        match outcome {
            PoaOutcome::FailedProof => {
                score.corruption_count += 1;
                score.failed_challenges += 1;
                score.poa_score = 0.0;
                score.status = MirrorStatus::Suspended;
            }
            PoaOutcome::TimedOut | PoaOutcome::Unreachable => {
                score.failed_challenges += 1;
                score.uptime_score = (score.uptime_score * 0.7).clamp(0.0, 1.0);
                score.poa_score = (score.poa_score * 0.8).clamp(0.0, 1.0);
                if score.uptime_score < 0.4 {
                    score.status = MirrorStatus::Suspended;
                } else {
                    score.status = MirrorStatus::Degraded;
                }
            }
            PoaOutcome::Passed { rtt_ms } => {
                score.passed_challenges += 1;
                let rtt = (*rtt_ms).max(1) as f64;
                if score.passed_challenges == 1 {
                    score.avg_rtt_ms = rtt;
                } else {
                    score.avg_rtt_ms = 0.3 * rtt + 0.7 * score.avg_rtt_ms;
                }
                let total = (score.passed_challenges + score.failed_challenges).max(1) as f64;
                score.uptime_score = (score.passed_challenges as f64) / total;

                // Latency quality factor: 1.0 if within target_rtt_ms, smoothly decays for slow mirrors
                let target = target_rtt_ms.max(1) as f64;
                let latency_factor = if score.avg_rtt_ms <= target {
                    1.0
                } else {
                    (target / score.avg_rtt_ms).clamp(0.15, 1.0)
                };

                if score.corruption_count == 0 {
                    score.poa_score = (score.uptime_score * latency_factor).clamp(0.0, 1.0);
                    score.status = if score.poa_score >= 0.6 {
                        MirrorStatus::Healthy
                    } else {
                        MirrorStatus::Degraded
                    };
                }
            }
        }
    }
}
