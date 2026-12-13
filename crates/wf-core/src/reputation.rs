//! Deterministic reputation scoring for Publishers, Archivists, and Mirrors/Seeders.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReputationTier {
    Trusted,
    Standard,
    Probation,
    Suspended,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReputationScore {
    pub score: f64,
    pub tier: ReputationTier,
}

#[derive(Debug, Clone, Copy)]
pub struct PublisherMetrics {
    pub verified_releases: u64,
    pub revoked_keys: u64,
    pub unsafe_pickle_releases: u64,
    pub denylist_hits: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct ArchivistMetrics {
    pub quorum_agreements: u64,
    pub quorum_discrepancies: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct MirrorMetrics {
    pub poa_passed: u64,
    pub poa_failed: u64,
    pub corruption_strikes: u64,
    pub uptime_ratio: f64,
}

fn classify(score: f64, suspended: bool) -> ReputationScore {
    if suspended {
        return ReputationScore {
            score: 0.0,
            tier: ReputationTier::Suspended,
        };
    }
    let clamped = score.clamp(0.0, 1.0);
    let tier = if clamped >= 0.85 {
        ReputationTier::Trusted
    } else if clamped >= 0.60 {
        ReputationTier::Standard
    } else if clamped >= 0.30 {
        ReputationTier::Probation
    } else {
        ReputationTier::Suspended
    };
    ReputationScore {
        score: clamped,
        tier,
    }
}

pub fn score_publisher(m: PublisherMetrics) -> ReputationScore {
    if m.denylist_hits > 0 {
        return classify(0.0, true);
    }
    let base = if m.verified_releases == 0 {
        0.5
    } else {
        0.75 + ((m.verified_releases.min(20) as f64) / 20.0) * 0.25
    };
    let penalty = (m.revoked_keys as f64) * 0.15 + (m.unsafe_pickle_releases as f64) * 0.10;
    classify(base - penalty, false)
}

pub fn score_archivist(m: ArchivistMetrics) -> ReputationScore {
    let total = m.quorum_agreements + m.quorum_discrepancies;
    if total == 0 {
        return classify(0.5, false);
    }
    if m.quorum_discrepancies >= 3 {
        return classify(0.0, true);
    }
    let ratio = (m.quorum_agreements as f64) / (total as f64);
    classify(ratio - (m.quorum_discrepancies as f64) * 0.15, false)
}

pub fn score_mirror(m: MirrorMetrics) -> ReputationScore {
    if m.corruption_strikes > 0 {
        return classify(0.0, true);
    }
    let total = m.poa_passed + m.poa_failed;
    let poa_rate = if total == 0 {
        0.5
    } else {
        (m.poa_passed as f64) / (total as f64)
    };
    let combined = 0.65 * poa_rate + 0.35 * m.uptime_ratio.clamp(0.0, 1.0);
    classify(combined, false)
}
