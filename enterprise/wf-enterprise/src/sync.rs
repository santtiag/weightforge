//! Air-gapped private mirror fleet delta transfer planner (deduplicates shared CAS blobs).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use wf_schema::ModelManifestV1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirGapDeltaPlan {
    pub models_included: usize,
    pub unique_blobs_to_transfer: Vec<String>,
    pub total_transfer_bytes: u64,
    pub deduplicated_bytes_saved: u64,
}

/// Computes the minimal deduplicated set of BLAKE3 blobs needed to synchronize `manifests`
/// into an air-gapped private mirror that already holds `existing_cas_digests`.
pub fn compute_airgap_delta(
    manifests: &[ModelManifestV1],
    existing_cas_digests: &HashSet<String>,
) -> AirGapDeltaPlan {
    let mut to_transfer: BTreeMap<String, u64> = BTreeMap::new();
    let mut raw_total = 0u64;

    for m in manifests {
        for art in &m.artifacts {
            raw_total += art.size_bytes;
            if existing_cas_digests.contains(&art.digests.blake3) {
                continue;
            }
            to_transfer
                .entry(art.digests.blake3.clone())
                .or_insert(art.size_bytes);
        }
    }

    let total_transfer_bytes: u64 = to_transfer.values().sum();
    let deduplicated_bytes_saved = raw_total.saturating_sub(total_transfer_bytes);

    AirGapDeltaPlan {
        models_included: manifests.len(),
        unique_blobs_to_transfer: to_transfer.into_keys().collect(),
        total_transfer_bytes,
        deduplicated_bytes_saved,
    }
}
