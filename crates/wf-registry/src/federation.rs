use crate::error::RegistryError;
use crate::models::{FederationLogResponse, SourcesResponse, TransparencyCheckpoint};
use crate::repo::{NewReleaseRecord, RegistryRepository};
use crate::transparency::compute_merkle_root;
use chrono::Utc;
use wf_crypto::{blake3_hex, decode_payload, verify_manifest_with_trust_doc};
use wf_schema::{
    DsseEnvelopeV1, ModelManifestV1, NamespaceTrustDocV1, PAYLOAD_TYPE_MANIFEST,
    PAYLOAD_TYPE_NAMESPACE_TRUST, PAYLOAD_TYPE_SOURCES, jcs,
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FederationSyncReport {
    pub peer_tree_size: u64,
    pub verified_merkle_root: String,
    pub trust_docs_synced: usize,
    pub releases_synced: usize,
    pub source_bundles_synced: usize,
}

/// Synchronizes verified trust docs, immutable releases, and source bundles from a federated peer Registry.
///
/// Cryptographically verifies:
/// 1. Peer's append-only log entries recompute to the exact claimed `checkpoint.root_hash_blake3`.
/// 2. Every synced `ModelManifest` passes `validate()` and canonical JCS `manifest_digest` verification.
pub async fn sync_from_peer(
    peer_url: &str,
    local_repo: &dyn RegistryRepository,
) -> Result<FederationSyncReport, RegistryError> {
    let base = peer_url.trim_end_matches('/');
    let http = reqwest::Client::new();

    let checkpoint: TransparencyCheckpoint = http
        .get(format!("{base}/v1/federation/checkpoint"))
        .send()
        .await
        .map_err(|e| RegistryError::Internal(format!("peer checkpoint failed: {e}")))?
        .json()
        .await
        .map_err(|e| RegistryError::Internal(format!("invalid peer checkpoint: {e}")))?;

    let log_resp: FederationLogResponse = http
        .get(format!("{base}/v1/federation/log?since=0&limit=500"))
        .send()
        .await
        .map_err(|e| RegistryError::Internal(format!("peer log failed: {e}")))?
        .json()
        .await
        .map_err(|e| RegistryError::Internal(format!("invalid peer log: {e}")))?;

    // Anti-equivocation check: recompute BLAKE3 Merkle root locally
    let recomputed_root = compute_merkle_root(&log_resp.entries);
    if recomputed_root != checkpoint.root_hash_blake3
        || (log_resp.entries.len() as u64) != checkpoint.tree_size
    {
        return Err(RegistryError::BadRequest(format!(
            "peer transparency log Merkle root mismatch: claimed {}, computed {recomputed_root}",
            checkpoint.root_hash_blake3
        )));
    }

    let mut report = FederationSyncReport {
        peer_tree_size: checkpoint.tree_size,
        verified_merkle_root: recomputed_root,
        ..Default::default()
    };

    for entry in &log_resp.entries {
        if entry.entry_type == "namespace_trust" {
            // format: namespace_trust:<ns>:v<ver>
            let parts: Vec<&str> = entry.digest.split(':').collect();
            if parts.len() >= 2 {
                let ns = parts[1];
                let resp = http
                    .get(format!("{base}/v1/namespaces/{ns}/trust"))
                    .send()
                    .await
                    .map_err(|e| RegistryError::Internal(e.to_string()))?;
                if resp.status().is_success() {
                    let env: DsseEnvelopeV1 = resp
                        .json()
                        .await
                        .map_err(|e| RegistryError::Internal(e.to_string()))?;
                    if env.payload_type == PAYLOAD_TYPE_NAMESPACE_TRUST {
                        let bytes = decode_payload(&env)
                            .map_err(|e| RegistryError::BadRequest(e.to_string()))?;
                        let doc: NamespaceTrustDocV1 = serde_json::from_slice(&bytes)
                            .map_err(|e| RegistryError::BadRequest(e.to_string()))?;
                        doc.validate()
                            .map_err(|e| RegistryError::BadRequest(e.to_string()))?;

                        let env_json = serde_json::to_string(&env)
                            .map_err(|e| RegistryError::Internal(e.to_string()))?;
                        let doc_json = serde_json::to_string(&doc)
                            .map_err(|e| RegistryError::Internal(e.to_string()))?;
                        local_repo
                            .put_namespace_trust(&doc.namespace, doc.version, &env_json, &doc_json)
                            .await?;
                        report.trust_docs_synced += 1;
                    }
                }
            }
        } else if entry.entry_type == "manifest_release" {
            if local_repo
                .get_manifest_envelope(&entry.digest)
                .await?
                .is_some()
            {
                continue;
            }
            let resp = http
                .get(format!("{base}/v1/manifests/{}", entry.digest))
                .send()
                .await
                .map_err(|e| RegistryError::Internal(e.to_string()))?;
            if !resp.status().is_success() {
                continue;
            }
            let env: DsseEnvelopeV1 = resp
                .json()
                .await
                .map_err(|e| RegistryError::Internal(e.to_string()))?;
            if env.payload_type != PAYLOAD_TYPE_MANIFEST {
                continue;
            }

            let bytes =
                decode_payload(&env).map_err(|e| RegistryError::BadRequest(e.to_string()))?;
            let manifest: ModelManifestV1 = serde_json::from_slice(&bytes)
                .map_err(|e| RegistryError::BadRequest(e.to_string()))?;
            manifest
                .validate()
                .map_err(|e| RegistryError::BadRequest(e.to_string()))?;

            let canonical = jcs::to_canonical_bytes(&manifest)
                .map_err(|e| RegistryError::BadRequest(e.to_string()))?;
            let computed = format!("blake3:{}", blake3_hex(&canonical));
            if computed != entry.digest {
                return Err(RegistryError::BadRequest(format!(
                    "federated manifest digest mismatch: expected {}, got {computed}",
                    entry.digest
                )));
            }

            let trust_tier = match local_repo
                .get_namespace_trust(&manifest.id.namespace)
                .await?
            {
                Some(stored)
                    if verify_manifest_with_trust_doc(&env, &stored.doc, Utc::now()).is_ok() =>
                {
                    "verified_publisher".to_string()
                }
                _ => "unverified".to_string(),
            };

            let env_json =
                serde_json::to_string(&env).map_err(|e| RegistryError::Internal(e.to_string()))?;
            let manifest_json =
                String::from_utf8(canonical).map_err(|e| RegistryError::Internal(e.to_string()))?;

            local_repo
                .publish_release(NewReleaseRecord {
                    manifest_digest: computed.clone(),
                    manifest,
                    manifest_json,
                    envelope_json: env_json,
                    trust_tier,
                    ipfs_cid: None,
                })
                .await?;
            report.releases_synced += 1;

            // Sync associated SourceBundles
            if let Ok(src_resp) = http
                .get(format!("{base}/v1/sources/{computed}"))
                .send()
                .await
            {
                if src_resp.status().is_success() {
                    if let Ok(parsed) = src_resp.json::<SourcesResponse>().await {
                        for senv in parsed.bundles {
                            if senv.payload_type == PAYLOAD_TYPE_SOURCES {
                                let sjson = serde_json::to_string(&senv)
                                    .map_err(|e| RegistryError::Internal(e.to_string()))?;
                                local_repo.insert_source_bundle(&computed, &sjson).await?;
                                report.source_bundles_synced += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(report)
}
