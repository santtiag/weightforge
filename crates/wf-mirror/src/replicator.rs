use serde::Deserialize;
use wf_crypto::{decode_payload, verify_file_dual};
use wf_schema::{
    DsseEnvelopeV1, ModelManifestV1, PAYLOAD_TYPE_SOURCES, SourceBundleV1, SourceLocator,
};
use wf_storage::{ContentStore as _, LocalStore};
use wf_transport::{DownloadRequest, MultiSourceDownloader};

#[derive(Debug, Clone, Default)]
pub struct ReplicationPolicy {
    pub allowed_namespaces: Vec<String>,
    pub max_model_size_bytes: Option<u64>,
    pub safe_only: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplicationReport {
    pub models_inspected: usize,
    pub models_replicated: usize,
    pub blobs_downloaded: usize,
    pub blobs_skipped_cached: usize,
}

#[derive(Debug, Deserialize)]
struct SearchResp {
    items: Vec<SearchItem>,
}

#[derive(Debug, Deserialize)]
struct SearchItem {
    namespace: String,
    name: String,
    latest_version: String,
    latest_digest: String,
}

#[derive(Debug, Deserialize)]
struct SourcesResp {
    bundles: Vec<DsseEnvelopeV1>,
}

/// Selectively replicates verified model blobs from a Registry into a mirror node's local CAS.
pub async fn replicate_from_registry(
    registry_url: &str,
    store: &LocalStore,
    policy: &ReplicationPolicy,
) -> Result<ReplicationReport, String> {
    let base = registry_url.trim_end_matches('/');
    let http = reqwest::Client::new();
    let mut url = format!("{base}/v1/models?limit=100");
    if policy.safe_only {
        url.push_str("&safe_only=true");
    }

    let search: SearchResp = http
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("registry search failed: {e}"))?
        .json()
        .await
        .map_err(|e| format!("invalid search JSON: {e}"))?;

    let downloader = MultiSourceDownloader::new();
    let mut report = ReplicationReport::default();

    for item in search.items {
        report.models_inspected += 1;
        if !policy.allowed_namespaces.is_empty()
            && !policy
                .allowed_namespaces
                .iter()
                .any(|ns| ns == &item.namespace)
        {
            continue;
        }

        let env: DsseEnvelopeV1 = http
            .get(format!("{base}/v1/manifests/{}", item.latest_digest))
            .send()
            .await
            .map_err(|e| e.to_string())?
            .json()
            .await
            .map_err(|e| e.to_string())?;

        let payload = decode_payload(&env).map_err(|e| e.to_string())?;
        let manifest: ModelManifestV1 =
            serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
        manifest.validate().map_err(|e| e.to_string())?;

        if let Some(max_size) = policy.max_model_size_bytes {
            if manifest.totals.total_size_bytes > max_size {
                continue;
            }
        }

        let src_resp: SourcesResp = http
            .get(format!("{base}/v1/sources/{}", item.latest_digest))
            .send()
            .await
            .map_err(|e| e.to_string())?
            .json()
            .await
            .map_err(|e| e.to_string())?;

        let mut locators: Vec<SourceLocator> = Vec::new();
        for senv in src_resp.bundles {
            if senv.payload_type != PAYLOAD_TYPE_SOURCES {
                continue;
            }
            if let Ok(bytes) = decode_payload(&senv) {
                if let Ok(bundle) = serde_json::from_slice::<SourceBundleV1>(&bytes) {
                    if bundle.manifest_digest == item.latest_digest {
                        locators.extend(bundle.sources);
                    }
                }
            }
        }

        let mut replicated_any = false;
        for art in &manifest.artifacts {
            if store
                .has_blob(&art.digests.blake3)
                .map_err(|e| e.to_string())?
            {
                report.blobs_skipped_cached += 1;
                continue;
            }
            if locators.is_empty() {
                continue;
            }
            let staging = store
                .staging_path(&item.latest_digest, &art.digests.blake3)
                .map_err(|e| e.to_string())?;
            let req = DownloadRequest {
                manifest_digest: item.latest_digest.clone(),
                artifact: art.clone(),
                staging_path: staging.clone(),
                auth_token: None,
            };
            let b3 = art.digests.blake3.clone();
            let s256 = art.digests.sha256.clone();
            downloader
                .download_and_verify(&locators, None, &req, None, |p| {
                    verify_file_dual(p, &b3, &s256)
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                })
                .await
                .map_err(|e| {
                    format!(
                        "replication failed for {}/{}:{}/{}: {e}",
                        item.namespace, item.name, item.latest_version, art.path
                    )
                })?;

            store
                .commit_staged_blob(
                    &staging,
                    &art.digests.blake3,
                    &art.digests.sha256,
                    art.size_bytes,
                )
                .await
                .map_err(|e| e.to_string())?;
            report.blobs_downloaded += 1;
            replicated_any = true;
        }
        if replicated_any {
            report.models_replicated += 1;
        }
    }

    Ok(report)
}
