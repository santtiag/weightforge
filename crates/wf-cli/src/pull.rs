use crate::client::RegistryClient;
use chrono::Utc;
use serde::Serialize;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use wf_core::PullPolicy;
use wf_crypto::{blake3_hex, decode_payload, verify_file_dual, verify_manifest_with_trust_doc};
use wf_schema::{
    DsseEnvelopeV1, ModelManifestV1, NamespaceTrustDocV1, PAYLOAD_TYPE_MANIFEST,
    PAYLOAD_TYPE_NAMESPACE_TRUST, PAYLOAD_TYPE_SOURCES, SourceBundleV1, SourceLocator, jcs,
};
use wf_storage::{ContentStore as _, DownloadProgressRecord, LocalStore};
use wf_transport::{
    BitTorrentTransport, DownloadRequest, GitLfsTransport, HttpMirrorTransport,
    HuggingFaceTransport, IpfsTransport, ModelScopeTransport, MultiSourceDownloader, S3Transport,
    filter_artifacts_by_globs,
};

pub struct PullOptions {
    pub reference: String,
    pub policy: PullPolicy,
    pub preferred_source: Option<String>,
    pub hf_token: Option<String>,
    pub bt_peer_timeout: Duration,
    pub concurrency: usize,
    pub shard_globs: Vec<String>,
    pub auto_seed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PullResult {
    pub manifest_digest: String,
    pub trust_tier: String,
    pub materialized_dir: PathBuf,
    pub downloaded_artifacts: usize,
    pub cached_artifacts: usize,
    pub auto_seed_enabled: bool,
}

pub async fn execute_pull(
    client: &RegistryClient,
    store: &LocalStore,
    opts: &PullOptions,
) -> Result<PullResult, String> {
    // 1. Resolve manifest envelope from registry (supports `blake3:...`, `ns/name:ver`, or `ns/name` -> latest)
    let (envelope, registry_digest) = if opts.reference.starts_with("blake3:") {
        let env = client.get_manifest_by_digest(&opts.reference).await?;
        (env, opts.reference.clone())
    } else if let Some((repo, version)) = opts.reference.split_once(':') {
        let (ns, name) = repo
            .split_once('/')
            .ok_or_else(|| "reference must be <namespace>/<name>[:<version>]".to_string())?;
        let resolved = client.get_release(ns, name, version).await?;
        (resolved.envelope, resolved.manifest_digest)
    } else {
        let (ns, name) = opts.reference.split_once('/').ok_or_else(|| {
            "reference must be <namespace>/<name>[:<version>] or blake3:<hex>".to_string()
        })?;
        let detail = client.get_model_detail(ns, name).await?;
        let latest = detail
            .releases
            .first()
            .ok_or_else(|| format!("model '{ns}/{name}' has no published releases"))?;
        let resolved = client.get_release(ns, name, &latest.version).await?;
        (resolved.envelope, resolved.manifest_digest)
    };

    // 2. Verify canonical JCS manifest digest & invariants
    if envelope.payload_type != PAYLOAD_TYPE_MANIFEST {
        return Err(format!(
            "unexpected payloadType '{}'",
            envelope.payload_type
        ));
    }
    let payload_bytes =
        decode_payload(&envelope).map_err(|e| format!("invalid DSSE payload: {e}"))?;
    let manifest: ModelManifestV1 = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("invalid manifest JSON: {e}"))?;
    manifest
        .validate()
        .map_err(|e| format!("manifest validation failed: {e}"))?;

    let canonical = jcs::to_canonical_bytes(&manifest).map_err(|e| format!("JCS failed: {e}"))?;
    let computed_digest = format!("blake3:{}", blake3_hex(&canonical));
    if computed_digest != registry_digest {
        return Err(format!(
            "manifest digest mismatch: registry reported {registry_digest}, computed {computed_digest}"
        ));
    }

    // 3. Cryptographic trust verification against NamespaceTrustDoc
    let trust_tier = verify_trust_tier(client, &manifest.id.namespace, &envelope).await?;
    if trust_tier == "unverified" && !opts.policy.allow_unverified {
        return Err(
            "model release is UNVERIFIED; refusing pull by default (pass --allow-unverified to override)"
                .to_string(),
        );
    }

    // 4. Format safety policy check
    if manifest.has_unsafe_formats() && opts.policy.deny_unsafe_pickle {
        return Err(
            "model declares unsafe_pickle weight artifacts; refusing pull (pass --allow-unsafe-pickle to override)"
                .to_string(),
        );
    }

    // 5. Fetch & decode SourceBundles
    let sources_resp = client.get_sources(&computed_digest).await?;
    let mut locators: Vec<SourceLocator> = Vec::new();
    for env in sources_resp.bundles {
        if env.payload_type != PAYLOAD_TYPE_SOURCES {
            continue;
        }
        if let Ok(bytes) = decode_payload(&env) {
            if let Ok(bundle) = serde_json::from_slice::<SourceBundleV1>(&bytes) {
                if bundle.manifest_digest == computed_digest && bundle.validate().is_ok() {
                    locators.extend(bundle.sources);
                }
            }
        }
    }

    // 6. Selective shard filtering
    let selected_artifacts = filter_artifacts_by_globs(&manifest.artifacts, &opts.shard_globs)
        .map_err(|e| e.to_string())?;
    if selected_artifacts.is_empty() {
        return Err("no manifest artifacts matched the provided --shards filter".to_string());
    }
    let selected_path_set: Option<HashSet<String>> = if opts.shard_globs.is_empty() {
        None
    } else {
        Some(selected_artifacts.iter().map(|a| a.path.clone()).collect())
    };

    // 7. Build parallel download queue for artifacts not yet in local CAS
    let mut pending_requests = Vec::new();
    let mut cached_artifacts = 0usize;

    for artifact in selected_artifacts {
        if store
            .has_blob(&artifact.digests.blake3)
            .map_err(|e| e.to_string())?
        {
            cached_artifacts += 1;
            continue;
        }
        if locators.is_empty() {
            return Err(format!(
                "no download sources registered for {computed_digest}"
            ));
        }
        let staging_path = store
            .staging_path(&computed_digest, &artifact.digests.blake3)
            .map_err(|e| e.to_string())?;
        pending_requests.push(DownloadRequest {
            manifest_digest: computed_digest.clone(),
            artifact: artifact.clone(),
            staging_path,
            auth_token: opts.hf_token.clone(),
        });
    }

    let bt = BitTorrentTransport::new()
        .with_options(opts.bt_peer_timeout, !opts.bt_peer_timeout.is_zero());
    let downloader = Arc::new(MultiSourceDownloader::with_adapters(vec![
        Box::new(HttpMirrorTransport::new()),
        Box::new(bt),
        Box::new(HuggingFaceTransport::new()),
        Box::new(ModelScopeTransport::new()),
        Box::new(IpfsTransport::new()),
        Box::new(S3Transport::new()),
        Box::new(GitLfsTransport::new()),
    ]));

    let downloaded = if pending_requests.is_empty() {
        Vec::new()
    } else {
        downloader
            .download_artifacts_parallel(
                Arc::new(locators),
                opts.preferred_source.clone(),
                pending_requests,
                opts.concurrency.max(1),
                Arc::new(|art: &wf_schema::Artifact, path: &std::path::Path| {
                    let actual_len = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
                    if actual_len != art.size_bytes {
                        return Err(format!(
                            "size mismatch: expected {}, got {actual_len}",
                            art.size_bytes
                        ));
                    }
                    verify_file_dual(path, &art.digests.blake3, &art.digests.sha256)
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                }),
            )
            .await
            .map_err(|e| format!("download failed: {e}"))?
    };

    let downloaded_artifacts = downloaded.len();
    for (req, outcome) in downloaded {
        let progress_rec = DownloadProgressRecord {
            staging_key: LocalStore::staging_key(&computed_digest, &req.artifact.digests.blake3),
            manifest_digest: computed_digest.clone(),
            artifact_path: req.artifact.path.clone(),
            expected_blake3: req.artifact.digests.blake3.clone(),
            expected_sha256: req.artifact.digests.sha256.clone(),
            expected_size: req.artifact.size_bytes,
            bytes_downloaded: outcome.bytes_written,
            etag: None,
            source_id: Some(outcome.source_id),
            updated_at: Utc::now().to_rfc3339(),
        };
        let _ = store.upsert_download_progress(&progress_rec).await;

        store
            .commit_staged_blob(
                &req.staging_path,
                &req.artifact.digests.blake3,
                &req.artifact.digests.sha256,
                req.artifact.size_bytes,
            )
            .await
            .map_err(|e| format!("CAS commit failed for '{}': {e}", req.artifact.path))?;

        let _ = store
            .clear_download_progress(&computed_digest, &req.artifact.digests.blake3)
            .await;
    }

    // 8. Materialize verified model (or selected subset) into local models directory via hardlinks
    let materialized_dir = store
        .materialize_model_subset(
            &manifest,
            selected_path_set.as_ref(),
            Some(&envelope),
            &trust_tier,
        )
        .await
        .map_err(|e| format!("materialization failed: {e}"))?;

    // 9. Optional auto-seeding registration
    if opts.auto_seed {
        store
            .enable_seeding(
                &computed_digest,
                &manifest.id.namespace,
                &manifest.id.name,
                &manifest.id.version,
                2.0,
            )
            .await
            .map_err(|e| format!("failed enabling auto-seeding: {e}"))?;
    }

    Ok(PullResult {
        manifest_digest: computed_digest,
        trust_tier,
        materialized_dir,
        downloaded_artifacts,
        cached_artifacts,
        auto_seed_enabled: opts.auto_seed,
    })
}

async fn verify_trust_tier(
    client: &RegistryClient,
    namespace: &str,
    manifest_envelope: &DsseEnvelopeV1,
) -> Result<String, String> {
    let Some(trust_env) = client.get_trust(namespace).await? else {
        return Ok("unverified".to_string());
    };
    if trust_env.payload_type != PAYLOAD_TYPE_NAMESPACE_TRUST {
        return Err("registry returned invalid NamespaceTrustDoc payloadType".to_string());
    }
    let bytes = decode_payload(&trust_env).map_err(|e| format!("invalid trust payload: {e}"))?;
    let trust_doc: NamespaceTrustDocV1 =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid trust doc JSON: {e}"))?;

    verify_manifest_with_trust_doc(manifest_envelope, &trust_doc, Utc::now()).map_err(|e| {
        format!("manifest signature failed namespace '{namespace}' verification: {e}")
    })?;

    Ok("verified_publisher".to_string())
}
