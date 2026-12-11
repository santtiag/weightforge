use crate::client::RegistryClient;
use chrono::Utc;
use std::path::PathBuf;
use std::time::Duration;
use wf_core::PullPolicy;
use wf_crypto::{blake3_hex, decode_payload, verify_file_dual, verify_manifest_with_trust_doc};
use wf_schema::{
    DsseEnvelopeV1, ModelManifestV1, NamespaceTrustDocV1, PAYLOAD_TYPE_MANIFEST,
    PAYLOAD_TYPE_NAMESPACE_TRUST, PAYLOAD_TYPE_SOURCES, SourceBundleV1, SourceLocator, jcs,
};
use wf_storage::{ContentStore as _, DownloadProgressRecord, LocalStore};
use wf_transport::{
    BitTorrentTransport, DownloadRequest, HuggingFaceTransport, MultiSourceDownloader,
};

pub struct PullOptions {
    pub reference: String,
    pub policy: PullPolicy,
    pub preferred_source: Option<String>,
    pub hf_token: Option<String>,
    pub bt_peer_timeout: Duration,
}

pub struct PullResult {
    pub manifest_digest: String,
    pub trust_tier: String,
    pub materialized_dir: PathBuf,
    pub downloaded_artifacts: usize,
    pub cached_artifacts: usize,
}

pub async fn execute_pull(
    client: &RegistryClient,
    store: &LocalStore,
    opts: &PullOptions,
) -> Result<PullResult, String> {
    // 1. Resolve manifest envelope from registry (supports `blake3:...` or `ns/name:ver`)
    let (envelope, registry_digest) = if opts.reference.starts_with("blake3:") {
        let env = client.get_manifest_by_digest(&opts.reference).await?;
        (env, opts.reference.clone())
    } else {
        let (repo, version) = opts.reference.split_once(':').ok_or_else(|| {
            "reference must be <namespace>/<name>:<version> or blake3:<hex>".to_string()
        })?;
        let (ns, name) = repo
            .split_once('/')
            .ok_or_else(|| "reference must be <namespace>/<name>:<version>".to_string())?;
        let resolved = client.get_release(ns, name, version).await?;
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

    // 6. Download missing shards into staging, verify dual-hash, and atomically commit to CAS
    let bt = BitTorrentTransport::new()
        .with_options(opts.bt_peer_timeout, !opts.bt_peer_timeout.is_zero());
    let downloader = MultiSourceDownloader::with_adapters(vec![
        Box::new(HuggingFaceTransport::new()),
        Box::new(bt),
    ]);

    let mut downloaded_artifacts = 0usize;
    let mut cached_artifacts = 0usize;

    for artifact in &manifest.artifacts {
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

        let req = DownloadRequest {
            manifest_digest: computed_digest.clone(),
            artifact: artifact.clone(),
            staging_path: staging_path.clone(),
            auth_token: opts.hf_token.clone(),
        };

        let expected_b3 = artifact.digests.blake3.clone();
        let expected_s256 = artifact.digests.sha256.clone();
        let expected_size = artifact.size_bytes;

        let outcome = downloader
            .download_and_verify(
                &locators,
                opts.preferred_source.as_deref(),
                &req,
                None,
                |path| {
                    let actual_len = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
                    if actual_len != expected_size {
                        return Err(format!(
                            "size mismatch: expected {expected_size}, got {actual_len}"
                        ));
                    }
                    verify_file_dual(path, &expected_b3, &expected_s256)
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                },
            )
            .await
            .map_err(|e| format!("failed downloading '{}': {e}", artifact.path))?;

        let progress_rec = DownloadProgressRecord {
            staging_key: LocalStore::staging_key(&computed_digest, &artifact.digests.blake3),
            manifest_digest: computed_digest.clone(),
            artifact_path: artifact.path.clone(),
            expected_blake3: artifact.digests.blake3.clone(),
            expected_sha256: artifact.digests.sha256.clone(),
            expected_size: artifact.size_bytes,
            bytes_downloaded: outcome.bytes_written,
            etag: None,
            source_id: Some(outcome.source_id),
            updated_at: Utc::now().to_rfc3339(),
        };
        let _ = store.upsert_download_progress(&progress_rec).await;

        store
            .commit_staged_blob(
                &staging_path,
                &artifact.digests.blake3,
                &artifact.digests.sha256,
                artifact.size_bytes,
            )
            .await
            .map_err(|e| format!("CAS commit failed for '{}': {e}", artifact.path))?;

        let _ = store
            .clear_download_progress(&computed_digest, &artifact.digests.blake3)
            .await;
        downloaded_artifacts += 1;
    }

    // 7. Materialize verified model into local models directory via hardlinks
    let materialized_dir = store
        .materialize_model(&manifest, Some(&envelope), &trust_tier)
        .await
        .map_err(|e| format!("materialization failed: {e}"))?;

    Ok(PullResult {
        manifest_digest: computed_digest,
        trust_tier,
        materialized_dir,
        downloaded_artifacts,
        cached_artifacts,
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
