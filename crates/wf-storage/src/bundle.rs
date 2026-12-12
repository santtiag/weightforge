//! Self-contained, cryptographically verifiable air-gapped `.wf.tar` bundles.
//!
//! Layout inside the uncompressed tar archive:
//! - `weightforge-bundle.json` (bundle header + manifest_digest)
//! - `manifest.json` (canonical RFC 8785 JCS ModelManifestV1)
//! - `envelope.json` (optional DSSE v1 signature envelope)
//! - `trust.envelope.json` (optional offline NamespaceTrustDocV1 DSSE envelope)
//! - `blobs/blake3/<64-hex>` (exact CAS blobs for every artifact)

use crate::{ContentStore as _, LocalStore, StorageError};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use wf_crypto::{
    blake3_hex, decode_payload, verify_manifest_with_trust_doc, verify_trust_doc_with_roots,
};
use wf_schema::{
    DsseEnvelopeV1, ModelManifestV1, NamespaceTrustDocV1, PAYLOAD_TYPE_MANIFEST,
    PAYLOAD_TYPE_NAMESPACE_TRUST, jcs,
};

pub const BUNDLE_SCHEMA_VERSION: &str = "weightforge.bundle/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleHeaderV1 {
    pub schema_version: String,
    pub manifest_digest: String,
    pub namespace: String,
    pub name: String,
    pub version: String,
    pub trust_tier: String,
    pub artifact_count: usize,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BundleExportSummary {
    pub bundle_path: PathBuf,
    pub manifest_digest: String,
    pub artifact_count: usize,
    pub total_bytes: u64,
    pub included_trust_doc: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BundleImportSummary {
    pub manifest_digest: String,
    pub model_ref: String,
    pub trust_tier: String,
    pub materialized_dir: PathBuf,
    pub blobs_imported: usize,
}

fn append_bytes_entry(
    builder: &mut tar::Builder<File>,
    path: &str,
    bytes: &[u8],
) -> Result<(), StorageError> {
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder.append_data(&mut header, path, bytes)?;
    Ok(())
}

/// Exports a verified installed model into a self-contained air-gapped `.wf.tar` archive.
pub async fn export_bundle(
    store: &LocalStore,
    reference: &str,
    out_path: &Path,
    trust_envelope_path: Option<&Path>,
) -> Result<BundleExportSummary, StorageError> {
    let (record, _) = store.verify_installed_model(reference).await?;
    let manifest: ModelManifestV1 = serde_json::from_str(&record.manifest_json)?;
    let canonical_manifest = jcs::to_canonical_bytes(&manifest)?;

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let file = File::create(out_path)?;
    let mut builder = tar::Builder::new(file);

    let header_doc = BundleHeaderV1 {
        schema_version: BUNDLE_SCHEMA_VERSION.to_string(),
        manifest_digest: record.manifest_digest.clone(),
        namespace: record.namespace.clone(),
        name: record.name.clone(),
        version: record.version.clone(),
        trust_tier: record.trust_tier.clone(),
        artifact_count: manifest.artifacts.len(),
        created_at: Utc::now().to_rfc3339(),
    };
    let header_bytes = serde_json::to_vec_pretty(&header_doc)?;
    append_bytes_entry(&mut builder, "weightforge-bundle.json", &header_bytes)?;
    append_bytes_entry(&mut builder, "manifest.json", &canonical_manifest)?;

    if let Some(env_json) = &record.envelope_json {
        append_bytes_entry(&mut builder, "envelope.json", env_json.as_bytes())?;
    }

    let mut included_trust_doc = false;
    if let Some(tp) = trust_envelope_path {
        let trust_bytes = std::fs::read(tp)?;
        append_bytes_entry(&mut builder, "trust.envelope.json", &trust_bytes)?;
        included_trust_doc = true;
    }

    for art in &manifest.artifacts {
        let blob_path = store.blob_path(&art.digests.blake3)?;
        let mut f = File::open(&blob_path)?;
        let tar_entry_path = format!("blobs/blake3/{}", art.digests.blake3);
        builder.append_file(&tar_entry_path, &mut f)?;
    }

    builder.finish()?;
    let total_bytes = std::fs::metadata(out_path)?.len();

    Ok(BundleExportSummary {
        bundle_path: out_path.to_path_buf(),
        manifest_digest: record.manifest_digest,
        artifact_count: manifest.artifacts.len(),
        total_bytes,
        included_trust_doc,
    })
}

/// Imports and cryptographically verifies an air-gapped `.wf.tar` bundle with ZERO network calls.
pub async fn import_bundle(
    store: &LocalStore,
    tar_path: &Path,
    allow_unverified: bool,
) -> Result<BundleImportSummary, StorageError> {
    let file = File::open(tar_path)?;
    let mut archive = tar::Archive::new(file);

    let mut bundle_header: Option<BundleHeaderV1> = None;
    let mut manifest_bytes: Option<Vec<u8>> = None;
    let mut envelope: Option<DsseEnvelopeV1> = None;
    let mut trust_envelope: Option<DsseEnvelopeV1> = None;
    let mut staged_blobs: HashMap<String, PathBuf> = HashMap::new();

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let rel = entry.path()?.to_string_lossy().replace('\\', "/");

        // Strict archive path traversal protection
        if rel.starts_with('/') || rel.contains("..") {
            return Err(StorageError::IntegrityMismatch {
                digest: "bundle".to_string(),
                reason: format!("unsafe archive entry path '{rel}'"),
            });
        }

        match rel.as_str() {
            "weightforge-bundle.json" => {
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf)?;
                bundle_header = Some(serde_json::from_slice(&buf)?);
            }
            "manifest.json" => {
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf)?;
                manifest_bytes = Some(buf);
            }
            "envelope.json" => {
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf)?;
                envelope = Some(serde_json::from_slice(&buf)?);
            }
            "trust.envelope.json" => {
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf)?;
                trust_envelope = Some(serde_json::from_slice(&buf)?);
            }
            other if other.starts_with("blobs/blake3/") => {
                let digest = other.trim_start_matches("blobs/blake3/");
                let staged = store.staging_path("airgap_import", digest)?;
                let mut out_f = File::create(&staged)?;
                std::io::copy(&mut entry, &mut out_f)?;
                staged_blobs.insert(digest.to_string(), staged);
            }
            _ => {}
        }
    }

    let header = bundle_header.ok_or_else(|| StorageError::IntegrityMismatch {
        digest: "bundle".to_string(),
        reason: "missing weightforge-bundle.json".to_string(),
    })?;
    if header.schema_version != BUNDLE_SCHEMA_VERSION {
        return Err(StorageError::IntegrityMismatch {
            digest: header.manifest_digest,
            reason: format!("unsupported bundle schema '{}'", header.schema_version),
        });
    }

    let m_bytes = manifest_bytes.ok_or_else(|| StorageError::IntegrityMismatch {
        digest: header.manifest_digest.clone(),
        reason: "missing manifest.json".to_string(),
    })?;
    let manifest: ModelManifestV1 = serde_json::from_slice(&m_bytes)?;
    manifest.validate()?;

    let canonical = jcs::to_canonical_bytes(&manifest)?;
    let computed_digest = format!("blake3:{}", blake3_hex(&canonical));
    if computed_digest != header.manifest_digest {
        return Err(StorageError::IntegrityMismatch {
            digest: header.manifest_digest,
            reason: format!("manifest digest mismatch: computed {computed_digest}"),
        });
    }

    // Offline cryptographic signature verification
    let trust_tier = match (&envelope, &trust_envelope) {
        (Some(env), Some(t_env)) => {
            if env.payload_type != PAYLOAD_TYPE_MANIFEST
                || t_env.payload_type != PAYLOAD_TYPE_NAMESPACE_TRUST
            {
                return Err(StorageError::IntegrityMismatch {
                    digest: computed_digest,
                    reason: "invalid DSSE payloadType in offline bundle".to_string(),
                });
            }
            let t_bytes = decode_payload(t_env)?;
            let t_doc: NamespaceTrustDocV1 = serde_json::from_slice(&t_bytes)?;
            let now = Utc::now();
            verify_trust_doc_with_roots(t_env, &t_doc, now)?;
            verify_manifest_with_trust_doc(env, &t_doc, now)?;
            "verified_publisher".to_string()
        }
        _ => {
            if !allow_unverified {
                return Err(StorageError::IntegrityMismatch {
                    digest: computed_digest,
                    reason: "offline bundle lacks verified trust envelope (pass --allow-unverified to override)".to_string(),
                });
            }
            "unverified".to_string()
        }
    };

    // Mandatory dual-hash commit of every blob into CAS
    let mut blobs_imported = 0usize;
    for art in &manifest.artifacts {
        if store.has_blob(&art.digests.blake3)? {
            if let Some(staged) = staged_blobs.remove(&art.digests.blake3) {
                let _ = std::fs::remove_file(staged);
            }
            continue;
        }
        let staged = staged_blobs.remove(&art.digests.blake3).ok_or_else(|| {
            StorageError::IntegrityMismatch {
                digest: art.digests.blake3.clone(),
                reason: format!("bundle missing blob for artifact '{}'", art.path),
            }
        })?;
        store
            .commit_staged_blob(
                &staged,
                &art.digests.blake3,
                &art.digests.sha256,
                art.size_bytes,
            )
            .await?;
        blobs_imported += 1;
    }

    let materialized_dir = store
        .materialize_model(&manifest, envelope.as_ref(), &trust_tier)
        .await?;

    Ok(BundleImportSummary {
        manifest_digest: computed_digest,
        model_ref: format!(
            "{}/{}:{}",
            manifest.id.namespace, manifest.id.name, manifest.id.version
        ),
        trust_tier,
        materialized_dir,
        blobs_imported,
    })
}
