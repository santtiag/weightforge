use chrono::Utc;
use regex::Regex;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use wf_crypto::{hash_file_dual, manifest_digest};
use wf_schema::{
    Artifact, ArtifactDigests, ArtifactRole, ArtifactSecurity, AssertionRole, CommercialUse,
    ComplianceMetadata, EuAiActCompliance, FormatSafety, LicenseCategory, LicenseInfo,
    LicenseRestrictions, MANIFEST_SCHEMA_VERSION, ModelCard, ModelId, ModelManifestV1,
    ModelMetadata, ModelTotals, Provenance, PublisherInfo, SOURCES_SCHEMA_VERSION, ShardInfo,
    SourceBundleV1, SourceLocator, SyntheticDataPolicy,
};
use wf_transport::{TorrentFileEntry, TorrentMeta, create_torrent_v1};

pub struct InitOptions {
    pub dir: PathBuf,
    pub namespace: String,
    pub name: String,
    pub version: String,
    pub entity: String,
    pub license: String,
    pub family: String,
    pub architecture: String,
    pub parameter_count: u64,
    pub precision: String,
    pub runtimes: Vec<String>,
    pub generate_torrent: bool,
    pub trackers: Vec<String>,
    pub webseeds: Vec<String>,
}

pub struct InitOutput {
    pub manifest: ModelManifestV1,
    pub manifest_digest: String,
    pub torrent: Option<(TorrentMeta, SourceBundleV1)>,
}

fn collect_files(
    root: &Path,
    current: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    let mut entries: Vec<_> = std::fs::read_dir(current)
        .map_err(|e| format!("failed reading {}: {e}", current.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("dir entry error: {e}"))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        if path.is_dir() {
            collect_files(root, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| format!("strip prefix: {e}"))?
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

fn classify_file(
    rel_path: &str,
) -> (
    ArtifactRole,
    &'static str,
    FormatSafety,
    bool,
    Option<&'static str>,
) {
    let lower = rel_path.to_lowercase();
    if lower.ends_with(".safetensors") {
        (
            ArtifactRole::Weights,
            "application/vnd.safetensors",
            FormatSafety::SafeTensorFormat,
            false,
            Some("safetensors"),
        )
    } else if lower.ends_with(".gguf") {
        (
            ArtifactRole::Weights,
            "application/vnd.gguf",
            FormatSafety::SafeTensorFormat,
            false,
            Some("gguf"),
        )
    } else if lower.ends_with(".bin")
        || lower.ends_with(".pt")
        || lower.ends_with(".pth")
        || lower.ends_with(".pkl")
    {
        (
            ArtifactRole::Weights,
            "application/x-pytorch-pickle",
            FormatSafety::UnsafePickle,
            true,
            Some("pytorch_bin"),
        )
    } else if lower == "license" || lower.ends_with("/license") || lower.starts_with("license.") {
        (
            ArtifactRole::License,
            "text/plain",
            FormatSafety::SafeTensorFormat,
            false,
            None,
        )
    } else if lower == "readme.md" || lower.ends_with("/readme.md") {
        (
            ArtifactRole::ModelCard,
            "text/markdown",
            FormatSafety::SafeTensorFormat,
            false,
            None,
        )
    } else if lower.contains("tokenizer") {
        (
            ArtifactRole::Tokenizer,
            "application/json",
            FormatSafety::SafeTensorFormat,
            false,
            None,
        )
    } else if lower.ends_with(".json") {
        (
            ArtifactRole::Config,
            "application/json",
            FormatSafety::SafeTensorFormat,
            false,
            None,
        )
    } else {
        (
            ArtifactRole::Other,
            "application/octet-stream",
            FormatSafety::Unknown,
            false,
            None,
        )
    }
}

fn detect_shard(rel_path: &str) -> Option<ShardInfo> {
    let re = Regex::new(r"-(\d{5})-of-(\d{5})\.").ok()?;
    let caps = re.captures(rel_path)?;
    let index: u32 = caps.get(1)?.as_str().parse().ok()?;
    let total: u32 = caps.get(2)?.as_str().parse().ok()?;
    if index >= 1 && total >= index {
        Some(ShardInfo { index, total })
    } else {
        None
    }
}

fn classify_license(spdx: &str) -> (LicenseCategory, CommercialUse) {
    match spdx {
        "Apache-2.0" | "MIT" | "BSD-3-Clause" | "BSD-2-Clause" | "ISC" => {
            (LicenseCategory::OsiApproved, CommercialUse::Allowed)
        }
        s if s.to_lowercase().contains("rail") => {
            (LicenseCategory::Rail, CommercialUse::Restricted)
        }
        s if s.to_lowercase().contains("llama") || s.to_lowercase().contains("community") => (
            LicenseCategory::SourceAvailableRestricted,
            CommercialUse::Restricted,
        ),
        _ => (LicenseCategory::Custom, CommercialUse::Unknown),
    }
}

pub fn build_manifest_from_dir(opts: &InitOptions) -> Result<InitOutput, String> {
    let mut files = Vec::new();
    collect_files(&opts.dir, &opts.dir, &mut files)?;
    if files.is_empty() {
        return Err(format!("no files found in {}", opts.dir.display()));
    }

    let mut artifacts = Vec::with_capacity(files.len());
    let mut formats = BTreeSet::new();
    let mut total_size = 0u64;
    let mut license_file_path = None;
    let mut license_file_sha256 = None;
    let mut model_card_path = None;
    let mut torrent_entries = Vec::with_capacity(files.len());

    for (rel, full_path) in &files {
        let (digests, size_bytes) = hash_file_dual(full_path)
            .map_err(|e| format!("failed hashing {}: {e}", full_path.display()))?;
        let (role, media_type, format_safety, contains_exec, detected_fmt) = classify_file(rel);
        if let Some(fmt) = detected_fmt {
            formats.insert(fmt.to_string());
        }
        if role == ArtifactRole::License && license_file_path.is_none() {
            license_file_path = Some(rel.clone());
            license_file_sha256 = Some(digests.sha256.clone());
        }
        if role == ArtifactRole::ModelCard && model_card_path.is_none() {
            model_card_path = Some(rel.clone());
        }
        total_size = total_size
            .checked_add(size_bytes)
            .ok_or_else(|| "total model size overflow".to_string())?;

        artifacts.push(Artifact {
            path: rel.clone(),
            size_bytes,
            media_type: media_type.to_string(),
            role,
            shard: detect_shard(rel),
            digests: ArtifactDigests {
                blake3: digests.blake3,
                sha256: digests.sha256,
                blake3_bao_root: None,
                bao_chunk_group_log: None,
                ipfs_cidv1: None,
            },
            security: ArtifactSecurity {
                format_safety,
                contains_executable_code: contains_exec,
            },
        });

        torrent_entries.push(TorrentFileEntry {
            relative_path: rel.clone(),
            local_path: full_path.clone(),
        });
    }

    if formats.is_empty() {
        formats.insert("custom".to_string());
    }

    let (license_category, commercial_use) = classify_license(&opts.license);
    let runtimes = if opts.runtimes.is_empty() {
        if formats.contains("gguf") {
            vec!["ollama".to_string(), "llama.cpp".to_string()]
        } else {
            vec!["vllm".to_string(), "transformers".to_string()]
        }
    } else {
        opts.runtimes.clone()
    };

    let manifest = ModelManifestV1 {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        id: ModelId {
            namespace: opts.namespace.clone(),
            name: opts.name.clone(),
            version: opts.version.clone(),
            variant: None,
        },
        created_at: Utc::now(),
        publisher: PublisherInfo {
            entity: opts.entity.clone(),
            namespace: opts.namespace.clone(),
            contact: None,
            assertion_role: AssertionRole::UpstreamPublisher,
        },
        model: ModelMetadata {
            family: opts.family.clone(),
            architecture: opts.architecture.clone(),
            tasks: vec!["text-generation".to_string()],
            modalities_in: vec!["text".to_string()],
            modalities_out: vec!["text".to_string()],
            parameter_count: opts.parameter_count,
            precision: opts.precision.clone(),
            quantization: None,
            context_length: None,
            formats: formats.into_iter().collect(),
            compatible_runtimes: runtimes,
            languages: vec!["en".to_string()],
        },
        provenance: Provenance {
            base_model_digest: None,
            upstream_sources: vec![],
        },
        license: LicenseInfo {
            spdx_expression: opts.license.clone(),
            category: license_category,
            license_file_path,
            license_file_sha256,
            restrictions: LicenseRestrictions {
                commercial_use,
                threshold: None,
                maas_allowed: Some(commercial_use == CommercialUse::Allowed),
                synthetic_data_for_non_derivative_models: SyntheticDataPolicy::Unknown,
                acceptable_use_policy_required: false,
                attribution_required: true,
                geographic_restrictions: vec![],
            },
        },
        compliance: ComplianceMetadata {
            eu_ai_act: EuAiActCompliance {
                gpai_systemic_risk: None,
                training_compute_flops: None,
                training_data_summary_artifact: None,
            },
        },
        model_card: ModelCard {
            artifact_path: model_card_path,
            summary: format!("{} ({})", opts.name, opts.version),
        },
        totals: ModelTotals {
            artifact_count: artifacts.len() as u64,
            total_size_bytes: total_size,
        },
        artifacts,
    };

    manifest
        .validate()
        .map_err(|e| format!("generated manifest failed validation: {e}"))?;
    let digest = manifest_digest(&manifest)
        .map_err(|e| format!("failed to compute manifest digest: {e}"))?;

    let torrent = if opts.generate_torrent {
        let meta = create_torrent_v1(
            &format!("{}-{}-{}", opts.namespace, opts.name, opts.version),
            &torrent_entries,
            256 * 1024,
            &opts.trackers,
            &opts.webseeds,
        )
        .map_err(|e| format!("failed creating torrent metadata: {e}"))?;

        let bundle = SourceBundleV1 {
            schema_version: SOURCES_SCHEMA_VERSION.to_string(),
            manifest_digest: digest.clone(),
            updated_at: Utc::now(),
            sources: vec![SourceLocator::Bittorrent {
                id: "bt-primary".to_string(),
                infohash_v1: Some(meta.infohash_v1.clone()),
                infohash_v2: None,
                magnet_uri: meta.magnet_uri.clone(),
                trackers: opts.trackers.clone(),
                webseeds: opts.webseeds.clone(),
            }],
        };
        Some((meta, bundle))
    } else {
        None
    };

    Ok(InitOutput {
        manifest,
        manifest_digest: digest,
        torrent,
    })
}
