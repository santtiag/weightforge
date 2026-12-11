use crate::SchemaError;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::OnceLock;

pub const MANIFEST_SCHEMA_VERSION: &str = "weightforge.manifest/v1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelManifestV1 {
    pub schema_version: String,
    pub id: ModelId,
    pub created_at: DateTime<Utc>,
    pub publisher: PublisherInfo,
    pub model: ModelMetadata,
    pub provenance: Provenance,
    pub license: LicenseInfo,
    pub compliance: ComplianceMetadata,
    pub model_card: ModelCard,
    pub totals: ModelTotals,
    pub artifacts: Vec<Artifact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelId {
    pub namespace: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub variant: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublisherInfo {
    pub entity: String,
    pub namespace: String,
    #[serde(default)]
    pub contact: Option<String>,
    pub assertion_role: AssertionRole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionRole {
    UpstreamPublisher,
    VerifiedArchivist,
    CommunityContributor,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelMetadata {
    pub family: String,
    pub architecture: String,
    pub tasks: Vec<String>,
    pub modalities_in: Vec<String>,
    pub modalities_out: Vec<String>,
    pub parameter_count: u64,
    pub precision: String,
    #[serde(default)]
    pub quantization: Option<String>,
    #[serde(default)]
    pub context_length: Option<u64>,
    pub formats: Vec<String>,
    pub compatible_runtimes: Vec<String>,
    pub languages: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    #[serde(default)]
    pub base_model_digest: Option<String>,
    pub upstream_sources: Vec<UpstreamSource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamSource {
    pub platform: String,
    pub locator: String,
    pub revision: String,
    pub observed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseInfo {
    pub spdx_expression: String,
    pub category: LicenseCategory,
    #[serde(default)]
    pub license_file_path: Option<String>,
    #[serde(default)]
    pub license_file_sha256: Option<String>,
    pub restrictions: LicenseRestrictions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseCategory {
    OsiApproved,
    SourceAvailableRestricted,
    Rail,
    ResearchOnly,
    Custom,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseRestrictions {
    pub commercial_use: CommercialUse,
    #[serde(default)]
    pub threshold: Option<LicenseThreshold>,
    #[serde(default)]
    pub maas_allowed: Option<bool>,
    pub synthetic_data_for_non_derivative_models: SyntheticDataPolicy,
    pub acceptable_use_policy_required: bool,
    pub attribution_required: bool,
    pub geographic_restrictions: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommercialUse {
    Allowed,
    Restricted,
    Prohibited,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyntheticDataPolicy {
    Allowed,
    Restricted,
    Prohibited,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseThreshold {
    pub metric: String,
    pub limit: u64,
    pub clause_ref: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComplianceMetadata {
    pub eu_ai_act: EuAiActCompliance,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EuAiActCompliance {
    #[serde(default)]
    pub gpai_systemic_risk: Option<bool>,
    #[serde(default)]
    pub training_compute_flops: Option<f64>,
    #[serde(default)]
    pub training_data_summary_artifact: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCard {
    #[serde(default)]
    pub artifact_path: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTotals {
    pub artifact_count: u64,
    pub total_size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub path: String,
    pub size_bytes: u64,
    pub media_type: String,
    pub role: ArtifactRole,
    #[serde(default)]
    pub shard: Option<ShardInfo>,
    pub digests: ArtifactDigests,
    pub security: ArtifactSecurity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactRole {
    Weights,
    Config,
    Tokenizer,
    ModelCard,
    License,
    Adapter,
    QuantizationMetadata,
    Compliance,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShardInfo {
    pub index: u32,
    pub total: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactDigests {
    pub blake3: String,
    pub sha256: String,
    #[serde(default)]
    pub blake3_bao_root: Option<String>,
    #[serde(default)]
    pub bao_chunk_group_log: Option<u8>,
    #[serde(default)]
    pub ipfs_cidv1: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactSecurity {
    pub format_safety: FormatSafety,
    pub contains_executable_code: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormatSafety {
    SafeTensorFormat,
    UnsafePickle,
    Unknown,
}

fn namespace_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9._-]{0,63}$").expect("valid regex"))
}

fn name_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9._-]{0,127}$").expect("valid regex"))
}

fn hex64_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-f0-9]{64}$").expect("valid regex"))
}

fn prefixed_digest_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(blake3|sha256):[a-f0-9]{64}$").expect("valid regex"))
}

/// Strictly validates a relative POSIX artifact path against path traversal and control characters.
pub fn validate_artifact_path(path: &str) -> Result<(), SchemaError> {
    if path.is_empty() || path.len() > 512 {
        return Err(SchemaError::InvalidArtifactPath(
            path.to_string(),
            "path must be between 1 and 512 characters",
        ));
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(SchemaError::InvalidArtifactPath(
            path.to_string(),
            "leading or trailing '/' is forbidden",
        ));
    }
    if path.contains('\\') {
        return Err(SchemaError::InvalidArtifactPath(
            path.to_string(),
            "backslash is forbidden",
        ));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(SchemaError::InvalidArtifactPath(
                path.to_string(),
                "empty, '.', or '..' path segments are forbidden",
            ));
        }
        if !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(SchemaError::InvalidArtifactPath(
                path.to_string(),
                "contains disallowed or control characters",
            ));
        }
    }
    Ok(())
}

impl ModelManifestV1 {
    /// Returns true if any artifact uses an unsafe serialized format (e.g. Python pickle).
    pub fn has_unsafe_formats(&self) -> bool {
        self.artifacts
            .iter()
            .any(|a| a.security.format_safety == FormatSafety::UnsafePickle)
    }

    /// Validates all structural, cryptographic-format, and security invariants.
    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(SchemaError::InvalidSchemaVersion {
                expected: MANIFEST_SCHEMA_VERSION.to_string(),
                actual: self.schema_version.clone(),
            });
        }
        if !namespace_regex().is_match(&self.id.namespace) {
            return Err(SchemaError::InvalidIdentifier {
                field: "id.namespace",
                value: self.id.namespace.clone(),
            });
        }
        if !name_regex().is_match(&self.id.name) {
            return Err(SchemaError::InvalidIdentifier {
                field: "id.name",
                value: self.id.name.clone(),
            });
        }
        if !namespace_regex().is_match(&self.publisher.namespace) {
            return Err(SchemaError::InvalidIdentifier {
                field: "publisher.namespace",
                value: self.publisher.namespace.clone(),
            });
        }
        semver::Version::parse(&self.id.version)
            .map_err(|e| SchemaError::InvalidSemver(self.id.version.clone(), e.to_string()))?;

        if let Some(base) = &self.provenance.base_model_digest {
            if !prefixed_digest_regex().is_match(base) {
                return Err(SchemaError::InvalidDigest {
                    field: "provenance.base_model_digest".to_string(),
                    value: base.clone(),
                });
            }
        }
        if let Some(lic_sha) = &self.license.license_file_sha256 {
            if !hex64_regex().is_match(lic_sha) {
                return Err(SchemaError::InvalidDigest {
                    field: "license.license_file_sha256".to_string(),
                    value: lic_sha.clone(),
                });
            }
        }

        if self.artifacts.is_empty() {
            return Err(SchemaError::EmptyArtifacts);
        }

        let mut seen_paths = HashSet::with_capacity(self.artifacts.len());
        let mut total_size: u64 = 0;

        for artifact in &self.artifacts {
            validate_artifact_path(&artifact.path)?;
            if !seen_paths.insert(artifact.path.as_str()) {
                return Err(SchemaError::DuplicateArtifactPath(artifact.path.clone()));
            }
            total_size = total_size
                .checked_add(artifact.size_bytes)
                .ok_or(SchemaError::SizeOverflow)?;

            if !hex64_regex().is_match(&artifact.digests.blake3) {
                return Err(SchemaError::InvalidDigest {
                    field: format!("artifacts[{}].digests.blake3", artifact.path),
                    value: artifact.digests.blake3.clone(),
                });
            }
            if !hex64_regex().is_match(&artifact.digests.sha256) {
                return Err(SchemaError::InvalidDigest {
                    field: format!("artifacts[{}].digests.sha256", artifact.path),
                    value: artifact.digests.sha256.clone(),
                });
            }
            if let Some(bao) = &artifact.digests.blake3_bao_root {
                if !hex64_regex().is_match(bao) {
                    return Err(SchemaError::InvalidDigest {
                        field: format!("artifacts[{}].digests.blake3_bao_root", artifact.path),
                        value: bao.clone(),
                    });
                }
            }
            if let Some(shard) = &artifact.shard {
                if shard.index == 0 || shard.total == 0 || shard.index > shard.total {
                    return Err(SchemaError::InvalidShard {
                        path: artifact.path.clone(),
                        index: shard.index,
                        total: shard.total,
                    });
                }
            }
        }

        let computed_count = self.artifacts.len() as u64;
        if self.totals.artifact_count != computed_count {
            return Err(SchemaError::TotalsMismatch {
                field: "totals.artifact_count",
                declared: self.totals.artifact_count,
                computed: computed_count,
            });
        }
        if self.totals.total_size_bytes != total_size {
            return Err(SchemaError::TotalsMismatch {
                field: "totals.total_size_bytes",
                declared: self.totals.total_size_bytes,
                computed: total_size,
            });
        }

        if let Some(lic_path) = &self.license.license_file_path {
            if !seen_paths.contains(lic_path.as_str()) {
                return Err(SchemaError::MissingReferencedArtifact {
                    field: "license.license_file_path",
                    path: lic_path.clone(),
                });
            }
        }
        if let Some(card_path) = &self.model_card.artifact_path {
            if !seen_paths.contains(card_path.as_str()) {
                return Err(SchemaError::MissingReferencedArtifact {
                    field: "model_card.artifact_path",
                    path: card_path.clone(),
                });
            }
        }

        Ok(())
    }
}
