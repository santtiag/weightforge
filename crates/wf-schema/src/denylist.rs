use crate::{ModelManifestV1, SchemaError};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

pub const DENYLIST_SCHEMA_VERSION: &str = "weightforge.denylist/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenylistV1 {
    pub schema_version: String,
    pub version: u64,
    pub authority: String,
    pub updated_at: DateTime<Utc>,
    pub entries: Vec<DenylistEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenylistEntry {
    pub digest: String,
    pub target_kind: DenylistTargetKind,
    pub reason_code: DenylistReasonCode,
    pub summary: String,
    pub effective_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenylistTargetKind {
    Manifest,
    ArtifactBlake3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenylistReasonCode {
    Csam,
    Malware,
    LegalTakedown,
    CriticalVulnerability,
}

fn denylist_digest_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(blake3:)?[a-f0-9]{64}$").expect("valid regex"))
}

impl DenylistV1 {
    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.schema_version != DENYLIST_SCHEMA_VERSION {
            return Err(SchemaError::InvalidSchemaVersion {
                expected: DENYLIST_SCHEMA_VERSION.to_string(),
                actual: self.schema_version.clone(),
            });
        }
        if self.version == 0 {
            return Err(SchemaError::InvalidIdentifier {
                field: "version",
                value: "0".to_string(),
            });
        }
        if self.authority.trim().is_empty() {
            return Err(SchemaError::InvalidIdentifier {
                field: "authority",
                value: self.authority.clone(),
            });
        }
        for entry in &self.entries {
            if !denylist_digest_regex().is_match(&entry.digest) {
                return Err(SchemaError::InvalidDigest {
                    field: "entries[].digest".to_string(),
                    value: entry.digest.clone(),
                });
            }
        }
        Ok(())
    }

    /// Checks whether a `manifest_digest` or any artifact `blake3` digest matches an active denylist entry.
    pub fn match_manifest(
        &self,
        manifest_digest: &str,
        manifest: &ModelManifestV1,
    ) -> Option<&DenylistEntry> {
        let bare_manifest = manifest_digest
            .strip_prefix("blake3:")
            .unwrap_or(manifest_digest);
        for entry in &self.entries {
            let entry_bare = entry
                .digest
                .strip_prefix("blake3:")
                .unwrap_or(&entry.digest);
            match entry.target_kind {
                DenylistTargetKind::Manifest => {
                    if entry_bare == bare_manifest {
                        return Some(entry);
                    }
                }
                DenylistTargetKind::ArtifactBlake3 => {
                    if manifest
                        .artifacts
                        .iter()
                        .any(|a| a.digests.blake3 == entry_bare)
                    {
                        return Some(entry);
                    }
                }
            }
        }
        None
    }
}
