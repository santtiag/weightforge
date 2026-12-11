use crate::SchemaError;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

pub const SOURCES_SCHEMA_VERSION: &str = "weightforge.sources/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceBundleV1 {
    pub schema_version: String,
    pub manifest_digest: String,
    pub updated_at: DateTime<Utc>,
    pub sources: Vec<SourceLocator>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SourceLocator {
    Huggingface {
        id: String,
        repo_id: String,
        revision: String,
        #[serde(default)]
        endpoint: Option<String>,
    },
    Modelscope {
        id: String,
        repo_id: String,
        revision: String,
        #[serde(default)]
        endpoint: Option<String>,
    },
    Bittorrent {
        id: String,
        #[serde(default)]
        infohash_v1: Option<String>,
        #[serde(default)]
        infohash_v2: Option<String>,
        magnet_uri: String,
        trackers: Vec<String>,
        webseeds: Vec<String>,
    },
    Ipfs {
        id: String,
        root_cidv1: String,
        gateways: Vec<String>,
    },
    HttpMirror {
        id: String,
        mirror_id: String,
        base_url: String,
        layout: MirrorLayout,
        supports_range: bool,
        #[serde(default)]
        region: Option<String>,
    },
    S3 {
        id: String,
        endpoint: String,
        bucket: String,
        prefix: String,
        #[serde(default)]
        region: Option<String>,
        requester_pays: bool,
    },
    GitLfs {
        id: String,
        repo_url: String,
        commit_sha: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MirrorLayout {
    CasBlake3,
    CasSha256,
    PathTree,
}

fn blake3_prefixed_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^blake3:[a-f0-9]{64}$").expect("valid regex"))
}

impl SourceBundleV1 {
    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.schema_version != SOURCES_SCHEMA_VERSION {
            return Err(SchemaError::InvalidSchemaVersion {
                expected: SOURCES_SCHEMA_VERSION.to_string(),
                actual: self.schema_version.clone(),
            });
        }
        if !blake3_prefixed_regex().is_match(&self.manifest_digest) {
            return Err(SchemaError::InvalidDigest {
                field: "manifest_digest".to_string(),
                value: self.manifest_digest.clone(),
            });
        }
        if self.sources.is_empty() {
            return Err(SchemaError::EmptyCollection("sources"));
        }
        Ok(())
    }
}
