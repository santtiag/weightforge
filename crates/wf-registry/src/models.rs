use serde::{Deserialize, Serialize};
use wf_schema::DsseEnvelopeV1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub node_id: String,
    pub ipfs_connected: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SearchQuery {
    pub q: Option<String>,
    pub namespace: Option<String>,
    pub license_category: Option<String>,
    pub format: Option<String>,
    pub runtime: Option<String>,
    #[serde(default)]
    pub safe_only: bool,
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResponse {
    pub items: Vec<ModelSummary>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelSummary {
    pub namespace: String,
    pub name: String,
    pub latest_version: String,
    pub latest_digest: String,
    pub license_spdx: String,
    pub license_category: String,
    pub parameter_count: u64,
    pub formats: Vec<String>,
    pub trust_tier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelDetail {
    pub namespace: String,
    pub name: String,
    pub releases: Vec<ReleaseListItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseListItem {
    pub version: String,
    pub manifest_digest: String,
    pub created_at: String,
    pub total_size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishReleaseResponse {
    pub manifest_digest: String,
    pub ipfs_cid: Option<String>,
    pub log_index: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseResolution {
    pub manifest_digest: String,
    pub trust_tier: String,
    pub ipfs_cid: Option<String>,
    pub envelope: DsseEnvelopeV1,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourcesResponse {
    pub manifest_digest: String,
    pub bundles: Vec<DsseEnvelopeV1>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationsResponse {
    pub subject_digest: String,
    pub attestations: Vec<DsseEnvelopeV1>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransparencyLogEntry {
    pub index: i64,
    pub timestamp: String,
    pub entry_type: String,
    pub digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationLogResponse {
    pub entries: Vec<TransparencyLogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransparencyCheckpoint {
    pub tree_size: u64,
    pub root_hash_blake3: String,
    pub timestamp: String,
    pub node_signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirrorInfo {
    pub mirror_id: String,
    pub base_url: String,
    pub region: String,
    pub is_private: bool,
    pub uptime_score: f64,
    pub poa_score: f64,
    pub avg_rtt_ms: f64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterMirrorRequest {
    pub mirror_id: String,
    pub base_url: String,
    pub region: String,
    #[serde(default)]
    pub is_private: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateMirrorPoaRequest {
    pub uptime_score: f64,
    pub poa_score: f64,
    pub avg_rtt_ms: f64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirrorsResponse {
    pub mirrors: Vec<MirrorInfo>,
}
