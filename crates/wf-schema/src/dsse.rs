use serde::{Deserialize, Serialize};

pub const PAYLOAD_TYPE_MANIFEST: &str = "application/vnd.weightforge.manifest.v1+json";
pub const PAYLOAD_TYPE_SOURCES: &str = "application/vnd.weightforge.sources.v1+json";
pub const PAYLOAD_TYPE_ATTESTATION: &str = "application/vnd.weightforge.attestation.v1+json";
pub const PAYLOAD_TYPE_NAMESPACE_TRUST: &str =
    "application/vnd.weightforge.namespace-trust.v1+json";
pub const PAYLOAD_TYPE_DENYLIST: &str = "application/vnd.weightforge.denylist.v1+json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DsseEnvelopeV1 {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DsseSignature {
    pub keyid: String,
    pub sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_chain_pem: Option<String>,
}
