use crate::SchemaError;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::sync::OnceLock;

pub const ATTESTATION_SCHEMA_VERSION: &str = "weightforge.attestation/v1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationV1 {
    pub schema_version: String,
    pub subject_digest: String,
    pub attestation_type: AttestationType,
    pub issued_at: DateTime<Utc>,
    pub issuer: AttestationIssuer,
    pub claims: Map<String, Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationType {
    ArchivistWitness,
    SecurityScan,
    EnterpriseApproval,
    ComplianceAssessment,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationIssuer {
    pub entity: String,
    pub key_id: String,
    pub role: IssuerRole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssuerRole {
    Archivist,
    SecurityScanner,
    EnterpriseApprover,
    ComplianceAuditor,
}

fn blake3_prefixed_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^blake3:[a-f0-9]{64}$").expect("valid regex"))
}

fn key_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^wfkey:(ed25519|ecdsa-p256):[a-f0-9]{32}$").expect("valid regex")
    })
}

impl AttestationV1 {
    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.schema_version != ATTESTATION_SCHEMA_VERSION {
            return Err(SchemaError::InvalidSchemaVersion {
                expected: ATTESTATION_SCHEMA_VERSION.to_string(),
                actual: self.schema_version.clone(),
            });
        }
        if !blake3_prefixed_regex().is_match(&self.subject_digest) {
            return Err(SchemaError::InvalidDigest {
                field: "subject_digest".to_string(),
                value: self.subject_digest.clone(),
            });
        }
        if !key_id_regex().is_match(&self.issuer.key_id) {
            return Err(SchemaError::InvalidIdentifier {
                field: "issuer.key_id",
                value: self.issuer.key_id.clone(),
            });
        }
        if self.claims.is_empty() {
            return Err(SchemaError::EmptyCollection("claims"));
        }
        Ok(())
    }
}
