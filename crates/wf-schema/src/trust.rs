use crate::SchemaError;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

pub const NAMESPACE_TRUST_SCHEMA_VERSION: &str = "weightforge.namespace-trust/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceTrustDocV1 {
    pub schema_version: String,
    pub namespace: String,
    pub version: u64,
    pub updated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub root_keys: Vec<TrustKeyEntry>,
    pub publisher_keys: Vec<TrustKeyEntry>,
    pub revoked_key_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustKeyEntry {
    pub key_id: String,
    pub algorithm: KeyAlgorithm,
    pub public_key_b64: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyAlgorithm {
    #[serde(rename = "ed25519")]
    Ed25519,
    #[serde(rename = "ecdsa-p256-sigstore")]
    EcdsaP256Sigstore,
}

fn namespace_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9._-]{0,63}$").expect("valid regex"))
}

fn key_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^wfkey:(ed25519|ecdsa-p256):[a-f0-9]{32}$").expect("valid regex")
    })
}

impl NamespaceTrustDocV1 {
    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.schema_version != NAMESPACE_TRUST_SCHEMA_VERSION {
            return Err(SchemaError::InvalidSchemaVersion {
                expected: NAMESPACE_TRUST_SCHEMA_VERSION.to_string(),
                actual: self.schema_version.clone(),
            });
        }
        if !namespace_regex().is_match(&self.namespace) {
            return Err(SchemaError::InvalidIdentifier {
                field: "namespace",
                value: self.namespace.clone(),
            });
        }
        if self.version == 0 {
            return Err(SchemaError::InvalidIdentifier {
                field: "version",
                value: "0".to_string(),
            });
        }
        if self.expires_at <= self.updated_at {
            return Err(SchemaError::InvalidTimeWindow(
                "expires_at must be strictly after updated_at".to_string(),
            ));
        }
        if self.root_keys.is_empty() {
            return Err(SchemaError::EmptyCollection("root_keys"));
        }
        for key in self.root_keys.iter().chain(self.publisher_keys.iter()) {
            if !key_id_regex().is_match(&key.key_id) {
                return Err(SchemaError::InvalidIdentifier {
                    field: "key_id",
                    value: key.key_id.clone(),
                });
            }
            if key.not_after <= key.not_before {
                return Err(SchemaError::InvalidTimeWindow(format!(
                    "key {} not_after must be strictly after not_before",
                    key.key_id
                )));
            }
        }
        Ok(())
    }
}
