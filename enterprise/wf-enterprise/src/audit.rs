//! Tamper-evident, BLAKE3 hash-chained Enterprise Audit Log.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use wf_crypto::{SigningKeypair, sign_jcs};
use wf_schema::DsseEnvelopeV1;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum AuditChainError {
    #[error("prev_hash broken at sequence {seq}: expected {expected}, got {actual}")]
    BrokenLink {
        seq: u64,
        expected: String,
        actual: String,
    },
    #[error("entry_hash tampered at sequence {seq}: expected {expected}, got {actual}")]
    TamperedEntry {
        seq: u64,
        expected: String,
        actual: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp: String,
    pub actor_sub: String,
    pub action: String,
    pub resource: String,
    pub outcome: String,
    pub details: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl AuditEntry {
    #[allow(clippy::too_many_arguments)]
    fn compute_hash(
        seq: u64,
        timestamp: &str,
        actor_sub: &str,
        action: &str,
        resource: &str,
        outcome: &str,
        details: &str,
        prev_hash: &str,
    ) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"weightforge.audit.v1:");
        h.update(&seq.to_be_bytes());
        h.update(timestamp.as_bytes());
        h.update(b"|");
        h.update(actor_sub.as_bytes());
        h.update(b"|");
        h.update(action.as_bytes());
        h.update(b"|");
        h.update(resource.as_bytes());
        h.update(b"|");
        h.update(outcome.as_bytes());
        h.update(b"|");
        h.update(details.as_bytes());
        h.update(b"|");
        h.update(prev_hash.as_bytes());
        h.finalize().to_hex().to_string()
    }
}

#[derive(Debug, Clone, Default)]
pub struct ImmutableAuditLog {
    entries: Vec<AuditEntry>,
}

impl ImmutableAuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(
        &mut self,
        actor_sub: &str,
        action: &str,
        resource: &str,
        outcome: &str,
        details: &str,
    ) -> &AuditEntry {
        let seq = (self.entries.len() as u64) + 1;
        let prev_hash = self
            .entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        let timestamp = Utc::now().to_rfc3339();
        let entry_hash = AuditEntry::compute_hash(
            seq, &timestamp, actor_sub, action, resource, outcome, details, &prev_hash,
        );

        self.entries.push(AuditEntry {
            seq,
            timestamp,
            actor_sub: actor_sub.to_string(),
            action: action.to_string(),
            resource: resource.to_string(),
            outcome: outcome.to_string(),
            details: details.to_string(),
            prev_hash,
            entry_hash,
        });
        self.entries.last().expect("just pushed")
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    pub fn entries_mut(&mut self) -> &mut [AuditEntry] {
        &mut self.entries
    }

    /// Recomputes every entry hash and verifies every link back to the genesis hash.
    pub fn verify_chain(&self) -> Result<usize, AuditChainError> {
        let mut expected_prev = GENESIS_HASH.to_string();
        for entry in &self.entries {
            if entry.prev_hash != expected_prev {
                return Err(AuditChainError::BrokenLink {
                    seq: entry.seq,
                    expected: expected_prev,
                    actual: entry.prev_hash.clone(),
                });
            }
            let recomputed = AuditEntry::compute_hash(
                entry.seq,
                &entry.timestamp,
                &entry.actor_sub,
                &entry.action,
                &entry.resource,
                &entry.outcome,
                &entry.details,
                &entry.prev_hash,
            );
            if recomputed != entry.entry_hash {
                return Err(AuditChainError::TamperedEntry {
                    seq: entry.seq,
                    expected: recomputed,
                    actual: entry.entry_hash.clone(),
                });
            }
            expected_prev = entry.entry_hash.clone();
        }
        Ok(self.entries.len())
    }

    /// Exports the verified audit log inside a DSSE-signed JSON envelope.
    pub fn export_signed(&self, key: &SigningKeypair) -> Result<DsseEnvelopeV1, String> {
        self.verify_chain().map_err(|e| e.to_string())?;
        sign_jcs(
            "application/vnd.weightforge.enterprise-audit.v1+json",
            &self.entries,
            key,
        )
        .map_err(|e| e.to_string())
    }
}
