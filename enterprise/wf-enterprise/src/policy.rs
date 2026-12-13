//! Enterprise Model Governance Policy Engine & Internal Approval Registry.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use wf_schema::{CommercialUse, DenylistV1, LicenseCategory, ModelManifestV1};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnterprisePolicy {
    pub allowed_license_categories: Vec<LicenseCategory>,
    pub denied_spdx: Vec<String>,
    pub deny_unsafe_pickle: bool,
    pub require_verified_publisher: bool,
    pub require_internal_approval: bool,
    pub require_eu_ai_act_summary: bool,
    pub blocked_namespaces: Vec<String>,
}

impl Default for EnterprisePolicy {
    fn default() -> Self {
        Self {
            allowed_license_categories: vec![
                LicenseCategory::OsiApproved,
                LicenseCategory::SourceAvailableRestricted,
            ],
            denied_spdx: vec![],
            deny_unsafe_pickle: true,
            require_verified_publisher: true,
            require_internal_approval: true,
            require_eu_ai_act_summary: false,
            blocked_namespaces: vec![],
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ApprovalStore {
    approved_digests: HashSet<String>,
}

impl ApprovalStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn approve(&mut self, manifest_digest: &str) {
        self.approved_digests.insert(manifest_digest.to_string());
    }

    pub fn revoke(&mut self, manifest_digest: &str) {
        self.approved_digests.remove(manifest_digest);
    }

    pub fn is_approved(&self, manifest_digest: &str) -> bool {
        self.approved_digests.contains(manifest_digest)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyViolation {
    pub rule: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub allowed: bool,
    pub violations: Vec<PolicyViolation>,
}

/// Evaluates an enterprise governance policy against a verified manifest, trust tier,
/// internal approval store, and optional signed hash denylist.
pub fn evaluate_policy(
    manifest: &ModelManifestV1,
    manifest_digest: &str,
    trust_tier: &str,
    policy: &EnterprisePolicy,
    approvals: &ApprovalStore,
    denylist: Option<&DenylistV1>,
) -> PolicyDecision {
    let mut violations = Vec::new();

    if let Some(dl) = denylist
        && let Some(hit) = dl.match_manifest(manifest_digest, manifest)
    {
        violations.push(PolicyViolation {
            rule: "denylist".to_string(),
            message: format!(
                "Blocked by {} ({:?}): {}",
                dl.authority, hit.reason_code, hit.summary
            ),
        });
    }

    if policy
        .blocked_namespaces
        .iter()
        .any(|ns| ns == &manifest.id.namespace)
    {
        violations.push(PolicyViolation {
            rule: "blocked_namespace".to_string(),
            message: format!("Namespace '{}' is blocked by policy", manifest.id.namespace),
        });
    }

    if policy.deny_unsafe_pickle && manifest.has_unsafe_formats() {
        violations.push(PolicyViolation {
            rule: "deny_unsafe_pickle".to_string(),
            message: "Model contains unsafe_pickle weight artifacts".to_string(),
        });
    }

    if policy.require_verified_publisher && trust_tier != "verified_publisher" {
        violations.push(PolicyViolation {
            rule: "require_verified_publisher".to_string(),
            message: format!("Trust tier '{trust_tier}' does not satisfy verified_publisher"),
        });
    }

    if !policy
        .allowed_license_categories
        .contains(&manifest.license.category)
    {
        violations.push(PolicyViolation {
            rule: "allowed_license_categories".to_string(),
            message: format!(
                "License category '{:?}' is not permitted",
                manifest.license.category
            ),
        });
    }

    if manifest.license.restrictions.commercial_use == CommercialUse::Prohibited {
        violations.push(PolicyViolation {
            rule: "commercial_use_prohibited".to_string(),
            message: "License prohibits commercial use".to_string(),
        });
    }

    if policy
        .denied_spdx
        .iter()
        .any(|s| s.eq_ignore_ascii_case(&manifest.license.spdx_expression))
    {
        violations.push(PolicyViolation {
            rule: "denied_spdx".to_string(),
            message: format!(
                "SPDX expression '{}' is explicitly denied",
                manifest.license.spdx_expression
            ),
        });
    }

    if policy.require_eu_ai_act_summary
        && manifest
            .compliance
            .eu_ai_act
            .training_data_summary_artifact
            .is_none()
    {
        violations.push(PolicyViolation {
            rule: "require_eu_ai_act_summary".to_string(),
            message: "Missing EU AI Act Art. 53(1)(d) training data summary artifact".to_string(),
        });
    }

    if policy.require_internal_approval && !approvals.is_approved(manifest_digest) {
        violations.push(PolicyViolation {
            rule: "require_internal_approval".to_string(),
            message: format!(
                "Model digest '{manifest_digest}' has not received internal compliance approval"
            ),
        });
    }

    PolicyDecision {
        allowed: violations.is_empty(),
        violations,
    }
}
