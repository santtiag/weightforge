//! Automated license restriction analyzer, EU AI Act Art. 53 dossier generator,
//! and CycloneDX 1.6 ML-BOM exporter.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use wf_crypto::{SigningKeypair, sign_jcs};
use wf_schema::{
    AttestationIssuer, AttestationType, AttestationV1, CommercialUse, DsseEnvelopeV1, IssuerRole,
    LicenseCategory, ModelManifestV1, PAYLOAD_TYPE_ATTESTATION, SyntheticDataPolicy,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseAnalysis {
    pub detected_spdx: String,
    pub detected_category: LicenseCategory,
    pub commercial_use: CommercialUse,
    pub has_mau_or_revenue_threshold: bool,
    pub maas_restricted: bool,
    pub synthetic_data_restricted: bool,
    pub acceptable_use_policy_required: bool,
    pub geographic_restrictions_detected: bool,
    pub findings: Vec<String>,
}

/// Analyzes raw license text to detect SPDX family and commercial/usage restrictions.
pub fn analyze_license_text(raw_text: &str) -> LicenseAnalysis {
    let lower = raw_text.to_lowercase();
    let mut findings = Vec::new();

    let (detected_spdx, mut detected_category, mut commercial_use) =
        if lower.contains("apache license") && lower.contains("version 2.0") {
            (
                "Apache-2.0".to_string(),
                LicenseCategory::OsiApproved,
                CommercialUse::Allowed,
            )
        } else if lower.contains("permission is hereby granted, free of charge")
            && lower.contains("the software is provided \"as is\"")
        {
            (
                "MIT".to_string(),
                LicenseCategory::OsiApproved,
                CommercialUse::Allowed,
            )
        } else if lower.contains("llama") && lower.contains("community license") {
            (
                "LicenseRef-Llama-Community".to_string(),
                LicenseCategory::SourceAvailableRestricted,
                CommercialUse::Restricted,
            )
        } else if lower.contains("openrail") || lower.contains("responsible ai license") {
            (
                "LicenseRef-OpenRAIL".to_string(),
                LicenseCategory::Rail,
                CommercialUse::Restricted,
            )
        } else if lower.contains("creative commons") && lower.contains("noncommercial") {
            (
                "CC-BY-NC-4.0".to_string(),
                LicenseCategory::ResearchOnly,
                CommercialUse::Prohibited,
            )
        } else {
            (
                "LicenseRef-Custom".to_string(),
                LicenseCategory::Custom,
                CommercialUse::Unknown,
            )
        };

    let has_mau_or_revenue_threshold = lower.contains("monthly active users")
        || lower.contains("700 million")
        || lower.contains("revenue threshold")
        || lower.contains("annual gross revenue");
    if has_mau_or_revenue_threshold {
        findings.push(
            "Detected MAU or revenue threshold clause requiring separate commercial license"
                .to_string(),
        );
        if commercial_use == CommercialUse::Allowed || commercial_use == CommercialUse::Unknown {
            commercial_use = CommercialUse::Restricted;
        }
    }

    let maas_restricted = lower.contains("model-as-a-service")
        || lower.contains("hosted service restriction")
        || lower.contains("may not offer the model as a hosted");
    if maas_restricted {
        findings.push("Detected Model-as-a-Service (MaaS) hosting restriction".to_string());
    }

    let synthetic_data_restricted = lower.contains("improve any other large language model")
        || lower.contains("train another model")
        || lower.contains("competing model")
        || lower.contains("distill into another");
    if synthetic_data_restricted {
        findings.push(
            "Detected restriction on using outputs/synthetic data to train non-derivative models"
                .to_string(),
        );
    }

    let acceptable_use_policy_required =
        lower.contains("acceptable use policy") || lower.contains("use-based restrictions");
    if acceptable_use_policy_required {
        findings.push("Acceptable Use Policy (AUP) compliance is mandatory".to_string());
    }

    let geographic_restrictions_detected = lower.contains("european union")
        && (lower.contains("not granted") || lower.contains("restricted territory"));
    if geographic_restrictions_detected {
        findings.push("Detected geographic/jurisdictional usage restriction".to_string());
    }

    if lower.contains("non-commercial")
        || lower.contains("noncommercial")
        || lower.contains("research purposes only")
    {
        commercial_use = CommercialUse::Prohibited;
        detected_category = LicenseCategory::ResearchOnly;
        findings.push("Non-commercial / research-only restriction detected".to_string());
    }

    LicenseAnalysis {
        detected_spdx,
        detected_category,
        commercial_use,
        has_mau_or_revenue_threshold,
        maas_restricted,
        synthetic_data_restricted,
        acceptable_use_policy_required,
        geographic_restrictions_detected,
        findings,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EuAiActComplianceReport {
    pub report_schema: String,
    pub generated_at: String,
    pub model_ref: String,
    pub manifest_digest: String,
    pub trust_tier: String,
    pub gpai_systemic_risk: String,
    pub training_data_summary_status: String,
    pub license_spdx: String,
    pub license_findings: Vec<String>,
    pub security_findings: Vec<String>,
    pub overall_readiness: String,
}

/// Generates an EU AI Act Article 53(1)(d) GPAI readiness & risk report from a verified manifest.
pub fn generate_eu_ai_act_report(
    manifest: &ModelManifestV1,
    manifest_digest: &str,
    trust_tier: &str,
    license_text: Option<&str>,
) -> EuAiActComplianceReport {
    let mut license_findings = Vec::new();
    let mut security_findings = Vec::new();

    if manifest.license.restrictions.commercial_use == CommercialUse::Prohibited {
        license_findings.push("Commercial deployment prohibited by license".to_string());
    } else if manifest.license.restrictions.commercial_use == CommercialUse::Restricted {
        license_findings
            .push("Commercial deployment subject to license conditions/thresholds".to_string());
    }
    if let Some(th) = &manifest.license.restrictions.threshold {
        license_findings.push(format!(
            "Threshold clause ({}): limit {} {}",
            th.clause_ref, th.limit, th.metric
        ));
    }
    if manifest
        .license
        .restrictions
        .synthetic_data_for_non_derivative_models
        == SyntheticDataPolicy::Prohibited
    {
        license_findings
            .push("Synthetic data prohibited for training non-derivative models".to_string());
    }
    if manifest.license.restrictions.acceptable_use_policy_required {
        license_findings.push("Acceptable Use Policy compliance required".to_string());
    }
    if let Some(raw) = license_text {
        let analyzed = analyze_license_text(raw);
        for f in analyzed.findings {
            if !license_findings.contains(&f) {
                license_findings.push(f);
            }
        }
    }

    if manifest.has_unsafe_formats() {
        security_findings.push(
            "HIGH RISK: Model contains unsafe_pickle weight artifacts (arbitrary code execution risk)"
                .to_string(),
        );
    }
    if manifest
        .artifacts
        .iter()
        .any(|a| a.security.contains_executable_code)
    {
        security_findings.push("Model declares artifacts containing executable code".to_string());
    }
    if trust_tier == "unverified" {
        security_findings
            .push("Release lacks verified publisher or archivist quorum signature".to_string());
    }

    let gpai_systemic_risk = match manifest.compliance.eu_ai_act.gpai_systemic_risk {
        Some(true) => "systemic_risk_gpai_art_51".to_string(),
        Some(false) => "standard_gpai_art_53".to_string(),
        None => "undeclared".to_string(),
    };

    let training_data_summary_status =
        match &manifest.compliance.eu_ai_act.training_data_summary_artifact {
            Some(path) => format!("present ({path})"),
            None => "missing_art_53_1_d_summary".to_string(),
        };

    let overall_readiness = if manifest.has_unsafe_formats()
        || manifest.license.restrictions.commercial_use == CommercialUse::Prohibited
    {
        "blocked"
    } else if manifest
        .compliance
        .eu_ai_act
        .training_data_summary_artifact
        .is_none()
        || trust_tier == "unverified"
    {
        "action_required"
    } else {
        "ready"
    };

    EuAiActComplianceReport {
        report_schema: "weightforge.eu-ai-act-report/v1".to_string(),
        generated_at: Utc::now().to_rfc3339(),
        model_ref: format!(
            "{}/{}:{}",
            manifest.id.namespace, manifest.id.name, manifest.id.version
        ),
        manifest_digest: manifest_digest.to_string(),
        trust_tier: trust_tier.to_string(),
        gpai_systemic_risk,
        training_data_summary_status,
        license_spdx: manifest.license.spdx_expression.clone(),
        license_findings,
        security_findings,
        overall_readiness: overall_readiness.to_string(),
    }
}

/// Exports a CycloneDX 1.6 ML-BOM JSON document for supply-chain and compliance tooling.
pub fn generate_cyclonedx_ml_bom(manifest: &ModelManifestV1, manifest_digest: &str) -> Value {
    let subcomponents: Vec<Value> = manifest
        .artifacts
        .iter()
        .map(|a| {
            json!({
                "type": "data",
                "name": a.path,
                "mime-type": a.media_type,
                "hashes": [
                    { "alg": "SHA-256", "content": a.digests.sha256 },
                    { "alg": "BLAKE3", "content": a.digests.blake3 }
                ],
                "properties": [
                    { "name": "weightforge:role", "value": format!("{:?}", a.role) },
                    { "name": "weightforge:size_bytes", "value": a.size_bytes.to_string() },
                    { "name": "weightforge:format_safety", "value": format!("{:?}", a.security.format_safety) }
                ]
            })
        })
        .collect();

    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": Utc::now().to_rfc3339(),
            "tools": [{ "vendor": "WeightForge", "name": "weightforge", "version": env!("CARGO_PKG_VERSION") }],
            "component": {
                "type": "machine-learning-model",
                "group": manifest.id.namespace,
                "name": manifest.id.name,
                "version": manifest.id.version,
                "bom-ref": manifest_digest,
                "licenses": [{ "expression": manifest.license.spdx_expression }],
                "modelCard": {
                    "modelParameters": {
                        "architectureFamily": manifest.model.family,
                        "modelArchitecture": manifest.model.architecture,
                        "task": manifest.model.tasks.join(", ")
                    },
                    "considerations": {
                        "useCases": manifest.model.tasks
                    }
                }
            }
        },
        "components": subcomponents
    })
}

/// Wraps an `EuAiActComplianceReport` inside a DSSE-signed `AttestationV1` (`compliance_assessment`).
pub fn build_signed_compliance_attestation(
    report: &EuAiActComplianceReport,
    auditor_entity: &str,
    key: &SigningKeypair,
) -> Result<DsseEnvelopeV1, String> {
    let val = serde_json::to_value(report).map_err(|e| e.to_string())?;
    let claims: Map<String, Value> = val
        .as_object()
        .cloned()
        .ok_or_else(|| "report must serialize to JSON object".to_string())?;

    let att = AttestationV1 {
        schema_version: wf_schema::attestation::ATTESTATION_SCHEMA_VERSION.to_string(),
        subject_digest: report.manifest_digest.clone(),
        attestation_type: AttestationType::ComplianceAssessment,
        issued_at: Utc::now(),
        issuer: AttestationIssuer {
            entity: auditor_entity.to_string(),
            key_id: key.key_id(),
            role: IssuerRole::ComplianceAuditor,
        },
        claims,
    };
    att.validate().map_err(|e| e.to_string())?;
    sign_jcs(PAYLOAD_TYPE_ATTESTATION, &att, key).map_err(|e| e.to_string())
}
