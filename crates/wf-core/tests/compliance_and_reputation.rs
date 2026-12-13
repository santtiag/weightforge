use wf_core::{
    ArchivistMetrics, MirrorMetrics, PublisherMetrics, ReputationTier, analyze_license_text,
    build_signed_compliance_attestation, generate_cyclonedx_ml_bom, generate_eu_ai_act_report,
    score_archivist, score_mirror, score_publisher,
};
use wf_crypto::{SigningKeypair, manifest_digest, verify_envelope};
use wf_schema::{CommercialUse, LicenseCategory, ModelManifestV1, PAYLOAD_TYPE_ATTESTATION};

fn load_vector(name: &str) -> ModelManifestV1 {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("spec/vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn license_analyzer_detects_llama_thresholds_apache_and_noncommercial() {
    let llama_text = "LLAMA 3.3 COMMUNITY LICENSE AGREEMENT. If you have greater than 700 million monthly active users, you must request a license. You will not use outputs to improve any other large language model. You must comply with the Acceptable Use Policy.";
    let res = analyze_license_text(llama_text);
    assert_eq!(res.detected_spdx, "LicenseRef-Llama-Community");
    assert_eq!(res.commercial_use, CommercialUse::Restricted);
    assert!(res.has_mau_or_revenue_threshold);
    assert!(res.synthetic_data_restricted);
    assert!(res.acceptable_use_policy_required);

    let apache = analyze_license_text("Apache License, Version 2.0, January 2004");
    assert_eq!(apache.detected_spdx, "Apache-2.0");
    assert_eq!(apache.detected_category, LicenseCategory::OsiApproved);
    assert_eq!(apache.commercial_use, CommercialUse::Allowed);

    let research = analyze_license_text("Licensed for non-commercial research purposes only.");
    assert_eq!(research.commercial_use, CommercialUse::Prohibited);
    assert_eq!(research.detected_category, LicenseCategory::ResearchOnly);
}

#[test]
fn eu_ai_act_report_cyclonedx_ml_bom_and_signed_attestation() {
    let manifest = load_vector("manifest_valid_safetensors.json");
    let digest = manifest_digest(&manifest).unwrap();

    let report = generate_eu_ai_act_report(&manifest, &digest, "verified_publisher", None);
    assert_eq!(report.overall_readiness, "ready");
    assert!(report.training_data_summary_status.starts_with("present"));
    assert!(!report.license_findings.is_empty());

    let bom = generate_cyclonedx_ml_bom(&manifest, &digest);
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert_eq!(bom["specVersion"], "1.6");
    assert_eq!(bom["components"].as_array().unwrap().len(), 4);

    let auditor_key = SigningKeypair::from_seed([0x51; 32]);
    let att_env = build_signed_compliance_attestation(&report, "EU Compliance Desk", &auditor_key)
        .expect("sign compliance attestation");
    let verified = verify_envelope(
        &att_env,
        PAYLOAD_TYPE_ATTESTATION,
        &[auditor_key.public_key()],
    )
    .expect("verify compliance attestation");
    assert_eq!(verified, vec![auditor_key.key_id()]);
}

#[test]
fn reputation_engine_scores_and_suspends_on_corruption() {
    let good_pub = score_publisher(PublisherMetrics {
        verified_releases: 12,
        revoked_keys: 0,
        unsafe_pickle_releases: 0,
        denylist_hits: 0,
    });
    assert_eq!(good_pub.tier, ReputationTier::Trusted);

    let bad_pub = score_publisher(PublisherMetrics {
        verified_releases: 10,
        revoked_keys: 0,
        unsafe_pickle_releases: 0,
        denylist_hits: 1,
    });
    assert_eq!(bad_pub.tier, ReputationTier::Suspended);

    let good_arch = score_archivist(ArchivistMetrics {
        quorum_agreements: 25,
        quorum_discrepancies: 0,
    });
    assert_eq!(good_arch.tier, ReputationTier::Trusted);

    let bad_mir = score_mirror(MirrorMetrics {
        poa_passed: 100,
        poa_failed: 0,
        corruption_strikes: 1,
        uptime_ratio: 1.0,
    });
    assert_eq!(bad_mir.tier, ReputationTier::Suspended);
}
