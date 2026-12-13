use chrono::{Duration, Utc};
use ed25519_dalek::SigningKey;
use std::collections::HashSet;
use wf_crypto::{SigningKeypair, manifest_digest};
use wf_enterprise::{
    ApprovalStore, AuditChainError, AuthError, EnterprisePolicy, EnterpriseRole, ImmutableAuditLog,
    Permission, SsoClaims, compute_airgap_delta, evaluate_policy, has_permission, issue_eddsa_jwt,
    verify_eddsa_jwt,
};
use wf_schema::{
    DENYLIST_SCHEMA_VERSION, DenylistEntry, DenylistReasonCode, DenylistTargetKind, DenylistV1,
    FormatSafety, ModelManifestV1,
};

fn load_manifest(name: &str) -> ModelManifestV1 {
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
fn sso_eddsa_jwt_and_rbac_enforcement() {
    let now = Utc::now();
    let seed = [0x7Au8; 32];
    let vk = SigningKey::from_bytes(&seed).verifying_key();

    let claims = SsoClaims {
        iss: "https://idp.corp.example".to_string(),
        sub: "alice@corp.example".to_string(),
        aud: "weightforge-enterprise".to_string(),
        email: "alice@corp.example".to_string(),
        roles: vec![EnterpriseRole::ComplianceOfficer],
        nbf: (now - Duration::minutes(1)).timestamp(),
        exp: (now + Duration::hours(1)).timestamp(),
    };

    let jwt = issue_eddsa_jwt(&claims, seed);
    let verified = verify_eddsa_jwt(&jwt, &[vk], "weightforge-enterprise", now).expect("valid jwt");
    assert_eq!(verified.sub, "alice@corp.example");

    // Wrong audience rejected
    let err = verify_eddsa_jwt(&jwt, &[vk], "wrong-aud", now).expect_err("wrong aud");
    assert!(matches!(err, AuthError::AudienceMismatch { .. }));

    // Expired token rejected
    let err = verify_eddsa_jwt(
        &jwt,
        &[vk],
        "weightforge-enterprise",
        now + Duration::hours(2),
    )
    .expect_err("expired");
    assert!(matches!(err, AuthError::Expired(_)));

    // RBAC matrix check
    assert!(has_permission(
        EnterpriseRole::ComplianceOfficer,
        Permission::ApproveModel
    ));
    assert!(!has_permission(
        EnterpriseRole::Reader,
        Permission::PublishRelease
    ));
    assert!(has_permission(
        EnterpriseRole::Admin,
        Permission::ManageMirrors
    ));
}

#[test]
fn enterprise_policy_blocks_unapproved_pickle_and_denylisted_models() {
    let mut manifest = load_manifest("manifest_valid_gguf.json");
    let digest = manifest_digest(&manifest).unwrap();
    let policy = EnterprisePolicy::default();
    let mut approvals = ApprovalStore::new();

    // 1. Unapproved model fails
    let d1 = evaluate_policy(
        &manifest,
        &digest,
        "verified_publisher",
        &policy,
        &approvals,
        None,
    );
    assert!(!d1.allowed);
    assert!(
        d1.violations
            .iter()
            .any(|v| v.rule == "require_internal_approval")
    );

    // 2. Approved verified OSI model passes
    approvals.approve(&digest);
    let d2 = evaluate_policy(
        &manifest,
        &digest,
        "verified_publisher",
        &policy,
        &approvals,
        None,
    );
    assert!(d2.allowed);

    // 3. Denylisted model is blocked even if approved!
    let dl = DenylistV1 {
        schema_version: DENYLIST_SCHEMA_VERSION.to_string(),
        version: 1,
        authority: "Corp SecOps".to_string(),
        updated_at: Utc::now(),
        entries: vec![DenylistEntry {
            digest: digest.clone(),
            target_kind: DenylistTargetKind::Manifest,
            reason_code: DenylistReasonCode::CriticalVulnerability,
            summary: "CVE test".to_string(),
            effective_at: Utc::now(),
        }],
    };
    let d3 = evaluate_policy(
        &manifest,
        &digest,
        "verified_publisher",
        &policy,
        &approvals,
        Some(&dl),
    );
    assert!(!d3.allowed);
    assert!(d3.violations.iter().any(|v| v.rule == "denylist"));

    // 4. Unsafe pickle artifact is blocked
    manifest.artifacts[0].security.format_safety = FormatSafety::UnsafePickle;
    let d4 = evaluate_policy(
        &manifest,
        &digest,
        "verified_publisher",
        &policy,
        &approvals,
        None,
    );
    assert!(!d4.allowed);
    assert!(d4.violations.iter().any(|v| v.rule == "deny_unsafe_pickle"));
}

#[test]
fn immutable_audit_log_detects_historical_tampering() {
    let mut log = ImmutableAuditLog::new();
    log.record(
        "alice",
        "approve_model",
        "qwen/qwen2.5:1.0.0",
        "allowed",
        "ticket #42",
    );
    log.record(
        "bob",
        "pull_model",
        "qwen/qwen2.5:1.0.0",
        "allowed",
        "ci-runner-1",
    );
    log.record(
        "eve",
        "pull_model",
        "evil/pickle:0.1.0",
        "denied",
        "unsafe_pickle",
    );

    assert_eq!(log.verify_chain().expect("valid chain"), 3);

    let kp = SigningKeypair::from_seed([0x31; 32]);
    let signed = log.export_signed(&kp).expect("export signed audit log");
    assert_eq!(signed.signatures.len(), 1);

    // Mutate 1 field in historical entry #2 -> verify_chain MUST fail!
    log.entries_mut()[1].outcome = "tampered".to_string();
    let err = log.verify_chain().expect_err("tamper must be detected");
    assert!(matches!(err, AuditChainError::TamperedEntry { seq: 2, .. }));
}

#[test]
fn airgap_delta_planner_deduplicates_existing_and_shared_blobs() {
    let m1 = load_manifest("manifest_valid_gguf.json");
    let m2 = load_manifest("manifest_valid_safetensors.json");

    let mut existing = HashSet::new();
    // Pretend LICENSE blob of m1 is already in the air-gapped mirror
    existing.insert(m1.artifacts[1].digests.blake3.clone());

    let plan = compute_airgap_delta(&[m1.clone(), m2.clone()], &existing);
    assert_eq!(plan.models_included, 2);
    assert_eq!(plan.unique_blobs_to_transfer.len(), 5); // 1 from m1 + 4 from m2
    assert_eq!(plan.deduplicated_bytes_saved, m1.artifacts[1].size_bytes);
}
