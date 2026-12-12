use chrono::{Duration, Utc};
use wf_crypto::{SigningKeypair, dual_digest, sign_jcs};
use wf_schema::{
    Artifact, ArtifactDigests, ArtifactRole, ArtifactSecurity, AssertionRole, CommercialUse,
    ComplianceMetadata, EuAiActCompliance, FormatSafety, KeyAlgorithm, LicenseCategory,
    LicenseInfo, LicenseRestrictions, MANIFEST_SCHEMA_VERSION, ModelCard, ModelId, ModelManifestV1,
    ModelMetadata, ModelTotals, NAMESPACE_TRUST_SCHEMA_VERSION, NamespaceTrustDocV1,
    PAYLOAD_TYPE_MANIFEST, PAYLOAD_TYPE_NAMESPACE_TRUST, Provenance, PublisherInfo,
    SyntheticDataPolicy, TrustKeyEntry,
};
use wf_storage::{ContentStore as _, LocalStore, export_bundle, import_bundle};

#[tokio::test]
async fn airgapped_bundle_export_import_and_tamper_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let store_src = LocalStore::open(dir.path().join("src_home")).await.unwrap();
    let store_dst = LocalStore::open(dir.path().join("airgap_home"))
        .await
        .unwrap();

    let weights = b"airgapped-verified-model-weights-9876543210";
    let d = dual_digest(weights);
    let manifest = ModelManifestV1 {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        id: ModelId {
            namespace: "airgap".to_string(),
            name: "offline-llm".to_string(),
            version: "1.0.0".to_string(),
            variant: None,
        },
        created_at: Utc::now(),
        publisher: PublisherInfo {
            entity: "Airgap Corp".to_string(),
            namespace: "airgap".to_string(),
            contact: None,
            assertion_role: AssertionRole::UpstreamPublisher,
        },
        model: ModelMetadata {
            family: "llama".to_string(),
            architecture: "Llama".to_string(),
            tasks: vec!["text-generation".to_string()],
            modalities_in: vec!["text".to_string()],
            modalities_out: vec!["text".to_string()],
            parameter_count: 1_000_000,
            precision: "bf16".to_string(),
            quantization: None,
            context_length: Some(4096),
            formats: vec!["safetensors".to_string()],
            compatible_runtimes: vec!["vllm".to_string()],
            languages: vec!["en".to_string()],
        },
        provenance: Provenance {
            base_model_digest: None,
            upstream_sources: vec![],
        },
        license: LicenseInfo {
            spdx_expression: "Apache-2.0".to_string(),
            category: LicenseCategory::OsiApproved,
            license_file_path: None,
            license_file_sha256: None,
            restrictions: LicenseRestrictions {
                commercial_use: CommercialUse::Allowed,
                threshold: None,
                maas_allowed: Some(true),
                synthetic_data_for_non_derivative_models: SyntheticDataPolicy::Allowed,
                acceptable_use_policy_required: false,
                attribution_required: true,
                geographic_restrictions: vec![],
            },
        },
        compliance: ComplianceMetadata {
            eu_ai_act: EuAiActCompliance {
                gpai_systemic_risk: Some(false),
                training_compute_flops: None,
                training_data_summary_artifact: None,
            },
        },
        model_card: ModelCard {
            artifact_path: None,
            summary: "Air-gapped test model".to_string(),
        },
        totals: ModelTotals {
            artifact_count: 1,
            total_size_bytes: weights.len() as u64,
        },
        artifacts: vec![Artifact {
            path: "model.safetensors".to_string(),
            size_bytes: weights.len() as u64,
            media_type: "application/vnd.safetensors".to_string(),
            role: ArtifactRole::Weights,
            shard: None,
            digests: ArtifactDigests {
                blake3: d.blake3.clone(),
                sha256: d.sha256.clone(),
                blake3_bao_root: None,
                bao_chunk_group_log: None,
                ipfs_cidv1: None,
            },
            security: ArtifactSecurity {
                format_safety: FormatSafety::SafeTensorFormat,
                contains_executable_code: false,
            },
        }],
    };

    let kp = SigningKeypair::from_seed([0x44; 32]);
    let pk = kp.public_key();
    let now = Utc::now();
    let key_entry = TrustKeyEntry {
        key_id: pk.key_id().to_string(),
        algorithm: KeyAlgorithm::Ed25519,
        public_key_b64: pk.to_base64(),
        not_before: now - Duration::hours(1),
        not_after: now + Duration::days(365),
    };
    let trust_doc = NamespaceTrustDocV1 {
        schema_version: NAMESPACE_TRUST_SCHEMA_VERSION.to_string(),
        namespace: "airgap".to_string(),
        version: 1,
        updated_at: now,
        expires_at: now + Duration::days(365),
        root_keys: vec![key_entry.clone()],
        publisher_keys: vec![key_entry],
        revoked_key_ids: vec![],
    };
    let trust_env = sign_jcs(PAYLOAD_TYPE_NAMESPACE_TRUST, &trust_doc, &kp).unwrap();
    let manifest_env = sign_jcs(PAYLOAD_TYPE_MANIFEST, &manifest, &kp).unwrap();

    let trust_file = dir.path().join("trust.env.json");
    std::fs::write(&trust_file, serde_json::to_string(&trust_env).unwrap()).unwrap();

    let staged = store_src.staging_path("blake3:init", &d.blake3).unwrap();
    std::fs::write(&staged, weights).unwrap();
    store_src
        .commit_staged_blob(&staged, &d.blake3, &d.sha256, weights.len() as u64)
        .await
        .unwrap();
    store_src
        .materialize_model(&manifest, Some(&manifest_env), "verified_publisher")
        .await
        .unwrap();

    // Export air-gapped bundle
    let tar_path = dir.path().join("offline-llm.wf.tar");
    let exp = export_bundle(
        &store_src,
        "airgap/offline-llm:1.0.0",
        &tar_path,
        Some(&trust_file),
    )
    .await
    .expect("export bundle");
    assert!(exp.included_trust_doc);
    assert_eq!(exp.artifact_count, 1);

    // Import into completely separate offline LocalStore with allow_unverified = false!
    let imp = import_bundle(&store_dst, &tar_path, false)
        .await
        .expect("verified offline import must succeed");
    assert_eq!(imp.trust_tier, "verified_publisher");
    assert_eq!(imp.blobs_imported, 1);
    store_dst
        .verify_installed_model("airgap/offline-llm:1.0.0")
        .await
        .expect("offline installed model verifies");

    // Tamper 1 byte inside the blob payload in the tar archive -> must fail & leave clean CAS
    let store_tamper = LocalStore::open(dir.path().join("tamper_home"))
        .await
        .unwrap();
    let mut tar_bytes = std::fs::read(&tar_path).unwrap();
    let needle = b"airgapped-verified-model-weights";
    let pos = tar_bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("find blob bytes in tar");
    tar_bytes[pos] ^= 0xFF;
    let bad_tar = dir.path().join("tampered.wf.tar");
    std::fs::write(&bad_tar, tar_bytes).unwrap();

    assert!(import_bundle(&store_tamper, &bad_tar, false).await.is_err());
    assert!(!store_tamper.has_blob(&d.blake3).unwrap());
}
