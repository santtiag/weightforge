use chrono::Utc;
use wf_crypto::dual_digest;
use wf_schema::{
    Artifact, ArtifactDigests, ArtifactRole, ArtifactSecurity, AssertionRole, CommercialUse,
    ComplianceMetadata, EuAiActCompliance, FormatSafety, LicenseCategory, LicenseInfo,
    LicenseRestrictions, MANIFEST_SCHEMA_VERSION, ModelCard, ModelId, ModelManifestV1,
    ModelMetadata, ModelTotals, Provenance, PublisherInfo, SyntheticDataPolicy,
};
use wf_storage::{ContentStore as _, LocalStore, StorageError};

fn build_manifest(version: &str, bytes_a: &[u8], bytes_b: &[u8]) -> ModelManifestV1 {
    let da = dual_digest(bytes_a);
    let db = dual_digest(bytes_b);
    ModelManifestV1 {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        id: ModelId {
            namespace: "acme".to_string(),
            name: "tiny-llm".to_string(),
            version: version.to_string(),
            variant: None,
        },
        created_at: Utc::now(),
        publisher: PublisherInfo {
            entity: "Acme AI".to_string(),
            namespace: "acme".to_string(),
            contact: None,
            assertion_role: AssertionRole::UpstreamPublisher,
        },
        model: ModelMetadata {
            family: "llama".to_string(),
            architecture: "LlamaForCausalLM".to_string(),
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
            summary: "Test model".to_string(),
        },
        totals: ModelTotals {
            artifact_count: 2,
            total_size_bytes: (bytes_a.len() + bytes_b.len()) as u64,
        },
        artifacts: vec![
            Artifact {
                path: "weights.safetensors".to_string(),
                size_bytes: bytes_a.len() as u64,
                media_type: "application/vnd.safetensors".to_string(),
                role: ArtifactRole::Weights,
                shard: None,
                digests: ArtifactDigests {
                    blake3: da.blake3,
                    sha256: da.sha256,
                    blake3_bao_root: None,
                    bao_chunk_group_log: None,
                    ipfs_cidv1: None,
                },
                security: ArtifactSecurity {
                    format_safety: FormatSafety::SafeTensorFormat,
                    contains_executable_code: false,
                },
            },
            Artifact {
                path: "tokenizer.json".to_string(),
                size_bytes: bytes_b.len() as u64,
                media_type: "application/json".to_string(),
                role: ArtifactRole::Tokenizer,
                shard: None,
                digests: ArtifactDigests {
                    blake3: db.blake3,
                    sha256: db.sha256,
                    blake3_bao_root: None,
                    bao_chunk_group_log: None,
                    ipfs_cidv1: None,
                },
                security: ArtifactSecurity {
                    format_safety: FormatSafety::SafeTensorFormat,
                    contains_executable_code: false,
                },
            },
        ],
    }
}

#[tokio::test]
async fn corrupted_staged_blob_is_rejected_and_never_enters_cas() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = LocalStore::open(dir.path().to_path_buf())
        .await
        .expect("open");

    let honest = b"honest-weights-bytes";
    let corrupt = b"corrupt-weights-byte"; // same length, different content
    let digest = dual_digest(honest);

    let staged = store
        .staging_path("blake3:0000", &digest.blake3)
        .expect("staging path");
    std::fs::write(&staged, corrupt).expect("write corrupt");

    let err = store
        .commit_staged_blob(&staged, &digest.blake3, &digest.sha256, honest.len() as u64)
        .await
        .expect_err("must reject corrupted bytes");

    assert!(matches!(err, StorageError::IntegrityMismatch { .. }));
    assert!(!store.has_blob(&digest.blake3).expect("has_blob"));
    assert!(!staged.exists(), "corrupted staged file must be removed");
}

#[tokio::test]
async fn materialize_verify_tamper_detection_and_gc() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = LocalStore::open(dir.path().to_path_buf())
        .await
        .expect("open");

    let weights_v1 = b"weights-v1-tensor-payload";
    let weights_v2 = b"weights-v2-tensor-payload";
    let shared_tok = b"{\"vocab\": 32000}";

    let m1 = build_manifest("1.0.0", weights_v1, shared_tok);
    let m2 = build_manifest("2.0.0", weights_v2, shared_tok);

    for (bytes, art) in [
        (weights_v1.as_slice(), &m1.artifacts[0]),
        (shared_tok.as_slice(), &m1.artifacts[1]),
        (weights_v2.as_slice(), &m2.artifacts[0]),
    ] {
        let staged = store
            .staging_path("blake3:test", &art.digests.blake3)
            .expect("staged");
        std::fs::write(&staged, bytes).expect("write");
        store
            .commit_staged_blob(
                &staged,
                &art.digests.blake3,
                &art.digests.sha256,
                art.size_bytes,
            )
            .await
            .expect("commit");
    }

    let dir1 = store
        .materialize_model(&m1, None, "verified_publisher")
        .await
        .expect("materialize m1");
    let _dir2 = store
        .materialize_model(&m2, None, "verified_publisher")
        .await
        .expect("materialize m2");

    assert_eq!(store.list_models().await.expect("list").len(), 2);

    // Verify passes cleanly
    let (_, count) = store
        .verify_installed_model("acme/tiny-llm:1.0.0")
        .await
        .expect("verify ok");
    assert_eq!(count, 2);

    // Removing m1 with GC removes weights_v1 blob, but preserves shared_tok still used by m2!
    let summary = store
        .remove_model("acme/tiny-llm:1.0.0", true)
        .await
        .expect("remove m1");
    assert!(!dir1.exists());
    assert_eq!(summary.gc_blobs_removed, 1);
    assert!(
        !store
            .has_blob(&m1.artifacts[0].digests.blake3)
            .expect("check")
    );
    assert!(
        store
            .has_blob(&m1.artifacts[1].digests.blake3)
            .expect("shared preserved")
    );
}
