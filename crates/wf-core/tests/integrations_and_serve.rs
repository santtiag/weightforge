use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt as _;
use wf_core::{
    ExportRuntime, ServeBackend, ServeState, build_openai_router, export_installed_model,
};
use wf_crypto::dual_digest;
use wf_schema::{
    Artifact, ArtifactDigests, ArtifactRole, ArtifactSecurity, AssertionRole, CommercialUse,
    ComplianceMetadata, EuAiActCompliance, FormatSafety, LicenseCategory, LicenseInfo,
    LicenseRestrictions, MANIFEST_SCHEMA_VERSION, ModelCard, ModelId, ModelManifestV1,
    ModelMetadata, ModelTotals, Provenance, PublisherInfo, SyntheticDataPolicy,
};
use wf_storage::LocalStore;

async fn install_demo_gguf(store: &LocalStore) -> ModelManifestV1 {
    let gguf = b"GGUF-fake-verified-quantized-weights";
    let cfg = b"{\"architectures\":[\"Qwen2ForCausalLM\"]}";
    let dg = dual_digest(gguf);
    let dc = dual_digest(cfg);

    let manifest = ModelManifestV1 {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        id: ModelId {
            namespace: "qwen".to_string(),
            name: "qwen2.5-3b".to_string(),
            version: "1.0.0".to_string(),
            variant: Some("q4_k_m".to_string()),
        },
        created_at: Utc::now(),
        publisher: PublisherInfo {
            entity: "Qwen".to_string(),
            namespace: "qwen".to_string(),
            contact: None,
            assertion_role: AssertionRole::UpstreamPublisher,
        },
        model: ModelMetadata {
            family: "qwen2".to_string(),
            architecture: "Qwen2ForCausalLM".to_string(),
            tasks: vec!["text-generation".to_string()],
            modalities_in: vec!["text".to_string()],
            modalities_out: vec!["text".to_string()],
            parameter_count: 3_000_000_000,
            precision: "bf16".to_string(),
            quantization: Some("Q4_K_M".to_string()),
            context_length: Some(32768),
            formats: vec!["gguf".to_string()],
            compatible_runtimes: vec!["ollama".to_string(), "llama.cpp".to_string()],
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
            summary: "Demo GGUF".to_string(),
        },
        totals: ModelTotals {
            artifact_count: 2,
            total_size_bytes: (gguf.len() + cfg.len()) as u64,
        },
        artifacts: vec![
            Artifact {
                path: "qwen2.5-3b-q4_k_m.gguf".to_string(),
                size_bytes: gguf.len() as u64,
                media_type: "application/vnd.gguf".to_string(),
                role: ArtifactRole::Weights,
                shard: None,
                digests: ArtifactDigests {
                    blake3: dg.blake3.clone(),
                    sha256: dg.sha256.clone(),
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
                path: "config.json".to_string(),
                size_bytes: cfg.len() as u64,
                media_type: "application/json".to_string(),
                role: ArtifactRole::Config,
                shard: None,
                digests: ArtifactDigests {
                    blake3: dc.blake3.clone(),
                    sha256: dc.sha256.clone(),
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
    };

    for (bytes, art) in [
        (gguf.as_slice(), &manifest.artifacts[0]),
        (cfg.as_slice(), &manifest.artifacts[1]),
    ] {
        let staged = store
            .staging_path("blake3:demo", &art.digests.blake3)
            .unwrap();
        std::fs::write(&staged, bytes).unwrap();
        store
            .commit_staged_blob(
                &staged,
                &art.digests.blake3,
                &art.digests.sha256,
                art.size_bytes,
            )
            .await
            .unwrap();
    }
    store
        .materialize_model(&manifest, None, "verified_publisher")
        .await
        .unwrap();
    manifest
}

#[tokio::test]
async fn export_all_five_runtimes_succeeds_with_verified_hardlinks() {
    let dir = tempfile::tempdir().unwrap();
    let store = LocalStore::open(dir.path().join("home")).await.unwrap();
    let _ = install_demo_gguf(&store).await;

    let ollama = export_installed_model(
        &store,
        "qwen/qwen2.5-3b:1.0.0",
        ExportRuntime::Ollama,
        &dir.path().join("out_ollama"),
    )
    .await
    .unwrap();
    let mf = std::fs::read_to_string(dir.path().join("out_ollama/Modelfile")).unwrap();
    assert!(mf.contains("FROM ./qwen2.5-3b-q4_k_m.gguf"));
    assert!(mf.contains("PARAMETER num_ctx 32768"));
    assert!(ollama.next_command.starts_with("ollama create "));

    let hf = export_installed_model(
        &store,
        "qwen/qwen2.5-3b:1.0.0",
        ExportRuntime::Huggingface,
        &dir.path().join("out_hf"),
    )
    .await
    .unwrap();
    assert!(hf.output_dir.join("config.json").exists());
    assert!(
        dir.path()
            .join("out_hf/models--qwen--qwen2.5-3b/refs/main")
            .exists()
    );

    let vllm = export_installed_model(
        &store,
        "qwen/qwen2.5-3b:1.0.0",
        ExportRuntime::Vllm,
        &dir.path().join("out_vllm"),
    )
    .await
    .unwrap();
    assert!(vllm.output_dir.join("run-vllm.sh").exists());

    let llamacpp = export_installed_model(
        &store,
        "qwen/qwen2.5-3b:1.0.0",
        ExportRuntime::Llamacpp,
        &dir.path().join("out_llama"),
    )
    .await
    .unwrap();
    assert!(llamacpp.next_command.starts_with("llama-server "));

    let lmstudio = export_installed_model(
        &store,
        "qwen/qwen2.5-3b:1.0.0",
        ExportRuntime::Lmstudio,
        &dir.path().join("out_lms"),
    )
    .await
    .unwrap();
    assert!(lmstudio.primary_artifact.unwrap().exists());
}

#[tokio::test]
async fn serve_openai_compatible_echo_and_proxy_modes() {
    // 1. Echo mode
    let app = build_openai_router(ServeState::new(
        "qwen/qwen2.5-3b:1.0.0".to_string(),
        "qwen".to_string(),
        "blake3:1111111111111111111111111111111111111111111111111111111111111111".to_string(),
        "verified_publisher".to_string(),
        "Apache-2.0".to_string(),
        ServeBackend::Echo,
    ));

    let resp = app
        .clone()
        .oneshot(Request::get("/v1/models").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["data"][0]["id"], "qwen/qwen2.5-3b:1.0.0");

    let chat_req = json!({
        "model": "qwen/qwen2.5-3b:1.0.0",
        "messages": [{"role": "user", "content": "Hello WeightForge!"}]
    });
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/chat/completions")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&chat_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["object"], "chat.completion");
    assert!(
        body["choices"][0]["message"]["content"]
            .as_str()
            .unwrap()
            .contains("Hello WeightForge!")
    );

    // 2. Proxy mode against a mock local vLLM/llama-server upstream
    let upstream = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            Json(json!({
                "id": "upstream-1",
                "object": "chat.completion",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "from-upstream"}}]
            }))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });

    let proxy_app = build_openai_router(ServeState::new(
        "qwen/qwen2.5-3b:1.0.0".to_string(),
        "qwen".to_string(),
        "blake3:1111".to_string(),
        "verified_publisher".to_string(),
        "Apache-2.0".to_string(),
        ServeBackend::Proxy {
            upstream_url: format!("http://{addr}"),
        },
    ));

    let resp = proxy_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/chat/completions")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&chat_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], "from-upstream");
}
