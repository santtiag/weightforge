use axum::Router;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::get;
use chrono::Utc;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use wf_cli::client::RegistryClient;
use wf_cli::init::{InitOptions, build_manifest_from_dir};
use wf_cli::pull::{PullOptions, execute_pull};
use wf_core::{
    ExportRuntime, PullPolicy, ServeBackend, ServeState, build_openai_router,
    export_installed_model,
};
use wf_crypto::{SigningKeypair, sign_jcs};
use wf_registry::{AppState, SqliteRepository, build_router};
use wf_schema::{
    MirrorLayout, PAYLOAD_TYPE_MANIFEST, PAYLOAD_TYPE_SOURCES, SOURCES_SCHEMA_VERSION,
    SourceBundleV1, SourceLocator,
};
use wf_storage::LocalStore;
use wf_transport::{SeederConfig, SeederState, build_seeder_router};

#[tokio::test]
async fn e2e_stage2_hf_outage_failover_parallel_selective_shards_autoseed_export_and_serve() {
    // 1. Spawn Registry
    let repo = Arc::new(SqliteRepository::in_memory().await.unwrap());
    let node_key = Arc::new(SigningKeypair::from_seed([0x66; 32]));
    let reg_app = build_router(AppState {
        repo,
        ipfs: None,
        node_id: node_key.key_id(),
        node_key,
        archivist_quorum: 2,
    });
    let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reg_url = format!("http://{}", reg_listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(reg_listener, reg_app).await.unwrap() });

    // 2. Prepare 3-artifact model (2 safetensors shards + 1 GGUF)
    let work = tempfile::tempdir().unwrap();
    let src_dir = work.path().join("model_files");
    std::fs::create_dir_all(&src_dir).unwrap();

    let s1 = b"shard-one-safetensors-weights-payload".to_vec();
    let s2 = b"shard-two-safetensors-weights-payload".to_vec();
    let gguf = b"GGUF-quantized-weights-for-ollama".to_vec();
    std::fs::write(src_dir.join("model-00001-of-00002.safetensors"), &s1).unwrap();
    std::fs::write(src_dir.join("model-00002-of-00002.safetensors"), &s2).unwrap();
    std::fs::write(src_dir.join("model-q4.gguf"), &gguf).unwrap();

    let init = build_manifest_from_dir(&InitOptions {
        dir: src_dir,
        namespace: "resilient".to_string(),
        name: "multi-src".to_string(),
        version: "2.0.0".to_string(),
        entity: "Resilient AI".to_string(),
        license: "Apache-2.0".to_string(),
        family: "llama".to_string(),
        architecture: "LlamaForCausalLM".to_string(),
        parameter_count: 8_000_000_000,
        precision: "bf16".to_string(),
        runtimes: vec!["ollama".to_string(), "vllm".to_string()],
        generate_torrent: false,
        trackers: vec![],
        webseeds: vec![],
    })
    .unwrap();

    // 3. Spawn a dead/503 Hugging Face server AND a healthy CAS BLAKE3 HTTP Mirror
    let dead_hf = Router::new().route(
        "/{*rest}",
        get(|| async { (StatusCode::SERVICE_UNAVAILABLE, "HF down") }),
    );
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_hf_url = format!("http://{}", dead_listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(dead_listener, dead_hf).await.unwrap() });

    let mut cas_map = HashMap::new();
    for (bytes, art) in [
        (s1, &init.manifest.artifacts[0]),
        (s2, &init.manifest.artifacts[1]),
        (gguf, &init.manifest.artifacts[2]),
    ] {
        cas_map.insert(art.digests.blake3.clone(), bytes);
    }
    let cas_map = Arc::new(cas_map);
    let mirror_app = Router::new()
        .route(
            "/cas/{prefix}/{digest}",
            get(
                |State(m): State<Arc<HashMap<String, Vec<u8>>>>,
                 AxumPath((_p, digest)): AxumPath<(String, String)>| async move {
                    match m.get(&digest) {
                        Some(b) => (StatusCode::OK, b.clone()),
                        None => (StatusCode::NOT_FOUND, vec![]),
                    }
                },
            ),
        )
        .with_state(cas_map);
    let mirror_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mirror_url = format!("http://{}/cas", mirror_listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(mirror_listener, mirror_app).await.unwrap() });

    // 4. Publish release + multi-source bundle (HF + HTTP Mirror)
    let kp = SigningKeypair::from_seed([0xAB; 32]);
    let client = RegistryClient::new(&reg_url);
    let m_env = sign_jcs(PAYLOAD_TYPE_MANIFEST, &init.manifest, &kp).unwrap();
    client
        .publish_release("resilient", "multi-src", &m_env)
        .await
        .unwrap();

    let bundle = SourceBundleV1 {
        schema_version: SOURCES_SCHEMA_VERSION.to_string(),
        manifest_digest: init.manifest_digest.clone(),
        updated_at: Utc::now(),
        sources: vec![
            SourceLocator::Huggingface {
                id: "dead-hf".to_string(),
                repo_id: "resilient/multi-src".to_string(),
                revision: "main".to_string(),
                endpoint: Some(dead_hf_url),
            },
            SourceLocator::HttpMirror {
                id: "healthy-mirror".to_string(),
                mirror_id: "mir-eu-1".to_string(),
                base_url: mirror_url,
                layout: MirrorLayout::CasBlake3,
                supports_range: true,
                region: Some("eu-central".to_string()),
            },
        ],
    };
    let s_env = sign_jcs(PAYLOAD_TYPE_SOURCES, &bundle, &kp).unwrap();
    client
        .submit_sources(&init.manifest_digest, &s_env)
        .await
        .unwrap();

    // 5. Selective shard pull (`--shards *.gguf`) even when preferred_source="huggingface" is 503 -> automatic failover!
    let store = LocalStore::open(work.path().join("home")).await.unwrap();
    let policy = PullPolicy {
        allow_unverified: true,
        ..PullPolicy::default()
    };

    let partial_pull = execute_pull(
        &client,
        &store,
        &PullOptions {
            reference: "resilient/multi-src:2.0.0".to_string(),
            policy: policy.clone(),
            preferred_source: Some("huggingface".to_string()),
            hf_token: None,
            bt_peer_timeout: Duration::ZERO,
            concurrency: 2,
            shard_globs: vec!["*.gguf".to_string()],
            auto_seed: false,
        },
    )
    .await
    .expect("selective failover pull must succeed");
    assert_eq!(partial_pull.downloaded_artifacts, 1);
    assert!(partial_pull.materialized_dir.join("model-q4.gguf").exists());
    assert!(
        !partial_pull
            .materialized_dir
            .join("model-00001-of-00002.safetensors")
            .exists()
    );

    // 6. Full parallel pull with `--auto-seed` reuses the 1 cached GGUF blob and downloads remaining 2 in parallel!
    let full_pull = execute_pull(
        &client,
        &store,
        &PullOptions {
            reference: "resilient/multi-src:2.0.0".to_string(),
            policy,
            preferred_source: Some("huggingface".to_string()),
            hf_token: None,
            bt_peer_timeout: Duration::ZERO,
            concurrency: 4,
            shard_globs: vec![],
            auto_seed: true,
        },
    )
    .await
    .expect("full parallel pull must succeed");
    assert_eq!(full_pull.cached_artifacts, 1);
    assert_eq!(full_pull.downloaded_artifacts, 2);
    assert!(full_pull.auto_seed_enabled);
    assert_eq!(store.list_seeding_jobs().await.unwrap().len(), 1);

    // 7. Export to Ollama and Hugging Face cache
    let ollama = export_installed_model(
        &store,
        "resilient/multi-src:2.0.0",
        ExportRuntime::Ollama,
        &work.path().join("exp_ollama"),
    )
    .await
    .unwrap();
    assert!(ollama.output_dir.join("Modelfile").exists());

    let hf_exp = export_installed_model(
        &store,
        "resilient/multi-src:2.0.0",
        ExportRuntime::Huggingface,
        &work.path().join("exp_hf"),
    )
    .await
    .unwrap();
    assert!(
        hf_exp
            .output_dir
            .join("model-00001-of-00002.safetensors")
            .exists()
    );

    // 8. Spawn OpenAI-compatible `serve` endpoint and test `/v1/chat/completions`
    let serve_app = build_openai_router(ServeState::new(
        "resilient/multi-src:2.0.0".to_string(),
        "resilient".to_string(),
        init.manifest_digest.clone(),
        "unverified".to_string(),
        "Apache-2.0".to_string(),
        ServeBackend::Echo,
    ));
    let serve_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let serve_addr = serve_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(serve_listener, serve_app).await.unwrap() });

    let http = reqwest::Client::new();
    let chat: serde_json::Value = http
        .post(format!("http://{serve_addr}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "resilient/multi-src:2.0.0",
            "messages": [{"role": "user", "content": "ping"}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chat["object"], "chat.completion");

    // 9. Spawn auto-seeding daemon and verify it serves the model's GGUF via WebSeed path
    let daemon_app = build_seeder_router(SeederState::new(store, SeederConfig::default()));
    let daemon_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let daemon_addr = daemon_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(daemon_listener, daemon_app).await.unwrap() });

    let seeded = http
        .get(format!(
            "http://{daemon_addr}/v1/models/resilient/multi-src/2.0.0/model-q4.gguf"
        ))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(seeded.as_ref(), b"GGUF-quantized-weights-for-ollama");
}
