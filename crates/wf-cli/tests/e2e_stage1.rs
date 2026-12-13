use axum::Router;
use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use axum::routing::get;
use chrono::Utc;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use wf_cli::client::RegistryClient;
use wf_cli::init::{InitOptions, build_manifest_from_dir};
use wf_cli::pull::{PullOptions, execute_pull};
use wf_cli::{Cli, Commands, execute};
use wf_core::PullPolicy;
use wf_crypto::{SigningKeypair, sign_jcs};
use wf_registry::{AppState, SqliteRepository, build_router};
use wf_schema::{
    PAYLOAD_TYPE_MANIFEST, PAYLOAD_TYPE_SOURCES, SOURCES_SCHEMA_VERSION, SourceBundleV1,
    SourceLocator,
};
use wf_storage::{ContentStore as _, LocalStore};

#[derive(Clone)]
struct MockFileServer {
    files: Arc<HashMap<String, Vec<u8>>>,
    corrupt_first_byte: bool,
    truncate_first_request: bool,
    calls: Arc<AtomicUsize>,
    range_calls: Arc<AtomicUsize>,
}

async fn serve_mock_file(
    State(state): State<MockFileServer>,
    AxumPath((_org, _repo, _rev, file_path)): AxumPath<(String, String, String, String)>,
    headers: HeaderMap,
) -> Response {
    serve_inner(state, &file_path, headers)
}

async fn serve_webseed_file(
    State(state): State<MockFileServer>,
    AxumPath(file_path): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    serve_inner(state, &file_path, headers)
}

fn serve_inner(state: MockFileServer, file_path: &str, headers: HeaderMap) -> Response {
    let Some(raw) = state.files.get(file_path) else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .unwrap();
    };
    let mut data = raw.clone();
    if state.corrupt_first_byte && !data.is_empty() {
        data[0] ^= 0xFF;
    }

    let call = state.calls.fetch_add(1, Ordering::SeqCst);
    let total = data.len();

    if let Some(range_val) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        if let Some(start_str) = range_val
            .strip_prefix("bytes=")
            .and_then(|r| r.strip_suffix('-'))
        {
            if let Ok(start) = start_str.parse::<usize>() {
                state.range_calls.fetch_add(1, Ordering::SeqCst);
                let slice = data[start..].to_vec();
                return Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(
                        header::CONTENT_RANGE,
                        format!("bytes {start}-{}/{total}", total - 1),
                    )
                    .header(header::CONTENT_LENGTH, slice.len())
                    .body(Body::from(slice))
                    .unwrap();
            }
        }
    }

    if state.truncate_first_request && call == 0 {
        let half = total / 2;
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_LENGTH, half)
            .body(Body::from(data[..half].to_vec()))
            .unwrap();
    }

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_LENGTH, total)
        .body(Body::from(data))
        .unwrap()
}

async fn spawn_registry() -> String {
    let repo = Arc::new(SqliteRepository::in_memory().await.expect("sqlite"));
    let node_key = Arc::new(SigningKeypair::from_seed([0x55; 32]));
    let app = build_router(AppState {
        repo,
        ipfs: None,
        node_id: node_key.key_id(),
        node_key,
        archivist_quorum: 2,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind reg");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve reg") });
    format!("http://{addr}")
}

async fn spawn_file_server(state: MockFileServer) -> String {
    let app = Router::new()
        .route(
            "/{org}/{repo}/resolve/{rev}/{*file_path}",
            get(serve_mock_file),
        )
        .route("/webseed/{*file_path}", get(serve_webseed_file))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fs");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve fs") });
    format!("http://{addr}")
}

#[tokio::test]
async fn e2e_full_lifecycle_publish_search_pull_verify_tamper_and_gc() {
    let reg_url = spawn_registry().await;
    let work = tempfile::tempdir().expect("work");
    let model_src = work.path().join("model_src");
    std::fs::create_dir_all(&model_src).unwrap();

    let shard1: Vec<u8> = (0..16_384u32).map(|i| (i % 251) as u8).collect();
    let shard2: Vec<u8> = (0..16_384u32).map(|i| ((i * 3) % 251) as u8).collect();
    let license = b"Apache License 2.0".to_vec();
    let readme = b"# Tiny Demo Model\n".to_vec();

    std::fs::write(model_src.join("model-00001-of-00002.safetensors"), &shard1).unwrap();
    std::fs::write(model_src.join("model-00002-of-00002.safetensors"), &shard2).unwrap();
    std::fs::write(model_src.join("LICENSE"), &license).unwrap();
    std::fs::write(model_src.join("README.md"), &readme).unwrap();

    let mut map = HashMap::new();
    map.insert("model-00001-of-00002.safetensors".to_string(), shard1);
    map.insert("model-00002-of-00002.safetensors".to_string(), shard2);
    map.insert("LICENSE".to_string(), license);
    map.insert("README.md".to_string(), readme);

    let hf_url = spawn_file_server(MockFileServer {
        files: Arc::new(map),
        corrupt_first_byte: false,
        truncate_first_request: false,
        calls: Arc::new(AtomicUsize::new(0)),
        range_calls: Arc::new(AtomicUsize::new(0)),
    })
    .await;

    let key_path = work.path().join("pub.key.json");
    let trust_path = work.path().join("acme.trust.json");
    let manifest_path = work.path().join("manifest.json");
    let env_path = work.path().join("manifest.env.json");
    let sources_env_path = work.path().join("sources.env.json");
    let wf_home = work.path().join("wf_home");

    // 1. Keygen + self-signed NamespaceTrustDoc
    execute(Cli {
        registry: reg_url.clone(),
        home: Some(wf_home.clone()),
        json: false,
        command: Commands::Keygen {
            out: key_path.clone(),
            namespace: Some("acme".to_string()),
            trust_out: Some(trust_path.clone()),
        },
    })
    .await
    .expect("keygen");

    // 2. Init manifest from directory
    execute(Cli {
        registry: reg_url.clone(),
        home: Some(wf_home.clone()),
        json: false,
        command: Commands::Init {
            dir: model_src.clone(),
            namespace: "acme".to_string(),
            name: "demo-llm".to_string(),
            version: "1.0.0".to_string(),
            entity: "Acme Labs".to_string(),
            license: "Apache-2.0".to_string(),
            family: "llama".to_string(),
            architecture: "LlamaForCausalLM".to_string(),
            parameters: 1_000_000,
            precision: "bf16".to_string(),
            runtimes: vec!["vllm".to_string()],
            out: manifest_path.clone(),
            torrent: false,
            trackers: vec![],
            webseeds: vec![],
        },
    })
    .await
    .expect("init");

    // 3. Sign manifest
    execute(Cli {
        registry: reg_url.clone(),
        home: Some(wf_home.clone()),
        json: false,
        command: Commands::Sign {
            input: manifest_path.clone(),
            key: key_path.clone(),
            out: env_path.clone(),
            payload_type: None,
            cosign: false,
        },
    })
    .await
    .expect("sign");

    // Prepare signed SourceBundle pointing to mock HF server
    let manifest_raw = std::fs::read_to_string(&manifest_path).unwrap();
    let manifest: wf_schema::ModelManifestV1 = serde_json::from_str(&manifest_raw).unwrap();
    let digest = wf_crypto::manifest_digest(&manifest).unwrap();
    let kp = SigningKeypair::load_from_path(&key_path).unwrap();
    let bundle = SourceBundleV1 {
        schema_version: SOURCES_SCHEMA_VERSION.to_string(),
        manifest_digest: digest.clone(),
        updated_at: Utc::now(),
        sources: vec![SourceLocator::Huggingface {
            id: "hf-mock".to_string(),
            repo_id: "acme/demo-llm".to_string(),
            revision: "main".to_string(),
            endpoint: Some(hf_url),
        }],
    };
    let bundle_env = sign_jcs(PAYLOAD_TYPE_SOURCES, &bundle, &kp).unwrap();
    std::fs::write(
        &sources_env_path,
        serde_json::to_string_pretty(&bundle_env).unwrap(),
    )
    .unwrap();

    // 4. Publish trust doc + release + sources
    execute(Cli {
        registry: reg_url.clone(),
        home: Some(wf_home.clone()),
        json: false,
        command: Commands::Publish {
            envelope: env_path.clone(),
            sources: Some(sources_env_path.clone()),
            trust: Some(trust_path.clone()),
        },
    })
    .await
    .expect("publish");

    // 5. Search & Inspect
    let client = RegistryClient::new(&reg_url);
    let found = client
        .search(
            Some("demo-llm"),
            Some("acme"),
            None,
            Some("safetensors"),
            None,
            true,
        )
        .await
        .expect("search");
    assert_eq!(found.items.len(), 1);
    assert_eq!(found.items[0].trust_tier, "verified_publisher");

    // 6. Pull & verify materialized files
    let store = LocalStore::open(wf_home.clone()).await.expect("open store");
    let pull_res = execute_pull(
        &client,
        &store,
        &PullOptions {
            reference: "acme/demo-llm:1.0.0".to_string(),
            policy: PullPolicy::default(),
            preferred_source: None,
            hf_token: None,
            bt_peer_timeout: Duration::ZERO,
            concurrency: 4,
            shard_globs: vec![],
            auto_seed: false,
        },
    )
    .await
    .expect("pull");
    assert_eq!(pull_res.trust_tier, "verified_publisher");
    assert_eq!(pull_res.downloaded_artifacts, 4);
    assert_eq!(pull_res.cached_artifacts, 0);

    // 7. Verify passes
    execute(Cli {
        registry: reg_url.clone(),
        home: Some(wf_home.clone()),
        json: false,
        command: Commands::Verify {
            reference: "acme/demo-llm:1.0.0".to_string(),
        },
    })
    .await
    .expect("verify ok");

    // 8. Tamper 1 byte in materialized file -> verify MUST FAIL
    let shard_file = pull_res
        .materialized_dir
        .join("model-00001-of-00002.safetensors");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&shard_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let mut tampered = std::fs::read(&shard_file).unwrap();
    tampered[0] ^= 0x01;
    std::fs::write(&shard_file, tampered).unwrap();

    let verify_err = execute(Cli {
        registry: reg_url.clone(),
        home: Some(wf_home.clone()),
        json: false,
        command: Commands::Verify {
            reference: "acme/demo-llm:1.0.0".to_string(),
        },
    })
    .await
    .expect_err("tampered file must fail verify");
    assert!(verify_err.contains("integrity"));

    // 9. Remove with GC cleans up all 4 blobs
    let summary = store
        .remove_model("acme/demo-llm:1.0.0", true)
        .await
        .expect("rm --gc");
    assert_eq!(summary.gc_blobs_removed, 4);
}

#[tokio::test]
async fn e2e_corrupted_source_rejected_and_fails_over_to_honest_source() {
    let reg_url = spawn_registry().await;
    let work = tempfile::tempdir().expect("work");
    let model_src = work.path().join("src");
    std::fs::create_dir_all(&model_src).unwrap();

    let weights = b"clean-verified-model-weights-payload-123456".to_vec();
    std::fs::write(model_src.join("model.safetensors"), &weights).unwrap();

    let mut files = HashMap::new();
    files.insert("model.safetensors".to_string(), weights);
    let files = Arc::new(files);

    // Source 1: serves corrupted bytes!
    let bad_url = spawn_file_server(MockFileServer {
        files: files.clone(),
        corrupt_first_byte: true,
        truncate_first_request: false,
        calls: Arc::new(AtomicUsize::new(0)),
        range_calls: Arc::new(AtomicUsize::new(0)),
    })
    .await;

    // Source 2: serves honest bytes!
    let good_url = spawn_file_server(MockFileServer {
        files,
        corrupt_first_byte: false,
        truncate_first_request: false,
        calls: Arc::new(AtomicUsize::new(0)),
        range_calls: Arc::new(AtomicUsize::new(0)),
    })
    .await;

    let kp = SigningKeypair::from_seed([0x33; 32]);
    let init = build_manifest_from_dir(&InitOptions {
        dir: model_src,
        namespace: "failover".to_string(),
        name: "resilient-model".to_string(),
        version: "1.0.0".to_string(),
        entity: "Test".to_string(),
        license: "MIT".to_string(),
        family: "llama".to_string(),
        architecture: "Llama".to_string(),
        parameter_count: 1000,
        precision: "fp16".to_string(),
        runtimes: vec!["vllm".to_string()],
        generate_torrent: false,
        trackers: vec![],
        webseeds: vec![],
    })
    .unwrap();

    let client = RegistryClient::new(&reg_url);
    let env = sign_jcs(PAYLOAD_TYPE_MANIFEST, &init.manifest, &kp).unwrap();
    client
        .publish_release("failover", "resilient-model", &env)
        .await
        .unwrap();

    // First test: ONLY corrupted source -> pull MUST fail & 0 bytes enter CAS
    let bad_bundle = SourceBundleV1 {
        schema_version: SOURCES_SCHEMA_VERSION.to_string(),
        manifest_digest: init.manifest_digest.clone(),
        updated_at: Utc::now(),
        sources: vec![SourceLocator::Huggingface {
            id: "bad-mirror".to_string(),
            repo_id: "failover/resilient-model".to_string(),
            revision: "main".to_string(),
            endpoint: Some(bad_url.clone()),
        }],
    };
    let bad_env = sign_jcs(PAYLOAD_TYPE_SOURCES, &bad_bundle, &kp).unwrap();
    client
        .submit_sources(&init.manifest_digest, &bad_env)
        .await
        .unwrap();

    let store = LocalStore::open(work.path().join("home")).await.unwrap();
    let policy = PullPolicy {
        allow_unverified: true,
        ..PullPolicy::default()
    };
    let err = execute_pull(
        &client,
        &store,
        &PullOptions {
            reference: "failover/resilient-model:1.0.0".to_string(),
            policy: policy.clone(),
            preferred_source: None,
            hf_token: None,
            bt_peer_timeout: Duration::ZERO,
            concurrency: 4,
            shard_globs: vec![],
            auto_seed: false,
        },
    )
    .await
    .expect_err("corrupt-only pull must fail");
    assert!(err.contains("integrity"));
    assert!(
        !store
            .has_blob(&init.manifest.artifacts[0].digests.blake3)
            .unwrap(),
        "corrupted blob must never enter CAS"
    );

    // Now submit a second SourceBundle with good source -> failover automatically succeeds!
    let good_bundle = SourceBundleV1 {
        schema_version: SOURCES_SCHEMA_VERSION.to_string(),
        manifest_digest: init.manifest_digest.clone(),
        updated_at: Utc::now(),
        sources: vec![SourceLocator::Huggingface {
            id: "good-mirror".to_string(),
            repo_id: "failover/resilient-model".to_string(),
            revision: "main".to_string(),
            endpoint: Some(good_url),
        }],
    };
    let good_env = sign_jcs(PAYLOAD_TYPE_SOURCES, &good_bundle, &kp).unwrap();
    client
        .submit_sources(&init.manifest_digest, &good_env)
        .await
        .unwrap();

    let res = execute_pull(
        &client,
        &store,
        &PullOptions {
            reference: "failover/resilient-model:1.0.0".to_string(),
            policy,
            preferred_source: None,
            hf_token: None,
            bt_peer_timeout: Duration::ZERO,
            concurrency: 4,
            shard_globs: vec![],
            auto_seed: false,
        },
    )
    .await
    .expect("failover to honest source must succeed");
    assert_eq!(res.downloaded_artifacts, 1);
    assert!(
        store
            .has_blob(&init.manifest.artifacts[0].digests.blake3)
            .unwrap()
    );
}

#[tokio::test]
async fn e2e_bittorrent_init_and_webseed_pull_with_range_resume() {
    let reg_url = spawn_registry().await;
    let work = tempfile::tempdir().expect("work");
    let model_src = work.path().join("gguf_src");
    std::fs::create_dir_all(&model_src).unwrap();

    let gguf_bytes: Vec<u8> = (0..32_768u32).map(|i| ((i * 7) % 251) as u8).collect();
    std::fs::write(model_src.join("tiny-q4.gguf"), &gguf_bytes).unwrap();

    let mut files = HashMap::new();
    files.insert("tiny-q4.gguf".to_string(), gguf_bytes);

    let range_calls = Arc::new(AtomicUsize::new(0));
    let ws_base = spawn_file_server(MockFileServer {
        files: Arc::new(files),
        corrupt_first_byte: false,
        truncate_first_request: true, // forces HTTP Range resume mid-transfer!
        calls: Arc::new(AtomicUsize::new(0)),
        range_calls: range_calls.clone(),
    })
    .await;

    let init = build_manifest_from_dir(&InitOptions {
        dir: model_src,
        namespace: "p2p".to_string(),
        name: "tiny-gguf".to_string(),
        version: "1.0.0".to_string(),
        entity: "P2P Archive".to_string(),
        license: "Apache-2.0".to_string(),
        family: "qwen2".to_string(),
        architecture: "Qwen2ForCausalLM".to_string(),
        parameter_count: 1000,
        precision: "int4".to_string(),
        runtimes: vec!["ollama".to_string()],
        generate_torrent: true,
        trackers: vec!["udp://tracker.weightforge.org:6969/announce".to_string()],
        webseeds: vec![format!("{ws_base}/webseed")],
    })
    .unwrap();

    let (torrent_meta, bt_bundle) = init.torrent.expect("torrent generated");
    assert_eq!(torrent_meta.infohash_v1.len(), 40);

    let kp = SigningKeypair::from_seed([0x88; 32]);
    let client = RegistryClient::new(&reg_url);
    let m_env = sign_jcs(PAYLOAD_TYPE_MANIFEST, &init.manifest, &kp).unwrap();
    let s_env = sign_jcs(PAYLOAD_TYPE_SOURCES, &bt_bundle, &kp).unwrap();

    client
        .publish_release("p2p", "tiny-gguf", &m_env)
        .await
        .unwrap();
    client
        .submit_sources(&init.manifest_digest, &s_env)
        .await
        .unwrap();

    let store = LocalStore::open(work.path().join("bt_home")).await.unwrap();
    let res = execute_pull(
        &client,
        &store,
        &PullOptions {
            reference: "p2p/tiny-gguf:1.0.0".to_string(),
            policy: PullPolicy {
                allow_unverified: true,
                ..PullPolicy::default()
            },
            preferred_source: Some("bittorrent".to_string()),
            hf_token: None,
            bt_peer_timeout: Duration::ZERO,
            concurrency: 4,
            shard_globs: vec![],
            auto_seed: false,
        },
    )
    .await
    .expect("BitTorrent WebSeed pull with Range resume must succeed");

    assert_eq!(res.downloaded_artifacts, 1);
    assert!(
        range_calls.load(Ordering::SeqCst) >= 1,
        "truncated first response must trigger HTTP Range resume"
    );
    store
        .verify_installed_model("p2p/tiny-gguf:1.0.0")
        .await
        .expect("verified on disk");
    // Shorthand reference without `:version` resolves latest installed release cleanly
    store
        .verify_installed_model("p2p/tiny-gguf")
        .await
        .expect("shorthand verify without :version must succeed");
}

#[tokio::test]
async fn e2e_quickstart_runs_self_contained_verified_sandbox() {
    wf_cli::execute(wf_cli::Cli {
        registry: "http://127.0.0.1:8080".to_string(),
        home: None,
        json: true,
        command: wf_cli::Commands::Quickstart,
    })
    .await
    .expect("wf quickstart --json must succeed with zero external dependencies");
}
