use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use chrono::{Duration, Utc};
use std::sync::Arc;
use tower::ServiceExt as _;
use wf_crypto::{SigningKeypair, sign_jcs};
use wf_registry::models::{
    FederationLogResponse, HealthResponse, PublishReleaseResponse, ReleaseResolution,
    SearchResponse, SourcesResponse, TransparencyCheckpoint,
};
use wf_registry::{AppState, SqliteRepository, build_router};
use wf_schema::{
    KeyAlgorithm, ModelManifestV1, NAMESPACE_TRUST_SCHEMA_VERSION, NamespaceTrustDocV1,
    PAYLOAD_TYPE_MANIFEST, PAYLOAD_TYPE_NAMESPACE_TRUST, PAYLOAD_TYPE_SOURCES,
    SOURCES_SCHEMA_VERSION, SourceBundleV1, SourceLocator, TrustKeyEntry,
};

async fn test_app() -> axum::Router {
    let repo = Arc::new(SqliteRepository::in_memory().await.expect("sqlite mem"));
    let node_key = Arc::new(SigningKeypair::from_seed([0x77; 32]));
    let state = AppState {
        repo,
        ipfs: None,
        node_id: node_key.key_id(),
        node_key,
        archivist_quorum: 2,
    };
    build_router(state)
}

fn make_key_entry(kp: &SigningKeypair) -> TrustKeyEntry {
    let now = Utc::now();
    let pk = kp.public_key();
    TrustKeyEntry {
        key_id: pk.key_id().to_string(),
        algorithm: KeyAlgorithm::Ed25519,
        public_key_b64: pk.to_base64(),
        not_before: now - Duration::hours(1),
        not_after: now + Duration::days(365),
    }
}

fn load_gguf_manifest() -> ModelManifestV1 {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("spec/vectors/manifest_valid_gguf.json");
    let raw = std::fs::read_to_string(path).expect("read manifest");
    serde_json::from_str(&raw).expect("parse manifest")
}

#[tokio::test]
async fn registry_full_trust_publish_search_sources_and_checkpoint_flow() {
    let app = test_app().await;

    // 1. Health check
    let resp = app
        .clone()
        .oneshot(Request::get("/v1/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let health: HealthResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(health.status, "ok");

    // 2. Register NamespaceTrustDoc v1 for `qwen`
    let root_kp = SigningKeypair::from_seed([0x10; 32]);
    let pub_kp = SigningKeypair::from_seed([0x20; 32]);
    let rogue_kp = SigningKeypair::from_seed([0x30; 32]);
    let now = Utc::now();

    let trust_doc = NamespaceTrustDocV1 {
        schema_version: NAMESPACE_TRUST_SCHEMA_VERSION.to_string(),
        namespace: "qwen".to_string(),
        version: 1,
        updated_at: now,
        expires_at: now + Duration::days(365),
        root_keys: vec![make_key_entry(&root_kp)],
        publisher_keys: vec![make_key_entry(&pub_kp)],
        revoked_key_ids: vec![],
    };
    let trust_env = sign_jcs(PAYLOAD_TYPE_NAMESPACE_TRUST, &trust_doc, &root_kp).unwrap();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/v1/namespaces/qwen/trust")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&trust_env).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. Reject rollback of NamespaceTrustDoc (version 1 again -> 409 Conflict)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/v1/namespaces/qwen/trust")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&trust_env).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    // 4. Reject release signed by unauthorized rogue key -> 401 Unauthorized
    let manifest = load_gguf_manifest();
    let rogue_env = sign_jcs(PAYLOAD_TYPE_MANIFEST, &manifest, &rogue_kp).unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/models/qwen/qwen2.5-7b-instruct/releases")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&rogue_env).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 5. Publish release signed by authorized publisher key -> 201 Created
    let valid_env = sign_jcs(PAYLOAD_TYPE_MANIFEST, &manifest, &pub_kp).unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/models/qwen/qwen2.5-7b-instruct/releases")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&valid_env).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let pub_resp: PublishReleaseResponse = serde_json::from_slice(&body).unwrap();
    assert!(pub_resp.manifest_digest.starts_with("blake3:"));
    assert!(pub_resp.log_index >= 2);

    // 6. Resolve release & verify verified_publisher tier
    let resp = app
        .clone()
        .oneshot(
            Request::get("/v1/models/qwen/qwen2.5-7b-instruct/releases/1.0.0-q4km")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let resolved: ReleaseResolution = serde_json::from_slice(&body).unwrap();
    assert_eq!(resolved.trust_tier, "verified_publisher");
    assert_eq!(resolved.manifest_digest, pub_resp.manifest_digest);

    // 7. Immutable manifest lookup returns Cache-Control: immutable
    let resp = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/manifests/{}", pub_resp.manifest_digest))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("immutable")
    );

    // 8. Faceted search
    let resp = app
        .clone()
        .oneshot(
            Request::get("/v1/models?q=qwen&format=gguf&safe_only=true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let search: SearchResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(search.items.len(), 1);
    assert_eq!(search.items[0].trust_tier, "verified_publisher");

    // 9. Submit and retrieve signed SourceBundle
    let bundle = SourceBundleV1 {
        schema_version: SOURCES_SCHEMA_VERSION.to_string(),
        manifest_digest: pub_resp.manifest_digest.clone(),
        updated_at: Utc::now(),
        sources: vec![SourceLocator::Huggingface {
            id: "hf-main".to_string(),
            repo_id: "Qwen/Qwen2.5-7B-Instruct-GGUF".to_string(),
            revision: "main".to_string(),
            endpoint: None,
        }],
    };
    let bundle_env = sign_jcs(PAYLOAD_TYPE_SOURCES, &bundle, &pub_kp).unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/sources/{}", pub_resp.manifest_digest))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&bundle_env).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let resp = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/sources/{}", pub_resp.manifest_digest))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let sources: SourcesResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(sources.bundles.len(), 1);

    // 10. Federation Merkle checkpoint & log
    let resp = app
        .clone()
        .oneshot(
            Request::get("/v1/federation/checkpoint")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let ckpt: TransparencyCheckpoint = serde_json::from_slice(&body).unwrap();
    assert_eq!(ckpt.tree_size, 2);
    assert_eq!(ckpt.root_hash_blake3.len(), 64);

    let resp = app
        .oneshot(
            Request::get("/v1/federation/log?since=0&limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let log: FederationLogResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(log.entries.len(), 2);
}
