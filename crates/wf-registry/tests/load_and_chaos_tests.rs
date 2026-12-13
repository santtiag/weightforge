use chrono::{Duration, Utc};
use futures::future::join_all;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;
use wf_crypto::{SigningKeypair, sign_jcs};
use wf_registry::{AppState, RegistryRepository, SqliteRepository, build_router};
use wf_schema::{
    DENYLIST_SCHEMA_VERSION, DenylistEntry, DenylistReasonCode, DenylistTargetKind, DenylistV1,
    KeyAlgorithm, ModelManifestV1, NAMESPACE_TRUST_SCHEMA_VERSION, NamespaceTrustDocV1,
    PAYLOAD_TYPE_DENYLIST, PAYLOAD_TYPE_MANIFEST, PAYLOAD_TYPE_NAMESPACE_TRUST, TrustKeyEntry,
};

fn load_gguf_manifest() -> ModelManifestV1 {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("spec/vectors/manifest_valid_gguf.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

async fn spawn_registry() -> String {
    let repo: Arc<dyn RegistryRepository> = Arc::new(SqliteRepository::in_memory().await.unwrap());
    let node_key = Arc::new(SigningKeypair::generate().unwrap());
    let app = build_router(AppState {
        repo,
        ipfs: None,
        node_id: node_key.key_id(),
        node_key,
        archivist_quorum: 2,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

#[tokio::test]
async fn registry_concurrent_load_50_requests_and_prometheus_metrics() {
    let base_url = spawn_registry().await;
    let http = reqwest::Client::new();

    let kp = SigningKeypair::from_seed([0x61; 32]);
    let pk = kp.public_key();
    let now = Utc::now();
    let entry = TrustKeyEntry {
        key_id: pk.key_id().to_string(),
        algorithm: KeyAlgorithm::Ed25519,
        public_key_b64: pk.to_base64(),
        not_before: now - Duration::hours(1),
        not_after: now + Duration::days(365),
    };
    let trust = NamespaceTrustDocV1 {
        schema_version: NAMESPACE_TRUST_SCHEMA_VERSION.to_string(),
        namespace: "qwen".to_string(),
        version: 1,
        updated_at: now,
        expires_at: now + Duration::days(365),
        root_keys: vec![entry.clone()],
        publisher_keys: vec![entry],
        revoked_key_ids: vec![],
    };
    let trust_env = sign_jcs(PAYLOAD_TYPE_NAMESPACE_TRUST, &trust, &kp).unwrap();
    let manifest = load_gguf_manifest();
    let manifest_env = sign_jcs(PAYLOAD_TYPE_MANIFEST, &manifest, &kp).unwrap();

    assert!(
        http.put(format!("{base_url}/v1/namespaces/qwen/trust"))
            .json(&trust_env)
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    assert_eq!(
        http.post(format!(
            "{base_url}/v1/models/qwen/qwen2.5-7b-instruct/releases"
        ))
        .json(&manifest_env)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16(),
        201
    );

    let version = manifest.id.version.clone();
    // Fire 50 concurrent read requests across discovery, detail, release, and transparency checkpoint
    let started = Instant::now();
    let mut futs = Vec::with_capacity(50);
    for i in 0..50usize {
        let client = http.clone();
        let url = match i % 4 {
            0 => format!("{base_url}/v1/models?q=qwen"),
            1 => format!("{base_url}/v1/models/qwen/qwen2.5-7b-instruct"),
            2 => format!("{base_url}/v1/models/qwen/qwen2.5-7b-instruct/releases/{version}"),
            _ => format!("{base_url}/v1/federation/checkpoint"),
        };
        futs.push(async move { client.get(url).send().await.unwrap().status().as_u16() });
    }
    let statuses = join_all(futs).await;
    assert_eq!(statuses.len(), 50);
    assert!(
        statuses.iter().all(|&s| s == 200),
        "expected all 50 concurrent requests to return 200, got {:?}",
        statuses
    );
    assert!(
        started.elapsed().as_secs() < 5,
        "50 concurrent registry requests exceeded 5s SLO budget"
    );

    // Scrape Prometheus /metrics and verify exposition format & counter values
    let metrics_resp = http
        .get(format!("{base_url}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(metrics_resp.status().as_u16(), 200);
    let ct = metrics_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(ct.contains("text/plain"));
    let body = metrics_resp.text().await.unwrap();
    assert!(body.contains("# HELP weightforge_registry_http_requests_total"));
    assert!(body.contains("# TYPE weightforge_registry_http_request_duration_seconds histogram"));
    assert!(body.contains("weightforge_registry_publishes_total{outcome=\"accepted\"} 1"));
    assert!(body.contains("weightforge_registry_http_requests_total{status_class=\"2xx\"} 52"));
    assert!(body.contains("weightforge_registry_http_request_duration_seconds_count 52"));
    assert!(body.contains("weightforge_registry_federation_checkpoints_total 12"));
}

#[tokio::test]
async fn registry_concurrent_denylist_chaos_records_451_metrics() {
    let base_url = spawn_registry().await;
    let http = reqwest::Client::new();

    let kp = SigningKeypair::from_seed([0x62; 32]);
    let manifest = load_gguf_manifest();
    let digest = wf_crypto::manifest_digest(&manifest).unwrap();
    let manifest_env = sign_jcs(PAYLOAD_TYPE_MANIFEST, &manifest, &kp).unwrap();

    let denylist = DenylistV1 {
        schema_version: DENYLIST_SCHEMA_VERSION.to_string(),
        authority: "weightforge-trust-safety".to_string(),
        version: 1,
        updated_at: Utc::now(),
        entries: vec![DenylistEntry {
            digest,
            target_kind: DenylistTargetKind::Manifest,
            reason_code: DenylistReasonCode::Malware,
            summary: "Chaos test blocked model".to_string(),
            effective_at: Utc::now(),
        }],
    };
    let deny_env = sign_jcs(PAYLOAD_TYPE_DENYLIST, &denylist, &kp).unwrap();
    assert!(
        http.put(format!("{base_url}/v1/denylist"))
            .json(&deny_env)
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );

    // Fire 10 concurrent blocked publish attempts
    let mut futs = Vec::with_capacity(10);
    for _ in 0..10 {
        let client = http.clone();
        let url = format!("{base_url}/v1/models/qwen/qwen2.5-7b-instruct/releases");
        let env = manifest_env.clone();
        futs.push(async move {
            client
                .post(url)
                .json(&env)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        });
    }
    let statuses = join_all(futs).await;
    assert!(
        statuses.iter().all(|&s| s == 451),
        "expected all 10 concurrent denylisted publishes to return 451, got {:?}",
        statuses
    );

    let metrics = http
        .get(format!("{base_url}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("weightforge_registry_denylist_blocks_total 10"));
    assert!(metrics.contains("weightforge_registry_publishes_total{outcome=\"denylisted\"} 10"));
}
