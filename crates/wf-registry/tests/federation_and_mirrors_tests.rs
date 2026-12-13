use chrono::{Duration, Utc};
use std::sync::Arc;
use tokio::net::TcpListener;
use wf_crypto::{SigningKeypair, sign_jcs};
use wf_registry::models::{
    MirrorsResponse, RegisterMirrorRequest, ReleaseResolution, UpdateMirrorPoaRequest,
};
use wf_registry::{AppState, RegistryRepository, SqliteRepository, build_router, sync_from_peer};
use wf_schema::{
    KeyAlgorithm, ModelManifestV1, NAMESPACE_TRUST_SCHEMA_VERSION, NamespaceTrustDocV1,
    PAYLOAD_TYPE_MANIFEST, PAYLOAD_TYPE_NAMESPACE_TRUST, PAYLOAD_TYPE_SOURCES,
    SOURCES_SCHEMA_VERSION, SourceBundleV1, SourceLocator, TrustKeyEntry,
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

async fn spawn_registry_with_repo(repo: Arc<dyn RegistryRepository>) -> String {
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
async fn federation_sync_replicates_verified_trust_release_and_sources_across_registries() {
    let repo_a = Arc::new(SqliteRepository::in_memory().await.unwrap());
    let repo_b = Arc::new(SqliteRepository::in_memory().await.unwrap());
    let url_a = spawn_registry_with_repo(repo_a).await;
    let url_b = spawn_registry_with_repo(repo_b.clone()).await;

    let kp = SigningKeypair::from_seed([0x21; 32]);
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
    let digest = wf_crypto::manifest_digest(&manifest).unwrap();

    let bundle = SourceBundleV1 {
        schema_version: SOURCES_SCHEMA_VERSION.to_string(),
        manifest_digest: digest.clone(),
        updated_at: now,
        sources: vec![SourceLocator::Huggingface {
            id: "hf-1".to_string(),
            repo_id: "Qwen/Qwen2.5-7B-Instruct-GGUF".to_string(),
            revision: "main".to_string(),
            endpoint: None,
        }],
    };
    let src_env = sign_jcs(PAYLOAD_TYPE_SOURCES, &bundle, &kp).unwrap();

    let http = reqwest::Client::new();
    assert!(
        http.put(format!("{url_a}/v1/namespaces/qwen/trust"))
            .json(&trust_env)
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    assert!(
        http.post(format!(
            "{url_a}/v1/models/qwen/qwen2.5-7b-instruct/releases"
        ))
        .json(&manifest_env)
        .send()
        .await
        .unwrap()
        .status()
        .is_success()
    );
    assert!(
        http.post(format!("{url_a}/v1/sources/{digest}"))
            .json(&src_env)
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );

    // Sync Registry B from Registry A (verifies Merkle root + signatures locally!)
    let report = sync_from_peer(&url_a, repo_b.as_ref())
        .await
        .expect("federation sync");
    assert_eq!(report.peer_tree_size, 2);
    assert_eq!(report.trust_docs_synced, 1);
    assert_eq!(report.releases_synced, 1);
    assert_eq!(report.source_bundles_synced, 1);

    // Registry B now independently serves the verified release!
    let resolved: ReleaseResolution = http
        .get(format!(
            "{url_b}/v1/models/qwen/qwen2.5-7b-instruct/releases/1.0.0-q4km"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resolved.manifest_digest, digest);
    assert_eq!(resolved.trust_tier, "verified_publisher");
}

#[tokio::test]
async fn mirror_directory_ranks_by_poa_and_hides_private_mirrors() {
    let repo = Arc::new(SqliteRepository::in_memory().await.unwrap());
    let url = spawn_registry_with_repo(repo).await;
    let http = reqwest::Client::new();

    for (id, priv_flag) in [
        ("mir-corrupt", false),
        ("mir-slow", false),
        ("mir-fast", false),
        ("mir-private-corp", true),
    ] {
        let resp = http
            .post(format!("{url}/v1/mirrors/register"))
            .json(&RegisterMirrorRequest {
                mirror_id: id.to_string(),
                base_url: format!("https://{id}.example.org"),
                region: "eu-central".to_string(),
                is_private: priv_flag,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 201);
    }

    http.post(format!("{url}/v1/mirrors/mir-corrupt/poa"))
        .json(&UpdateMirrorPoaRequest {
            uptime_score: 0.2,
            poa_score: 0.0,
            avg_rtt_ms: 40.0,
            status: "suspended".to_string(),
        })
        .send()
        .await
        .unwrap();

    http.post(format!("{url}/v1/mirrors/mir-slow/poa"))
        .json(&UpdateMirrorPoaRequest {
            uptime_score: 0.95,
            poa_score: 0.62,
            avg_rtt_ms: 280.0,
            status: "healthy".to_string(),
        })
        .send()
        .await
        .unwrap();

    http.post(format!("{url}/v1/mirrors/mir-fast/poa"))
        .json(&UpdateMirrorPoaRequest {
            uptime_score: 0.99,
            poa_score: 0.99,
            avg_rtt_ms: 18.0,
            status: "healthy".to_string(),
        })
        .send()
        .await
        .unwrap();

    let dir: MirrorsResponse = http
        .get(format!("{url}/v1/mirrors"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Private mirror hidden from public listing; public mirrors ranked fast -> slow -> suspended
    assert_eq!(dir.mirrors.len(), 3);
    assert_eq!(dir.mirrors[0].mirror_id, "mir-fast");
    assert_eq!(dir.mirrors[1].mirror_id, "mir-slow");
    assert_eq!(dir.mirrors[2].mirror_id, "mir-corrupt");
    assert_eq!(dir.mirrors[2].status, "suspended");
}

#[tokio::test]
async fn registry_signed_denylist_blocks_publish_with_http_451() {
    let repo = Arc::new(SqliteRepository::in_memory().await.unwrap());
    let url = spawn_registry_with_repo(repo).await;
    let http = reqwest::Client::new();

    let manifest = load_gguf_manifest();
    let digest = wf_crypto::manifest_digest(&manifest).unwrap();
    let kp = SigningKeypair::from_seed([0x91; 32]);

    let denylist = wf_schema::DenylistV1 {
        schema_version: wf_schema::DENYLIST_SCHEMA_VERSION.to_string(),
        version: 1,
        authority: "Trust & Safety".to_string(),
        updated_at: Utc::now(),
        entries: vec![wf_schema::DenylistEntry {
            digest: digest.clone(),
            target_kind: wf_schema::DenylistTargetKind::Manifest,
            reason_code: wf_schema::DenylistReasonCode::Malware,
            summary: "Blocked in denylist test".to_string(),
            effective_at: Utc::now(),
        }],
    };
    let deny_env = sign_jcs(wf_schema::PAYLOAD_TYPE_DENYLIST, &denylist, &kp).unwrap();
    let put_resp = http
        .put(format!("{url}/v1/denylist"))
        .json(&deny_env)
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status().as_u16(), 200);

    let m_env = sign_jcs(PAYLOAD_TYPE_MANIFEST, &manifest, &kp).unwrap();
    let pub_resp = http
        .post(format!("{url}/v1/models/qwen/qwen2.5-7b-instruct/releases"))
        .json(&m_env)
        .send()
        .await
        .unwrap();
    assert_eq!(pub_resp.status().as_u16(), 451);
}
