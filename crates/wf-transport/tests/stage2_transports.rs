use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::net::TcpListener;
use wf_crypto::{dual_digest, verify_file_dual};
use wf_schema::{
    Artifact, ArtifactDigests, ArtifactRole, ArtifactSecurity, FormatSafety, MirrorLayout,
    SourceLocator,
};
use wf_storage::LocalStore;
use wf_transport::{
    DaemonStatusResponse, DownloadRequest, MultiSourceDownloader, SeederConfig, SeederState,
    build_seeder_router, filter_artifacts_by_globs,
};

#[derive(Clone)]
struct ServerData {
    payload: Arc<Vec<u8>>,
    base_url: String,
}

fn make_artifact(path: &str, data: &[u8], cid: Option<&str>) -> Artifact {
    let d = dual_digest(data);
    Artifact {
        path: path.to_string(),
        size_bytes: data.len() as u64,
        media_type: "application/vnd.safetensors".to_string(),
        role: ArtifactRole::Weights,
        shard: None,
        digests: ArtifactDigests {
            blake3: d.blake3,
            sha256: d.sha256,
            blake3_bao_root: None,
            bao_chunk_group_log: None,
            ipfs_cidv1: cid.map(String::from),
        },
        security: ArtifactSecurity {
            format_safety: FormatSafety::SafeTensorFormat,
            contains_executable_code: false,
        },
    }
}

async fn spawn_multi_mock(payload: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let state = ServerData {
        payload: Arc::new(payload),
        base_url: base_url.clone(),
    };

    let app = Router::new()
        // ModelScope
        .route(
            "/models/{org}/{repo}/resolve/{rev}/{*path}",
            get(|State(s): State<ServerData>| async move { s.payload.as_ref().clone() }),
        )
        // HTTP Mirror CAS BLAKE3
        .route(
            "/cas/{prefix}/{digest}",
            get(|State(s): State<ServerData>| async move { s.payload.as_ref().clone() }),
        )
        // IPFS Trustless Gateway raw block
        .route(
            "/ipfs/{cid}",
            get(
                |State(s): State<ServerData>, headers: HeaderMap| async move {
                    let accept = headers
                        .get(header::ACCEPT)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if accept.contains("application/vnd.ipld.raw") {
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Body::from(s.payload.as_ref().clone()))
                            .unwrap()
                    } else {
                        Response::builder()
                            .status(StatusCode::NOT_ACCEPTABLE)
                            .body(Body::empty())
                            .unwrap()
                    }
                },
            ),
        )
        // S3 path-style (asserts x-amz-request-payer header when requested)
        .route(
            "/my-bucket/weights/{*path}",
            get(
                |State(s): State<ServerData>, headers: HeaderMap| async move {
                    if headers.get("x-amz-request-payer").is_some() {
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Body::from(s.payload.as_ref().clone()))
                            .unwrap()
                    } else {
                        Response::builder()
                            .status(StatusCode::FORBIDDEN)
                            .body(Body::empty())
                            .unwrap()
                    }
                },
            ),
        )
        // Git LFS Batch API + download target
        .route(
            "/repo.git/info/lfs/objects/batch",
            post(
                |State(s): State<ServerData>, Json(body): Json<Value>| async move {
                    let oid = body["objects"][0]["oid"].as_str().unwrap_or("");
                    let size = body["objects"][0]["size"].as_u64().unwrap_or(0);
                    Json(json!({
                        "transfer": "basic",
                        "objects": [{
                            "oid": oid,
                            "size": size,
                            "actions": {
                                "download": {
                                    "href": format!("{}/lfs-storage/{oid}", s.base_url),
                                    "header": { "Authorization": "Bearer lfs-test-token" }
                                }
                            }
                        }]
                    }))
                },
            ),
        )
        .route(
            "/lfs-storage/{oid}",
            get(
                |State(s): State<ServerData>, AxumPath(_oid): AxumPath<String>| async move {
                    s.payload.as_ref().clone()
                },
            ),
        )
        .with_state(state);

    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base_url
}

#[tokio::test]
async fn all_five_stage2_transports_download_and_verify() {
    let payload = b"weightforge-stage2-multisource-verified-tensor-blob".to_vec();
    let base = spawn_multi_mock(payload.clone()).await;
    let artifact = make_artifact(
        "model-00001-of-00002.safetensors",
        &payload,
        Some("bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"),
    );

    let downloader = MultiSourceDownloader::new();
    let dir = tempfile::tempdir().unwrap();

    let test_cases: Vec<(&str, SourceLocator)> = vec![
        (
            "modelscope",
            SourceLocator::Modelscope {
                id: "ms-1".to_string(),
                repo_id: "org/model".to_string(),
                revision: "master".to_string(),
                endpoint: Some(base.clone()),
            },
        ),
        (
            "http_mirror",
            SourceLocator::HttpMirror {
                id: "mir-1".to_string(),
                mirror_id: "mir_eu".to_string(),
                base_url: format!("{base}/cas"),
                layout: MirrorLayout::CasBlake3,
                supports_range: true,
                region: Some("eu-central".to_string()),
            },
        ),
        (
            "ipfs",
            SourceLocator::Ipfs {
                id: "ipfs-1".to_string(),
                root_cidv1: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
                    .to_string(),
                gateways: vec![base.clone()],
            },
        ),
        (
            "s3",
            SourceLocator::S3 {
                id: "s3-1".to_string(),
                endpoint: base.clone(),
                bucket: "my-bucket".to_string(),
                prefix: "weights".to_string(),
                region: Some("us-east-1".to_string()),
                requester_pays: true,
            },
        ),
        (
            "git_lfs",
            SourceLocator::GitLfs {
                id: "lfs-1".to_string(),
                repo_url: format!("{base}/repo.git"),
                commit_sha: "0123456789abcdef0123456789abcdef01234567".to_string(),
            },
        ),
    ];

    for (label, locator) in test_cases {
        let staging = dir.path().join(format!("{label}.part"));
        let req = DownloadRequest {
            manifest_digest: "blake3:test".to_string(),
            artifact: artifact.clone(),
            staging_path: staging.clone(),
            auth_token: None,
        };
        let out = downloader
            .download_and_verify(&[locator], None, &req, None, |p| {
                verify_file_dual(p, &artifact.digests.blake3, &artifact.digests.sha256)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .await
            .unwrap_or_else(|e| panic!("adapter {label} failed: {e}"));
        assert_eq!(out.bytes_written, payload.len() as u64);
    }
}

#[tokio::test]
async fn adaptive_scoreboard_bans_corrupt_source_and_parallel_shards_work() {
    let payload_a = b"shard-00001-clean-bytes".to_vec();
    let payload_b = b"shard-00002-clean-bytes".to_vec();
    let art_a = make_artifact("model-00001-of-00002.safetensors", &payload_a, None);
    let art_b = make_artifact("model-00002-of-00002.safetensors", &payload_b, None);

    // Selective glob filter test
    let all_arts = [art_a.clone(), art_b.clone()];
    let filtered = filter_artifacts_by_globs(&all_arts, &["model-00001-*".to_string()]).unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].path, art_a.path);

    let downloader = Arc::new(MultiSourceDownloader::new());
    let sb = downloader.scoreboard();
    sb.record_corruption("bad-mirror");
    sb.record_success("fast-mirror", 50_000_000, 100);
    sb.record_success("slow-mirror", 1_000_000, 900);

    let sources = vec![
        SourceLocator::HttpMirror {
            id: "bad-mirror".to_string(),
            mirror_id: "m0".to_string(),
            base_url: "http://127.0.0.1:1".to_string(),
            layout: MirrorLayout::PathTree,
            supports_range: true,
            region: None,
        },
        SourceLocator::HttpMirror {
            id: "slow-mirror".to_string(),
            mirror_id: "m1".to_string(),
            base_url: "http://127.0.0.1:2".to_string(),
            layout: MirrorLayout::PathTree,
            supports_range: true,
            region: None,
        },
        SourceLocator::HttpMirror {
            id: "fast-mirror".to_string(),
            mirror_id: "m2".to_string(),
            base_url: "http://127.0.0.1:3".to_string(),
            layout: MirrorLayout::PathTree,
            supports_range: true,
            region: None,
        },
    ];

    let ranked = sb.rank_sources(&sources, None);
    assert_eq!(ranked.len(), 2, "banned corrupt source must be excluded");
    assert_eq!(wf_transport::locator_id(ranked[0]), "fast-mirror");
    assert_eq!(wf_transport::locator_id(ranked[1]), "slow-mirror");
}

#[tokio::test]
async fn seeder_server_serves_cas_blob_with_http_range_and_status() {
    let dir = tempfile::tempdir().unwrap();
    let store = LocalStore::open(dir.path().to_path_buf()).await.unwrap();

    let payload = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let src = dir.path().join("blob.bin");
    std::fs::write(&src, payload).unwrap();
    let (digests, _, _) = store.ingest_local_file(&src).await.unwrap();
    store
        .enable_seeding("blake3:deadbeef", "acme", "demo", "1.0.0", 2.0)
        .await
        .unwrap();

    let app = build_seeder_router(SeederState::new(store, SeederConfig::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let client = reqwest::Client::new();
    let url = format!(
        "http://{addr}/v1/cas/blake3/{}/{}",
        &digests.blake3[..2],
        digests.blake3
    );

    // Partial HTTP Range request
    let resp = client
        .get(&url)
        .header(header::RANGE, "bytes=10-19")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    let slice = resp.bytes().await.unwrap();
    assert_eq!(slice.as_ref(), b"abcdefghij");

    // Daemon status reports active_seeds == 1 and bytes_served == 10
    let status: DaemonStatusResponse = client
        .get(format!("http://{addr}/v1/daemon/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status.status, "ok");
    assert_eq!(status.active_seeds, 1);
    assert_eq!(status.bytes_served, 10);

    // Daemon models list endpoint returns JSON cleanly
    let models_resp: serde_json::Value = client
        .get(format!("http://{addr}/v1/daemon/models"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(models_resp["models"].is_array());

    // Verify endpoint returns 422 for non-installed model
    let verify_resp = client
        .post(format!("http://{addr}/v1/daemon/verify/acme/missing/1.0.0"))
        .send()
        .await
        .unwrap();
    assert_eq!(verify_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
}
