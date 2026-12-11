use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use axum::routing::get;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use wf_crypto::{dual_digest, verify_file_dual};
use wf_schema::{
    Artifact, ArtifactDigests, ArtifactRole, ArtifactSecurity, FormatSafety, SourceLocator,
};
use wf_transport::{
    BitTorrentTransport, DownloadRequest, HuggingFaceTransport, MultiSourceDownloader,
    SourceTransport as _, TorrentFileEntry, create_torrent_v1,
};

#[derive(Clone)]
struct MockState {
    payload: Arc<Vec<u8>>,
    calls: Arc<AtomicUsize>,
    range_requests: Arc<AtomicUsize>,
    truncate_first_call: bool,
}

async fn serve_blob(State(state): State<MockState>, headers: HeaderMap) -> Response {
    let call_num = state.calls.fetch_add(1, Ordering::SeqCst);
    let total = state.payload.len();

    if let Some(range_val) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        if let Some(start_str) = range_val
            .strip_prefix("bytes=")
            .and_then(|r| r.strip_suffix('-'))
        {
            if let Ok(start) = start_str.parse::<usize>() {
                state.range_requests.fetch_add(1, Ordering::SeqCst);
                let slice = state.payload[start..].to_vec();
                return Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(
                        header::CONTENT_RANGE,
                        format!("bytes {start}-{}/{total}", total - 1),
                    )
                    .header(header::CONTENT_LENGTH, slice.len())
                    .body(Body::from(slice))
                    .expect("response");
            }
        }
    }

    if state.truncate_first_call && call_num == 0 {
        let half = total / 2;
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_LENGTH, half)
            .body(Body::from(state.payload[..half].to_vec()))
            .expect("response");
    }

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_LENGTH, total)
        .body(Body::from(state.payload.as_ref().clone()))
        .expect("response")
}

fn make_artifact(path: &str, data: &[u8]) -> Artifact {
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
            ipfs_cidv1: None,
        },
        security: ArtifactSecurity {
            format_safety: FormatSafety::SafeTensorFormat,
            contains_executable_code: false,
        },
    }
}

#[tokio::test]
async fn huggingface_resumes_via_http_range_after_interruption() {
    let payload: Vec<u8> = (0..65_536u32).map(|i| (i % 251) as u8).collect();
    let state = MockState {
        payload: Arc::new(payload.clone()),
        calls: Arc::new(AtomicUsize::new(0)),
        range_requests: Arc::new(AtomicUsize::new(0)),
        truncate_first_call: true,
    };

    let app = Router::new()
        .route("/org/model/resolve/main/shard.safetensors", get(serve_blob))
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });

    let dir = tempfile::tempdir().expect("tempdir");
    let staging = dir.path().join("shard.part");
    let artifact = make_artifact("shard.safetensors", &payload);

    let locator = SourceLocator::Huggingface {
        id: "hf-mock".to_string(),
        repo_id: "org/model".to_string(),
        revision: "main".to_string(),
        endpoint: Some(format!("http://{addr}")),
    };

    let req = DownloadRequest {
        manifest_digest: "blake3:test".to_string(),
        artifact: artifact.clone(),
        staging_path: staging.clone(),
        auth_token: None,
    };

    // Attempt 1 with 0 retries fails at 50% and preserves partial file
    let hf_no_retry = HuggingFaceTransport::new().with_retries(0);
    let err = hf_no_retry
        .download_artifact(&locator, &req, None)
        .await
        .expect_err("first truncated call must fail");
    assert!(err.to_string().contains("truncated"));
    assert_eq!(std::fs::metadata(&staging).expect("meta").len(), 32_768);

    // Attempt 2 resumes via Range: bytes=32768-
    let outcome = hf_no_retry
        .download_artifact(&locator, &req, None)
        .await
        .expect("second call must resume and succeed");
    assert_eq!(outcome.resumed_from, 32_768);
    assert_eq!(outcome.bytes_written, 65_536);
    assert_eq!(state.range_requests.load(Ordering::SeqCst), 1);

    verify_file_dual(&staging, &artifact.digests.blake3, &artifact.digests.sha256)
        .expect("resumed file must match dual digest");
}

#[tokio::test]
async fn bittorrent_meta_and_webseed_failover_verify_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let payload = b"weightforge-bittorrent-webseed-shard-content".to_vec();
    let src_file = dir.path().join("model.gguf");
    std::fs::write(&src_file, &payload).expect("write");

    let meta = create_torrent_v1(
        "test-model",
        &[TorrentFileEntry {
            relative_path: "model.gguf".to_string(),
            local_path: src_file,
        }],
        16 * 1024,
        &["udp://tracker.weightforge.org:6969/announce".to_string()],
        &[],
    )
    .expect("create torrent");
    assert_eq!(meta.infohash_v1.len(), 40);
    assert!(meta.magnet_uri.starts_with("magnet:?xt=urn:btih:"));

    // Start local HTTP WebSeed server
    let state = MockState {
        payload: Arc::new(payload.clone()),
        calls: Arc::new(AtomicUsize::new(0)),
        range_requests: Arc::new(AtomicUsize::new(0)),
        truncate_first_call: false,
    };
    let app = Router::new()
        .route("/blobs/model.gguf", get(serve_blob))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });

    let bt_locator = SourceLocator::Bittorrent {
        id: "bt-webseed".to_string(),
        infohash_v1: Some(meta.infohash_v1),
        infohash_v2: None,
        magnet_uri: meta.magnet_uri,
        trackers: vec![],
        webseeds: vec![format!("http://{addr}/blobs")],
    };

    let artifact = make_artifact("model.gguf", &payload);
    let staging = dir.path().join("bt.part");
    let req = DownloadRequest {
        manifest_digest: "blake3:test".to_string(),
        artifact: artifact.clone(),
        staging_path: staging.clone(),
        auth_token: None,
    };

    // Peer timeout 0 skips waiting on offline DHT and exercises BEP 19 WebSeed directly
    let bt = BitTorrentTransport::new().with_options(Duration::ZERO, false);
    let downloader = MultiSourceDownloader::with_adapters(vec![Box::new(bt)]);

    let outcome = downloader
        .download_and_verify(&[bt_locator], Some("bittorrent"), &req, None, |p| {
            verify_file_dual(p, &artifact.digests.blake3, &artifact.digests.sha256)
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
        .await
        .expect("webseed download must succeed");

    assert_eq!(outcome.source_id, "bt-webseed");
    assert_eq!(outcome.bytes_written, payload.len() as u64);
}
