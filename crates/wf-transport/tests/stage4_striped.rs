use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use axum::routing::get;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::TcpListener;
use wf_crypto::{dual_digest, verify_file_dual};
use wf_transport::striped::download_striped_ranges;

#[derive(Clone)]
struct MirrorMock {
    data: Arc<Vec<u8>>,
    hits: Arc<AtomicUsize>,
}

async fn serve_range(State(s): State<MirrorMock>, headers: HeaderMap) -> Response {
    s.hits.fetch_add(1, Ordering::SeqCst);
    let total = s.data.len();
    let range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("bytes="))
        .and_then(|v| v.split_once('-'));
    if let Some((a, b)) = range {
        let start: usize = a.parse().unwrap();
        let end: usize = b.parse().unwrap();
        let slice = s.data[start..=end].to_vec();
        return Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .header(
                header::CONTENT_RANGE,
                format!("bytes {start}-{end}/{total}"),
            )
            .header(header::CONTENT_LENGTH, slice.len())
            .body(Body::from(slice))
            .unwrap();
    }
    Response::builder()
        .status(StatusCode::OK)
        .body(Body::from(s.data.as_ref().clone()))
        .unwrap()
}

async fn spawn_range_mirror(data: Arc<Vec<u8>>) -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let app = Router::new()
        .route("/blob", get(serve_range))
        .with_state(MirrorMock {
            data,
            hits: hits.clone(),
        });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}/blob"), hits)
}

#[tokio::test]
async fn striped_parallel_range_download_across_two_mirrors_verifies_dual_hash() {
    let payload: Vec<u8> = (0..65_536u32).map(|i| ((i * 13) % 251) as u8).collect();
    let expected = dual_digest(&payload);
    let data = Arc::new(payload.clone());

    let (u1, hits1) = spawn_range_mirror(data.clone()).await;
    let (u2, hits2) = spawn_range_mirror(data).await;

    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("striped.part");
    let client = reqwest::Client::new();

    let res = download_striped_ranges(
        &client,
        &[u1, u2],
        payload.len() as u64,
        8192, // 8 stripes across 2 mirrors
        4,
        &out_path,
    )
    .await
    .expect("striped download");

    assert_eq!(res.stripes_completed, 8);
    assert_eq!(res.bytes_written, 65_536);
    assert_eq!(hits1.load(Ordering::SeqCst), 4);
    assert_eq!(hits2.load(Ordering::SeqCst), 4);

    verify_file_dual(&out_path, &expected.blake3, &expected.sha256)
        .expect("striped file must match BLAKE3 + SHA-256");
}
