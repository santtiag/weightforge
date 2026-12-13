use crate::metrics::MirrorMetrics;
use crate::poa::{PoaChallenge, PoaChallengeResponse};
use axum::body::Body;
use axum::extract::{Extension, Path as AxumPath, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::fs::File;
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
use tower_http::cors::CorsLayer;
use wf_crypto::{SigningKeypair, answer_poa_challenge_file, compute_poa_proof, sign_jcs};
use wf_storage::{ContentStore as _, LocalStore};

#[derive(Clone)]
pub struct MirrorNodeState {
    pub mirror_id: String,
    pub region: String,
    pub is_private: bool,
    pub store: LocalStore,
    pub signing_key: Arc<SigningKeypair>,
    /// Optional latency injection for chaos / PoA ranking tests (0 in production).
    pub artificial_delay_ms: u64,
    /// Optional corrupted proof injection for PoA suspension tests (false in production).
    pub corrupt_poa: bool,
}

pub fn build_mirror_router(state: MirrorNodeState) -> Router {
    build_mirror_router_with_metrics(state, Arc::new(MirrorMetrics::new()))
}

pub fn build_mirror_router_with_metrics(
    state: MirrorNodeState,
    metrics: Arc<MirrorMetrics>,
) -> Router {
    Router::new()
        .route("/metrics", get(mirror_metrics))
        .route("/v1/mirror/health", get(mirror_health))
        .route("/v1/mirror/poa", post(handle_poa))
        .route("/v1/cas/blake3/{prefix}/{digest}", get(serve_cas_blob))
        .layer(Extension(metrics.clone()))
        .layer(middleware::from_fn_with_state(metrics, mirror_metrics_mw))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn mirror_metrics_mw(
    State(metrics): State<Arc<MirrorMetrics>>,
    req: Request,
    next: Next,
) -> Response {
    let is_scrape = req.uri().path() == "/metrics";
    let started = Instant::now();
    let resp = next.run(req).await;
    if !is_scrape {
        metrics.record_http_duration(started.elapsed().as_secs_f64());
    }
    resp
}

async fn mirror_metrics(Extension(metrics): Extension<Arc<MirrorMetrics>>) -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        metrics.render_prometheus(),
    )
        .into_response()
}

async fn mirror_health(State(state): State<MirrorNodeState>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "mirror_id": state.mirror_id,
        "region": state.region,
        "is_private": state.is_private,
        "key_id": state.signing_key.key_id(),
    }))
}

async fn handle_poa(
    State(state): State<MirrorNodeState>,
    Extension(metrics): Extension<Arc<MirrorMetrics>>,
    Json(challenge): Json<PoaChallenge>,
) -> Result<Json<PoaChallengeResponse>, StatusCode> {
    let started = Instant::now();
    if state.artificial_delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(state.artificial_delay_ms)).await;
    }

    let blob_path = state
        .store
        .blob_path(&challenge.artifact_blake3)
        .map_err(|_| {
            metrics.record_poa_error();
            StatusCode::BAD_REQUEST
        })?;
    if !blob_path.exists() {
        metrics.record_poa_not_found();
        return Err(StatusCode::NOT_FOUND);
    }

    let proof_blake3 = if state.corrupt_poa {
        compute_poa_proof(b"corrupted-fake-slice", &challenge.nonce_hex)
    } else {
        answer_poa_challenge_file(
            &blob_path,
            challenge.byte_offset,
            challenge.byte_length,
            &challenge.nonce_hex,
        )
        .map_err(|_| {
            metrics.record_poa_error();
            StatusCode::UNPROCESSABLE_ENTITY
        })?
    };

    let sign_payload = json!({
        "challenge_id": challenge.challenge_id,
        "mirror_id": state.mirror_id,
        "proof_blake3": proof_blake3,
    });
    let signature_b64 = sign_jcs(
        "application/vnd.weightforge.poa-response.v1+json",
        &sign_payload,
        &state.signing_key,
    )
    .ok()
    .and_then(|env| env.signatures.into_iter().next().map(|s| s.sig))
    .unwrap_or_default();

    metrics.record_poa_ok();
    Ok(Json(PoaChallengeResponse {
        challenge_id: challenge.challenge_id,
        mirror_id: state.mirror_id,
        proof_blake3,
        responder_key_id: state.signing_key.key_id(),
        signature_b64,
        served_ms: started.elapsed().as_millis() as u64,
    }))
}

async fn serve_cas_blob(
    State(state): State<MirrorNodeState>,
    Extension(metrics): Extension<Arc<MirrorMetrics>>,
    AxumPath((prefix, digest)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if state.artificial_delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(state.artificial_delay_ms)).await;
    }
    if prefix.len() != 2 || !digest.starts_with(&prefix) {
        return Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Body::from("invalid CAS prefix"))
            .unwrap();
    }
    let Ok(path) = state.store.blob_path(&digest) else {
        return Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Body::from("invalid digest"))
            .unwrap();
    };
    let Ok(meta) = tokio::fs::metadata(&path).await else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .unwrap();
    };
    let total = meta.len();
    let (start, end, partial) = parse_range(&headers, total);
    let len = if total == 0 { 0 } else { end - start + 1 };

    let Ok(mut file) = File::open(&path).await else {
        return Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Body::empty())
            .unwrap();
    };
    if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Body::empty())
            .unwrap();
    }
    let mut buf = vec![0u8; len as usize];
    if len > 0 && file.read_exact(&mut buf).await.is_err() {
        return Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Body::empty())
            .unwrap();
    }

    metrics.record_cas_served(partial, len);
    if partial {
        Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .header(header::ACCEPT_RANGES, "bytes")
            .header(
                header::CONTENT_RANGE,
                format!("bytes {start}-{end}/{total}"),
            )
            .header(header::CONTENT_LENGTH, len)
            .body(Body::from(buf))
            .unwrap()
    } else {
        Response::builder()
            .status(StatusCode::OK)
            .header(header::ACCEPT_RANGES, "bytes")
            .header(header::CONTENT_LENGTH, len)
            .body(Body::from(buf))
            .unwrap()
    }
}

fn parse_range(headers: &HeaderMap, total: u64) -> (u64, u64, bool) {
    if total == 0 {
        return (0, 0, false);
    }
    let Some(val) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) else {
        return (0, total - 1, false);
    };
    let Some(spec) = val.strip_prefix("bytes=") else {
        return (0, total - 1, false);
    };
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return (0, total - 1, false);
    };
    let Ok(start) = start_s.parse::<u64>() else {
        return (0, total - 1, false);
    };
    let end = if end_s.is_empty() {
        total - 1
    } else {
        end_s.parse::<u64>().unwrap_or(total - 1).min(total - 1)
    };
    (start, end, true)
}
