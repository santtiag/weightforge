use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tokio::fs::File;
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
use tower_http::cors::CorsLayer;
use wf_storage::{ContentStore as _, LocalStore};

#[derive(Debug, Clone)]
pub struct SeederConfig {
    pub max_upload_kbps: Option<u64>,
    pub seed_ratio: f64,
}

impl Default for SeederConfig {
    fn default() -> Self {
        Self {
            max_upload_kbps: None,
            seed_ratio: 2.0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatusResponse {
    pub status: String,
    pub active_seeds: usize,
    pub bytes_served: u64,
    pub requests_served: u64,
    pub max_upload_kbps: Option<u64>,
    pub seed_ratio: f64,
    pub uptime_secs: u64,
}

#[derive(Clone)]
pub struct SeederState {
    pub store: LocalStore,
    pub config: SeederConfig,
    pub bytes_served: Arc<AtomicU64>,
    pub requests_served: Arc<AtomicU64>,
    pub started_at: Instant,
}

impl SeederState {
    pub fn new(store: LocalStore, config: SeederConfig) -> Self {
        Self {
            store,
            config,
            bytes_served: Arc::new(AtomicU64::new(0)),
            requests_served: Arc::new(AtomicU64::new(0)),
            started_at: Instant::now(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonModelEntry {
    pub namespace: String,
    pub name: String,
    pub version: String,
    pub manifest_digest: String,
    pub trust_tier: String,
    pub materialized_dir: String,
    pub installed_at: String,
    pub seeding_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonModelsResponse {
    pub models: Vec<DaemonModelEntry>,
}

/// Builds the local auto-seeding HTTP CAS + BEP 19 WebSeed router used by `weightforge daemon`.
pub fn build_seeder_router(state: SeederState) -> Router {
    Router::new()
        .route("/v1/daemon/status", get(daemon_status))
        .route("/v1/daemon/models", get(daemon_models))
        .route(
            "/v1/daemon/verify/{namespace}/{name}/{version}",
            post(daemon_verify_model),
        )
        .route("/v1/cas/blake3/{prefix}/{digest}", get(serve_cas_blob))
        .route(
            "/v1/models/{namespace}/{name}/{version}/{*path}",
            get(serve_model_file),
        )
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn daemon_models(State(state): State<SeederState>) -> Json<DaemonModelsResponse> {
    let seeded: HashSet<String> = state
        .store
        .list_seeding_jobs()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|j| j.manifest_digest)
        .collect();

    let models = state
        .store
        .list_models()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|m| {
            let seeding_enabled = seeded.contains(&m.manifest_digest);
            DaemonModelEntry {
                namespace: m.namespace,
                name: m.name,
                version: m.version,
                manifest_digest: m.manifest_digest,
                trust_tier: m.trust_tier,
                materialized_dir: m.materialized_dir.to_string_lossy().to_string(),
                installed_at: m.installed_at,
                seeding_enabled,
            }
        })
        .collect();

    Json(DaemonModelsResponse { models })
}

async fn daemon_verify_model(
    State(state): State<SeederState>,
    AxumPath((namespace, name, version)): AxumPath<(String, String, String)>,
) -> Response {
    let reference = format!("{namespace}/{name}:{version}");
    match state.store.verify_installed_model(&reference).await {
        Ok((rec, files_verified)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "verified",
                "model": reference,
                "manifest_digest": rec.manifest_digest,
                "files_verified": files_verified,
            })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({
                "status": "failed",
                "model": reference,
                "error": err.to_string(),
            })),
        )
            .into_response(),
    }
}

async fn daemon_status(State(state): State<SeederState>) -> Json<DaemonStatusResponse> {
    let active_seeds = state
        .store
        .list_seeding_jobs()
        .await
        .map(|jobs| jobs.len())
        .unwrap_or(0);

    Json(DaemonStatusResponse {
        status: "ok".to_string(),
        active_seeds,
        bytes_served: state.bytes_served.load(Ordering::Relaxed),
        requests_served: state.requests_served.load(Ordering::Relaxed),
        max_upload_kbps: state.config.max_upload_kbps,
        seed_ratio: state.config.seed_ratio,
        uptime_secs: state.started_at.elapsed().as_secs(),
    })
}

async fn serve_cas_blob(
    State(state): State<SeederState>,
    AxumPath((prefix, digest)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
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
    serve_file_with_range(&path, &headers, &state).await
}

async fn serve_model_file(
    State(state): State<SeederState>,
    AxumPath((namespace, name, version, file_path)): AxumPath<(String, String, String, String)>,
    headers: HeaderMap,
) -> Response {
    if wf_schema::manifest::validate_artifact_path(&file_path).is_err() {
        return Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Body::from("invalid artifact path"))
            .unwrap();
    }
    let reference = format!("{namespace}/{name}:{version}");
    let Ok(model) = state.store.find_model(&reference).await else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from("model not installed"))
            .unwrap();
    };
    let full = model.materialized_dir.join(&file_path);
    serve_file_with_range(&full, &headers, &state).await
}

async fn serve_file_with_range(
    path: &std::path::Path,
    headers: &HeaderMap,
    state: &SeederState,
) -> Response {
    let Ok(meta) = tokio::fs::metadata(path).await else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from("not found"))
            .unwrap();
    };
    let total = meta.len();

    let (start, end, is_partial) = parse_range_header(headers, total);
    if start >= total && total > 0 {
        return Response::builder()
            .status(StatusCode::RANGE_NOT_SATISFIABLE)
            .header(header::CONTENT_RANGE, format!("bytes */{total}"))
            .body(Body::empty())
            .unwrap();
    }

    let len = if total == 0 { 0 } else { end - start + 1 };
    let Ok(mut file) = File::open(path).await else {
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

    state.bytes_served.fetch_add(len, Ordering::Relaxed);
    state.requests_served.fetch_add(1, Ordering::Relaxed);

    if is_partial {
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

fn parse_range_header(headers: &HeaderMap, total: u64) -> (u64, u64, bool) {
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
