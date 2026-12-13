use crate::error::RegistryError;
use crate::ipfs::IpfsClient;
use crate::metrics::RegistryMetrics;
use crate::models::{
    AttestationsResponse, FederationLogResponse, HealthResponse, MirrorsResponse, ModelDetail,
    PublishReleaseResponse, RegisterMirrorRequest, ReleaseResolution, SearchQuery, SearchResponse,
    SourcesResponse, TransparencyCheckpoint, UpdateMirrorPoaRequest,
};
use crate::repo::{NewReleaseRecord, RegistryRepository};
use crate::transparency::build_signed_checkpoint;
use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use std::sync::Arc;
use std::time::Instant;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use wf_crypto::{
    SigningKeypair, blake3_hex, decode_payload, verify_manifest_with_trust_doc,
    verify_trust_doc_with_roots,
};
use wf_schema::{
    AttestationType, AttestationV1, DenylistV1, DsseEnvelopeV1, ModelManifestV1,
    NamespaceTrustDocV1, PAYLOAD_TYPE_ATTESTATION, PAYLOAD_TYPE_DENYLIST, PAYLOAD_TYPE_MANIFEST,
    PAYLOAD_TYPE_NAMESPACE_TRUST, PAYLOAD_TYPE_SOURCES, SourceBundleV1, jcs,
};

#[derive(Clone)]
pub struct AppState {
    pub repo: Arc<dyn RegistryRepository>,
    pub ipfs: Option<IpfsClient>,
    pub node_id: String,
    pub node_key: Arc<SigningKeypair>,
    pub archivist_quorum: usize,
}

#[derive(Debug, Deserialize)]
struct LogQuery {
    #[serde(default)]
    since: i64,
    #[serde(default = "default_log_limit")]
    limit: i64,
}

fn default_log_limit() -> i64 {
    100
}

pub fn build_router(state: AppState) -> Router {
    build_router_with_metrics(state, Arc::new(RegistryMetrics::new()))
}

pub fn build_router_with_metrics(state: AppState, metrics: Arc<RegistryMetrics>) -> Router {
    Router::new()
        .route("/metrics", get(get_metrics))
        .route("/v1/health", get(get_health))
        .route("/v1/models", get(search_models))
        .route("/v1/models/{namespace}/{name}", get(get_model))
        .route(
            "/v1/models/{namespace}/{name}/releases",
            axum::routing::post(publish_release),
        )
        .route(
            "/v1/models/{namespace}/{name}/releases/{version}",
            get(get_release),
        )
        .route("/v1/manifests/{digest}", get(get_manifest_by_digest))
        .route(
            "/v1/sources/{digest}",
            get(get_sources).post(submit_sources),
        )
        .route(
            "/v1/attestations/{digest}",
            get(list_attestations).post(submit_attestation),
        )
        .route(
            "/v1/namespaces/{namespace}/trust",
            get(get_namespace_trust).put(put_namespace_trust),
        )
        .route("/v1/federation/checkpoint", get(get_checkpoint))
        .route("/v1/federation/log", get(get_federation_log))
        .route("/v1/mirrors", get(list_mirrors))
        .route("/v1/mirrors/register", axum::routing::post(register_mirror))
        .route(
            "/v1/mirrors/{mirror_id}/poa",
            axum::routing::post(update_mirror_poa),
        )
        .route("/v1/denylist", get(get_denylist).put(put_denylist))
        .layer(Extension(metrics.clone()))
        .layer(middleware::from_fn_with_state(metrics, metrics_middleware))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn metrics_middleware(
    State(metrics): State<Arc<RegistryMetrics>>,
    req: Request,
    next: Next,
) -> Response {
    let is_metrics_scrape = req.uri().path() == "/metrics";
    let started = Instant::now();
    let resp = next.run(req).await;
    if !is_metrics_scrape {
        metrics.record_http(resp.status().as_u16(), started.elapsed().as_secs_f64());
    }
    resp
}

async fn get_metrics(Extension(metrics): Extension<Arc<RegistryMetrics>>) -> Response {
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

async fn get_health(State(state): State<AppState>) -> Json<HealthResponse> {
    let ipfs_connected = match &state.ipfs {
        Some(client) => client.is_connected().await,
        None => false,
    };
    Json(HealthResponse {
        status: "ok".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        node_id: state.node_id,
        ipfs_connected,
    })
}

async fn search_models(
    State(state): State<AppState>,
    Query(query): Query<SearchQuery>,
) -> Result<Json<SearchResponse>, RegistryError> {
    let items = state.repo.search_models(&query).await?;
    Ok(Json(SearchResponse {
        items,
        next_cursor: None,
    }))
}

async fn get_model(
    State(state): State<AppState>,
    Path((namespace, name)): Path<(String, String)>,
) -> Result<Json<ModelDetail>, RegistryError> {
    let detail = state
        .repo
        .get_model_detail(&namespace, &name)
        .await?
        .ok_or_else(|| RegistryError::NotFound(format!("model {namespace}/{name} not found")))?;
    Ok(Json(detail))
}

async fn publish_release(
    State(state): State<AppState>,
    Extension(metrics): Extension<Arc<RegistryMetrics>>,
    Path((namespace, name)): Path<(String, String)>,
    Json(envelope): Json<DsseEnvelopeV1>,
) -> Result<(StatusCode, Json<PublishReleaseResponse>), RegistryError> {
    if envelope.payload_type != PAYLOAD_TYPE_MANIFEST {
        return Err(RegistryError::BadRequest(format!(
            "expected payloadType '{PAYLOAD_TYPE_MANIFEST}', got '{}'",
            envelope.payload_type
        )));
    }
    if envelope.signatures.is_empty() {
        return Err(RegistryError::BadRequest(
            "DSSE envelope must contain at least one signature".to_string(),
        ));
    }

    let payload_bytes = decode_payload(&envelope)
        .map_err(|e| RegistryError::BadRequest(format!("invalid base64 payload: {e}")))?;
    let manifest: ModelManifestV1 = serde_json::from_slice(&payload_bytes)
        .map_err(|e| RegistryError::BadRequest(format!("invalid ModelManifest JSON: {e}")))?;
    manifest
        .validate()
        .map_err(|e| RegistryError::BadRequest(format!("manifest invariant failed: {e}")))?;

    if manifest.id.namespace != namespace || manifest.id.name != name {
        return Err(RegistryError::BadRequest(format!(
            "manifest id {}/{} does not match path {namespace}/{name}",
            manifest.id.namespace, manifest.id.name
        )));
    }

    // Verify canonical JCS bytes match the signed payload
    let canonical = jcs::to_canonical_bytes(&manifest)
        .map_err(|e| RegistryError::BadRequest(format!("JCS canonicalization failed: {e}")))?;
    if canonical != payload_bytes {
        return Err(RegistryError::BadRequest(
            "signed DSSE payload must be RFC 8785 JCS canonical JSON".to_string(),
        ));
    }

    let digest = format!("blake3:{}", blake3_hex(&canonical));
    if let Some(stored_deny) = state.repo.get_denylist().await?
        && let Some(hit) = stored_deny.doc.match_manifest(&digest, &manifest)
    {
        metrics.record_denylist_block();
        return Err(RegistryError::Denylisted(format!(
            "blocked by {} ({:?}): {}",
            stored_deny.doc.authority, hit.reason_code, hit.summary
        )));
    }
    let now = Utc::now();

    let trust_tier = match state.repo.get_namespace_trust(&namespace).await? {
        Some(stored) => {
            verify_manifest_with_trust_doc(&envelope, &stored.doc, now).map_err(|e| {
                metrics.record_publish_rejected();
                RegistryError::Unauthorized(format!(
                    "signature verification against namespace '{namespace}' trust doc failed: {e}"
                ))
            })?;
            "verified_publisher".to_string()
        }
        None => "unverified".to_string(),
    };

    let envelope_json =
        serde_json::to_string(&envelope).map_err(|e| RegistryError::Internal(e.to_string()))?;
    let manifest_json =
        String::from_utf8(canonical).map_err(|e| RegistryError::Internal(e.to_string()))?;

    let ipfs_cid = match &state.ipfs {
        Some(client) => client.pin_bytes(envelope_json.as_bytes()).await,
        None => None,
    };

    let log_index = state
        .repo
        .publish_release(NewReleaseRecord {
            manifest_digest: digest.clone(),
            manifest,
            manifest_json,
            envelope_json,
            trust_tier,
            ipfs_cid: ipfs_cid.clone(),
        })
        .await?;

    metrics.record_publish_accepted();
    Ok((
        StatusCode::CREATED,
        Json(PublishReleaseResponse {
            manifest_digest: digest,
            ipfs_cid,
            log_index,
        }),
    ))
}

async fn get_release(
    State(state): State<AppState>,
    Path((namespace, name, version)): Path<(String, String, String)>,
) -> Result<Json<ReleaseResolution>, RegistryError> {
    let resolved = state
        .repo
        .get_release(&namespace, &name, &version)
        .await?
        .ok_or_else(|| {
            RegistryError::NotFound(format!("release {namespace}/{name}:{version} not found"))
        })?;
    Ok(Json(resolved))
}

async fn get_manifest_by_digest(
    State(state): State<AppState>,
    Path(digest): Path<String>,
) -> Result<Response, RegistryError> {
    let envelope = state
        .repo
        .get_manifest_envelope(&digest)
        .await?
        .ok_or_else(|| RegistryError::NotFound(format!("manifest {digest} not found")))?;

    let mut resp = Json(envelope).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    Ok(resp)
}

async fn get_sources(
    State(state): State<AppState>,
    Path(digest): Path<String>,
) -> Result<Json<SourcesResponse>, RegistryError> {
    let bundles = state.repo.list_source_bundles(&digest).await?;
    Ok(Json(SourcesResponse {
        manifest_digest: digest,
        bundles,
    }))
}

async fn submit_sources(
    State(state): State<AppState>,
    Path(digest): Path<String>,
    Json(envelope): Json<DsseEnvelopeV1>,
) -> Result<StatusCode, RegistryError> {
    if envelope.payload_type != PAYLOAD_TYPE_SOURCES {
        return Err(RegistryError::BadRequest(format!(
            "expected payloadType '{PAYLOAD_TYPE_SOURCES}', got '{}'",
            envelope.payload_type
        )));
    }
    let payload_bytes = decode_payload(&envelope)
        .map_err(|e| RegistryError::BadRequest(format!("invalid base64 payload: {e}")))?;
    let bundle: SourceBundleV1 = serde_json::from_slice(&payload_bytes)
        .map_err(|e| RegistryError::BadRequest(format!("invalid SourceBundle JSON: {e}")))?;
    bundle
        .validate()
        .map_err(|e| RegistryError::BadRequest(format!("SourceBundle validation failed: {e}")))?;
    if bundle.manifest_digest != digest {
        return Err(RegistryError::BadRequest(format!(
            "SourceBundle manifest_digest '{}' does not match path '{digest}'",
            bundle.manifest_digest
        )));
    }

    let envelope_json =
        serde_json::to_string(&envelope).map_err(|e| RegistryError::Internal(e.to_string()))?;
    state
        .repo
        .insert_source_bundle(&digest, &envelope_json)
        .await?;

    Ok(StatusCode::CREATED)
}

async fn list_attestations(
    State(state): State<AppState>,
    Path(digest): Path<String>,
) -> Result<Json<AttestationsResponse>, RegistryError> {
    let attestations = state.repo.list_attestations(&digest).await?;
    Ok(Json(AttestationsResponse {
        subject_digest: digest,
        attestations,
    }))
}

async fn submit_attestation(
    State(state): State<AppState>,
    Path(digest): Path<String>,
    Json(envelope): Json<DsseEnvelopeV1>,
) -> Result<StatusCode, RegistryError> {
    if envelope.payload_type != PAYLOAD_TYPE_ATTESTATION {
        return Err(RegistryError::BadRequest(format!(
            "expected payloadType '{PAYLOAD_TYPE_ATTESTATION}', got '{}'",
            envelope.payload_type
        )));
    }
    let payload_bytes = decode_payload(&envelope)
        .map_err(|e| RegistryError::BadRequest(format!("invalid base64 payload: {e}")))?;
    let att: AttestationV1 = serde_json::from_slice(&payload_bytes)
        .map_err(|e| RegistryError::BadRequest(format!("invalid Attestation JSON: {e}")))?;
    att.validate()
        .map_err(|e| RegistryError::BadRequest(format!("Attestation validation failed: {e}")))?;
    if att.subject_digest != digest {
        return Err(RegistryError::BadRequest(format!(
            "Attestation subject_digest '{}' does not match path '{digest}'",
            att.subject_digest
        )));
    }

    let att_type_str = serde_json::to_value(att.attestation_type)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_else(|| "archivist_witness".to_string());
    let envelope_json =
        serde_json::to_string(&envelope).map_err(|e| RegistryError::Internal(e.to_string()))?;

    let witness_count = state
        .repo
        .insert_attestation(&digest, &att_type_str, &att.issuer.key_id, &envelope_json)
        .await?;

    if att.attestation_type == AttestationType::ArchivistWitness
        && witness_count >= state.archivist_quorum
    {
        state
            .repo
            .upgrade_release_trust_tier(&digest, "community_archive")
            .await?;
    }

    Ok(StatusCode::CREATED)
}

async fn get_namespace_trust(
    State(state): State<AppState>,
    Path(namespace): Path<String>,
) -> Result<Json<DsseEnvelopeV1>, RegistryError> {
    let stored = state
        .repo
        .get_namespace_trust(&namespace)
        .await?
        .ok_or_else(|| {
            RegistryError::NotFound(format!("namespace trust doc for '{namespace}' not found"))
        })?;
    Ok(Json(stored.envelope))
}

async fn put_namespace_trust(
    State(state): State<AppState>,
    Path(namespace): Path<String>,
    Json(envelope): Json<DsseEnvelopeV1>,
) -> Result<StatusCode, RegistryError> {
    if envelope.payload_type != PAYLOAD_TYPE_NAMESPACE_TRUST {
        return Err(RegistryError::BadRequest(format!(
            "expected payloadType '{PAYLOAD_TYPE_NAMESPACE_TRUST}', got '{}'",
            envelope.payload_type
        )));
    }

    let payload_bytes = decode_payload(&envelope)
        .map_err(|e| RegistryError::BadRequest(format!("invalid base64 payload: {e}")))?;
    let doc: NamespaceTrustDocV1 = serde_json::from_slice(&payload_bytes)
        .map_err(|e| RegistryError::BadRequest(format!("invalid NamespaceTrustDoc JSON: {e}")))?;
    doc.validate()
        .map_err(|e| RegistryError::BadRequest(format!("trust doc validation failed: {e}")))?;

    if doc.namespace != namespace {
        return Err(RegistryError::BadRequest(format!(
            "trust doc namespace '{}' does not match path '{namespace}'",
            doc.namespace
        )));
    }

    let now = Utc::now();
    if let Some(existing) = state.repo.get_namespace_trust(&namespace).await? {
        if doc.version <= existing.version {
            return Err(RegistryError::Conflict(format!(
                "trust doc version {} must be strictly greater than existing version {}",
                doc.version, existing.version
            )));
        }
        verify_trust_doc_with_roots(&envelope, &existing.doc, now).map_err(|e| {
            RegistryError::Unauthorized(format!(
                "trust doc update must be signed by existing root key: {e}"
            ))
        })?;
    } else {
        // Bootstrap version 1: must be self-signed by one of its own active root_keys
        verify_trust_doc_with_roots(&envelope, &doc, now).map_err(|e| {
            RegistryError::Unauthorized(format!(
                "initial trust doc must be self-signed by a declared root key: {e}"
            ))
        })?;
    }

    let env_json =
        serde_json::to_string(&envelope).map_err(|e| RegistryError::Internal(e.to_string()))?;
    let doc_json =
        serde_json::to_string(&doc).map_err(|e| RegistryError::Internal(e.to_string()))?;

    state
        .repo
        .put_namespace_trust(&namespace, doc.version, &env_json, &doc_json)
        .await?;

    Ok(StatusCode::OK)
}

async fn get_checkpoint(
    State(state): State<AppState>,
    Extension(metrics): Extension<Arc<RegistryMetrics>>,
) -> Result<Json<TransparencyCheckpoint>, RegistryError> {
    let entries = state.repo.list_log_entries(0, 10_000).await?;
    metrics.record_checkpoint();
    Ok(Json(build_signed_checkpoint(&entries, &state.node_key)))
}

async fn get_federation_log(
    State(state): State<AppState>,
    Query(query): Query<LogQuery>,
) -> Result<Json<FederationLogResponse>, RegistryError> {
    let limit = query.limit.clamp(1, 500);
    let entries = state.repo.list_log_entries(query.since, limit).await?;
    Ok(Json(FederationLogResponse { entries }))
}

async fn list_mirrors(
    State(state): State<AppState>,
) -> Result<Json<MirrorsResponse>, RegistryError> {
    let mirrors = state.repo.list_mirrors(false).await?;
    Ok(Json(MirrorsResponse { mirrors }))
}

async fn register_mirror(
    State(state): State<AppState>,
    Json(req): Json<RegisterMirrorRequest>,
) -> Result<StatusCode, RegistryError> {
    if req.mirror_id.trim().is_empty() || req.base_url.trim().is_empty() {
        return Err(RegistryError::BadRequest(
            "mirror_id and base_url are required".to_string(),
        ));
    }
    state.repo.upsert_mirror(&req).await?;
    Ok(StatusCode::CREATED)
}

async fn update_mirror_poa(
    State(state): State<AppState>,
    Extension(metrics): Extension<Arc<RegistryMetrics>>,
    Path(mirror_id): Path<String>,
    Json(req): Json<UpdateMirrorPoaRequest>,
) -> Result<StatusCode, RegistryError> {
    if !matches!(req.status.as_str(), "healthy" | "degraded" | "suspended") {
        return Err(RegistryError::BadRequest(format!(
            "invalid mirror status '{}'",
            req.status
        )));
    }
    state.repo.update_mirror_poa(&mirror_id, &req).await?;
    metrics.record_poa_update();
    Ok(StatusCode::OK)
}

async fn get_denylist(
    State(state): State<AppState>,
) -> Result<Json<DsseEnvelopeV1>, RegistryError> {
    let stored = state
        .repo
        .get_denylist()
        .await?
        .ok_or_else(|| RegistryError::NotFound("no active denylist configured".to_string()))?;
    Ok(Json(stored.envelope))
}

async fn put_denylist(
    State(state): State<AppState>,
    Json(envelope): Json<DsseEnvelopeV1>,
) -> Result<StatusCode, RegistryError> {
    if envelope.payload_type != PAYLOAD_TYPE_DENYLIST {
        return Err(RegistryError::BadRequest(format!(
            "expected payloadType '{PAYLOAD_TYPE_DENYLIST}', got '{}'",
            envelope.payload_type
        )));
    }
    let payload_bytes = decode_payload(&envelope)
        .map_err(|e| RegistryError::BadRequest(format!("invalid base64 payload: {e}")))?;
    let doc: DenylistV1 = serde_json::from_slice(&payload_bytes)
        .map_err(|e| RegistryError::BadRequest(format!("invalid Denylist JSON: {e}")))?;
    doc.validate()
        .map_err(|e| RegistryError::BadRequest(format!("denylist validation failed: {e}")))?;

    if let Some(existing) = state.repo.get_denylist().await? {
        if doc.version <= existing.version {
            return Err(RegistryError::Conflict(format!(
                "denylist version {} must be greater than existing version {}",
                doc.version, existing.version
            )));
        }
    }

    let env_json =
        serde_json::to_string(&envelope).map_err(|e| RegistryError::Internal(e.to_string()))?;
    let doc_json =
        serde_json::to_string(&doc).map_err(|e| RegistryError::Internal(e.to_string()))?;
    state
        .repo
        .put_denylist(doc.version, &doc.authority, &env_json, &doc_json)
        .await?;
    Ok(StatusCode::OK)
}
