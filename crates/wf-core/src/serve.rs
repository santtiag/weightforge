use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

#[derive(Debug, Clone)]
pub enum ServeBackend {
    /// Deterministic OpenAI-compatible mock/echo backend (useful for CI, testing, and smoke checks).
    Echo,
    /// Proxies OpenAI requests to a managed local inference server (e.g. llama-server or vLLM).
    Proxy { upstream_url: String },
}

#[derive(Clone)]
pub struct ServeState {
    pub model_id: String,
    pub namespace: String,
    pub manifest_digest: String,
    pub trust_tier: String,
    pub license_spdx: String,
    pub backend: ServeBackend,
    pub http: reqwest::Client,
}

impl ServeState {
    pub fn new(
        model_id: String,
        namespace: String,
        manifest_digest: String,
        trust_tier: String,
        license_spdx: String,
        backend: ServeBackend,
    ) -> Self {
        Self {
            model_id,
            namespace,
            manifest_digest,
            trust_tier,
            license_spdx,
            backend,
            http: reqwest::Client::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct ChatCompletionRequest {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    messages: Vec<ChatMessage>,
}

#[derive(Debug, Deserialize, Serialize)]
struct ChatMessage {
    role: String,
    content: String,
}

#[derive(Debug, Deserialize)]
struct CompletionRequest {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    prompt: String,
}

/// Builds the local OpenAI-compatible HTTP router for `weightforge serve`.
pub fn build_openai_router(state: ServeState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/models", get(list_models))
        .route("/v1/chat/completions", post(chat_completions))
        .route("/v1/completions", post(completions))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn health(State(state): State<ServeState>) -> Json<Value> {
    let backend_name = match &state.backend {
        ServeBackend::Echo => "echo",
        ServeBackend::Proxy { .. } => "proxy",
    };
    Json(json!({
        "status": "ok",
        "model": state.model_id,
        "manifest_digest": state.manifest_digest,
        "trust_tier": state.trust_tier,
        "backend": backend_name,
        "verified": true
    }))
}

async fn list_models(State(state): State<ServeState>) -> Json<Value> {
    let created = Utc::now().timestamp();
    Json(json!({
        "object": "list",
        "data": [{
            "id": state.model_id,
            "object": "model",
            "created": created,
            "owned_by": state.namespace,
            "weightforge": {
                "manifest_digest": state.manifest_digest,
                "trust_tier": state.trust_tier,
                "license_spdx": state.license_spdx,
                "verified": true
            }
        }]
    }))
}

async fn chat_completions(State(state): State<ServeState>, Json(body): Json<Value>) -> Response {
    match &state.backend {
        ServeBackend::Proxy { upstream_url } => {
            proxy_post(&state.http, upstream_url, "/v1/chat/completions", body).await
        }
        ServeBackend::Echo => {
            let parsed: ChatCompletionRequest =
                serde_json::from_value(body).unwrap_or(ChatCompletionRequest {
                    model: None,
                    messages: vec![],
                });
            let last_prompt = parsed
                .messages
                .last()
                .map(|m| m.content.as_str())
                .unwrap_or("");
            let model_name = parsed.model.unwrap_or_else(|| state.model_id.clone());
            let reply = format!(
                "[weightforge verified {} ({})] {}",
                model_name, state.manifest_digest, last_prompt
            );
            let created = Utc::now().timestamp();
            Json(json!({
                "id": format!("chatcmpl-wf-{created}"),
                "object": "chat.completion",
                "created": created,
                "model": model_name,
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": reply
                    },
                    "finish_reason": "stop"
                }],
                "usage": {
                    "prompt_tokens": last_prompt.split_whitespace().count(),
                    "completion_tokens": reply.split_whitespace().count(),
                    "total_tokens": last_prompt.split_whitespace().count() + reply.split_whitespace().count()
                }
            }))
            .into_response()
        }
    }
}

async fn completions(State(state): State<ServeState>, Json(body): Json<Value>) -> Response {
    match &state.backend {
        ServeBackend::Proxy { upstream_url } => {
            proxy_post(&state.http, upstream_url, "/v1/completions", body).await
        }
        ServeBackend::Echo => {
            let parsed: CompletionRequest =
                serde_json::from_value(body).unwrap_or(CompletionRequest {
                    model: None,
                    prompt: String::new(),
                });
            let model_name = parsed.model.unwrap_or_else(|| state.model_id.clone());
            let reply = format!("[weightforge verified {}] {}", model_name, parsed.prompt);
            let created = Utc::now().timestamp();
            Json(json!({
                "id": format!("cmpl-wf-{created}"),
                "object": "text_completion",
                "created": created,
                "model": model_name,
                "choices": [{
                    "index": 0,
                    "text": reply,
                    "finish_reason": "stop"
                }],
                "usage": {
                    "prompt_tokens": parsed.prompt.split_whitespace().count(),
                    "completion_tokens": reply.split_whitespace().count(),
                    "total_tokens": parsed.prompt.split_whitespace().count() + reply.split_whitespace().count()
                }
            }))
            .into_response()
        }
    }
}

async fn proxy_post(
    http: &reqwest::Client,
    upstream_url: &str,
    path: &str,
    body: Value,
) -> Response {
    let url = format!("{}{path}", upstream_url.trim_end_matches('/'));
    match http.post(&url).json(&body).send().await {
        Ok(resp) => {
            let status =
                StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            match resp.json::<Value>().await {
                Ok(v) => (status, Json(v)).into_response(),
                Err(e) => (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({"error": {"message": format!("upstream invalid JSON: {e}")}})),
                )
                    .into_response(),
            }
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": {"message": format!("upstream unreachable ({url}): {e}")}})),
        )
            .into_response(),
    }
}
