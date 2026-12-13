use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("denylisted: {0}")]
    Denylisted(String),

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("internal error: {0}")]
    Internal(String),
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    code: &'static str,
    message: String,
}

impl IntoResponse for RegistryError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            RegistryError::BadRequest(m) => (StatusCode::BAD_REQUEST, "bad_request", m),
            RegistryError::Unauthorized(m) => (StatusCode::UNAUTHORIZED, "unauthorized", m),
            RegistryError::NotFound(m) => (StatusCode::NOT_FOUND, "not_found", m),
            RegistryError::Conflict(m) => (StatusCode::CONFLICT, "conflict", m),
            RegistryError::Denylisted(m) => {
                (StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS, "denylisted", m)
            }
            RegistryError::Database(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "database_error",
                e.to_string(),
            ),
            RegistryError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error", m),
        };
        (status, Json(ErrorBody { code, message })).into_response()
    }
}
