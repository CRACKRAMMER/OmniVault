use axum::{
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use thiserror::Error;

/// Unified application error type implementing the OBLP v1 error envelope:
/// `{ "error": { "code": "...", "message": "...", "retry_after_sec"?: number } }`.
#[derive(Debug, Error)]
pub enum AppError {
    #[error("Database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("Unauthorized: {0}")]
    Unauthorized(String),

    #[error("Forbidden: {0}")]
    Forbidden(String),

    #[error("Too Many Requests: {0}")]
    TooManyRequests(String),

    #[error("Conflict: {0}")]
    Conflict(String),

    #[error("Not Found: {0}")]
    NotFound(String),

    #[error("Bad Request: {0}")]
    BadRequest(String),

    #[error("Payload Too Large: {0}")]
    PayloadTooLarge(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Internal error: {0}")]
    Internal(String),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, code, client_message) = match &self {
            AppError::Database(e) => {
                tracing::error!("Database error: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "Internal database error".to_string(),
                )
            }
            AppError::Io(e) => {
                tracing::error!("Storage I/O error: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "Internal storage error".to_string(),
                )
            }
            AppError::Internal(msg) => {
                tracing::error!("Internal error: {msg}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "Internal server error".to_string(),
                )
            }
            AppError::Unauthorized(msg) => {
                tracing::warn!("Request error [401]: {msg}");
                (StatusCode::UNAUTHORIZED, "unauthorized", msg.clone())
            }
            AppError::Forbidden(msg) => {
                tracing::warn!("Request error [403]: {msg}");
                (StatusCode::FORBIDDEN, "forbidden", msg.clone())
            }
            AppError::TooManyRequests(msg) => {
                tracing::warn!("Request error [429]: {msg}");
                let mut res = (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({
                        "error": {
                            "code": "rate_limited",
                            "message": msg,
                            "retry_after_sec": 60
                        }
                    })),
                )
                    .into_response();
                res.headers_mut()
                    .insert(header::RETRY_AFTER, "60".parse().unwrap());
                return res;
            }
            AppError::Conflict(msg) => {
                tracing::warn!("Request error [409]: {msg}");
                (StatusCode::CONFLICT, "conflict", msg.clone())
            }
            AppError::NotFound(msg) => {
                tracing::warn!("Request error [404]: {msg}");
                (StatusCode::NOT_FOUND, "not_found", msg.clone())
            }
            AppError::BadRequest(msg) => {
                tracing::warn!("Request error [400]: {msg}");
                (StatusCode::BAD_REQUEST, "bad_request", msg.clone())
            }
            AppError::PayloadTooLarge(msg) => {
                tracing::warn!("Request error [413]: {msg}");
                (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    msg.clone(),
                )
            }
        };

        (
            status,
            Json(json!({
                "error": {
                    "code": code,
                    "message": client_message
                }
            })),
        )
            .into_response()
    }
}
