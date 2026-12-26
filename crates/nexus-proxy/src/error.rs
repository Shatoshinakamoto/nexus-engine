// =============================================================================
// File: crates/nexus-proxy/src/error.rs
// Purpose: Structured error types and HTTP response mappings for the NEXUS
//          reverse proxy and middleware pipeline (Track 1, M2).
// Inputs/Outputs: Maps internal proxy, storage, airlock, and verifier errors
//                 into standard Axum HTTP responses.
// Trust Boundaries: HTTP client-facing boundary.
// Security Controls:
//   - CWE-209 (Generation of Error Message Containing Sensitive Information):
//     Fails closed with structured, sanitized error messages without exposing
//     internal stack backtraces or server memory addresses.
//   - NIST SP 800-53 SI-11 (Error Handling)
//   - OWASP ASVS L2 V5.1 (Input Validation & Error Responses)
// =============================================================================

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use thiserror::Error;

/// Structured error type for all operations within `nexus-proxy`.
#[derive(Debug, Error)]
pub enum ProxyError {
    /// Bad request / invalid input syntax or missing required field (`CWE-20`).
    #[error("Bad request: {0}")]
    BadRequest(String),

    /// Unprocessable entity or JSON schema validation failure (`CWE-20`).
    #[error("Validation error: {0}")]
    Validation(String),

    /// Permission denied: missing or unauthorized permission for write or destructive action.
    #[error("Permission denied: {0}")]
    PermissionDenied(String),

    /// Payment or spending-cap check failed closed (`RLC-07`, HTTP 402).
    #[error("Payment required: {0}")]
    PaymentRequired(String),

    /// An endpoint or requested capability is not implemented.
    #[error("Not implemented: {0}")]
    NotImplemented(String),

    /// Requested resource or entity was not found.
    #[error("Not found: {0}")]
    NotFound(String),

    /// The offline switch blocked an outbound connection (`UNX-SEC-13`).
    #[error("Offline mode: {0}")]
    OfflineBlocked(String),

    /// Tool call was blocked by Failure Memory.
    #[error("Blocked by failure memory: {0}")]
    BlockedByFailureMemory(String),

    /// Upstream Ollama inference service is unreachable or returned gateway error.
    #[error("Upstream error: {0}")]
    Upstream(String),

    /// Underlying storage failure from `nexus-store`.
    #[error("Storage error: {0}")]
    Store(#[from] nexus_store::StoreError),

    /// Underlying airlock interception failure from `nexus-airlock`.
    #[error("Airlock error: {0}")]
    Airlock(#[from] nexus_airlock::AirlockError),

    /// Underlying context packing failure from `nexus-packer`.
    #[error("Packer error: {0}")]
    Packer(#[from] nexus_packer::PackerError),

    /// JSON serialization or deserialization failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Internal server error.
    #[error("Internal server error: {0}")]
    Internal(String),
}

impl IntoResponse for ProxyError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            ProxyError::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg.clone()),
            ProxyError::Validation(msg) => (StatusCode::UNPROCESSABLE_ENTITY, msg.clone()),
            ProxyError::PermissionDenied(msg) => (StatusCode::FORBIDDEN, msg.clone()),
            ProxyError::PaymentRequired(msg) => (StatusCode::PAYMENT_REQUIRED, msg.clone()),
            ProxyError::NotImplemented(msg) => (StatusCode::NOT_IMPLEMENTED, msg.clone()),
            ProxyError::NotFound(msg) => (StatusCode::NOT_FOUND, msg.clone()),
            ProxyError::OfflineBlocked(msg) => (StatusCode::SERVICE_UNAVAILABLE, msg.clone()),
            ProxyError::BlockedByFailureMemory(msg) => (StatusCode::CONFLICT, msg.clone()),
            ProxyError::Upstream(msg) => (StatusCode::BAD_GATEWAY, msg.clone()),
            ProxyError::Store(err) => (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
            ProxyError::Airlock(err) => (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
            ProxyError::Packer(err) => (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
            ProxyError::Json(err) => (StatusCode::BAD_REQUEST, format!("Malformed JSON: {err}")),
            ProxyError::Internal(msg) => (StatusCode::INTERNAL_SERVER_ERROR, msg.clone()),
        };

        // SECURITY: Return clean sanitized JSON payload without leaking backtrace (CWE-209).
        let body = Json(json!({
            "error": message,
            "status": status.as_u16(),
        }));

        (status, body).into_response()
    }
}
