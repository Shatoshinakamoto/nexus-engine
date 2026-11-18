// =============================================================================
// File: crates/nexus-proxy/src/routes/health.rs
// Purpose: Health check endpoint for nexus-proxy (Track 1 - Feature F-04).
// Security Controls:
//   - NIST SP 800-53 SC-7 (Boundary Protection)
// =============================================================================

use axum::response::IntoResponse;
use axum::Json;
use serde_json::json;

/// `GET /health` handler.
pub async fn health_handler() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "service": "nexus-proxy"
    }))
}
