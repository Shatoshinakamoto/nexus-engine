// =============================================================================
// File: crates/nexus-proxy/src/routes/health.rs
// Purpose: Health check endpoint for nexus-proxy (Track 1 - Feature F-04). Since 2026-11-24 it also reports the
//          proxy's version, API level and build commit (backend idea 12 of
//          docs/architecture/claude-desktop-redesign-plan.md), so the desktop can warn on mismatched versions.
// Inputs/Outputs: `GET /health` -> `{status, service, version, api_version, build}`.
// Security Controls:
//   - NIST SP 800-53 SC-7 (Boundary Protection)
//   - CWE-200: only the product name, version, API level and the build commit set at compile time
//     (`NEXUS_BUILD_COMMIT`, else "unknown") are reported; no paths, hosts, models or configuration.
// =============================================================================

use axum::response::IntoResponse;
use axum::Json;
use serde_json::{json, Value};

/// Version of the proxy's HTTP API; raised only on an incompatible change.
pub const API_VERSION: u32 = 1;

/// The health body, shared by the handler and its test.
pub fn health_body() -> Value {
    json!({
        "status": "ok",
        "service": "nexus-proxy",
        "version": env!("CARGO_PKG_VERSION"),
        "api_version": API_VERSION,
        "build": option_env!("NEXUS_BUILD_COMMIT").unwrap_or("unknown"),
    })
}

/// `GET /health` handler.
pub async fn health_handler() -> impl IntoResponse {
    Json(health_body())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_reports_version_and_nothing_else() {
        let b = health_body();
        assert_eq!(b["status"], "ok");
        assert_eq!(b["service"], "nexus-proxy");
        assert_eq!(b["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(b["api_version"], 1);
        let keys: Vec<_> = b.as_object().unwrap().keys().cloned().collect();
        assert_eq!(
            keys.len(),
            5,
            "no configuration leaks into /health: {keys:?}"
        );
    }
}
