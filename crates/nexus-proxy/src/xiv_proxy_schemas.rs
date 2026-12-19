//! Proxy route table for the Domain XIV API-shape columns (`xiv_api_shape.rs`, compiled into this crate by `#[path]`).
//!
//! # Purpose
//! Lists the Domain XIV grid routes the proxy serves (deep grid indices 53..64: SQLite-NX database, airlock, artifacts,
//! MCP-NX tools) with the request type each handler deserialises, so strict validation (column 1) and the OpenAPI
//! document use the handler's own type.
//!
//! # Security controls
//! Allow-list input validation for every proxy grid route (OWASP ASVS V5.1.3, CWE-20).
//!
//! # Dependencies
//! None beyond the handler types.

use crate::xiv_api_shape::{get, get_q, post, RouteSpec};

/// The airlock archives any raw payload losslessly (CAP-556); the only body rule is that it is not empty.
fn raw_nonempty(b: &[u8]) -> Result<(), String> {
    if b.is_empty() {
        Err("empty payload".into())
    } else {
        Ok(())
    }
}

/// Every proxy-served grid route (deep grid index in the comment) with its request type.
pub fn proxy_routes() -> Vec<RouteSpec> {
    use crate::routes::{airlock, db, mcp_nx_grid as mcp};
    vec![
        post::<db::TwinIndexBody>("/v1/nexus/db/twin/index", "index a code twin"), // 53
        post::<db::TwinNameBody>(
            "/v1/nexus/db/twin/impact",
            "impact of a change in a code twin",
        ), // 54
        post::<db::QueryBody>("/v1/nexus/db/query", "read-only SQL query"),        // 55
        post::<db::BitemporalBody>("/v1/nexus/db/bitemporal", "bitemporal point-in-time read"), // 56
        post::<db::MigrateDryrunBody>("/v1/nexus/db/migrate-dryrun", "dry-run a migration"), // 57
        RouteSpec {
            query: Some(crate::xiv_api_shape::trace_schema::<airlock::RawIngestQuery>),
            raw_check: Some(raw_nonempty),
            body: None,
            ..post::<airlock::RawIngestQuery>(
                "/v1/nexus/airlock/ingest",
                "losslessly archive a raw payload",
            )
        }, // 58
        get_q::<airlock::ArtifactSliceQuery>(
            "/v1/nexus/artifacts/:id/slice",
            "query slice of an archived artifact",
        ), // 59
        get(
            "/v1/nexus/artifacts/:id/exists",
            "does an archived artifact exist",
        ), // 60
        post::<mcp::RouteBody>("/v1/nexus/mcp/tools/route", "route a request to a tool"),    // 61
        post::<mcp::PinBody>("/v1/nexus/mcp/tools/pin", "pin a tool"),                       // 62
        post::<mcp::PipeBody>("/v1/nexus/mcp/tools/pipe", "pipe tools"),                     // 63
        post::<mcp::SynthBody>(
            "/v1/nexus/mcp/wasi/synthesize",
            "synthesize a WASI micro-tool",
        ), // 64
    ]
}
