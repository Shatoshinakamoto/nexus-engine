// =============================================================================
// File: crates/nexus-runtime/src/open_knowledge_routes.rs
// Purpose: KNOW-04 (Section A-8) — live management-token-gated HTTP routes for
//          the bundled 35-source OpenKnowledge catalog, keyword/category search
//          with fail-closed licence planning, and read-only SQL query checks.
//          Zero network egress: reads the compile-time bundled catalog only.
// Routes (under MANAGEMENT_PREFIXES / MANAGEMENT_READ_PREFIXES):
//   - GET  /v1/nexus/open-knowledge/sources
//   - POST /v1/nexus/open-knowledge/search
//   - POST /v1/nexus/open-knowledge/sql-check
// Security Controls (CWE-20, CWE-89, CWE-306, CWE-400):
//   - Management token + local origin enforced by `server.rs`.
//   - `deny_unknown_fields`, bounded query length, zero external requests.
// Dependencies: `open_knowledge`, `axum`, `serde`, `serde_json`.
// =============================================================================

//! Live management-gated HTTP routes for `open_knowledge` (`KNOW-04`).

use crate::open_knowledge::{
    build_ingest_plan, parse_catalog, search_sources, validate_readonly_sql_query,
    IngestDestination, LicensePolicy, OpenKnowledgeCatalog,
};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use std::sync::OnceLock;

const BUNDLED_CATALOG_JSON: &str = include_str!("../../../registry/open-knowledge-sources-v1.json");
const MAX_QUERY_LEN: usize = 256;
const MAX_SELECTED_IDS: usize = 128;

fn bundled_catalog() -> Result<&'static OpenKnowledgeCatalog, &'static str> {
    static CAT: OnceLock<Result<OpenKnowledgeCatalog, &'static str>> = OnceLock::new();
    CAT.get_or_init(|| {
        parse_catalog(BUNDLED_CATALOG_JSON).map_err(|_| "bundled open-knowledge catalog is invalid")
    })
    .as_ref()
    .map_err(|e| *e)
}

/// `GET /v1/nexus/open-knowledge/sources`: returns the verified bundled catalog metadata.
pub async fn handle_sources() -> Response {
    match bundled_catalog() {
        Ok(cat) => Json(json!({
            "ok": true,
            "schema": cat.schema,
            "updated": cat.updated,
            "count": cat.sources.len(),
            "sources": cat.sources,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

/// Body of `POST /v1/nexus/open-knowledge/search`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchRequest {
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub destination: Option<IngestDestination>,
    #[serde(default)]
    pub allow_non_commercial: bool,
    #[serde(default = "yes")]
    pub require_verified_license: bool,
    #[serde(default)]
    pub selected_ids: Vec<String>,
}

fn yes() -> bool {
    true
}

/// `POST /v1/nexus/open-knowledge/search`: searches the bundled catalog and returns a gated ingest plan preview.
pub async fn handle_search(Json(req): Json<SearchRequest>) -> Response {
    if req.query.len() > MAX_QUERY_LEN {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "query exceeds 256 characters" })),
        )
            .into_response();
    }
    if req.selected_ids.len() > MAX_SELECTED_IDS {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "too many selected_ids (max 128)" })),
        )
            .into_response();
    }
    let cat = match bundled_catalog() {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": e })),
            )
                .into_response()
        }
    };
    let matches = search_sources(cat, &req.query, req.category.as_deref());
    let dest = req.destination.unwrap_or(IngestDestination::DownloadOnly);
    let policy = LicensePolicy {
        allow_non_commercial: req.allow_non_commercial,
        require_verified_license: req.require_verified_license,
    };
    let ids: Vec<&str> = if req.selected_ids.is_empty() {
        matches.iter().map(|s| s.id.as_str()).collect()
    } else {
        req.selected_ids.iter().map(String::as_str).collect()
    };
    let plan = build_ingest_plan(cat, &ids, dest, policy, false);
    Json(json!({
        "ok": true,
        "match_count": matches.len(),
        "matches": matches,
        "plan": plan,
    }))
    .into_response()
}

/// Body of `POST /v1/nexus/open-knowledge/sql-check`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SqlCheckRequest {
    pub query: String,
}

/// `POST /v1/nexus/open-knowledge/sql-check`: validates a read-only SQL query for public DB mirrors (`CWE-89`/`CWE-400`).
pub async fn handle_sql_check(Json(req): Json<SqlCheckRequest>) -> Response {
    match validate_readonly_sql_query(&req.query) {
        Ok(normalized) => {
            Json(json!({ "ok": true, "read_only": true, "normalized": normalized })).into_response()
        }
        Err(reason) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "ok": false, "read_only": false, "error": reason })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_catalog_loads_for_routes() {
        let cat = bundled_catalog().expect("valid bundled catalog");
        assert_eq!(cat.sources.len(), 35);
    }

    #[tokio::test]
    async fn search_and_sql_check_routes_return_expected_statuses() {
        let res = handle_sources().await;
        assert_eq!(res.status(), StatusCode::OK);

        let sql_ok = handle_sql_check(Json(SqlCheckRequest {
            query: "SELECT gene_id FROM genes LIMIT 10".into(),
        }))
        .await;
        assert_eq!(sql_ok.status(), StatusCode::OK);

        let sql_bad = handle_sql_check(Json(SqlCheckRequest {
            query: "DROP TABLE genes".into(),
        }))
        .await;
        assert_eq!(sql_bad.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let search_bad = handle_search(Json(SearchRequest {
            query: "x".repeat(MAX_QUERY_LEN + 1),
            category: None,
            destination: None,
            allow_non_commercial: false,
            require_verified_license: true,
            selected_ids: Vec::new(),
        }))
        .await;
        assert_eq!(search_bad.status(), StatusCode::BAD_REQUEST);
    }
}
