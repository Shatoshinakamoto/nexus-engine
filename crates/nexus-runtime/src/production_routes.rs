//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/production_routes.rs
// Purpose: Production routes (`UNX-API-16`, P9): submit a job from a
//          recipe, status, events, cancel, result, list datasets and
//          production records; every route is management-guarded.
// Inputs:  The method and path of an incoming request.
// Outputs: The documented production route table and the predicate that
//          says whether a request is a production route.
// Trust boundary: The production routes carry state-bearing reads and
//          mutations; every one requires the management token and refuses
//          cross-origin calls (`UNX-API-06`).
// Security controls:
//   - UNX-API-06: the management guard refuses cross-origin calls (403)
//     and, when a token is configured, calls without it (401).
//   - UNX-API-16: the production read routes (status, events, result, the
//     job list, the dataset ledger, the production records) are
//     management-guarded exactly like the mutating routes.
//   - NIST SC-7: localhost-restricted CORS.
// Dependencies: `UNX-API-06` management guard (`server.rs`), the job
//          registry (`UNX-RUN-20`) and the production records
//          (`UNX-RUN-27`).
// =============================================================================

//! Production routes: every route is documented and management-guarded.

use axum::http::Method;

/// One documented production route (`UNX-API-16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProductionRoute {
    /// `GET` or `POST`.
    pub method: &'static str,
    /// The route path (a family path with a `:job_id` placeholder where
    /// the path is parameterised).
    pub path: &'static str,
    /// A concrete sample path used to check the guard predicate.
    pub sample_path: &'static str,
    /// What the route does.
    pub purpose: &'static str,
}

/// The documented production routes (`UNX-API-16`): submit a job from a
/// recipe, status, events, cancel, result, list datasets and production
/// records. Every route is management-guarded.
pub fn production_route_table() -> &'static [ProductionRoute] {
    PRODUCTION_ROUTES
}

static PRODUCTION_ROUTES: &[ProductionRoute] = &[
    ProductionRoute {
        method: "POST",
        path: "/v1/nexus/jobs/production",
        sample_path: "/v1/nexus/jobs/production",
        purpose: "submit a production job from a recipe",
    },
    ProductionRoute {
        method: "GET",
        path: "/v1/nexus/jobs/:job_id",
        sample_path: "/v1/nexus/jobs/job_1",
        purpose: "job status and result",
    },
    ProductionRoute {
        method: "GET",
        path: "/v1/nexus/jobs/events",
        sample_path: "/v1/nexus/jobs/events",
        purpose: "the job event stream",
    },
    ProductionRoute {
        method: "POST",
        path: "/v1/nexus/jobs/:job_id/cancel",
        sample_path: "/v1/nexus/jobs/job_1/cancel",
        purpose: "cancel a running job",
    },
    ProductionRoute {
        method: "GET",
        path: "/v1/nexus/jobs",
        sample_path: "/v1/nexus/jobs",
        purpose: "list the jobs",
    },
    ProductionRoute {
        method: "GET",
        path: "/v1/nexus/production/records",
        sample_path: "/v1/nexus/production/records",
        purpose: "list the production records",
    },
    ProductionRoute {
        method: "GET",
        path: "/v1/nexus/datasets/ledger",
        sample_path: "/v1/nexus/datasets/ledger",
        purpose: "list the datasets",
    },
];

/// True when a request is a documented production route (`UNX-API-16`).
pub fn is_production_route(method: &Method, path: &str) -> bool {
    production_route_table().iter().any(|r| {
        let m = match r.method {
            "GET" => Method::GET,
            "POST" => Method::POST,
            _ => return false,
        };
        m == *method && (r.sample_path == path || is_route_family(r, path))
    })
}

/// True when `path` falls in a route's family (a `:job_id` parameterised
/// path matches any single segment in that position).
fn is_route_family(route: &ProductionRoute, path: &str) -> bool {
    let segments: Vec<&str> = route.path.split('/').collect();
    let target: Vec<&str> = path.split('/').collect();
    if segments.len() != target.len() {
        return false;
    }
    segments
        .iter()
        .zip(target.iter())
        .all(|(s, t)| s.starts_with(':') || s == t)
}

// =============================================================================
// Tests (`UNX-API-16`: the production routes)
// =============================================================================

#[cfg(test)]
mod api16_tests {
    use super::*;
    use crate::server::is_management_request;

    #[test]
    fn the_route_table_documents_every_production_route() {
        let table = production_route_table();
        assert_eq!(table.len(), 7);
        // Submit, status, events, cancel, result, list datasets, list
        // production records.
        let purposes: Vec<&str> = table.iter().map(|r| r.purpose).collect();
        assert!(purposes
            .iter()
            .any(|p| p.contains("submit a production job")));
        assert!(purposes.iter().any(|p| p.contains("status and result")));
        assert!(purposes.iter().any(|p| p.contains("event stream")));
        assert!(purposes.iter().any(|p| p.contains("cancel")));
        assert!(purposes.iter().any(|p| p.contains("list the jobs")));
        assert!(purposes.iter().any(|p| p.contains("production records")));
        assert!(purposes.iter().any(|p| p.contains("list the datasets")));
    }

    #[test]
    fn every_production_route_is_management_guarded() {
        for route in production_route_table() {
            let method = match route.method {
                "GET" => Method::GET,
                "POST" => Method::POST,
                other => panic!("unknown method {other}"),
            };
            assert!(
                is_management_request(&method, route.sample_path),
                "{} {} is not management-guarded",
                route.method,
                route.sample_path
            );
        }
    }

    #[test]
    fn the_predicate_recognises_the_production_routes() {
        assert!(is_production_route(
            &Method::POST,
            "/v1/nexus/jobs/production"
        ));
        assert!(is_production_route(&Method::GET, "/v1/nexus/jobs/job_1"));
        assert!(is_production_route(&Method::GET, "/v1/nexus/jobs/events"));
        assert!(is_production_route(
            &Method::POST,
            "/v1/nexus/jobs/job_1/cancel"
        ));
        assert!(is_production_route(&Method::GET, "/v1/nexus/jobs"));
        assert!(is_production_route(
            &Method::GET,
            "/v1/nexus/production/records"
        ));
        assert!(is_production_route(
            &Method::GET,
            "/v1/nexus/datasets/ledger"
        ));
        // A parameterised family matches any single segment.
        assert!(is_production_route(&Method::GET, "/v1/nexus/jobs/abc"));
        // Inference and non-production routes are not production routes.
        assert!(!is_production_route(&Method::POST, "/v1/chat/completions"));
        assert!(!is_production_route(&Method::GET, "/v1/models"));
        assert!(!is_production_route(&Method::GET, "/health"));
    }
}
