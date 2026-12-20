// =============================================================================
// File: crates/nexus-federation/src/lib.rs
// Purpose: Fourth-mode CAP-255 (read-only federated virtual tables: Postgres, MySQL/MariaDB, DuckDB files,
//          Parquet and git logs, every result passed through the Airlock interceptor) and CAP-263 (exact
//          analytical SQL, run by an embedded DuckDB, over tabular Airlock artifacts, Arrow IPC batches and
//          `.nxdataset` files). Opt-in: nothing in the workspace depends on this crate, and `Federation`
//          refuses to run unless the caller enables it (see `Federation::from_env`, NEXUS_FEDERATION=1).
// Inputs:  SQL text written by a model (UNTRUSTED), mount definitions written by the operator (trusted),
//          file bytes and database rows (UNTRUSTED data, never instructions).
// Outputs: bounded JSON row sets, plus an Airlock outcome (concept map or pass-through text).
// Trust boundaries: model SQL -> gate -> read-only engine; remote database rows -> Airlock -> model context.
// Security controls:
//   - CWE-89 / CWE-943: model SQL is parsed to an AST by DuckDB (`json_serialize_sql`) and only a single
//     SELECT over allow-listed tables is accepted; the Postgres and MySQL paths additionally use a lexical
//     gate, a READ ONLY transaction, a prepared statement (one command only) and server-side timeouts.
//   - CWE-22 / CWE-73: file mounts are canonicalised and must sit under an operator-allowed root.
//   - CWE-400: row, byte, memory, thread and time caps on every query (OWASP API4).
//   - CWE-522 / CWE-319: passwords come from environment variables named by the mount, never from SQL or logs;
//     remote (non-loopback) database hosts are refused because this build has no TLS connector for the
//     database drivers (fail closed, see docs/features/federation.md).
//   - CWE-1427 / OWASP LLM01: results are labelled untrusted data when they reach the model.
//   - NIST SP 800-53 AC-3, AC-6, SC-7, SI-10, AU-2 (every call is recorded in the in-memory audit trail).
// Dependencies: duckdb (bundled, exact pin), arrow (IPC only), postgres, mysql (rustls-tls with aws-lc-rs since NTI-92, unused until a
//          TLS path is enabled), sha2, serde_json, thiserror. Why: vetted drivers instead of home-made wire code.
// =============================================================================

pub mod analytics;
pub mod artifacts;
pub mod federation;
pub mod gate;
pub mod sources;

pub use analytics::{Analytics, AnalyticsBuilder, Limits, QueryResult};
pub use federation::{AuditEvent, FederatedOutcome, Federation, Mount};

/// Errors of this crate. Messages never contain passwords or connection strings (CWE-209, CWE-532).
#[derive(Debug, thiserror::Error)]
pub enum FedError {
    /// Federation is switched off (default).
    #[error("federation is disabled (set NEXUS_FEDERATION=1 to enable)")]
    Disabled,
    /// The request was refused by policy (unknown mount, forbidden SQL, path outside the allowed roots).
    #[error("denied: {0}")]
    Denied(String),
    /// Malformed input (bad identifier, unreadable artifact, unsupported format).
    #[error("invalid input: {0}")]
    Invalid(String),
    /// A configured resource limit was exceeded.
    #[error("limit exceeded: {0}")]
    Limit(String),
    /// A backend (DuckDB, Postgres, MySQL, git, Airlock) failed.
    #[error("backend error: {0}")]
    Backend(String),
}

/// Crate result type.
pub type Result<T> = std::result::Result<T, FedError>;

/// Checks a table or mount identifier: lowercase ASCII letter first, then letters, digits or `_`, at most 48 bytes.
///
/// # Security
/// Allow-list validation (CWE-20); the identifier is later quoted into SQL, so no other character may reach it.
pub fn valid_ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 48
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// An alias for a wrapper subquery that a query cannot predict, so a result column can never collide with it
/// and be mistaken for the whole row (SQL name capture). Derived from the clock and a counter.
pub(crate) fn fresh_alias() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("nx_{:x}_{:x}", t, N.fetch_add(1, Ordering::Relaxed))
}
