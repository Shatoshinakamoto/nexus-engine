// =============================================================================
// Security references in this file: CWE-89, CWE-20, NIST SI-10, CWE-400, NIST SI-7, NIST SC-28, CWE-532 (cited in the comments below).
//
// File: crates/nexus-store/src/sqlite_nx/mod.rs
// Purpose: SQLite-NX, the fourth-mode embedded multi-model database engine (encyclopedia
//          Domain VII, CAP-241..280). One SQLite file holds:
//            - a bitemporal claim ledger (valid time + transaction time) with chained
//              HMAC row seals and byte-exact source provenance        (ledger.rs)
//            - a contradiction / support / supersede claim graph       (ledger.rs)
//            - bitemporal documents queried by FTS5 BM25 + float32 cosine + recursive-CTE
//              graph walk inside one read transaction, fused by RRF     (hybrid.rs)
//            - a Rust code digital twin: item AST, symbols, call graph, intra-function
//              taint flows, Merkle-hashed incremental sync, blast radius (twin.rs)
//            - a read-only authorizer sandbox for model-written SELECTs,
//              table concept maps, savepoint-bound subgoals, a dry-run migration
//              simulator and ACT-R ranking                              (sandbox.rs)
//            - an AES-256-GCM page codec for the database image         (page_codec.rs)
//            - 2026-12-08 additions: latent cursors (cursor.rs, CAP-241), differential-privacy
//              budgets (dp.rs, CAP-270), versioned embedders (embed.rs, CAP-259), entity
//              resolution (entity.rs, CAP-264), idle compaction (maint.rs, CAP-266),
//              materialized views + learned indexes (views.rs, CAP-254)
//          Opt-in: compiled only with the `sqlite-nx` feature; separate from NexusStore's
//          state.db so nothing existing changes behaviour.
// Inputs:  tenant names, claims, documents, source files and SQL text from API callers
//          (untrusted: model output or HTTP bodies).
// Outputs: typed rows, ranked hits, impact sets, reports.
// Trust boundaries: every public function validates its arguments before touching SQL;
//          every row is scoped by tenant; model-written SQL only runs under the authorizer.
// Security controls:
//   - CWE-89: all values are bound parameters. The only SQL built from strings is a
//     savepoint name made from a u32 and tenant views made from a tenant name that
//     passed `validate_tenant` (allow-list [A-Za-z0-9_-]{1,64}).
//   - CWE-20 / NIST SI-10: allow-lists for tenants, relations, kinds; size caps on bodies.
//   - CWE-400: row caps, depth caps, a progress-handler step budget on sandboxed SQL.
//   - NIST SI-7 / AU-10: HMAC-SHA256 chained row seals on the ledger (tamper evidence).
//   - NIST SC-28 / SC-13: AES-256-GCM page encryption (ring) for the database image.
// Dependencies: rusqlite (hooks, serialize), ring, syn + proc-macro2 (Rust parser); see
//          crates/nexus-store/Cargo.toml for pins and CVE notes.
// =============================================================================

pub mod archive;
pub mod cursor;
pub mod dp;
pub mod embed;
pub mod entity;
pub mod gitidx;
pub mod hybrid;
pub mod ledger;
pub mod maint;
pub mod media;
pub mod migrate;
pub mod multitwin;
pub mod page_codec;
pub mod qualities;
pub mod replay;
pub mod sandbox;
pub mod twin;
pub mod vecstore;
pub mod views;
pub mod watch;
/// Whole-database savepoint images for the Domain XIV quality column 8 (`x-nexus-savepoint`) on nexus-proxy.
pub mod xiv_savepoint;

use crate::StoreError;
use ring::hmac;
use rusqlite::Connection;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

/// Largest text body (claim object, document body, source file) accepted, in bytes (CWE-400).
pub const MAX_BODY_BYTES: usize = 1 << 20;
/// "Open-ended" upper bound for valid_until / superseded_at (milliseconds since epoch).
pub const TIME_MAX: i64 = i64::MAX;

/// The SQLite-NX engine: one connection behind a mutex plus the ledger seal key.
///
/// # Security
/// The HMAC key never leaves this struct and is never logged (CWE-532). Callers pass it
/// from a secrets store or the environment; tests use a fixed dummy key.
pub struct SqliteNx {
    conn: crate::conncell::ConnCell,
    seal_key: hmac::Key,
    /// Human sign-offs for simulated migrations: token -> (approver, approved_at). Kept in
    /// memory on purpose: writing them into the database would change the image the token
    /// pins, and a sign-off should not outlive the process that showed the report.
    signoffs: Mutex<std::collections::BTreeMap<String, (String, i64)>>,
}

/// Checks a tenant name against the allow-list `[A-Za-z0-9_-]{1,64}`.
///
/// # Security
/// Tenant names are the only caller text ever placed in SQL text (tenant views in the
/// sandbox), so this allow-list is what keeps that injection-free (CWE-89, CWE-20).
pub fn validate_tenant(tenant: &str) -> Result<(), StoreError> {
    let ok = !tenant.is_empty()
        && tenant.len() <= 64
        && tenant
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(StoreError::Validation(
            "tenant must match [A-Za-z0-9_-]{1,64}".into(),
        ))
    }
}

/// Rejects empty or oversized text fields (CWE-20, CWE-400).
pub(crate) fn validate_text(field: &str, value: &str, max: usize) -> Result<(), StoreError> {
    if value.is_empty() || value.len() > max {
        return Err(StoreError::Validation(format!(
            "{field} must be 1..={max} bytes"
        )));
    }
    Ok(())
}

impl SqliteNx {
    /// Opens (or creates) a SQLite-NX database file.
    ///
    /// # Parameters
    /// - `path`: database file path chosen by the operator (not by a model).
    /// - `seal_key`: HMAC key for ledger row seals, at least 32 bytes.
    ///
    /// # Errors
    /// `Validation` for a short key, `Sqlite` when the file cannot be opened.
    ///
    /// # Security
    /// WAL + foreign keys on (NIST SC-28 integrity); key length >= 256 bits (SP 800-107).
    pub fn open(path: impl AsRef<Path>, seal_key: &[u8]) -> Result<Self, StoreError> {
        Self::from_connection(Connection::open(path)?, seal_key)
    }

    /// Opens a private in-memory SQLite-NX database (tests, ephemeral sessions).
    pub fn open_in_memory(seal_key: &[u8]) -> Result<Self, StoreError> {
        Self::from_connection(Connection::open_in_memory()?, seal_key)
    }

    /// Wraps an open connection: pragmas, schema, key.
    pub(crate) fn from_connection(conn: Connection, seal_key: &[u8]) -> Result<Self, StoreError> {
        if seal_key.len() < 32 {
            return Err(StoreError::Validation(
                "seal key must be at least 32 bytes".into(),
            ));
        }
        // SECURITY: foreign keys enforce edge endpoints; WAL gives readers a stable snapshot.
        // auto_vacuum must be set before the first table exists; on an existing file it is a
        // no-op and compaction falls back to freelist reuse (CAP-266, maint.rs).
        conn.execute_batch(
            "PRAGMA auto_vacuum = INCREMENTAL; PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;",
        )?;
        conn.execute_batch(SCHEMA)?;
        for extra in [
            dp::SCHEMA,
            entity::SCHEMA,
            embed::SCHEMA,
            views::SCHEMA,
            media::SCHEMA,
            gitidx::SCHEMA,
            watch::SCHEMA,
            archive::SCHEMA,
            qualities::SCHEMA,
        ] {
            conn.execute_batch(extra)?;
        }
        Ok(Self {
            conn: crate::conncell::ConnCell::new(conn),
            seal_key: hmac::Key::new(hmac::HMAC_SHA256, seal_key),
            signoffs: Mutex::new(Default::default()),
        })
    }

    /// Locks the connection; a poisoned lock is recovered because SQLite itself rolls back
    /// any half-finished transaction when the guard's statement is dropped.
    pub(crate) fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock()
    }

    /// Locks the sign-off map.
    pub(crate) fn signoffs(
        &self,
    ) -> MutexGuard<'_, std::collections::BTreeMap<String, (String, i64)>> {
        self.signoffs.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The ledger seal key (crate-internal).
    pub(crate) fn seal_key(&self) -> &hmac::Key {
        &self.seal_key
    }
}

/// Full schema. Every table carries `tenant`; CHECK constraints repeat the Rust allow-lists
/// so a write that bypasses the Rust layer is still refused (defence in depth, CWE-20).
const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS nx_sources (
    tenant TEXT NOT NULL,
    artifact_id TEXT NOT NULL,
    bytes BLOB NOT NULL,
    sha256 TEXT NOT NULL,
    PRIMARY KEY (tenant, artifact_id)
);
CREATE TABLE IF NOT EXISTS nx_claims (
    id INTEGER PRIMARY KEY,
    tenant TEXT NOT NULL,
    subject TEXT NOT NULL,
    predicate TEXT NOT NULL,
    object TEXT NOT NULL,
    valid_from INTEGER NOT NULL,
    valid_until INTEGER NOT NULL,
    recorded_at INTEGER NOT NULL,
    superseded_at INTEGER NOT NULL,
    source_artifact TEXT,
    span_start INTEGER,
    span_end INTEGER,
    line_start INTEGER,
    line_end INTEGER,
    span_sha256 TEXT,
    prev_seal TEXT NOT NULL,
    seal TEXT NOT NULL,
    CHECK (valid_from < valid_until),
    CHECK (recorded_at < superseded_at)
);
CREATE INDEX IF NOT EXISTS nx_claims_subject ON nx_claims(tenant, subject, predicate);
CREATE TABLE IF NOT EXISTS nx_claim_edges (
    id INTEGER PRIMARY KEY,
    tenant TEXT NOT NULL,
    from_claim INTEGER NOT NULL REFERENCES nx_claims(id),
    to_claim INTEGER NOT NULL REFERENCES nx_claims(id),
    relation TEXT NOT NULL CHECK (relation IN ('supports','contradicts','supersedes')),
    recorded_at INTEGER NOT NULL,
    resolved_at INTEGER,
    CHECK (from_claim <> to_claim)
);
CREATE INDEX IF NOT EXISTS nx_claim_edges_from ON nx_claim_edges(tenant, from_claim);
CREATE INDEX IF NOT EXISTS nx_claim_edges_to ON nx_claim_edges(tenant, to_claim);
CREATE TABLE IF NOT EXISTS nx_docs (
    rowid INTEGER PRIMARY KEY,
    tenant TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    body TEXT NOT NULL,
    embedding BLOB NOT NULL,
    valid_from INTEGER NOT NULL,
    valid_until INTEGER NOT NULL,
    recorded_at INTEGER NOT NULL,
    superseded_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS nx_docs_id ON nx_docs(tenant, doc_id);
CREATE VIRTUAL TABLE IF NOT EXISTS nx_docs_fts USING fts5(body, content='nx_docs', content_rowid='rowid');
CREATE TRIGGER IF NOT EXISTS nx_docs_ai AFTER INSERT ON nx_docs BEGIN
    INSERT INTO nx_docs_fts(rowid, body) VALUES (new.rowid, new.body);
END;
CREATE TABLE IF NOT EXISTS nx_doc_edges (
    tenant TEXT NOT NULL,
    src TEXT NOT NULL,
    dst TEXT NOT NULL,
    relation TEXT NOT NULL CHECK (relation IN ('links','cites','contradicts')),
    PRIMARY KEY (tenant, src, dst, relation)
);
CREATE TABLE IF NOT EXISTS nx_twin_files (
    tenant TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    PRIMARY KEY (tenant, path)
);
CREATE TABLE IF NOT EXISTS nx_twin_ast (
    tenant TEXT NOT NULL,
    path TEXT NOT NULL,
    node_id INTEGER NOT NULL,
    parent_id INTEGER,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    line_start INTEGER NOT NULL,
    line_end INTEGER NOT NULL,
    PRIMARY KEY (tenant, path, node_id)
);
CREATE TABLE IF NOT EXISTS nx_twin_symbols (
    tenant TEXT NOT NULL,
    path TEXT NOT NULL,
    qual_name TEXT NOT NULL,
    short_name TEXT NOT NULL,
    kind TEXT NOT NULL,
    line INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS nx_twin_symbols_short ON nx_twin_symbols(tenant, short_name);
CREATE INDEX IF NOT EXISTS nx_twin_symbols_path ON nx_twin_symbols(tenant, path);
CREATE TABLE IF NOT EXISTS nx_twin_calls (
    tenant TEXT NOT NULL,
    path TEXT NOT NULL,
    caller TEXT NOT NULL,
    caller_short TEXT NOT NULL,
    callee_short TEXT NOT NULL,
    line INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS nx_twin_calls_callee ON nx_twin_calls(tenant, callee_short);
CREATE INDEX IF NOT EXISTS nx_twin_calls_path ON nx_twin_calls(tenant, path);
CREATE INDEX IF NOT EXISTS nx_twin_calls_caller ON nx_twin_calls(tenant, caller_short);
CREATE TABLE IF NOT EXISTS nx_twin_taint (
    tenant TEXT NOT NULL,
    path TEXT NOT NULL,
    function TEXT NOT NULL,
    variable TEXT NOT NULL,
    source TEXT NOT NULL,
    sink TEXT NOT NULL,
    line INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS nx_twin_taint_path ON nx_twin_taint(tenant, path);
CREATE TABLE IF NOT EXISTS nx_twin_fields (
    tenant TEXT NOT NULL,
    path TEXT NOT NULL,
    struct_name TEXT NOT NULL,
    field TEXT NOT NULL,
    ty TEXT NOT NULL,
    line INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS nx_twin_fields_struct ON nx_twin_fields(tenant, struct_name);
CREATE INDEX IF NOT EXISTS nx_twin_fields_path ON nx_twin_fields(tenant, path);
"#;
