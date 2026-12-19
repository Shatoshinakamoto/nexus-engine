// =============================================================================
// File: crates/nexus-store/src/sqlite_nx/maint.rs
// Purpose: Dead-artifact & orphan-node compaction with a WAL checkpoint governor (fourth mode
//          CAP-266). Between chat turns the caller asks `IdleGovernor::should_compact`; when the
//          session has been idle long enough and the WAL is big enough, `compact_idle`:
//            1. deletes orphan rows: doc edges whose endpoint doc is gone, claim edges whose
//               claim is gone, twin rows whose file is gone, and source blobs no claim cites;
//            2. runs `PRAGMA wal_checkpoint(TRUNCATE)` (non-blocking: if a reader holds the
//               WAL the checkpoint reports `busy` instead of waiting);
//            3. runs `PRAGMA incremental_vacuum(n)` to hand free pages back to the OS.
//          New SQLite-NX files are created with `auto_vacuum = INCREMENTAL` (mod.rs) so step 3
//          works without a blocking full VACUUM.
// Inputs:  tenant name (allow-listed), page budget (bounded).
// Outputs: `MaintReport` with before/after WAL bytes, free pages and rows removed.
// Security controls:
//   - CWE-400: bounded page budget per call; checkpoint never waits on readers.
//   - CWE-89: constant SQL with bound tenant parameters only.
//   - NIST SI-12 (information retention): dead rows are removed, not hidden.
// Dependencies: rusqlite.
// =============================================================================

use super::{validate_tenant, SqliteNx};
use crate::StoreError;
use rusqlite::params;
use serde::{Deserialize, Serialize};

/// Most free pages one `compact_idle` call hands back (CWE-400: bounded work per idle slot).
pub const MAX_VACUUM_PAGES: u32 = 100_000;

/// What one compaction pass did.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MaintReport {
    pub orphan_doc_edges: usize,
    pub orphan_claim_edges: usize,
    pub orphan_twin_rows: usize,
    pub dead_sources: usize,
    /// WAL file size before and after the checkpoint (0 for in-memory databases).
    pub wal_bytes_before: u64,
    pub wal_bytes_after: u64,
    /// `busy` flag returned by `wal_checkpoint(TRUNCATE)`: 1 means a reader held the WAL.
    pub checkpoint_busy: i64,
    /// Free pages after the orphan deletes, before the incremental vacuum.
    /// Free pages after the orphan deletes, before the incremental vacuum.
    pub freelist_before: i64,
    pub freelist_after: i64,
    /// `auto_vacuum` mode of the file (2 = INCREMENTAL).
    pub auto_vacuum: i64,
}

/// Decides when an idle compaction pass may run (between chat turns, never during one).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct IdleGovernor {
    /// Minimum idle time since the last turn, in milliseconds.
    pub min_idle_ms: i64,
    /// Minimum WAL size before a checkpoint is worth doing, in bytes.
    pub min_wal_bytes: u64,
    /// Minimum time between two passes, in milliseconds.
    pub min_interval_ms: i64,
}

impl Default for IdleGovernor {
    fn default() -> Self {
        Self {
            min_idle_ms: 2_000,
            min_wal_bytes: 4 << 20,
            min_interval_ms: 60_000,
        }
    }
}

impl IdleGovernor {
    /// True when the session is idle (`now - last_turn >= min_idle_ms`), the last pass was long
    /// enough ago, and the WAL has grown past the threshold. A turn in progress
    /// (`turn_active`) always returns false, so compaction never competes with a reply.
    pub fn should_compact(
        &self,
        now_ms: i64,
        last_turn_ms: i64,
        last_pass_ms: i64,
        wal_bytes: u64,
        turn_active: bool,
    ) -> bool {
        !turn_active
            && now_ms.saturating_sub(last_turn_ms) >= self.min_idle_ms
            && now_ms.saturating_sub(last_pass_ms) >= self.min_interval_ms
            && wal_bytes >= self.min_wal_bytes
    }
}

impl SqliteNx {
    /// Path of the main database file, or `None` for in-memory databases.
    pub fn db_file_path(&self) -> Option<std::path::PathBuf> {
        let conn = self.lock();
        let file: String = conn
            .query_row(
                "SELECT file FROM pragma_database_list WHERE name = 'main'",
                [],
                |r| r.get(0),
            )
            .ok()?;
        if file.is_empty() {
            None
        } else {
            Some(std::path::PathBuf::from(file))
        }
    }

    /// Current WAL file size in bytes (0 when there is no WAL file).
    pub fn wal_bytes(&self) -> u64 {
        self.db_file_path()
            .and_then(|p| std::fs::metadata(format!("{}-wal", p.display())).ok())
            .map(|m| m.len())
            .unwrap_or(0)
    }

    /// One compaction pass for `tenant` (orphans) plus a file-wide checkpoint and incremental
    /// vacuum of at most `max_pages` free pages.
    ///
    /// # Errors
    /// `Validation` for a bad tenant; `Sqlite` on database errors.
    ///
    /// # Security
    /// Bounded work (CWE-400); the checkpoint is TRUNCATE without a busy wait, so a long reader
    /// only makes the pass report `checkpoint_busy = 1`.
    pub fn compact_idle(&self, tenant: &str, max_pages: u32) -> Result<MaintReport, StoreError> {
        validate_tenant(tenant)?;
        let pages = max_pages.clamp(1, MAX_VACUUM_PAGES);
        let wal_before = self.wal_bytes();
        let mut r = MaintReport {
            wal_bytes_before: wal_before,
            ..Default::default()
        };
        {
            let mut conn = self.lock();
            r.auto_vacuum = conn.query_row("PRAGMA auto_vacuum", [], |x| x.get(0))?;
            let tx = conn.transaction()?;
            // Orphan doc edges: an endpoint doc no longer has any version.
            r.orphan_doc_edges = tx.execute(
                "DELETE FROM nx_doc_edges WHERE tenant = ?1 AND (
                     NOT EXISTS (SELECT 1 FROM nx_docs d WHERE d.tenant = ?1 AND d.doc_id = nx_doc_edges.src)
                  OR NOT EXISTS (SELECT 1 FROM nx_docs d WHERE d.tenant = ?1 AND d.doc_id = nx_doc_edges.dst))",
                params![tenant],
            )?;
            r.orphan_claim_edges = tx.execute(
                "DELETE FROM nx_claim_edges WHERE tenant = ?1 AND (
                     NOT EXISTS (SELECT 1 FROM nx_claims c WHERE c.id = nx_claim_edges.from_claim)
                  OR NOT EXISTS (SELECT 1 FROM nx_claims c WHERE c.id = nx_claim_edges.to_claim))",
                params![tenant],
            )?;
            let mut twin = 0;
            for table in [
                "nx_twin_ast",
                "nx_twin_symbols",
                "nx_twin_calls",
                "nx_twin_taint",
                "nx_twin_fields",
            ] {
                // SECURITY: table names are constants from this list (CWE-89).
                twin += tx.execute(
                    &format!(
                        "DELETE FROM {table} WHERE tenant = ?1 AND NOT EXISTS
                         (SELECT 1 FROM nx_twin_files f WHERE f.tenant = ?1 AND f.path = {table}.path)"
                    ),
                    params![tenant],
                )?;
            }
            r.orphan_twin_rows = twin;
            r.dead_sources = tx.execute(
                "DELETE FROM nx_sources WHERE tenant = ?1 AND NOT EXISTS
                 (SELECT 1 FROM nx_claims c WHERE c.tenant = ?1 AND c.source_artifact = nx_sources.artifact_id)",
                params![tenant],
            )?;
            tx.commit()?;
            // Non-blocking: TRUNCATE checkpoint reports busy rather than waiting on readers.
            let (busy, _log, _ckpt): (i64, i64, i64) =
                conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |x| {
                    Ok((x.get(0)?, x.get(1)?, x.get(2)?))
                })?;
            r.checkpoint_busy = busy;
            // Free pages left by the deletes above (and earlier ones).
            r.freelist_before = conn.query_row("PRAGMA freelist_count", [], |x| x.get(0))?;
            // incremental_vacuum frees one page per result step, so the statement must be
            // stepped to completion (a single step would free only one page).
            // SECURITY: `pages` is a clamped u32 (PRAGMA cannot bind), never caller text (CWE-89).
            {
                let mut st = conn.prepare(&format!("PRAGMA incremental_vacuum({pages})"))?;
                let mut rows = st.query([])?;
                while rows.next()?.is_some() {}
            }
            // incremental_vacuum writes to the WAL; checkpoint again so the file truly shrinks.
            let _: (i64, i64, i64) =
                conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |x| {
                    Ok((x.get(0)?, x.get(1)?, x.get(2)?))
                })?;
            r.freelist_after = conn.query_row("PRAGMA freelist_count", [], |x| x.get(0))?;
        }
        r.wal_bytes_after = self.wal_bytes();
        Ok(r)
    }
}
