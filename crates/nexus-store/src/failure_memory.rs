// =============================================================================
// File: crates/nexus-store/src/failure_memory.rs
// Purpose: Owner-held, project- and OS-scoped deletable failure memory
//          (`NX-P10`, anti-degradation across P2P-AI OS copies). Stores
//          OS-specific build/test failure signatures and remediation notes on
//          the owner's machine only (`os_failure_memories` SQLite table),
//          enforces hard non-export under `p2p-ai` volunteer profiles, and
//          supports both single-record and project/OS-scoped deletion.
// Inputs/Outputs:
//   - Inputs: `OsFailureMemory`, `project_id`, `os_target`, `is_p2p_profile`.
//   - Outputs: Validated `Vec<OsFailureMemory>` (for owner-local recall only)
//     and deletion counts (`bool` / `usize`).
// Trust Boundaries:
//   - Owner-local SQLite persistence vs. remote P2P-AI inference profile.
// Security Controls:
//   - CWE-359 / CWE-639 / NIST SP 800-53 AC-4 (Information Flow Enforcement):
//     `record_os_failure_memory_for_profile` refuses writes when
//     `is_p2p_profile == true`, and `recall_owner_os_failure_memories` returns
//     an empty vector whenever `is_p2p_profile == true`, guaranteeing owner
//     failure memory never leaves the owner's machine.
//   - CWE-89 (SQL Injection): Every query uses parameterized `?1, ?2, ...`
//     bindings via `rusqlite::params!`.
//   - CWE-20 (Improper Input Validation): Strictly validates `id`, `project_id`,
//     `os_target` (`universal`, `linux`, `windows`, `macos`), `error_signature`,
//     and `remediation_note` lengths and character sets.
//   - GDPR / Owner Control (`NX-P10` deletability): Provides deterministic
//     single-record (`delete_os_failure_memory`) and project/OS-scoped
//     (`delete_project_os_failure_memories`) deletion.
// Dependencies: `rusqlite`, `serde`, `crate::{NexusStore, StoreError}`.
// =============================================================================

use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::{NexusStore, StoreError};

/// Allow-listed OS targets for `os_failure_memories.os_target` (`CWE-20`, `NX-P10`).
pub const ALLOWED_FAILURE_OS_TARGETS: &[&str] = &["universal", "linux", "windows", "macos"];

/// Maximum number of OS failure memories returned in a single query (`CWE-400`).
pub const MAX_FAILURE_MEMORY_QUERY_LIMIT: usize = 128;

/// Owner-held, project- and OS-scoped failure memory record (`NX-P10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsFailureMemory {
    /// Unique record identifier (`1..=128` ASCII `[A-Za-z0-9._:-]`).
    pub id: String,
    /// Owner project identifier (`1..=128` ASCII `[A-Za-z0-9._:/-]`).
    pub project_id: String,
    /// Allow-listed OS copy target (`"universal" | "linux" | "windows" | "macos"`).
    pub os_target: String,
    /// Concise compiler/test failure signature (`1..=512` bytes, e.g. `"MSVC C2065 HANDLE_PIPE_DUPLEX"`).
    pub error_signature: String,
    /// Anti-degradation remediation note (`1..=2048` bytes).
    pub remediation_note: String,
    /// Invariant marker confirming this record must never be exported off the owner's machine.
    pub owner_local_only: bool,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at: i64,
    /// Last update timestamp in Unix epoch milliseconds.
    pub updated_at: i64,
}

fn validate_identifier(field: &str, val: &str, allow_slash: bool) -> Result<String, StoreError> {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(StoreError::Validation(format!(
            "{field} must be 1..=128 ASCII characters"
        )));
    }
    if trimmed.contains("..") {
        return Err(StoreError::Validation(format!(
            "{field} must not contain '..'"
        )));
    }
    let ok = trimmed.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'.' | b'_' | b'-' | b':')
            || (allow_slash && b == b'/')
    });
    if !ok {
        return Err(StoreError::Validation(format!(
            "{field} contains disallowed characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_os_target(os_target: &str) -> Result<String, StoreError> {
    let trimmed = os_target.trim();
    // SECURITY (CWE-20): Restrict OS failure memory to canonical P2P-AI OS targets.
    if ALLOWED_FAILURE_OS_TARGETS.contains(&trimmed) {
        Ok(trimmed.to_string())
    } else {
        Err(StoreError::Validation(format!(
            "os_target must be one of universal, linux, windows, macos; got {trimmed:?}"
        )))
    }
}

fn validate_bounded_text(field: &str, val: &str, max_bytes: usize) -> Result<String, StoreError> {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.len() > max_bytes || trimmed.contains('\0') {
        return Err(StoreError::Validation(format!(
            "{field} must be non-empty, NUL-free, and <= {max_bytes} UTF-8 bytes"
        )));
    }
    Ok(trimmed.to_string())
}

impl NexusStore {
    /// Persists or updates an owner-held [`OsFailureMemory`] on the local machine (`NX-P10`).
    ///
    /// # Security
    /// - Enforces `owner_local_only == true` (`CWE-359`).
    /// - Uses parameterized SQLite bindings (`CWE-89`).
    pub fn record_os_failure_memory(&self, mem: &OsFailureMemory) -> Result<(), StoreError> {
        self.record_os_failure_memory_for_profile(mem, false)
    }

    /// Profile-aware wrapper around [`NexusStore::record_os_failure_memory`] that
    /// refuses any write when `is_p2p_profile == true` (`CWE-639`, `NIST AC-4`).
    pub fn record_os_failure_memory_for_profile(
        &self,
        mem: &OsFailureMemory,
        is_p2p_profile: bool,
    ) -> Result<(), StoreError> {
        // SECURITY (CWE-639 / CWE-359): Never record failure memories during remote P2P-AI calls.
        if is_p2p_profile {
            return Err(StoreError::Validation(
                "owner-held OS failure memory cannot be written while running under the stateless p2p-ai profile"
                    .to_string(),
            ));
        }
        if !mem.owner_local_only {
            return Err(StoreError::Validation(
                "OsFailureMemory.owner_local_only must be true; failure memories never leave the owner's machine"
                    .to_string(),
            ));
        }

        let id = validate_identifier("id", &mem.id, false)?;
        let project_id = validate_identifier("project_id", &mem.project_id, true)?;
        let os_target = validate_os_target(&mem.os_target)?;
        let error_signature = validate_bounded_text("error_signature", &mem.error_signature, 512)?;
        let remediation_note =
            validate_bounded_text("remediation_note", &mem.remediation_note, 2048)?;
        if mem.created_at < 0 || mem.updated_at < mem.created_at {
            return Err(StoreError::Validation(
                "updated_at must be >= created_at >= 0".to_string(),
            ));
        }

        let conn = self.lock_conn();
        // SECURITY (CWE-89): Parameterized upsert; preserve original project_id if id already exists.
        let existing_project: Option<String> = conn
            .query_row(
                "SELECT project_id FROM os_failure_memories WHERE id = ?1",
                params![&id],
                |row| row.get(0),
            )
            .ok();
        if let Some(prev_proj) = existing_project {
            if prev_proj != project_id {
                return Err(StoreError::Validation(format!(
                    "os_failure_memory '{id}' belongs to project '{prev_proj}' and cannot be reassigned to '{project_id}'"
                )));
            }
        }

        conn.execute(
            "INSERT INTO os_failure_memories (
                id, project_id, os_target, error_signature, remediation_note, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(id) DO UPDATE SET
                os_target = excluded.os_target,
                error_signature = excluded.error_signature,
                remediation_note = excluded.remediation_note,
                updated_at = excluded.updated_at",
            params![
                id,
                project_id,
                os_target,
                error_signature,
                remediation_note,
                mem.created_at,
                mem.updated_at
            ],
        )?;
        Ok(())
    }

    /// Recalls owner-held OS failure memories for `project_id` (optionally filtered
    /// by `os_target`), enforcing strict non-export when `is_p2p_profile == true`
    /// (`NX-P10`, `CWE-359`, `CWE-639`).
    pub fn recall_owner_os_failure_memories(
        &self,
        project_id: &str,
        os_target: Option<&str>,
        is_p2p_profile: bool,
        limit: usize,
    ) -> Result<Vec<OsFailureMemory>, StoreError> {
        // SECURITY (CWE-359 / NIST AC-4): Owner-held failure memories NEVER leave the owner's machine
        // or enter responses served on the P2P-AI profile.
        if is_p2p_profile {
            return Ok(Vec::new());
        }
        self.list_os_failure_memories(project_id, os_target, limit)
    }

    /// Lists owner-held OS failure memories for `project_id` (ordered newest-first).
    pub fn list_os_failure_memories(
        &self,
        project_id: &str,
        os_target: Option<&str>,
        limit: usize,
    ) -> Result<Vec<OsFailureMemory>, StoreError> {
        let proj = validate_identifier("project_id", project_id, true)?;
        let capped_limit = limit.clamp(1, MAX_FAILURE_MEMORY_QUERY_LIMIT) as i64;
        let conn = self.lock_conn();

        let mut out = Vec::new();
        if let Some(raw_os) = os_target {
            let os = validate_os_target(raw_os)?;
            let mut stmt = conn.prepare(
                "SELECT id, project_id, os_target, error_signature, remediation_note, created_at, updated_at
                 FROM os_failure_memories
                 WHERE project_id = ?1 AND os_target = ?2
                 ORDER BY updated_at DESC, id ASC
                 LIMIT ?3",
            )?;
            let rows = stmt.query_map(params![proj, os, capped_limit], |row| {
                Ok(OsFailureMemory {
                    id: row.get(0)?,
                    project_id: row.get(1)?,
                    os_target: row.get(2)?,
                    error_signature: row.get(3)?,
                    remediation_note: row.get(4)?,
                    owner_local_only: true,
                    created_at: row.get(5)?,
                    updated_at: row.get(6)?,
                })
            })?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, os_target, error_signature, remediation_note, created_at, updated_at
                 FROM os_failure_memories
                 WHERE project_id = ?1
                 ORDER BY updated_at DESC, id ASC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![proj, capped_limit], |row| {
                Ok(OsFailureMemory {
                    id: row.get(0)?,
                    project_id: row.get(1)?,
                    os_target: row.get(2)?,
                    error_signature: row.get(3)?,
                    remediation_note: row.get(4)?,
                    owner_local_only: true,
                    created_at: row.get(5)?,
                    updated_at: row.get(6)?,
                })
            })?;
            for r in rows {
                out.push(r?);
            }
        }

        Ok(out)
    }

    /// Deletes a single owner-held OS failure memory by `id` (`NX-P10`).
    ///
    /// Returns `Ok(true)` if a row was deleted, or `Ok(false)` if `id` was absent.
    pub fn delete_os_failure_memory(&self, id: &str) -> Result<bool, StoreError> {
        let valid_id = validate_identifier("id", id, false)?;
        let conn = self.lock_conn();
        let affected = conn.execute(
            "DELETE FROM os_failure_memories WHERE id = ?1",
            params![valid_id],
        )?;
        Ok(affected > 0)
    }

    /// Deletes all owner-held OS failure memories for `project_id` (or only those
    /// matching `os_target` when provided), returning the number of deleted rows (`NX-P10`).
    pub fn delete_project_os_failure_memories(
        &self,
        project_id: &str,
        os_target: Option<&str>,
    ) -> Result<usize, StoreError> {
        let proj = validate_identifier("project_id", project_id, true)?;
        let conn = self.lock_conn();
        let affected = if let Some(raw_os) = os_target {
            let os = validate_os_target(raw_os)?;
            conn.execute(
                "DELETE FROM os_failure_memories WHERE project_id = ?1 AND os_target = ?2",
                params![proj, os],
            )?
        } else {
            conn.execute(
                "DELETE FROM os_failure_memories WHERE project_id = ?1",
                params![proj],
            )?
        };
        Ok(affected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nx_p10_owner_os_failure_memory_crud_delete_and_p2p_non_export() {
        let store = NexusStore::open_in_memory().expect("in-memory store");

        let win_mem = OsFailureMemory {
            id: "fail-win-001".to_string(),
            project_id: "Shatoshinakamoto/nexus-engine".to_string(),
            os_target: "windows".to_string(),
            error_signature: "MSVC error C2065: AF_UNIX socket header missing win32 include"
                .to_string(),
            remediation_note: "Include <afunix.h> after <winsock2.h> on Windows copies."
                .to_string(),
            owner_local_only: true,
            created_at: 1_700_000_000_000,
            updated_at: 1_700_000_000_500,
        };
        let linux_mem = OsFailureMemory {
            id: "fail-lin-001".to_string(),
            project_id: "Shatoshinakamoto/nexus-engine".to_string(),
            os_target: "linux".to_string(),
            error_signature: "seccomp_filter.c:88:13: error: PR_SET_NO_NEW_PRIVS missing"
                .to_string(),
            remediation_note: "Call prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) before seccomp load."
                .to_string(),
            owner_local_only: true,
            created_at: 1_700_000_001_000,
            updated_at: 1_700_000_001_000,
        };

        store
            .record_os_failure_memory(&win_mem)
            .expect("record windows failure memory");
        store
            .record_os_failure_memory(&linux_mem)
            .expect("record linux failure memory");

        // 1. P2P-AI profile must NEVER read or write owner failure memories (CWE-359, CWE-639).
        assert!(store
            .record_os_failure_memory_for_profile(&win_mem, true)
            .is_err());
        let p2p_recall = store
            .recall_owner_os_failure_memories(
                "Shatoshinakamoto/nexus-engine",
                Some("windows"),
                true,
                10,
            )
            .expect("p2p recall");
        assert!(
            p2p_recall.is_empty(),
            "owner failure memory must never leave the owner's machine under p2p-ai"
        );

        // 2. Owner-local recall filters accurately by project and OS target.
        let owner_win = store
            .recall_owner_os_failure_memories(
                "Shatoshinakamoto/nexus-engine",
                Some("windows"),
                false,
                10,
            )
            .expect("owner windows recall");
        assert_eq!(owner_win.len(), 1);
        assert_eq!(owner_win[0].id, "fail-win-001");
        assert!(owner_win[0].owner_local_only);

        let owner_all = store
            .recall_owner_os_failure_memories("Shatoshinakamoto/nexus-engine", None, false, 10)
            .expect("owner all recall");
        assert_eq!(owner_all.len(), 2);
        assert_eq!(owner_all[0].id, "fail-lin-001"); // newest updated_at first

        // 3. Cross-project reassignment of an existing ID is refused.
        let mut cross_proj = win_mem.clone();
        cross_proj.project_id = "other/project".to_string();
        assert!(store.record_os_failure_memory(&cross_proj).is_err());

        // 4. Non-owner_local_only records are refused.
        let mut exportable = win_mem.clone();
        exportable.id = "bad-export".to_string();
        exportable.owner_local_only = false;
        assert!(store.record_os_failure_memory(&exportable).is_err());

        // 5. Single-record delete and project-scoped delete work deterministically.
        assert!(store
            .delete_os_failure_memory("fail-win-001")
            .expect("delete win_mem"));
        assert!(!store
            .delete_os_failure_memory("fail-win-001")
            .expect("second delete returns false"));

        let remaining = store
            .list_os_failure_memories("Shatoshinakamoto/nexus-engine", None, 10)
            .expect("list remaining");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, "fail-lin-001");

        let cleared = store
            .delete_project_os_failure_memories("Shatoshinakamoto/nexus-engine", Some("linux"))
            .expect("delete linux project memories");
        assert_eq!(cleared, 1);
        assert!(store
            .list_os_failure_memories("Shatoshinakamoto/nexus-engine", None, 10)
            .expect("empty after clear")
            .is_empty());
    }
}
