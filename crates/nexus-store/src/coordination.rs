// =============================================================================
// coordination.rs — multi-agent coordination on the SQLite task graph
// (fourth mode Domain XI: CAP-418, CAP-419, CAP-420; opt-in API, 2026-12-07)
// =============================================================================
//
// Purpose:
//   Lets several concurrent `#B` slices (agents) share one task graph safely:
//   - CAP-418 optimistic concurrency: every task node carries a `node_version`;
//     `cas_task_node` writes only when the caller's expected version still holds
//     (compare-and-swap inside one IMMEDIATE transaction), so no update is lost.
//   - CAP-419 lease broker: hierarchical read/write leases on resources such as
//     `worktree/src/lib.rs::parse_header`. A request takes ALL of its leases in one
//     transaction or none (no hold-and-wait), so agents cannot deadlock; leases
//     expire, so a crashed agent cannot block others forever.
//   - CAP-420 scientific-method gate: a debugging task must move
//     HYPOTHESIS_FORMULATED -> MINIMAL_REPRO_TEST_RUN -> HYPOTHESIS_CONFIRMED before
//     a mutation permit (and with it write leases) is granted. A refuted
//     hypothesis sends the task back to formulating a new one.
//
// Inputs / trust boundaries:
//   Node ids, holder ids, resource paths and hypothesis text come from agents
//   (untrusted). Everything is bound as SQL parameters.
//
// Security controls:
//   - Parameterised SQL only (CWE-89); allow-listed resource and holder syntax,
//     `..` refused (CWE-22, CWE-20); length caps on all text (CWE-400).
//   - Atomic transactions (BEGIN IMMEDIATE) close read-then-write races (CWE-362,
//     CWE-367); conditional UPDATEs enforce the state machine in the database.
//   - Bounded tables: at most 10,000 live leases, 64 resources per request,
//     TTL 1 ms..1 h (CWE-400, NIST SC-5).
//   - Repro output is stored as a SHA-256 digest, never as raw text (CWE-532).
//
// Dependencies: rusqlite (already used by the store), sha2 + hex (already used).
// =============================================================================

use rusqlite::{params, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};

use crate::{NexusStore, StoreError, TaskNode};

/// Longest resource path accepted for a lease.
pub const MAX_RESOURCE_LEN: usize = 512;
/// Longest holder id.
pub const MAX_HOLDER_LEN: usize = 128;
/// Most resources in one lease request.
pub const MAX_LEASES_PER_REQUEST: usize = 64;
/// Most live leases in the store.
pub const MAX_LIVE_LEASES: i64 = 10_000;
/// Longest lease lifetime (1 hour).
pub const MAX_LEASE_TTL_MS: i64 = 3_600_000;
/// Longest hypothesis / evidence / command text.
pub const MAX_DEBUG_TEXT: usize = 8 * 1024;

fn invalid(msg: impl Into<String>) -> StoreError {
    StoreError::Validation(msg.into())
}

/// Creates the coordination tables on first use (idempotent).
fn ensure_schema(conn: &rusqlite::Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS task_node_versions (
            node_id TEXT PRIMARY KEY REFERENCES task_nodes(id) ON DELETE CASCADE,
            node_version INTEGER NOT NULL CHECK(node_version >= 1)
        );
        CREATE TABLE IF NOT EXISTS nx_leases (
            lease_id TEXT PRIMARY KEY,
            holder TEXT NOT NULL,
            resource TEXT NOT NULL,
            mode TEXT NOT NULL CHECK(mode IN ('read','write')),
            expires_ms INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_nx_leases_expiry ON nx_leases(expires_ms);
        CREATE TABLE IF NOT EXISTS nx_debug_tasks (
            task_id TEXT PRIMARY KEY,
            state TEXT NOT NULL CHECK(state IN ('HYPOTHESIS_FORMULATED','MINIMAL_REPRO_TEST_RUN',
                                                'HYPOTHESIS_CONFIRMED','HYPOTHESIS_REFUTED')),
            hypothesis TEXT NOT NULL,
            repro_command TEXT,
            repro_exit_code INTEGER,
            repro_output_sha256 TEXT,
            evidence TEXT,
            attempts INTEGER NOT NULL DEFAULT 1,
            updated_ms INTEGER NOT NULL
        );
        ",
    )?;
    Ok(())
}

// -----------------------------------------------------------------------------
// CAP-418: optimistic concurrency on task nodes
// -----------------------------------------------------------------------------

/// Result of a compare-and-swap write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CasOutcome {
    /// Written; the node now has this version.
    Committed(u64),
    /// Not written: another agent changed the node first. Re-read and retry.
    Conflict {
        /// The version currently stored.
        current_version: u64,
    },
}

impl NexusStore {
    /// Reads a task node with its `node_version` (0 when it was never written through CAS).
    pub fn get_task_node_versioned(&self, id: &str) -> Result<Option<(TaskNode, u64)>, StoreError> {
        let conn = self.lock_conn();
        ensure_schema(&conn)?;
        let row = conn
            .query_row(
                "SELECT n.id, n.session_id, n.node_type, n.status, n.summary, n.provenance_id,
                        COALESCE(v.node_version, 0)
                 FROM task_nodes n LEFT JOIN task_node_versions v ON v.node_id = n.id
                 WHERE n.id = ?1",
                params![id],
                |r| {
                    Ok((
                        TaskNode {
                            id: r.get(0)?,
                            session_id: r.get(1)?,
                            node_type: r.get(2)?,
                            status: r.get(3)?,
                            summary: r.get(4)?,
                            provenance_id: r.get(5)?,
                        },
                        r.get::<_, i64>(6)? as u64,
                    ))
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Writes `node` only if its stored version still equals `expected_version` (0 = node must
    /// not have a version yet, e.g. a new node), then bumps the version by one.
    ///
    /// SECURITY: the version check and the write run in one IMMEDIATE transaction, so two agents
    /// on separate connections cannot both pass the check (CWE-362, lost update).
    pub fn cas_task_node(
        &self,
        node: &TaskNode,
        expected_version: u64,
    ) -> Result<CasOutcome, StoreError> {
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: u64 = tx
            .query_row(
                "SELECT node_version FROM task_node_versions WHERE node_id = ?1",
                params![node.id],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0) as u64;
        if current != expected_version {
            return Ok(CasOutcome::Conflict {
                current_version: current,
            });
        }
        Self::upsert_task_node_in(&tx, node)?;
        let next = current + 1;
        tx.execute(
            "INSERT INTO task_node_versions (node_id, node_version) VALUES (?1, ?2)
             ON CONFLICT(node_id) DO UPDATE SET node_version = excluded.node_version",
            params![node.id, next as i64],
        )?;
        tx.commit()?;
        Ok(CasOutcome::Committed(next))
    }
}

// -----------------------------------------------------------------------------
// CAP-419: deadlock-free hierarchical lease broker
// -----------------------------------------------------------------------------

/// Lease mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseMode {
    /// Shared: many readers may hold overlapping read leases.
    Read,
    /// Exclusive: no other holder may lease an overlapping resource.
    Write,
}

impl LeaseMode {
    fn as_str(self) -> &'static str {
        match self {
            LeaseMode::Read => "read",
            LeaseMode::Write => "write",
        }
    }
}

/// Outcome of a lease request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseOutcome {
    /// All leases granted; ids in request order.
    Granted(Vec<String>),
    /// Nothing granted: `resource` overlaps a lease of `held_by`. Retry later.
    Busy {
        /// The requested resource that conflicted.
        resource: String,
        /// The other holder.
        held_by: String,
    },
}

/// Checks a resource path: `[A-Za-z0-9._/-]` segments separated by `/`, optionally ending in
/// `::symbol` (`[A-Za-z0-9_]`), no empty segment, no `.`/`..` segment, 1..=512 bytes.
///
/// SECURITY: refuses traversal-shaped paths and separators other than `/` (CWE-22, CWE-20).
pub fn validate_resource(resource: &str) -> Result<(), StoreError> {
    if resource.is_empty() || resource.len() > MAX_RESOURCE_LEN {
        return Err(invalid("resource must be 1..=512 bytes"));
    }
    let (path, symbol) = match resource.split_once("::") {
        Some((p, s)) => (p, Some(s)),
        None => (resource, None),
    };
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(invalid("resource has an empty, '.' or '..' segment"));
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(invalid(
                "resource segment has characters outside [A-Za-z0-9._-]",
            ));
        }
    }
    if let Some(sym) = symbol {
        if sym.is_empty()
            || !sym.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || sym.contains("::")
        {
            return Err(invalid("symbol must be [A-Za-z0-9_]+"));
        }
    }
    Ok(())
}

/// True when one resource contains the other (or they are equal): `a/b` overlaps `a/b/c.rs`
/// and `a/b/c.rs::f`, but not `a/bc`.
pub fn resources_overlap(a: &str, b: &str) -> bool {
    fn within(inner: &str, outer: &str) -> bool {
        inner == outer
            || (inner.len() > outer.len()
                && inner.starts_with(outer)
                && (inner[outer.len()..].starts_with('/')
                    || inner[outer.len()..].starts_with("::")))
    }
    within(a, b) || within(b, a)
}

fn check_holder(holder: &str) -> Result<(), StoreError> {
    if holder.is_empty()
        || holder.len() > MAX_HOLDER_LEN
        || !holder
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(invalid("holder must be 1..=128 bytes of [A-Za-z0-9._:-]"));
    }
    Ok(())
}

impl NexusStore {
    /// Requests every `(resource, mode)` for `holder` at once: all granted, or none.
    ///
    /// Overlapping leases of the same holder never conflict (re-entrant). Expired leases are
    /// removed first, so a crashed holder blocks others for at most `ttl_ms`.
    ///
    /// SECURITY: all-or-nothing acquisition inside one IMMEDIATE transaction removes the
    /// hold-and-wait condition, so no set of agents can deadlock on leases (CWE-833); the live
    /// lease count is capped (CWE-400).
    pub fn acquire_leases(
        &self,
        holder: &str,
        requests: &[(&str, LeaseMode)],
        ttl_ms: i64,
        now_ms: i64,
    ) -> Result<LeaseOutcome, StoreError> {
        check_holder(holder)?;
        if requests.is_empty() || requests.len() > MAX_LEASES_PER_REQUEST {
            return Err(invalid("a lease request names 1..=64 resources"));
        }
        if !(1..=MAX_LEASE_TTL_MS).contains(&ttl_ms) {
            return Err(invalid("ttl_ms must be 1..=3600000"));
        }
        for (r, _) in requests {
            validate_resource(r)?;
        }
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM nx_leases WHERE expires_ms <= ?1",
            params![now_ms],
        )?;
        let live: Vec<(String, String, String)> = {
            let mut st =
                tx.prepare("SELECT holder, resource, mode FROM nx_leases WHERE holder <> ?1")?;
            let rows = st.query_map(params![holder], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect::<Result<_, _>>()?
        };
        for (want, mode) in requests {
            for (other, res, other_mode) in &live {
                let both_read = *mode == LeaseMode::Read && other_mode == "read";
                if !both_read && resources_overlap(want, res) {
                    return Ok(LeaseOutcome::Busy {
                        resource: (*want).to_string(),
                        held_by: other.clone(),
                    });
                }
            }
        }
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM nx_leases", [], |r| r.get(0))?;
        if count + requests.len() as i64 > MAX_LIVE_LEASES {
            return Err(invalid("lease table is full (10,000 live leases)"));
        }
        let mut ids = Vec::with_capacity(requests.len());
        for (want, mode) in requests {
            let id: String = tx.query_row(
                "INSERT INTO nx_leases (lease_id, holder, resource, mode, expires_ms)
                 VALUES ('lease_' || lower(hex(randomblob(12))), ?1, ?2, ?3, ?4) RETURNING lease_id",
                params![holder, want, mode.as_str(), now_ms.saturating_add(ttl_ms)],
                |r| r.get(0),
            )?;
            ids.push(id);
        }
        tx.commit()?;
        Ok(LeaseOutcome::Granted(ids))
    }

    /// Releases every lease `holder` owns; returns how many were removed.
    pub fn release_leases(&self, holder: &str) -> Result<usize, StoreError> {
        check_holder(holder)?;
        let conn = self.lock_conn();
        ensure_schema(&conn)?;
        Ok(conn.execute("DELETE FROM nx_leases WHERE holder = ?1", params![holder])?)
    }
}

// -----------------------------------------------------------------------------
// CAP-420: hypothesis -> experiment -> falsification gate
// -----------------------------------------------------------------------------

/// State of a debugging task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebugState {
    /// A falsifiable hypothesis is recorded.
    HypothesisFormulated,
    /// A minimal reproduction was run and its result recorded.
    MinimalReproTestRun,
    /// The experiment confirmed the hypothesis: source mutation may be permitted.
    HypothesisConfirmed,
    /// The experiment refuted it: a new hypothesis is needed.
    HypothesisRefuted,
}

impl DebugState {
    fn parse(s: &str) -> Result<Self, StoreError> {
        Ok(match s {
            "HYPOTHESIS_FORMULATED" => Self::HypothesisFormulated,
            "MINIMAL_REPRO_TEST_RUN" => Self::MinimalReproTestRun,
            "HYPOTHESIS_CONFIRMED" => Self::HypothesisConfirmed,
            "HYPOTHESIS_REFUTED" => Self::HypothesisRefuted,
            _ => return Err(invalid("unknown debug state")),
        })
    }
}

/// Proof that a confirmed hypothesis backs a source change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationPermit {
    /// Debugging task id.
    pub task_id: String,
    /// SHA-256 of the confirmed hypothesis text.
    pub hypothesis_sha256: String,
    /// SHA-256 of the reproduction output that confirmed it.
    pub repro_output_sha256: String,
    /// Hypotheses tried, including this one.
    pub attempts: u32,
}

fn check_text(t: &str, what: &str) -> Result<(), StoreError> {
    if t.trim().is_empty() || t.len() > MAX_DEBUG_TEXT {
        return Err(invalid(format!("{what} must be 1..=8192 bytes")));
    }
    Ok(())
}

impl NexusStore {
    /// Records a hypothesis for `task_id`. Allowed for a new task or after a refutation.
    pub fn formulate_hypothesis(
        &self,
        task_id: &str,
        hypothesis: &str,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        check_holder(task_id)?;
        check_text(hypothesis, "hypothesis")?;
        let conn = self.lock_conn();
        ensure_schema(&conn)?;
        // SECURITY: the state check lives in the WHERE clause, so the transition is atomic.
        let n = conn.execute(
            "INSERT INTO nx_debug_tasks (task_id, state, hypothesis, updated_ms)
             VALUES (?1, 'HYPOTHESIS_FORMULATED', ?2, ?3)
             ON CONFLICT(task_id) DO UPDATE SET state = 'HYPOTHESIS_FORMULATED', hypothesis = excluded.hypothesis,
                 repro_command = NULL, repro_exit_code = NULL, repro_output_sha256 = NULL, evidence = NULL,
                 attempts = nx_debug_tasks.attempts + 1, updated_ms = excluded.updated_ms
             WHERE nx_debug_tasks.state = 'HYPOTHESIS_REFUTED'",
            params![task_id, hypothesis, now_ms],
        )?;
        if n == 0 {
            return Err(invalid(
                "a hypothesis is already open for this task; run its experiment first",
            ));
        }
        Ok(())
    }

    /// Records the minimal reproduction run (command, exit code, output digest).
    pub fn record_repro_run(
        &self,
        task_id: &str,
        command: &str,
        exit_code: i32,
        output: &[u8],
        now_ms: i64,
    ) -> Result<(), StoreError> {
        check_text(command, "repro command")?;
        let digest = hex::encode(Sha256::digest(output));
        let conn = self.lock_conn();
        ensure_schema(&conn)?;
        let n = conn.execute(
            "UPDATE nx_debug_tasks SET state = 'MINIMAL_REPRO_TEST_RUN', repro_command = ?2, repro_exit_code = ?3,
                 repro_output_sha256 = ?4, updated_ms = ?5
             WHERE task_id = ?1 AND state = 'HYPOTHESIS_FORMULATED'",
            params![task_id, command, exit_code, digest, now_ms],
        )?;
        if n == 0 {
            return Err(invalid(
                "record a hypothesis before running the reproduction",
            ));
        }
        Ok(())
    }

    /// Concludes the experiment: confirmed or refuted, with evidence text.
    pub fn conclude_hypothesis(
        &self,
        task_id: &str,
        confirmed: bool,
        evidence: &str,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        check_text(evidence, "evidence")?;
        let state = if confirmed {
            "HYPOTHESIS_CONFIRMED"
        } else {
            "HYPOTHESIS_REFUTED"
        };
        let conn = self.lock_conn();
        ensure_schema(&conn)?;
        let n = conn.execute(
            "UPDATE nx_debug_tasks SET state = ?2, evidence = ?3, updated_ms = ?4
             WHERE task_id = ?1 AND state = 'MINIMAL_REPRO_TEST_RUN'",
            params![task_id, state, evidence, now_ms],
        )?;
        if n == 0 {
            return Err(invalid("run the minimal reproduction before concluding"));
        }
        Ok(())
    }

    /// Current state of a debugging task.
    pub fn debug_state(&self, task_id: &str) -> Result<Option<DebugState>, StoreError> {
        let conn = self.lock_conn();
        ensure_schema(&conn)?;
        let s: Option<String> = conn
            .query_row(
                "SELECT state FROM nx_debug_tasks WHERE task_id = ?1",
                params![task_id],
                |r| r.get(0),
            )
            .optional()?;
        s.map(|s| DebugState::parse(&s)).transpose()
    }

    /// Grants a mutation permit only for a confirmed hypothesis (fail closed otherwise).
    pub fn permit_mutation(&self, task_id: &str) -> Result<MutationPermit, StoreError> {
        let conn = self.lock_conn();
        ensure_schema(&conn)?;
        let row: Option<(String, String, Option<String>, i64)> = conn
            .query_row(
                "SELECT state, hypothesis, repro_output_sha256, attempts FROM nx_debug_tasks WHERE task_id = ?1",
                params![task_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        match row {
            Some((state, hypothesis, Some(repro), attempts)) if state == "HYPOTHESIS_CONFIRMED" => Ok(MutationPermit {
                task_id: task_id.to_string(),
                hypothesis_sha256: hex::encode(Sha256::digest(hypothesis.as_bytes())),
                repro_output_sha256: repro,
                attempts: attempts.clamp(0, u32::MAX as i64) as u32,
            }),
            _ => Err(invalid(
                "source mutation refused: the task needs HYPOTHESIS_FORMULATED -> MINIMAL_REPRO_TEST_RUN -> HYPOTHESIS_CONFIRMED",
            )),
        }
    }

    /// Write leases for a debugging fix: granted only with a mutation permit (CAP-419 + CAP-420).
    pub fn acquire_mutation_leases(
        &self,
        task_id: &str,
        holder: &str,
        resources: &[&str],
        ttl_ms: i64,
        now_ms: i64,
    ) -> Result<LeaseOutcome, StoreError> {
        self.permit_mutation(task_id)?;
        let reqs: Vec<(&str, LeaseMode)> =
            resources.iter().map(|r| (*r, LeaseMode::Write)).collect();
        self.acquire_leases(holder, &reqs, ttl_ms, now_ms)
    }
}
