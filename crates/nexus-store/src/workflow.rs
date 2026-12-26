// =============================================================================
// Durable workflow ledger: atomic job/task creation, CAS transitions, leases,
// and append-only event replay.
// Security references: NIST SP 800-53 AU-9 / AC-3, OWASP ASVS V4, CWE-20, CWE-362.
// =============================================================================

use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::{NexusStore, StoreError};

pub const MAX_WORKFLOW_TASKS: usize = 1024;
pub const MAX_WORKFLOW_JSON_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 64 * 1024;
pub const MAX_EVENT_PAGE: usize = 1000;
pub const MAX_TASK_JSON_BYTES: usize = 1024 * 1024;
pub const MAX_TOTAL_TASK_JSON_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_WORKFLOW_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_TENANT_ARTIFACT_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_ACTIVE_RUNS_PER_TENANT: i64 = 128;

fn invalid(message: impl Into<String>) -> StoreError {
    StoreError::Validation(message.into())
}

fn ensure_schema(conn: &rusqlite::Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS workflow_runs (
            job_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            owner_id TEXT NOT NULL,
            project_id TEXT NOT NULL,
            policy_snapshot_id TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN
              ('queued','validating','planning','waiting_for_approval','running','verifying',
               'succeeded','failed','rejected','cancelled','expired')),
            contract_json TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL,
            version INTEGER NOT NULL DEFAULT 1 CHECK(version >= 1)
        );
        CREATE INDEX IF NOT EXISTS idx_workflow_runs_tenant_status
          ON workflow_runs(tenant_id, status, updated_at_ms);
        CREATE TABLE IF NOT EXISTS workflow_tasks (
            job_id TEXT NOT NULL REFERENCES workflow_runs(job_id) ON DELETE CASCADE,
            task_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('blocked','ready','claimed','running','completed','failed','cancelled')),
            depends_on_json TEXT NOT NULL,
            task_json TEXT NOT NULL,
            attempt_count INTEGER NOT NULL DEFAULT 0 CHECK(attempt_count >= 0),
            version INTEGER NOT NULL DEFAULT 1 CHECK(version >= 1),
            PRIMARY KEY(job_id, task_id)
        );
        CREATE INDEX IF NOT EXISTS idx_workflow_tasks_ready
          ON workflow_tasks(status, job_id, task_id);
        CREATE TABLE IF NOT EXISTS workflow_attempts (
            job_id TEXT NOT NULL,
            task_id TEXT NOT NULL,
            attempt_id TEXT NOT NULL,
            worker_id TEXT NOT NULL,
            lease_id TEXT NOT NULL,
            lease_expires_at_ms INTEGER NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('leased','running','completed','failed','expired','cancelled')),
            started_at_ms INTEGER,
            finished_at_ms INTEGER,
            error_code TEXT,
            PRIMARY KEY(job_id, task_id, attempt_id),
            FOREIGN KEY(job_id, task_id) REFERENCES workflow_tasks(job_id, task_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_workflow_attempts_lease
          ON workflow_attempts(worker_id, status, lease_expires_at_ms);
        CREATE TABLE IF NOT EXISTS workflow_events (
            job_id TEXT NOT NULL REFERENCES workflow_runs(job_id) ON DELETE CASCADE,
            sequence INTEGER NOT NULL CHECK(sequence >= 1),
            event_id TEXT NOT NULL UNIQUE,
            event_type TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            occurred_at_ms INTEGER NOT NULL,
            payload_json TEXT NOT NULL,
            PRIMARY KEY(job_id, sequence)
        );
        CREATE INDEX IF NOT EXISTS idx_workflow_events_replay
          ON workflow_events(job_id, sequence);
        CREATE TRIGGER IF NOT EXISTS workflow_events_no_update
          BEFORE UPDATE ON workflow_events BEGIN SELECT RAISE(ABORT, 'workflow events are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS workflow_events_no_delete
          BEFORE DELETE ON workflow_events BEGIN SELECT RAISE(ABORT, 'workflow events are append-only'); END;
        CREATE TABLE IF NOT EXISTS workflow_artifacts (
            job_id TEXT NOT NULL REFERENCES workflow_runs(job_id) ON DELETE CASCADE,
            artifact_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            produced_by_task_id TEXT NOT NULL,
            filename TEXT NOT NULL,
            sha256_hex TEXT NOT NULL,
            byte_len INTEGER NOT NULL CHECK(byte_len >= 0),
            expires_at_ms INTEGER NOT NULL,
            payload_blob BLOB NOT NULL,
            created_at_ms INTEGER NOT NULL,
            PRIMARY KEY(job_id, artifact_id)
        );
        CREATE INDEX IF NOT EXISTS idx_workflow_artifacts_tenant_exp
          ON workflow_artifacts(tenant_id, expires_at_ms);
        CREATE TABLE IF NOT EXISTS workflow_approvals (
            approval_id TEXT NOT NULL,
            job_id TEXT NOT NULL REFERENCES workflow_runs(job_id) ON DELETE CASCADE,
            tenant_id TEXT NOT NULL,
            operation TEXT NOT NULL,
            args_digest_hex TEXT NOT NULL,
            target TEXT NOT NULL,
            actor TEXT NOT NULL,
            expires_at_ms INTEGER NOT NULL,
            consumed_at_ms INTEGER,
            created_at_ms INTEGER NOT NULL,
            PRIMARY KEY(job_id, approval_id)
        );
        CREATE TABLE IF NOT EXISTS workflow_verifications (
            verification_id TEXT NOT NULL,
            job_id TEXT NOT NULL REFERENCES workflow_runs(job_id) ON DELETE CASCADE,
            tenant_id TEXT NOT NULL,
            task_id TEXT,
            outcome TEXT NOT NULL CHECK(outcome IN ('passed','failed','skipped','not_run')),
            summary TEXT NOT NULL,
            evidence_sha256 TEXT,
            created_at_ms INTEGER NOT NULL,
            PRIMARY KEY(job_id, verification_id)
        );
        ",
    )?;
    Ok(())
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn valid_status(s: &str) -> bool {
    matches!(
        s,
        "queued"
            | "validating"
            | "planning"
            | "waiting_for_approval"
            | "running"
            | "verifying"
            | "succeeded"
            | "failed"
            | "rejected"
            | "cancelled"
            | "expired"
    )
}

#[derive(Debug, Clone)]
pub struct NewWorkflowTask {
    pub task_id: String,
    pub kind: String,
    /// "ready" for a task with no dependencies, otherwise "blocked".
    pub initial_status: String,
    pub depends_on_json: String,
    pub task_json: String,
}

#[derive(Debug, Clone)]
pub struct NewWorkflowRun {
    pub job_id: String,
    pub tenant_id: String,
    pub owner_id: String,
    pub project_id: String,
    pub policy_snapshot_id: String,
    pub contract_json: String,
    pub created_at_ms: i64,
    pub tasks: Vec<NewWorkflowTask>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkflowEvent {
    pub job_id: String,
    pub sequence: i64,
    pub event_id: String,
    pub event_type: String,
    pub actor_id: String,
    pub occurred_at_ms: i64,
    pub payload_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowRunVersion {
    pub status: String,
    pub version: i64,
}

/// Creates one workflow run and its task DAG in a single IMMEDIATE transaction.
/// Repeated job IDs are rejected; this method never silently overwrites a job.
impl NexusStore {
    pub fn create_workflow_run(&self, run: &NewWorkflowRun) -> Result<(), StoreError> {
        for (field, value) in [
            ("job_id", run.job_id.as_str()),
            ("tenant_id", run.tenant_id.as_str()),
            ("owner_id", run.owner_id.as_str()),
            ("project_id", run.project_id.as_str()),
            ("policy_snapshot_id", run.policy_snapshot_id.as_str()),
        ] {
            if !valid_id(value) {
                return Err(invalid(format!("invalid {field}")));
            }
        }
        if run.created_at_ms < 0
            || run.contract_json.len() > MAX_WORKFLOW_JSON_BYTES
            || !serde_json::from_str::<serde_json::Value>(&run.contract_json)
                .map(|v| v.is_object())
                .unwrap_or(false)
        {
            return Err(invalid("invalid or oversized workflow contract JSON"));
        }
        if run.tasks.is_empty() || run.tasks.len() > MAX_WORKFLOW_TASKS {
            return Err(invalid("workflow task count outside bounds"));
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut total_task_bytes = 0usize;
        for task in &run.tasks {
            if !valid_id(&task.task_id)
                || task.kind.is_empty()
                || task.kind.len() > 128
                || !matches!(task.initial_status.as_str(), "ready" | "blocked")
                || task.task_json.len() > MAX_TASK_JSON_BYTES
                || task.depends_on_json.len() > 64 * 1024
                || !serde_json::from_str::<serde_json::Value>(&task.task_json)
                    .map(|v| v.is_object())
                    .unwrap_or(false)
                || serde_json::from_str::<Vec<String>>(&task.depends_on_json).is_err()
            {
                return Err(invalid("invalid workflow task record"));
            }
            total_task_bytes = total_task_bytes
                .saturating_add(task.task_json.len())
                .saturating_add(task.depends_on_json.len());
            if total_task_bytes > MAX_TOTAL_TASK_JSON_BYTES {
                return Err(invalid("total workflow task payload exceeds bounds"));
            }
            if !ids.insert(task.task_id.as_str()) {
                return Err(invalid("duplicate workflow task id"));
            }
        }
        let mut indegree = std::collections::BTreeMap::<String, usize>::new();
        let mut dependents = std::collections::BTreeMap::<String, Vec<String>>::new();
        for task in &run.tasks {
            let deps: Vec<String> = serde_json::from_str(&task.depends_on_json)?;
            if deps
                .iter()
                .any(|d| !ids.contains(d.as_str()) || d == &task.task_id)
            {
                return Err(invalid("workflow task has missing or self dependency"));
            }
            let unique_deps: std::collections::BTreeSet<_> = deps.iter().collect();
            if unique_deps.len() != deps.len() {
                return Err(invalid("duplicate workflow dependency"));
            }
            if deps.len() > 256
                || (deps.is_empty() && task.initial_status != "ready")
                || (!deps.is_empty() && task.initial_status != "blocked")
            {
                return Err(invalid(
                    "workflow task readiness does not match dependencies",
                ));
            }
            indegree.insert(task.task_id.clone(), deps.len());
            for dep in deps {
                dependents
                    .entry(dep)
                    .or_default()
                    .push(task.task_id.clone());
            }
        }
        let mut ready: std::collections::VecDeque<String> = indegree
            .iter()
            .filter_map(|(id, degree)| (*degree == 0).then_some(id.clone()))
            .collect();
        let mut visited = 0usize;
        while let Some(id) = ready.pop_front() {
            visited += 1;
            if let Some(children) = dependents.get(&id) {
                for child in children {
                    let degree = indegree.get_mut(child).expect("validated task id");
                    *degree -= 1;
                    if *degree == 0 {
                        ready.push_back(child.clone());
                    }
                }
            }
        }
        if visited != run.tasks.len() {
            return Err(invalid("workflow task dependency graph contains a cycle"));
        }

        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO workflow_runs
             (job_id,tenant_id,owner_id,project_id,policy_snapshot_id,status,contract_json,created_at_ms,updated_at_ms)
             VALUES (?1,?2,?3,?4,?5,'queued',?6,?7,?7)",
            params![run.job_id, run.tenant_id, run.owner_id, run.project_id,
                run.policy_snapshot_id, run.contract_json, run.created_at_ms],
        )?;
        for task in &run.tasks {
            tx.execute(
                "INSERT INTO workflow_tasks (job_id,task_id,kind,status,depends_on_json,task_json)
                 VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    run.job_id,
                    task.task_id,
                    task.kind,
                    task.initial_status,
                    task.depends_on_json,
                    task.task_json
                ],
            )?;
        }
        // The queued event is part of the same IMMEDIATE transaction as the run and DAG.
        // Using the globally unique job ID as the first event ID keeps it bounded and deterministic.
        tx.execute(
            r#"INSERT INTO workflow_events
             (job_id,sequence,event_id,event_type,actor_id,occurred_at_ms,payload_json)
             VALUES (?1,1,?2,'job.queued','system:workflow-ingress',?3,'{"status":"queued"}')"#,
            params![run.job_id, run.job_id, run.created_at_ms],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Compare-and-swap state transition. Only the server-side state machine may call this.
    pub fn transition_workflow_run(
        &self,
        tenant_id: &str,
        job_id: &str,
        expected_version: i64,
        expected_status: &str,
        next_status: &str,
        now_ms: i64,
    ) -> Result<Option<WorkflowRunVersion>, StoreError> {
        if !valid_id(tenant_id)
            || !valid_id(job_id)
            || !valid_status(expected_status)
            || !valid_status(next_status)
            || expected_version < 1
            || now_ms < 0
            || !allowed_transition(expected_status, next_status)
        {
            return Err(invalid("invalid workflow state transition"));
        }
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE workflow_runs SET status=?1, updated_at_ms=?2, version=version+1
             WHERE tenant_id=?3 AND job_id=?4 AND status=?5 AND version=?6",
            params![
                next_status,
                now_ms,
                tenant_id,
                job_id,
                expected_status,
                expected_version
            ],
        )?;
        let result = if changed == 1 {
            Some(WorkflowRunVersion {
                status: next_status.to_string(),
                version: expected_version + 1,
            })
        } else {
            None
        };
        tx.commit()?;
        Ok(result)
    }

    /// Atomically compare-and-swaps a run state and appends its audit event.
    /// A failed/stale CAS produces no event; a successful transition cannot commit without its event.
    pub fn transition_workflow_run_with_event(
        &self,
        tenant_id: &str,
        job_id: &str,
        expected_version: i64,
        expected_status: &str,
        next_status: &str,
        now_ms: i64,
        event_id: &str,
        actor_id: &str,
        payload_json: &str,
    ) -> Result<Option<WorkflowRunVersion>, StoreError> {
        if !valid_id(tenant_id)
            || !valid_id(job_id)
            || !valid_status(expected_status)
            || !valid_status(next_status)
            || expected_version < 1
            || now_ms < 0
            || !allowed_transition(expected_status, next_status)
            || !valid_id(event_id)
            || !valid_id(actor_id)
            || payload_json.len() > MAX_EVENT_PAYLOAD_BYTES
            || !serde_json::from_str::<serde_json::Value>(payload_json)
                .map(|value| value.is_object())
                .unwrap_or(false)
        {
            return Err(invalid("invalid workflow transition or audit event"));
        }
        let event_type = format!("job.{next_status}");
        if !valid_event_type(&event_type) {
            return Err(invalid("unsupported workflow transition event"));
        }
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE workflow_runs SET status=?1, updated_at_ms=?2, version=version+1
             WHERE tenant_id=?3 AND job_id=?4 AND status=?5 AND version=?6",
            params![
                next_status,
                now_ms,
                tenant_id,
                job_id,
                expected_status,
                expected_version
            ],
        )?;
        if changed == 0 {
            tx.commit()?;
            return Ok(None);
        }
        let sequence: i64 = tx.query_row(
            "SELECT COALESCE(MAX(sequence),0)+1 FROM workflow_events WHERE job_id=?1",
            params![job_id],
            |row| row.get(0),
        )?;
        tx.execute(
            "INSERT INTO workflow_events (job_id,sequence,event_id,event_type,actor_id,occurred_at_ms,payload_json)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![job_id, sequence, event_id, event_type, actor_id, now_ms, payload_json],
        )?;
        tx.commit()?;
        Ok(Some(WorkflowRunVersion {
            status: next_status.to_string(),
            version: expected_version + 1,
        }))
    }

    /// Appends a bounded event and allocates a gap-free per-job sequence under one write transaction.
    pub fn append_workflow_event(
        &self,
        tenant_id: &str,
        job_id: &str,
        event_id: &str,
        event_type: &str,
        actor_id: &str,
        occurred_at_ms: i64,
        payload_json: &str,
    ) -> Result<i64, StoreError> {
        if !valid_id(tenant_id)
            || !valid_id(job_id)
            || !valid_id(event_id)
            || !valid_id(actor_id)
            || occurred_at_ms < 0
            || !valid_event_type(event_type)
            || payload_json.len() > MAX_EVENT_PAYLOAD_BYTES
            || !serde_json::from_str::<serde_json::Value>(payload_json)
                .map(|v| v.is_object())
                .unwrap_or(false)
        {
            return Err(invalid("invalid or oversized workflow event"));
        }
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM workflow_runs WHERE job_id=?1 AND tenant_id=?2)",
            params![job_id, tenant_id],
            |r| r.get(0),
        )?;
        if !exists {
            return Err(invalid("workflow job not found"));
        }
        let sequence: i64 = tx.query_row(
            "SELECT COALESCE(MAX(sequence),0)+1 FROM workflow_events WHERE job_id=?1",
            params![job_id],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO workflow_events (job_id,sequence,event_id,event_type,actor_id,occurred_at_ms,payload_json)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![job_id, sequence, event_id, event_type, actor_id, occurred_at_ms, payload_json],
        )?;
        tx.commit()?;
        Ok(sequence)
    }

    /// Replays events strictly after a sequence cursor; pages are bounded.
    pub fn list_workflow_events(
        &self,
        tenant_id: &str,
        job_id: &str,
        after_sequence: i64,
        limit: usize,
    ) -> Result<Vec<WorkflowEvent>, StoreError> {
        if !valid_id(tenant_id)
            || !valid_id(job_id)
            || after_sequence < 0
            || limit == 0
            || limit > MAX_EVENT_PAGE
        {
            return Err(invalid("invalid workflow event replay cursor"));
        }
        let conn = self.lock_conn();
        ensure_schema(&conn)?;
        let mut stmt = conn.prepare(
            "SELECT e.job_id,e.sequence,e.event_id,e.event_type,e.actor_id,e.occurred_at_ms,e.payload_json
             FROM workflow_events e JOIN workflow_runs r ON r.job_id=e.job_id
             WHERE r.tenant_id=?1 AND e.job_id=?2 AND e.sequence>?3 ORDER BY e.sequence ASC LIMIT ?4"
        )?;
        let rows = stmt.query_map(
            params![tenant_id, job_id, after_sequence, limit as i64],
            |row| {
                Ok(WorkflowEvent {
                    job_id: row.get(0)?,
                    sequence: row.get(1)?,
                    event_id: row.get(2)?,
                    event_type: row.get(3)?,
                    actor_id: row.get(4)?,
                    occurred_at_ms: row.get(5)?,
                    payload_json: row.get(6)?,
                })
            },
        )?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn get_workflow_run_version(
        &self,
        tenant_id: &str,
        job_id: &str,
    ) -> Result<Option<WorkflowRunVersion>, StoreError> {
        if !valid_id(tenant_id) || !valid_id(job_id) {
            return Err(invalid("invalid tenant_id or job_id"));
        }
        let conn = self.lock_conn();
        ensure_schema(&conn)?;
        conn.query_row(
            "SELECT status,version FROM workflow_runs WHERE tenant_id=?1 AND job_id=?2",
            params![tenant_id, job_id],
            |r| {
                Ok(WorkflowRunVersion {
                    status: r.get(0)?,
                    version: r.get(1)?,
                })
            },
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// WFR-5: Atomically claims a `ready` task for `worker_id`, creates a `leased` attempt,
    /// increments `attempt_count`, and appends a `task.claimed` event. Returns `Ok(None)` if
    /// the job is not owned by `tenant_id` or the task is not `ready`.
    #[allow(clippy::too_many_arguments)]
    pub fn claim_workflow_task(
        &self,
        tenant_id: &str,
        job_id: &str,
        task_id: &str,
        attempt_id: &str,
        worker_id: &str,
        lease_id: &str,
        now_ms: i64,
        lease_expires_at_ms: i64,
        event_id: &str,
    ) -> Result<Option<WorkflowAttempt>, StoreError> {
        for (k, v) in [
            ("tenant_id", tenant_id),
            ("job_id", job_id),
            ("task_id", task_id),
            ("attempt_id", attempt_id),
            ("worker_id", worker_id),
            ("lease_id", lease_id),
            ("event_id", event_id),
        ] {
            if !valid_id(v) {
                return Err(invalid(format!("invalid {k}")));
            }
        }
        if now_ms < 0 || lease_expires_at_ms <= now_ms {
            return Err(invalid("invalid lease timestamps"));
        }
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owns_job: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM workflow_runs WHERE tenant_id=?1 AND job_id=?2",
                params![tenant_id, job_id],
                |r| r.get(0),
            )
            .optional()?;
        if owns_job.is_none() {
            tx.commit()?;
            return Ok(None);
        }
        let changed = tx.execute(
            "UPDATE workflow_tasks SET status='claimed', attempt_count=attempt_count+1, version=version+1
             WHERE job_id=?1 AND task_id=?2 AND status='ready'",
            params![job_id, task_id],
        )?;
        if changed == 0 {
            tx.commit()?;
            return Ok(None);
        }
        tx.execute(
            "INSERT INTO workflow_attempts
             (job_id, task_id, attempt_id, worker_id, lease_id, lease_expires_at_ms, status, started_at_ms)
             VALUES (?1,?2,?3,?4,?5,?6,'leased',?7)",
            params![job_id, task_id, attempt_id, worker_id, lease_id, lease_expires_at_ms, now_ms],
        )?;
        let seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(sequence),0)+1 FROM workflow_events WHERE job_id=?1",
            params![job_id],
            |r| r.get(0),
        )?;
        let payload = serde_json::json!({
            "task_id": task_id,
            "attempt_id": attempt_id,
            "worker_id": worker_id,
            "lease_id": lease_id,
            "lease_expires_at_ms": lease_expires_at_ms,
        })
        .to_string();
        tx.execute(
            "INSERT INTO workflow_events (job_id, sequence, event_id, event_type, actor_id, occurred_at_ms, payload_json)
             VALUES (?1,?2,?3,'task.claimed',?4,?5,?6)",
            params![job_id, seq, event_id, worker_id, now_ms, payload],
        )?;
        tx.commit()?;
        Ok(Some(WorkflowAttempt {
            job_id: job_id.to_string(),
            task_id: task_id.to_string(),
            attempt_id: attempt_id.to_string(),
            worker_id: worker_id.to_string(),
            lease_id: lease_id.to_string(),
            lease_expires_at_ms,
            status: "leased".to_string(),
        }))
    }

    /// WFR-5: Renews an active `leased`/`running` lease if `worker_id` and `lease_id` match and
    /// the lease has not expired.
    #[allow(clippy::too_many_arguments)]
    pub fn renew_workflow_lease(
        &self,
        tenant_id: &str,
        job_id: &str,
        task_id: &str,
        attempt_id: &str,
        worker_id: &str,
        lease_id: &str,
        now_ms: i64,
        new_expires_at_ms: i64,
        event_id: &str,
    ) -> Result<bool, StoreError> {
        for v in [
            tenant_id, job_id, task_id, attempt_id, worker_id, lease_id, event_id,
        ] {
            if !valid_id(v) {
                return Err(invalid("invalid workflow lease identifier"));
            }
        }
        if now_ms < 0 || new_expires_at_ms <= now_ms {
            return Err(invalid("invalid lease timestamps"));
        }
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE workflow_attempts
             SET lease_expires_at_ms=?1
             WHERE job_id=?2 AND task_id=?3 AND attempt_id=?4
               AND worker_id=?5 AND lease_id=?6
               AND status IN ('leased','running')
               AND lease_expires_at_ms > ?7
               AND EXISTS (SELECT 1 FROM workflow_runs r WHERE r.job_id=?2 AND r.tenant_id=?8)",
            params![
                new_expires_at_ms,
                job_id,
                task_id,
                attempt_id,
                worker_id,
                lease_id,
                now_ms,
                tenant_id
            ],
        )?;
        if changed == 0 {
            tx.commit()?;
            return Ok(false);
        }
        let seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(sequence),0)+1 FROM workflow_events WHERE job_id=?1",
            params![job_id],
            |r| r.get(0),
        )?;
        let payload = serde_json::json!({
            "task_id": task_id,
            "attempt_id": attempt_id,
            "lease_id": lease_id,
            "lease_expires_at_ms": new_expires_at_ms,
        })
        .to_string();
        tx.execute(
            "INSERT INTO workflow_events (job_id, sequence, event_id, event_type, actor_id, occurred_at_ms, payload_json)
             VALUES (?1,?2,?3,'lease.renewed',?4,?5,?6)",
            params![job_id, seq, event_id, worker_id, now_ms, payload],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// WFR-5: Finishes an active attempt (`completed` or `failed`) and updates the task row atomically.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_workflow_attempt(
        &self,
        tenant_id: &str,
        job_id: &str,
        task_id: &str,
        attempt_id: &str,
        worker_id: &str,
        lease_id: &str,
        succeeded: bool,
        error_code: Option<&str>,
        now_ms: i64,
        event_id: &str,
    ) -> Result<bool, StoreError> {
        for v in [
            tenant_id, job_id, task_id, attempt_id, worker_id, lease_id, event_id,
        ] {
            if !valid_id(v) {
                return Err(invalid("invalid workflow attempt identifier"));
            }
        }
        if now_ms < 0 {
            return Err(invalid("invalid timestamp"));
        }
        let (next_status, event_type) = if succeeded {
            ("completed", "task.completed")
        } else {
            ("failed", "task.failed")
        };
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE workflow_attempts
             SET status=?1, finished_at_ms=?2, error_code=?3
             WHERE job_id=?4 AND task_id=?5 AND attempt_id=?6
               AND worker_id=?7 AND lease_id=?8
               AND status IN ('leased','running')
               AND EXISTS (SELECT 1 FROM workflow_runs r WHERE r.job_id=?4 AND r.tenant_id=?9)",
            params![
                next_status,
                now_ms,
                error_code,
                job_id,
                task_id,
                attempt_id,
                worker_id,
                lease_id,
                tenant_id
            ],
        )?;
        if changed == 0 {
            tx.commit()?;
            return Ok(false);
        }
        tx.execute(
            "UPDATE workflow_tasks SET status=?1, version=version+1 WHERE job_id=?2 AND task_id=?3",
            params![next_status, job_id, task_id],
        )?;
        let seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(sequence),0)+1 FROM workflow_events WHERE job_id=?1",
            params![job_id],
            |r| r.get(0),
        )?;
        let payload = serde_json::json!({
            "task_id": task_id,
            "attempt_id": attempt_id,
            "status": next_status,
            "error_code": error_code,
        })
        .to_string();
        tx.execute(
            "INSERT INTO workflow_events (job_id, sequence, event_id, event_type, actor_id, occurred_at_ms, payload_json)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![job_id, seq, event_id, event_type, worker_id, now_ms, payload],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// WFR-5: Expires stale `leased`/`running` attempts whose `lease_expires_at_ms <= now_ms` and
    /// returns their `claimed`/`running` tasks to `ready` for retry.
    pub fn expire_stale_workflow_leases(&self, now_ms: i64) -> Result<usize, StoreError> {
        if now_ms < 0 {
            return Err(invalid("invalid timestamp"));
        }
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut stmt = tx.prepare(
            "SELECT job_id, task_id, attempt_id FROM workflow_attempts
             WHERE status IN ('leased','running') AND lease_expires_at_ms <= ?1",
        )?;
        let stale: Vec<(String, String, String)> = stmt
            .query_map(params![now_ms], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        for (job_id, task_id, attempt_id) in &stale {
            tx.execute(
                "UPDATE workflow_attempts SET status='expired', finished_at_ms=?1
                 WHERE job_id=?2 AND task_id=?3 AND attempt_id=?4",
                params![now_ms, job_id, task_id, attempt_id],
            )?;
            tx.execute(
                "UPDATE workflow_tasks SET status='ready', version=version+1
                 WHERE job_id=?1 AND task_id=?2 AND status IN ('claimed','running')",
                params![job_id, task_id],
            )?;
        }
        tx.commit()?;
        Ok(stale.len())
    }

    /// Operator lookup returning owning tenant for an existing `job_id` so worker routes
    /// can bind authorization against `NEXUS_WORKFLOW_PRINCIPALS`.
    pub fn get_workflow_run_tenant_for_operator(
        &self,
        job_id: &str,
    ) -> Result<Option<String>, StoreError> {
        if !valid_id(job_id) {
            return Err(invalid("invalid job_id"));
        }
        let conn = self.lock_conn();
        ensure_schema(&conn)?;
        conn.query_row(
            "SELECT tenant_id FROM workflow_runs WHERE job_id=?1",
            params![job_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Counts non-terminal workflow runs for a tenant (WFR-6 backpressure/quota check).
    pub fn count_active_tenant_runs(&self, tenant_id: &str) -> Result<i64, StoreError> {
        if !valid_id(tenant_id) {
            return Err(invalid("invalid tenant_id"));
        }
        let conn = self.lock_conn();
        ensure_schema(&conn)?;
        conn.query_row(
            "SELECT COUNT(*) FROM workflow_runs WHERE tenant_id=?1 AND status NOT IN ('succeeded','failed','rejected','cancelled','expired')",
            params![tenant_id],
            |r| r.get(0),
        )
        .map_err(StoreError::from)
    }

    /// WFR-5: Explicitly revokes an active worker lease, returning the task to `ready`.
    pub fn revoke_workflow_lease(
        &self,
        tenant_id: &str,
        job_id: &str,
        task_id: &str,
        attempt_id: &str,
        event_id: &str,
        actor_id: &str,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        if !valid_id(tenant_id)
            || !valid_id(job_id)
            || !valid_id(task_id)
            || !valid_id(attempt_id)
            || !valid_id(event_id)
            || !valid_id(actor_id)
            || now_ms < 0
        {
            return Err(invalid("invalid workflow lease revoke arguments"));
        }
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE workflow_attempts SET status='expired', finished_at_ms=?1, error_code='revoked'
             WHERE job_id=?2 AND task_id=?3 AND attempt_id=?4 AND status IN ('leased','running')
               AND EXISTS (SELECT 1 FROM workflow_runs r WHERE r.job_id=?2 AND r.tenant_id=?5)",
            params![now_ms, job_id, task_id, attempt_id, tenant_id],
        )?;
        if changed == 0 {
            tx.commit()?;
            return Ok(false);
        }
        tx.execute(
            "UPDATE workflow_tasks SET status='ready', version=version+1
             WHERE job_id=?1 AND task_id=?2 AND status IN ('claimed','running')",
            params![job_id, task_id],
        )?;
        let seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(sequence),0)+1 FROM workflow_events WHERE job_id=?1",
            params![job_id],
            |r| r.get(0),
        )?;
        let payload =
            serde_json::json!({"task_id": task_id, "attempt_id": attempt_id, "revoked": true})
                .to_string();
        tx.execute(
            "INSERT INTO workflow_events (job_id, sequence, event_id, event_type, actor_id, occurred_at_ms, payload_json)
             VALUES (?1,?2,?3,'lease.expired',?4,?5,?6)",
            params![job_id, seq, event_id, actor_id, now_ms, payload],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// WFR-6: Cancels a non-terminal workflow run and its active/ready tasks atomically.
    pub fn cancel_workflow_run(
        &self,
        tenant_id: &str,
        job_id: &str,
        event_id: &str,
        actor_id: &str,
        now_ms: i64,
    ) -> Result<Option<WorkflowRunVersion>, StoreError> {
        if !valid_id(tenant_id)
            || !valid_id(job_id)
            || !valid_id(event_id)
            || !valid_id(actor_id)
            || now_ms < 0
        {
            return Err(invalid("invalid workflow cancel arguments"));
        }
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE workflow_runs SET status='cancelled', updated_at_ms=?1, version=version+1
             WHERE tenant_id=?2 AND job_id=?3 AND status IN ('queued','validating','planning','waiting_for_approval','running','verifying')",
            params![now_ms, tenant_id, job_id],
        )?;
        if changed == 0 {
            tx.commit()?;
            return Ok(None);
        }
        let ver: i64 = tx.query_row(
            "SELECT version FROM workflow_runs WHERE job_id=?1",
            params![job_id],
            |r| r.get(0),
        )?;
        tx.execute(
            "UPDATE workflow_tasks SET status='cancelled', version=version+1
             WHERE job_id=?1 AND status IN ('blocked','ready','claimed','running')",
            params![job_id],
        )?;
        tx.execute(
            "UPDATE workflow_attempts SET status='cancelled', finished_at_ms=?1
             WHERE job_id=?2 AND status IN ('leased','running')",
            params![now_ms, job_id],
        )?;
        let seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(sequence),0)+1 FROM workflow_events WHERE job_id=?1",
            params![job_id],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO workflow_events (job_id, sequence, event_id, event_type, actor_id, occurred_at_ms, payload_json)
             VALUES (?1,?2,?3,'job.cancelled',?4,?5,'{\"status\":\"cancelled\"}')",
            params![job_id, seq, event_id, actor_id, now_ms],
        )?;
        tx.commit()?;
        Ok(Some(WorkflowRunVersion {
            status: "cancelled".into(),
            version: ver,
        }))
    }

    /// WFR-7: Persists a tenant-isolated workflow artifact with filename safety, SHA-256 check,
    /// expiry enforcement, and per-tenant byte quota.
    #[allow(clippy::too_many_arguments)]
    pub fn put_workflow_artifact(
        &self,
        tenant_id: &str,
        job_id: &str,
        artifact_id: &str,
        produced_by_task_id: &str,
        filename: &str,
        data: &[u8],
        expected_sha256_hex: &str,
        expires_at_ms: i64,
        now_ms: i64,
        event_id: &str,
        actor_id: &str,
    ) -> Result<WorkflowArtifactMeta, StoreError> {
        use sha2::{Digest, Sha256};
        if !valid_id(tenant_id)
            || !valid_id(job_id)
            || !valid_id(artifact_id)
            || !valid_id(produced_by_task_id)
            || !valid_id(event_id)
            || !valid_id(actor_id)
            || !valid_artifact_filename(filename)
            || data.len() > MAX_WORKFLOW_ARTIFACT_BYTES
            || expires_at_ms <= now_ms
            || now_ms < 0
        {
            return Err(invalid("invalid workflow artifact metadata or bounds"));
        }
        let actual_sha = hex::encode(Sha256::digest(data));
        if !actual_sha.eq_ignore_ascii_case(expected_sha256_hex.trim()) {
            return Err(invalid("workflow artifact sha256 digest mismatch"));
        }
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owns_job: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM workflow_runs WHERE job_id=?1 AND tenant_id=?2)",
            params![job_id, tenant_id],
            |r| r.get(0),
        )?;
        if !owns_job {
            return Err(invalid("workflow job not found for tenant"));
        }
        let tenant_bytes: i64 = tx.query_row(
            "SELECT COALESCE(SUM(byte_len),0) FROM workflow_artifacts WHERE tenant_id=?1",
            params![tenant_id],
            |r| r.get(0),
        )?;
        if tenant_bytes.saturating_add(data.len() as i64) > MAX_TENANT_ARTIFACT_BYTES as i64 {
            return Err(invalid("tenant workflow artifact quota exceeded"));
        }
        tx.execute(
            "INSERT INTO workflow_artifacts
             (job_id, artifact_id, tenant_id, produced_by_task_id, filename, sha256_hex, byte_len, expires_at_ms, payload_blob, created_at_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                job_id,
                artifact_id,
                tenant_id,
                produced_by_task_id,
                filename,
                actual_sha,
                data.len() as i64,
                expires_at_ms,
                data,
                now_ms
            ],
        )?;
        let seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(sequence),0)+1 FROM workflow_events WHERE job_id=?1",
            params![job_id],
            |r| r.get(0),
        )?;
        let payload = serde_json::json!({
            "artifact_id": artifact_id,
            "filename": filename,
            "sha256_hex": actual_sha,
            "byte_len": data.len(),
        })
        .to_string();
        tx.execute(
            "INSERT INTO workflow_events (job_id, sequence, event_id, event_type, actor_id, occurred_at_ms, payload_json)
             VALUES (?1,?2,?3,'artifact.created',?4,?5,?6)",
            params![job_id, seq, event_id, actor_id, now_ms, payload],
        )?;
        tx.commit()?;
        Ok(WorkflowArtifactMeta {
            artifact_id: artifact_id.into(),
            job_id: job_id.into(),
            tenant_id: tenant_id.into(),
            produced_by_task_id: produced_by_task_id.into(),
            filename: filename.into(),
            sha256_hex: actual_sha,
            byte_len: data.len() as i64,
            expires_at_ms,
        })
    }

    /// WFR-7: Reads an unexpired tenant-owned workflow artifact (fails closed on tenant mismatch or expiry).
    pub fn get_workflow_artifact(
        &self,
        tenant_id: &str,
        job_id: &str,
        artifact_id: &str,
        now_ms: i64,
    ) -> Result<Option<(WorkflowArtifactMeta, Vec<u8>)>, StoreError> {
        if !valid_id(tenant_id) || !valid_id(job_id) || !valid_id(artifact_id) || now_ms < 0 {
            return Err(invalid("invalid workflow artifact lookup arguments"));
        }
        let conn = self.lock_conn();
        ensure_schema(&conn)?;
        let row = conn
            .query_row(
                "SELECT produced_by_task_id, filename, sha256_hex, byte_len, expires_at_ms, payload_blob
                 FROM workflow_artifacts WHERE tenant_id=?1 AND job_id=?2 AND artifact_id=?3",
                params![tenant_id, job_id, artifact_id],
                |r| {
                    Ok((
                        WorkflowArtifactMeta {
                            artifact_id: artifact_id.into(),
                            job_id: job_id.into(),
                            tenant_id: tenant_id.into(),
                            produced_by_task_id: r.get(0)?,
                            filename: r.get(1)?,
                            sha256_hex: r.get(2)?,
                            byte_len: r.get(3)?,
                            expires_at_ms: r.get(4)?,
                        },
                        r.get::<_, Vec<u8>>(5)?,
                    ))
                },
            )
            .optional()?;
        Ok(row.filter(|(meta, _)| meta.expires_at_ms > now_ms))
    }

    /// WFR-7: Purges expired workflow artifacts.
    pub fn purge_expired_workflow_artifacts(&self, now_ms: i64) -> Result<usize, StoreError> {
        if now_ms < 0 {
            return Err(invalid("invalid timestamp"));
        }
        let conn = self.lock_conn();
        ensure_schema(&conn)?;
        let deleted = conn.execute(
            "DELETE FROM workflow_artifacts WHERE expires_at_ms <= ?1",
            params![now_ms],
        )?;
        Ok(deleted)
    }

    /// WFR-9: Records an approval bound to exact operation, args digest, target, actor, and expiry.
    #[allow(clippy::too_many_arguments)]
    pub fn record_workflow_approval(
        &self,
        tenant_id: &str,
        job_id: &str,
        approval_id: &str,
        operation: &str,
        args_digest_hex: &str,
        target: &str,
        actor: &str,
        expires_at_ms: i64,
        now_ms: i64,
        event_id: &str,
    ) -> Result<(), StoreError> {
        if !valid_id(tenant_id)
            || !valid_id(job_id)
            || !valid_id(approval_id)
            || !valid_id(actor)
            || !valid_id(event_id)
            || operation.trim().is_empty()
            || operation.len() > 128
            || target.trim().is_empty()
            || target.len() > 256
            || args_digest_hex.len() != 64
            || !args_digest_hex.bytes().all(|b| b.is_ascii_hexdigit())
            || expires_at_ms <= now_ms
            || now_ms < 0
        {
            return Err(invalid("invalid workflow approval record"));
        }
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owns_job: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM workflow_runs WHERE job_id=?1 AND tenant_id=?2)",
            params![job_id, tenant_id],
            |r| r.get(0),
        )?;
        if !owns_job {
            return Err(invalid("workflow job not found for tenant"));
        }
        tx.execute(
            "INSERT INTO workflow_approvals
             (approval_id, job_id, tenant_id, operation, args_digest_hex, target, actor, expires_at_ms, created_at_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                approval_id,
                job_id,
                tenant_id,
                operation,
                args_digest_hex.to_ascii_lowercase(),
                target,
                actor,
                expires_at_ms,
                now_ms
            ],
        )?;
        let seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(sequence),0)+1 FROM workflow_events WHERE job_id=?1",
            params![job_id],
            |r| r.get(0),
        )?;
        let payload = serde_json::json!({
            "approval_id": approval_id,
            "operation": operation,
            "target": target,
            "expires_at_ms": expires_at_ms,
        })
        .to_string();
        tx.execute(
            "INSERT INTO workflow_events (job_id, sequence, event_id, event_type, actor_id, occurred_at_ms, payload_json)
             VALUES (?1,?2,?3,'approval.granted',?4,?5,?6)",
            params![job_id, seq, event_id, actor, now_ms, payload],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// WFR-9: Single-use atomic verification and consumption of a bound approval.
    #[allow(clippy::too_many_arguments)]
    pub fn consume_verified_workflow_approval(
        &self,
        tenant_id: &str,
        job_id: &str,
        approval_id: &str,
        operation: &str,
        args_digest_hex: &str,
        target: &str,
        actor: &str,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        if !valid_id(tenant_id)
            || !valid_id(job_id)
            || !valid_id(approval_id)
            || !valid_id(actor)
            || now_ms < 0
        {
            return Err(invalid("invalid workflow approval verification inputs"));
        }
        let conn = self.lock_conn();
        ensure_schema(&conn)?;
        let changed = conn.execute(
            "UPDATE workflow_approvals SET consumed_at_ms=?1
             WHERE tenant_id=?2 AND job_id=?3 AND approval_id=?4
               AND operation=?5 AND args_digest_hex=?6 AND target=?7 AND actor=?8
               AND consumed_at_ms IS NULL AND expires_at_ms > ?1",
            params![
                now_ms,
                tenant_id,
                job_id,
                approval_id,
                operation,
                args_digest_hex.to_ascii_lowercase(),
                target,
                actor
            ],
        )?;
        Ok(changed == 1)
    }

    /// WFR-9: Records an independent verification outcome (`passed|failed|skipped|not_run`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_workflow_verification(
        &self,
        tenant_id: &str,
        job_id: &str,
        verification_id: &str,
        task_id: Option<&str>,
        outcome: &str,
        summary: &str,
        evidence_sha256: Option<&str>,
        actor_id: &str,
        event_id: &str,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        if !valid_id(tenant_id)
            || !valid_id(job_id)
            || !valid_id(verification_id)
            || !valid_id(actor_id)
            || !valid_id(event_id)
            || task_id.is_some_and(|t| !valid_id(t))
            || !matches!(outcome, "passed" | "failed" | "skipped" | "not_run")
            || summary.len() > 4096
            || evidence_sha256
                .is_some_and(|h| h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
            || now_ms < 0
        {
            return Err(invalid("invalid workflow verification record"));
        }
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owns_job: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM workflow_runs WHERE job_id=?1 AND tenant_id=?2)",
            params![job_id, tenant_id],
            |r| r.get(0),
        )?;
        if !owns_job {
            return Err(invalid("workflow job not found for tenant"));
        }
        tx.execute(
            "INSERT INTO workflow_verifications
             (verification_id, job_id, tenant_id, task_id, outcome, summary, evidence_sha256, created_at_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                verification_id,
                job_id,
                tenant_id,
                task_id,
                outcome,
                summary,
                evidence_sha256,
                now_ms
            ],
        )?;
        let seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(sequence),0)+1 FROM workflow_events WHERE job_id=?1",
            params![job_id],
            |r| r.get(0),
        )?;
        let payload = serde_json::json!({
            "verification_id": verification_id,
            "task_id": task_id,
            "outcome": outcome,
            "evidence_sha256": evidence_sha256,
        })
        .to_string();
        tx.execute(
            "INSERT INTO workflow_events (job_id, sequence, event_id, event_type, actor_id, occurred_at_ms, payload_json)
             VALUES (?1,?2,?3,'verification.completed',?4,?5,?6)",
            params![job_id, seq, event_id, actor_id, now_ms, payload],
        )?;
        tx.commit()?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkflowArtifactMeta {
    pub artifact_id: String,
    pub job_id: String,
    pub tenant_id: String,
    pub produced_by_task_id: String,
    pub filename: String,
    pub sha256_hex: String,
    pub byte_len: i64,
    pub expires_at_ms: i64,
}

fn valid_artifact_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.contains("..")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.bytes().any(|b| b < 0x20 || b == 0x7f)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowAttempt {
    pub job_id: String,
    pub task_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub lease_id: String,
    pub lease_expires_at_ms: i64,
    pub status: String,
}

fn valid_event_type(value: &str) -> bool {
    matches!(
        value,
        "job.queued"
            | "job.validating"
            | "job.planning"
            | "job.waiting_for_approval"
            | "job.running"
            | "job.verifying"
            | "job.succeeded"
            | "job.failed"
            | "job.rejected"
            | "job.cancelled"
            | "job.expired"
            | "task.ready"
            | "task.claimed"
            | "task.started"
            | "task.progress"
            | "task.completed"
            | "task.failed"
            | "task.cancelled"
            | "lease.renewed"
            | "lease.expired"
            | "artifact.created"
            | "approval.requested"
            | "approval.granted"
            | "approval.denied"
            | "verification.completed"
    )
}

fn allowed_transition(from: &str, to: &str) -> bool {
    match from {
        "queued" => matches!(to, "validating" | "rejected" | "cancelled" | "expired"),
        "validating" => matches!(
            to,
            "planning" | "rejected" | "failed" | "cancelled" | "expired"
        ),
        "planning" => matches!(
            to,
            "waiting_for_approval" | "running" | "failed" | "cancelled" | "expired"
        ),
        "waiting_for_approval" => matches!(to, "running" | "rejected" | "cancelled" | "expired"),
        "running" => matches!(to, "verifying" | "failed" | "cancelled" | "expired"),
        "verifying" => matches!(to, "succeeded" | "failed" | "cancelled" | "expired"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_run() -> NewWorkflowRun {
        NewWorkflowRun {
            job_id: "job-1".into(),
            tenant_id: "tenant-1".into(),
            owner_id: "owner-1".into(),
            project_id: "project-1".into(),
            policy_snapshot_id: "policy-1".into(),
            contract_json: r#"{"schema_version":"1.0"}"#.into(),
            created_at_ms: 100,
            tasks: vec![
                NewWorkflowTask {
                    task_id: "a".into(),
                    kind: "read".into(),
                    initial_status: "ready".into(),
                    depends_on_json: "[]".into(),
                    task_json: r#"{"task_id":"a"}"#.into(),
                },
                NewWorkflowTask {
                    task_id: "b".into(),
                    kind: "read".into(),
                    initial_status: "blocked".into(),
                    depends_on_json: r#"["a"]"#.into(),
                    task_json: r#"{"task_id":"b"}"#.into(),
                },
            ],
        }
    }

    #[test]
    fn creates_run_and_tasks_atomically_and_rejects_duplicate() {
        let store = NexusStore::open_in_memory().unwrap();
        let run = sample_run();
        store.create_workflow_run(&run).unwrap();
        assert!(store.create_workflow_run(&run).is_err());
        assert_eq!(
            store
                .get_workflow_run_version("tenant-1", "job-1")
                .unwrap()
                .unwrap()
                .status,
            "queued"
        );
    }

    #[test]
    fn state_transitions_are_cas_and_terminal_states_cannot_reopen() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();
        let changed = store
            .transition_workflow_run("tenant-1", "job-1", 1, "queued", "validating", 101)
            .unwrap();
        assert_eq!(changed.unwrap().version, 2);
        assert!(store
            .transition_workflow_run("tenant-1", "job-1", 1, "queued", "validating", 102)
            .unwrap()
            .is_none());
        assert!(store
            .transition_workflow_run("tenant-1", "job-1", 2, "validating", "succeeded", 103)
            .is_err());
    }

    #[test]
    fn state_transition_and_audit_event_commit_atomically() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();
        let changed = store
            .transition_workflow_run_with_event(
                "tenant-1",
                "job-1",
                1,
                "queued",
                "validating",
                101,
                "evt-transition-1",
                "system:validator",
                r#"{"status":"validating"}"#,
            )
            .unwrap();
        assert_eq!(changed.unwrap().version, 2);
        let events = store
            .list_workflow_events("tenant-1", "job-1", 0, 10)
            .unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].sequence, 2);
        assert_eq!(events[1].event_type, "job.validating");
        assert_eq!(events[1].actor_id, "system:validator");

        // A stale CAS must not append a misleading audit event.
        assert!(store
            .transition_workflow_run_with_event(
                "tenant-1",
                "job-1",
                1,
                "queued",
                "validating",
                102,
                "evt-transition-stale",
                "system:validator",
                r#"{"status":"validating"}"#,
            )
            .unwrap()
            .is_none());
        assert_eq!(
            store
                .list_workflow_events("tenant-1", "job-1", 0, 10)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn audit_insert_failure_rolls_back_state_transition() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();
        let mut second = sample_run();
        second.job_id = "job-2".into();
        store.create_workflow_run(&second).unwrap();

        // The first run already owns event ID job-1; reusing it must abort the whole transaction.
        assert!(store
            .transition_workflow_run_with_event(
                "tenant-1",
                "job-2",
                1,
                "queued",
                "validating",
                102,
                "job-1",
                "system:validator",
                r#"{"status":"validating"}"#,
            )
            .is_err());
        let run = store
            .get_workflow_run_version("tenant-1", "job-2")
            .unwrap()
            .unwrap();
        assert_eq!(run.status, "queued");
        assert_eq!(run.version, 1);
        let events = store
            .list_workflow_events("tenant-1", "job-2", 0, 10)
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "job.queued");
    }

    #[test]
    fn events_are_sequenced_and_replayable() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();
        let queued = store
            .list_workflow_events("tenant-1", "job-1", 0, 10)
            .unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].sequence, 1);
        assert_eq!(queued[0].event_id, "job-1");
        assert_eq!(queued[0].event_type, "job.queued");
        assert_eq!(queued[0].actor_id, "system:workflow-ingress");
        assert_eq!(queued[0].payload_json, r#"{"status":"queued"}"#);
        assert_eq!(
            store
                .append_workflow_event(
                    "tenant-1",
                    "job-1",
                    "evt-1",
                    "job.validating",
                    "system",
                    100,
                    r#"{"status":"validating"}"#
                )
                .unwrap(),
            2
        );
        assert_eq!(
            store
                .append_workflow_event(
                    "tenant-1",
                    "job-1",
                    "evt-2",
                    "job.planning",
                    "system",
                    101,
                    r#"{"status":"planning"}"#
                )
                .unwrap(),
            3
        );
        let page = store
            .list_workflow_events("tenant-1", "job-1", 2, 10)
            .unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].sequence, 3);
    }

    #[test]
    fn refuses_oversized_event_and_invalid_dependencies() {
        let store = NexusStore::open_in_memory().unwrap();
        let mut run = sample_run();
        run.tasks[1].depends_on_json = r#"["missing"]"#.into();
        assert!(store.create_workflow_run(&run).is_err());
        let mut cycle = sample_run();
        cycle.tasks[0].initial_status = "blocked".into();
        cycle.tasks[0].depends_on_json = r#"["b"]"#.into();
        assert!(store
            .create_workflow_run(&cycle)
            .unwrap_err()
            .to_string()
            .contains("cycle"));
        store.create_workflow_run(&sample_run()).unwrap();
        assert!(store
            .append_workflow_event(
                "tenant-1",
                "job-1",
                "evt-1",
                "job.queued",
                "system",
                100,
                &"x".repeat(MAX_EVENT_PAYLOAD_BYTES + 1)
            )
            .is_err());
        assert!(store
            .append_workflow_event(
                "wrong-tenant",
                "job-1",
                "evt-x",
                "job.queued",
                "system",
                100,
                r#"{"status":"queued"}"#
            )
            .is_err());
        assert!(store
            .list_workflow_events("wrong-tenant", "job-1", 0, 10)
            .unwrap()
            .is_empty());
    }
    #[test]
    fn workflow_run_and_event_ledger_survive_store_reopen() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "nexus-workflow-ledger-{}-{nonce}.sqlite",
            std::process::id()
        ));

        {
            let store = NexusStore::open(&path).unwrap();
            store.create_workflow_run(&sample_run()).unwrap();
            store
                .append_workflow_event(
                    "tenant-1",
                    "job-1",
                    "evt-after-reopen",
                    "job.validating",
                    "system",
                    101,
                    r#"{"status":"validating"}"#,
                )
                .unwrap();
        }

        {
            let store = NexusStore::open(&path).unwrap();
            let run = store
                .get_workflow_run_version("tenant-1", "job-1")
                .unwrap()
                .unwrap();
            assert_eq!(run.status, "queued");
            assert_eq!(run.version, 1);

            let events = store
                .list_workflow_events("tenant-1", "job-1", 0, 10)
                .unwrap();
            assert_eq!(events.len(), 2);
            assert_eq!(events[0].sequence, 1);
            assert_eq!(events[0].event_type, "job.queued");
            assert_eq!(events[1].sequence, 2);
            assert_eq!(events[1].event_id, "evt-after-reopen");
        }

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn wfr5_claim_renew_expire_and_complete_lifecycle() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();

        // Cross-tenant claim is refused.
        assert!(store
            .claim_workflow_task(
                "other-tenant",
                "job-1",
                "a",
                "att-1",
                "w-1",
                "lease-1",
                100,
                200,
                "evt-c0"
            )
            .unwrap()
            .is_none());

        // Claim ready task a.
        let att = store
            .claim_workflow_task(
                "tenant-1", "job-1", "a", "att-1", "w-1", "lease-1", 100, 200, "evt-c1",
            )
            .unwrap()
            .unwrap();
        assert_eq!(att.status, "leased");

        // Second claim while leased returns None.
        assert!(store
            .claim_workflow_task(
                "tenant-1", "job-1", "a", "att-2", "w-2", "lease-2", 110, 210, "evt-c2"
            )
            .unwrap()
            .is_none());

        // Wrong worker cannot renew; right worker can.
        assert!(!store
            .renew_workflow_lease(
                "tenant-1", "job-1", "a", "att-1", "w-2", "lease-1", 150, 300, "evt-r0"
            )
            .unwrap());
        assert!(store
            .renew_workflow_lease(
                "tenant-1", "job-1", "a", "att-1", "w-1", "lease-1", 150, 300, "evt-r1"
            )
            .unwrap());

        // Expiring past 300 returns a to ready so w-2 can claim att-2.
        assert_eq!(store.expire_stale_workflow_leases(300).unwrap(), 1);
        let att2 = store
            .claim_workflow_task(
                "tenant-1", "job-1", "a", "att-2", "w-2", "lease-2", 310, 500, "evt-c3",
            )
            .unwrap()
            .unwrap();
        assert_eq!(att2.attempt_id, "att-2");

        // Complete att-2.
        assert!(store
            .complete_workflow_attempt(
                "tenant-1", "job-1", "a", "att-2", "w-2", "lease-2", true, None, 350, "evt-done"
            )
            .unwrap());
    }
}
