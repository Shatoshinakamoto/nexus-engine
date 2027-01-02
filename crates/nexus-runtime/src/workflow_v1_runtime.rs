//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/workflow_v1_runtime.rs
// Purpose: Pure-Rust, bounded runtime verifier and in-memory state machine for
//          canonical workflow-v1 contracts (complements `nexus-store::workflow`
//          and `nexus-proxy::workflow_contract` without adding HTTP routes or
//          SQLite dependencies to `nexus-runtime`):
//            - `WFR-1`: canonical ID, SHA-256 digest, UTC RFC-3339 timestamp,
//              and acyclic dependency DAG validators.
//            - `WFR-2`: CAS job/task state transitions with append-only bounded
//              event replay and independent verification required for `Succeeded`.
//            - `WFR-5`: HMAC-SHA256 signed worker lease verification with TTL
//              bounds, epoch monotonicity, nonce replay protection, revocation,
//              principal binding, and required-capability subset checks.
//            - `WFR-7`: tenant-isolated artifact filename/path confinement,
//              digest verification, retention expiry, and per-tenant quota
//              accounting (`CWE-22`, `CWE-639`).
// Inputs / Trust Boundaries:
//   All IDs, digests, timestamps, DAGs, events, worker leases, filenames, and
//   artifact payloads are untrusted caller/worker inputs. `expected_principal`
//   and `requesting_tenant` must come from authenticated middleware, never
//   from request bodies.
// Security Controls:
//   - NIST SP 800-53 AC-3 / AC-5 / AU-9 / SC-5 / SI-10.
//   - OWASP ASVS L2 V4.2 / V5.1 / V12.3.
//   - CWE-20 (input validation), CWE-22 (path traversal), CWE-190 (overflow),
//     CWE-294 (replay), CWE-345/347 (HMAC verification), CWE-400 (bounds),
//     CWE-639 (cross-tenant IDOR).
// Dependencies: `std`, `hmac`, `sha2`, `hex`, `serde`, `thiserror` (workspace pins).
// =============================================================================

//! Canonical workflow-v1 state transitions (`WFR-1/2`), signed worker lease
//! verification (`WFR-5`), and tenant-isolated artifact verification (`WFR-7`).

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// Maximum tasks permitted in one workflow-v1 DAG (`CWE-400`).
pub const MAX_WORKFLOW_TASKS: usize = 1024;
/// Maximum dependencies permitted on a single task (`CWE-400`).
pub const MAX_DEPS_PER_TASK: usize = 128;
/// Maximum capabilities granted on one worker lease (`CWE-400`).
pub const MAX_LEASE_CAPABILITIES: usize = 64;
/// Maximum bytes in a single event JSON payload (`CWE-400`).
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 64 * 1024;
/// Maximum events returned by one replay page (`CWE-400`).
pub const MAX_EVENT_PAGE: usize = 1000;
/// Maximum events held by an in-memory [`WorkflowLedger`] (`CWE-400`).
pub const MAX_LEDGER_EVENTS: usize = 4096;
/// Maximum seen lease nonces tracked for replay prevention (`CWE-400`).
pub const MAX_SEEN_NONCES: usize = 4096;
/// Maximum lease lifetime (5 minutes, `WFR-5`).
pub const DEFAULT_MAX_LEASE_TTL_MS: i64 = 300_000;
/// Maximum tolerated forward clock skew for `issued_at_ms` (5 seconds).
pub const MAX_CLOCK_SKEW_MS: i64 = 5_000;
/// Maximum single workflow artifact size (16 MiB, aligned with `nexus-store`).
pub const MAX_WORKFLOW_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum cumulative artifact bytes per tenant (128 MiB, aligned with `nexus-store`).
pub const MAX_TENANT_ARTIFACT_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum identifier length in bytes (`workflow-v1.schema.json`).
pub const MAX_ID_LEN: usize = 128;
/// Maximum artifact filename length in bytes (`workflow-v1.schema.json`).
pub const MAX_FILENAME_LEN: usize = 255;

/// Prefix reserved strictly for ledger-generated event IDs (`WFR-2`).
pub const SERVER_EVENT_PREFIX: &str = "srv:";
/// Actor identifier recorded on ledger-generated transitions.
pub const LEDGER_ACTOR: &str = "system:workflow-ledger";
/// Domain-separation prefix for `WFR-5` lease HMAC signatures.
const LEASE_SIG_DOMAIN: &[u8] = b"NEXUS-WFR5-LEASE-V1\0";

/// Errors returned by workflow-v1 runtime validation and state enforcement.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WorkflowV1Error {
    #[error("invalid identifier")]
    InvalidId,
    #[error("reserved server event id prefix")]
    ReservedEventPrefix,
    #[error("invalid sha256 digest format")]
    InvalidDigest,
    #[error("invalid RFC-3339 UTC timestamp")]
    InvalidTimestamp,
    #[error("invalid workflow DAG: {0}")]
    InvalidDag(&'static str),
    #[error("task not found")]
    TaskNotFound,
    #[error("version conflict (expected {expected}, actual {actual})")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("illegal job transition from {from:?} to {to:?}")]
    IllegalJobTransition { from: JobStatus, to: JobStatus },
    #[error("illegal task transition from {from:?} to {to:?}")]
    IllegalTaskTransition { from: TaskStatus, to: TaskStatus },
    #[error("independent passing verdict required before job can succeed")]
    IndependentVerdictRequired,
    #[error("worker cannot verify its own job execution")]
    SelfVerificationForbidden,
    #[error("duplicate event id")]
    DuplicateEventId,
    #[error("event ledger or payload cap exceeded")]
    EventLimitExceeded,
    #[error("event sequence integrity violation")]
    EventIntegrityError,
    #[error("lease rejected: {0}")]
    InvalidLease(&'static str),
    #[error("lease signature verification failed")]
    BadLeaseSignature,
    #[error("lease expired or not yet valid")]
    LeaseExpired,
    #[error("lease revoked")]
    LeaseRevoked,
    #[error("lease nonce replay detected")]
    LeaseReplay,
    #[error("lease epoch regression")]
    StaleLeaseEpoch,
    #[error("lease missing required capability")]
    MissingCapability,
    #[error("unsafe artifact path or filename")]
    UnsafeArtifactPath,
    #[error("cross-tenant access denied")]
    CrossTenantAccess,
    #[error("artifact digest mismatch")]
    DigestMismatch,
    #[error("artifact quota exceeded")]
    QuotaExceeded,
    #[error("artifact not found")]
    ArtifactNotFound,
    #[error("artifact expired")]
    ArtifactExpired,
}

/// Validates a canonical workflow-v1 identifier (`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`).
pub fn validate_workflow_id(id: &str) -> Result<(), WorkflowV1Error> {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ID_LEN {
        return Err(WorkflowV1Error::InvalidId);
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(WorkflowV1Error::InvalidId);
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(WorkflowV1Error::InvalidId);
    }
    // Disallow `..` so IDs composed into storage paths can never traverse (`CWE-22`).
    if id.contains("..") {
        return Err(WorkflowV1Error::InvalidId);
    }
    Ok(())
}

/// Validates a caller-chosen event identifier (rejects the reserved `srv:` prefix).
pub fn validate_caller_event_id(id: &str) -> Result<(), WorkflowV1Error> {
    validate_workflow_id(id)?;
    if id.starts_with(SERVER_EVENT_PREFIX) {
        return Err(WorkflowV1Error::ReservedEventPrefix);
    }
    Ok(())
}

/// Validates a canonical lowercase `sha256:<64 hex>` digest string (`WFR-1`).
pub fn validate_sha256_digest(digest: &str) -> Result<[u8; 32], WorkflowV1Error> {
    let Some(hex_part) = digest.strip_prefix("sha256:") else {
        return Err(WorkflowV1Error::InvalidDigest);
    };
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(WorkflowV1Error::InvalidDigest);
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_part, &mut out).map_err(|_| WorkflowV1Error::InvalidDigest)?;
    Ok(out)
}

/// Computes canonical `sha256:<64 lowercase hex>` for a byte slice.
#[must_use]
pub fn sha256_prefixed_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("sha256:{}", hex::encode(digest))
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn parse_fixed_digits(bytes: &[u8]) -> Option<u32> {
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + u32::from(b - b'0');
    }
    Some(val)
}

/// Validates a strict UTC RFC-3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) (`WFR-1`).
pub fn validate_rfc3339_utc(ts: &str) -> Result<(), WorkflowV1Error> {
    let b = ts.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return Err(WorkflowV1Error::InvalidTimestamp);
    }
    let year = parse_fixed_digits(&b[0..4]).ok_or(WorkflowV1Error::InvalidTimestamp)?;
    let month = parse_fixed_digits(&b[5..7]).ok_or(WorkflowV1Error::InvalidTimestamp)?;
    let day = parse_fixed_digits(&b[8..10]).ok_or(WorkflowV1Error::InvalidTimestamp)?;
    let hour = parse_fixed_digits(&b[11..13]).ok_or(WorkflowV1Error::InvalidTimestamp)?;
    let minute = parse_fixed_digits(&b[14..16]).ok_or(WorkflowV1Error::InvalidTimestamp)?;
    let second = parse_fixed_digits(&b[17..19]).ok_or(WorkflowV1Error::InvalidTimestamp)?;

    if year < 1970 || !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return Err(WorkflowV1Error::InvalidTimestamp);
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => return Err(WorkflowV1Error::InvalidTimestamp),
    };
    if !(1..=max_day).contains(&day) {
        return Err(WorkflowV1Error::InvalidTimestamp);
    }
    Ok(())
}

/// Constant-time slice equality for digests and tags.
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Canonical task specification used for DAG validation and ledger creation (`WFR-1/2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowTaskSpec {
    pub task_id: String,
    pub kind: String,
    pub depends_on: Vec<String>,
    pub required_capabilities: Vec<String>,
    pub read_only: bool,
}

/// Validates task IDs, dependencies, bounds, and acyclicity, returning topological order.
pub fn validate_workflow_dag(tasks: &[WorkflowTaskSpec]) -> Result<Vec<String>, WorkflowV1Error> {
    if tasks.is_empty() {
        return Err(WorkflowV1Error::InvalidDag("empty task list"));
    }
    if tasks.len() > MAX_WORKFLOW_TASKS {
        return Err(WorkflowV1Error::InvalidDag("task count exceeds limit"));
    }

    let mut index_by_id: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, task) in tasks.iter().enumerate() {
        validate_workflow_id(&task.task_id)?;
        validate_workflow_id(&task.kind)?;
        if task.depends_on.len() > MAX_DEPS_PER_TASK {
            return Err(WorkflowV1Error::InvalidDag(
                "task dependency count exceeds limit",
            ));
        }
        if task.required_capabilities.len() > MAX_LEASE_CAPABILITIES {
            return Err(WorkflowV1Error::InvalidDag(
                "task capability count exceeds limit",
            ));
        }
        for cap in &task.required_capabilities {
            validate_workflow_id(cap)?;
        }
        if index_by_id.insert(task.task_id.as_str(), idx).is_some() {
            return Err(WorkflowV1Error::InvalidDag("duplicate task_id"));
        }
    }

    let mut indegree = vec![0usize; tasks.len()];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); tasks.len()];
    for (idx, task) in tasks.iter().enumerate() {
        let mut seen_deps: BTreeSet<&str> = BTreeSet::new();
        for dep in &task.depends_on {
            validate_workflow_id(dep)?;
            if dep == &task.task_id {
                return Err(WorkflowV1Error::InvalidDag("self-dependency"));
            }
            if !seen_deps.insert(dep.as_str()) {
                return Err(WorkflowV1Error::InvalidDag("duplicate dependency edge"));
            }
            let Some(&dep_idx) = index_by_id.get(dep.as_str()) else {
                return Err(WorkflowV1Error::InvalidDag("unknown dependency task_id"));
            };
            indegree[idx] += 1;
            dependents[dep_idx].push(idx);
        }
    }

    // Deterministic Kahn's topological sort using sorted BTreeSet frontier.
    let mut frontier: BTreeSet<(&str, usize)> = BTreeSet::new();
    for (idx, &deg) in indegree.iter().enumerate() {
        if deg == 0 {
            frontier.insert((tasks[idx].task_id.as_str(), idx));
        }
    }

    let mut order = Vec::with_capacity(tasks.len());
    while let Some((id, idx)) = frontier.pop_first() {
        order.push(id.to_string());
        for &next in &dependents[idx] {
            indegree[next] -= 1;
            if indegree[next] == 0 {
                frontier.insert((tasks[next].task_id.as_str(), next));
            }
        }
    }

    if order.len() != tasks.len() {
        return Err(WorkflowV1Error::InvalidDag("cycle detected"));
    }
    Ok(order)
}

/// Canonical job lifecycle states (aligned with `workflow_runs.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Validating,
    Planning,
    WaitingForApproval,
    Running,
    Verifying,
    Succeeded,
    Failed,
    Rejected,
    Cancelled,
    Expired,
}

impl JobStatus {
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Rejected | Self::Cancelled | Self::Expired
        )
    }
}

/// Canonical task lifecycle states (aligned with `workflow_tasks.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Blocked,
    Ready,
    Claimed,
    Running,
    Completed,
    Failed,
    Cancelled,
}

impl TaskStatus {
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
}

/// Strict allow-list transition rule for workflow-v1 jobs (`WFR-2`).
#[must_use]
pub const fn can_transition_job(from: JobStatus, to: JobStatus) -> bool {
    if from.is_terminal() {
        return false;
    }
    matches!(
        (from, to),
        (
            JobStatus::Queued,
            JobStatus::Validating | JobStatus::Cancelled | JobStatus::Expired | JobStatus::Rejected
        ) | (
            JobStatus::Validating,
            JobStatus::Planning | JobStatus::Rejected | JobStatus::Failed | JobStatus::Cancelled
        ) | (
            JobStatus::Planning,
            JobStatus::WaitingForApproval
                | JobStatus::Running
                | JobStatus::Failed
                | JobStatus::Cancelled
        ) | (
            JobStatus::WaitingForApproval,
            JobStatus::Running | JobStatus::Rejected | JobStatus::Cancelled | JobStatus::Expired
        ) | (
            JobStatus::Running,
            JobStatus::Verifying | JobStatus::Failed | JobStatus::Cancelled | JobStatus::Expired
        ) | (
            JobStatus::Verifying,
            JobStatus::Succeeded | JobStatus::Failed | JobStatus::Cancelled | JobStatus::Expired
        )
    )
}

/// Strict allow-list transition rule for workflow-v1 tasks (`WFR-2`).
#[must_use]
pub const fn can_transition_task(from: TaskStatus, to: TaskStatus) -> bool {
    if from.is_terminal() {
        return false;
    }
    matches!(
        (from, to),
        (
            TaskStatus::Blocked,
            TaskStatus::Ready | TaskStatus::Cancelled
        ) | (
            TaskStatus::Ready,
            TaskStatus::Claimed | TaskStatus::Cancelled
        ) | (
            TaskStatus::Claimed,
            TaskStatus::Running | TaskStatus::Ready | TaskStatus::Failed | TaskStatus::Cancelled
        ) | (
            TaskStatus::Running,
            TaskStatus::Completed | TaskStatus::Ready | TaskStatus::Failed | TaskStatus::Cancelled
        )
    )
}

/// Verification outcome for `WFR-2` / `WFR-9` job completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationOutcome {
    Passed,
    Failed,
    Skipped,
    NotRun,
}

/// Immutable append-only workflow ledger event (`WFR-2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowEvent {
    pub sequence: u64,
    pub event_id: String,
    pub event_type: String,
    pub actor_id: String,
    pub occurred_at_ms: i64,
    pub payload_json: String,
}

/// Current state snapshot of a task inside [`WorkflowLedger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRecord {
    pub spec: WorkflowTaskSpec,
    pub status: TaskStatus,
    pub version: u64,
    pub attempt_count: u32,
    pub last_worker_actor: Option<String>,
}

/// Bounded in-memory canonical workflow-v1 ledger enforcing CAS transitions,
/// DAG dependency gating, append-only replay, and independent verification (`WFR-2`).
#[derive(Debug, Clone)]
pub struct WorkflowLedger {
    pub job_id: String,
    pub tenant_id: String,
    pub owner_id: String,
    pub status: JobStatus,
    pub version: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    tasks: BTreeMap<String, TaskRecord>,
    events: Vec<WorkflowEvent>,
    seen_event_ids: BTreeSet<String>,
    worker_actors: BTreeSet<String>,
}

impl WorkflowLedger {
    /// Atomically validates the DAG and creates a `Queued` job with initial `job.queued` event.
    pub fn new_job(
        job_id: &str,
        tenant_id: &str,
        owner_id: &str,
        task_specs: Vec<WorkflowTaskSpec>,
        now_ms: i64,
    ) -> Result<Self, WorkflowV1Error> {
        validate_workflow_id(job_id)?;
        validate_workflow_id(tenant_id)?;
        validate_workflow_id(owner_id)?;
        let _order = validate_workflow_dag(&task_specs)?;

        let mut tasks = BTreeMap::new();
        for spec in task_specs {
            let status = if spec.depends_on.is_empty() {
                TaskStatus::Ready
            } else {
                TaskStatus::Blocked
            };
            tasks.insert(
                spec.task_id.clone(),
                TaskRecord {
                    spec,
                    status,
                    version: 1,
                    attempt_count: 0,
                    last_worker_actor: None,
                },
            );
        }

        let mut ledger = Self {
            job_id: job_id.to_string(),
            tenant_id: tenant_id.to_string(),
            owner_id: owner_id.to_string(),
            status: JobStatus::Queued,
            version: 1,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            tasks,
            events: Vec::new(),
            seen_event_ids: BTreeSet::new(),
            worker_actors: BTreeSet::new(),
        };
        ledger.append_event(
            None,
            "job.queued",
            LEDGER_ACTOR,
            now_ms,
            r#"{"status":"queued"}"#,
        )?;
        Ok(ledger)
    }

    /// Reads a task record safely.
    #[must_use]
    pub fn task(&self, task_id: &str) -> Option<&TaskRecord> {
        self.tasks.get(task_id)
    }

    /// Total events appended so far.
    #[must_use]
    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    /// Performs a compare-and-swap job transition (never directly to `Succeeded`).
    pub fn transition_job(
        &mut self,
        expected_version: u64,
        next: JobStatus,
        actor_id: &str,
        event_id: Option<&str>,
        now_ms: i64,
        payload_json: &str,
    ) -> Result<u64, WorkflowV1Error> {
        validate_workflow_id(actor_id)?;
        if expected_version != self.version {
            return Err(WorkflowV1Error::VersionConflict {
                expected: expected_version,
                actual: self.version,
            });
        }
        if next == JobStatus::Succeeded {
            return Err(WorkflowV1Error::IndependentVerdictRequired);
        }
        if !can_transition_job(self.status, next) {
            return Err(WorkflowV1Error::IllegalJobTransition {
                from: self.status,
                to: next,
            });
        }
        let event_type = format!("job.{}", status_str(next));
        let seq = self.append_event(event_id, &event_type, actor_id, now_ms, payload_json)?;
        self.status = next;
        self.version = self.version.saturating_add(1);
        self.updated_at_ms = now_ms;
        Ok(seq)
    }

    /// Records an independent verification verdict; moves `Verifying` -> `Succeeded` or `Failed`.
    pub fn record_independent_verdict(
        &mut self,
        expected_version: u64,
        verifier_actor: &str,
        outcome: VerificationOutcome,
        evidence_digest: &str,
        now_ms: i64,
    ) -> Result<JobStatus, WorkflowV1Error> {
        validate_workflow_id(verifier_actor)?;
        validate_sha256_digest(evidence_digest)?;
        if expected_version != self.version {
            return Err(WorkflowV1Error::VersionConflict {
                expected: expected_version,
                actual: self.version,
            });
        }
        if self.status != JobStatus::Verifying {
            return Err(WorkflowV1Error::IllegalJobTransition {
                from: self.status,
                to: JobStatus::Succeeded,
            });
        }
        // SECURITY: separation of duties — a worker may not certify its own execution (`NIST AC-5`).
        if self.worker_actors.contains(verifier_actor) {
            return Err(WorkflowV1Error::SelfVerificationForbidden);
        }
        let next = match outcome {
            VerificationOutcome::Passed => {
                if !self
                    .tasks
                    .values()
                    .all(|t| t.status == TaskStatus::Completed)
                {
                    return Err(WorkflowV1Error::InvalidDag(
                        "cannot succeed with incomplete tasks",
                    ));
                }
                JobStatus::Succeeded
            }
            VerificationOutcome::Failed => JobStatus::Failed,
            VerificationOutcome::Skipped | VerificationOutcome::NotRun => {
                return Err(WorkflowV1Error::IndependentVerdictRequired);
            }
        };
        let payload = format!(
            r#"{{"outcome":"{}","evidence_digest":"{}"}}"#,
            match outcome {
                VerificationOutcome::Passed => "passed",
                VerificationOutcome::Failed => "failed",
                VerificationOutcome::Skipped => "skipped",
                VerificationOutcome::NotRun => "not_run",
            },
            evidence_digest
        );
        self.append_event(
            None,
            &format!("job.{}", status_str(next)),
            verifier_actor,
            now_ms,
            &payload,
        )?;
        self.status = next;
        self.version = self.version.saturating_add(1);
        self.updated_at_ms = now_ms;
        Ok(next)
    }

    /// Performs a CAS task transition, tracking worker actors and unlocking ready dependents.
    pub fn transition_task(
        &mut self,
        task_id: &str,
        expected_version: u64,
        next: TaskStatus,
        actor_id: &str,
        now_ms: i64,
    ) -> Result<Vec<String>, WorkflowV1Error> {
        validate_workflow_id(actor_id)?;
        let Some(rec) = self.tasks.get(task_id) else {
            return Err(WorkflowV1Error::TaskNotFound);
        };
        if expected_version != rec.version {
            return Err(WorkflowV1Error::VersionConflict {
                expected: expected_version,
                actual: rec.version,
            });
        }
        if !can_transition_task(rec.status, next) {
            return Err(WorkflowV1Error::IllegalTaskTransition {
                from: rec.status,
                to: next,
            });
        }
        let payload = format!(
            r#"{{"task_id":"{task_id}","status":"{}"}}"#,
            task_status_str(next)
        );
        self.append_event(
            None,
            &format!("task.{}", task_status_str(next)),
            actor_id,
            now_ms,
            &payload,
        )?;

        let rec = self
            .tasks
            .get_mut(task_id)
            .ok_or(WorkflowV1Error::TaskNotFound)?;
        rec.status = next;
        rec.version = rec.version.saturating_add(1);
        if matches!(next, TaskStatus::Claimed | TaskStatus::Running) {
            if next == TaskStatus::Claimed {
                rec.attempt_count = rec.attempt_count.saturating_add(1);
            }
            rec.last_worker_actor = Some(actor_id.to_string());
            self.worker_actors.insert(actor_id.to_string());
        }

        // Unlock downstream `Blocked` tasks whose dependencies are now all `Completed`.
        let mut unlocked = Vec::new();
        if next == TaskStatus::Completed {
            let completed_ids: BTreeSet<String> = self
                .tasks
                .iter()
                .filter(|(_, r)| r.status == TaskStatus::Completed)
                .map(|(id, _)| id.clone())
                .collect();
            let to_ready: Vec<String> = self
                .tasks
                .iter()
                .filter(|(_, r)| {
                    r.status == TaskStatus::Blocked
                        && r.spec.depends_on.iter().all(|d| completed_ids.contains(d))
                })
                .map(|(id, _)| id.clone())
                .collect();
            for dep_id in to_ready {
                let p = format!(r#"{{"task_id":"{dep_id}","status":"ready"}}"#);
                self.append_event(None, "task.ready", LEDGER_ACTOR, now_ms, &p)?;
                if let Some(child) = self.tasks.get_mut(&dep_id) {
                    child.status = TaskStatus::Ready;
                    child.version = child.version.saturating_add(1);
                    unlocked.push(dep_id);
                }
            }
        }
        self.updated_at_ms = now_ms;
        Ok(unlocked)
    }

    /// Replays a bounded page of append-only events strictly after `after_sequence`.
    pub fn replay_events(
        &self,
        after_sequence: u64,
        limit: usize,
    ) -> Result<&[WorkflowEvent], WorkflowV1Error> {
        let cap = limit.min(MAX_EVENT_PAGE);
        if self.events.is_empty() || cap == 0 {
            return Ok(&[]);
        }
        // Verify contiguous gap-free sequence integrity (`1..=len`).
        for (idx, ev) in self.events.iter().enumerate() {
            let expected = (idx as u64) + 1;
            if ev.sequence != expected {
                return Err(WorkflowV1Error::EventIntegrityError);
            }
        }
        let start = self
            .events
            .iter()
            .position(|e| e.sequence > after_sequence)
            .unwrap_or(self.events.len());
        let end = start.saturating_add(cap).min(self.events.len());
        Ok(&self.events[start..end])
    }

    fn append_event(
        &mut self,
        caller_event_id: Option<&str>,
        event_type: &str,
        actor_id: &str,
        occurred_at_ms: i64,
        payload_json: &str,
    ) -> Result<u64, WorkflowV1Error> {
        if self.events.len() >= MAX_LEDGER_EVENTS || payload_json.len() > MAX_EVENT_PAYLOAD_BYTES {
            return Err(WorkflowV1Error::EventLimitExceeded);
        }
        let sequence = (self.events.len() as u64) + 1;
        let event_id = match caller_event_id {
            Some(id) => {
                validate_caller_event_id(id)?;
                id.to_string()
            }
            None => {
                let mut h = Sha256::new();
                h.update(self.job_id.as_bytes());
                h.update(b"\n");
                h.update(sequence.to_string().as_bytes());
                format!("{SERVER_EVENT_PREFIX}{}", hex::encode(h.finalize()))
            }
        };
        if self.seen_event_ids.contains(&event_id) {
            return Err(WorkflowV1Error::DuplicateEventId);
        }
        self.seen_event_ids.insert(event_id.clone());
        self.events.push(WorkflowEvent {
            sequence,
            event_id,
            event_type: event_type.to_string(),
            actor_id: actor_id.to_string(),
            occurred_at_ms,
            payload_json: payload_json.to_string(),
        });
        Ok(sequence)
    }
}

fn status_str(status: JobStatus) -> &'static str {
    match status {
        JobStatus::Queued => "queued",
        JobStatus::Validating => "validating",
        JobStatus::Planning => "planning",
        JobStatus::WaitingForApproval => "waiting_for_approval",
        JobStatus::Running => "running",
        JobStatus::Verifying => "verifying",
        JobStatus::Succeeded => "succeeded",
        JobStatus::Failed => "failed",
        JobStatus::Rejected => "rejected",
        JobStatus::Cancelled => "cancelled",
        JobStatus::Expired => "expired",
    }
}

fn task_status_str(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Blocked => "blocked",
        TaskStatus::Ready => "ready",
        TaskStatus::Claimed => "claimed",
        TaskStatus::Running => "running",
        TaskStatus::Completed => "completed",
        TaskStatus::Failed => "failed",
        TaskStatus::Cancelled => "cancelled",
    }
}

// =============================================================================
// WFR-5: Signed worker lease verification, epoch monotonicity, replay defense
// =============================================================================

/// Signed worker task lease bound to caller principal, epoch, nonce, and TTL (`WFR-5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedWorkerLease {
    pub lease_id: String,
    pub job_id: String,
    pub task_id: String,
    pub worker_id: String,
    pub principal: String,
    pub epoch: u64,
    pub nonce: String,
    pub capabilities: Vec<String>,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub signature_hex: String,
}

fn canonical_lease_bytes(lease: &SignedWorkerLease) -> Vec<u8> {
    let mut caps = lease.capabilities.clone();
    caps.sort();
    caps.dedup();
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(LEASE_SIG_DOMAIN);
    for field in [
        lease.lease_id.as_str(),
        lease.job_id.as_str(),
        lease.task_id.as_str(),
        lease.worker_id.as_str(),
        lease.principal.as_str(),
        lease.nonce.as_str(),
    ] {
        let len = (field.len() as u32).to_be_bytes();
        out.extend_from_slice(&len);
        out.extend_from_slice(field.as_bytes());
    }
    out.extend_from_slice(&lease.epoch.to_be_bytes());
    out.extend_from_slice(&lease.issued_at_ms.to_be_bytes());
    out.extend_from_slice(&lease.expires_at_ms.to_be_bytes());
    out.extend_from_slice(&(caps.len() as u32).to_be_bytes());
    for cap in caps {
        out.extend_from_slice(&(cap.len() as u32).to_be_bytes());
        out.extend_from_slice(cap.as_bytes());
    }
    out
}

/// Computes and attaches the HMAC-SHA256 signature over canonical lease fields (`WFR-5`).
pub fn sign_worker_lease(
    secret: &[u8],
    lease: &mut SignedWorkerLease,
) -> Result<(), WorkflowV1Error> {
    if secret.len() < 16 {
        return Err(WorkflowV1Error::InvalidLease(
            "signing secret must be at least 16 bytes",
        ));
    }
    validate_lease_fields(lease)?;
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|_| WorkflowV1Error::InvalidLease("invalid hmac key"))?;
    mac.update(&canonical_lease_bytes(lease));
    lease.signature_hex = hex::encode(mac.finalize().into_bytes());
    Ok(())
}

fn validate_lease_fields(lease: &SignedWorkerLease) -> Result<(), WorkflowV1Error> {
    validate_workflow_id(&lease.lease_id)?;
    validate_workflow_id(&lease.job_id)?;
    validate_workflow_id(&lease.task_id)?;
    validate_workflow_id(&lease.worker_id)?;
    validate_workflow_id(&lease.principal)?;
    validate_workflow_id(&lease.nonce)?;
    if lease.epoch == 0 {
        return Err(WorkflowV1Error::InvalidLease("epoch must be >= 1"));
    }
    if lease.capabilities.len() > MAX_LEASE_CAPABILITIES {
        return Err(WorkflowV1Error::InvalidLease("too many lease capabilities"));
    }
    for cap in &lease.capabilities {
        validate_workflow_id(cap)?;
    }
    if lease.expires_at_ms <= lease.issued_at_ms {
        return Err(WorkflowV1Error::InvalidLease(
            "expires_at_ms must exceed issued_at_ms",
        ));
    }
    Ok(())
}

/// Stateful verifier enforcing TTL caps, principal binding, epoch monotonicity,
/// nonce replay protection, revocation, and least-privilege capability grants (`WFR-5`).
#[derive(Debug, Clone)]
pub struct WorkerLeaseVerifier {
    secret: Vec<u8>,
    max_ttl_ms: i64,
    seen_nonces: BTreeMap<String, i64>,
    nonce_order: VecDeque<(String, i64)>,
    high_water_epoch: BTreeMap<(String, String), u64>,
    revoked_leases: BTreeSet<String>,
}

impl WorkerLeaseVerifier {
    /// Creates a verifier with an HMAC secret (>= 16 bytes) and bounded TTL ceiling.
    pub fn new(secret: Vec<u8>, max_ttl_ms: i64) -> Result<Self, WorkflowV1Error> {
        if secret.len() < 16 {
            return Err(WorkflowV1Error::InvalidLease(
                "signing secret must be at least 16 bytes",
            ));
        }
        if max_ttl_ms <= 0 || max_ttl_ms > 86_400_000 {
            return Err(WorkflowV1Error::InvalidLease(
                "max_ttl_ms must be within 1..=86_400_000",
            ));
        }
        Ok(Self {
            secret,
            max_ttl_ms,
            seen_nonces: BTreeMap::new(),
            nonce_order: VecDeque::new(),
            high_water_epoch: BTreeMap::new(),
            revoked_leases: BTreeSet::new(),
        })
    }

    /// Revokes a lease ID permanently in this verifier instance.
    pub fn revoke_lease(&mut self, lease_id: &str) -> Result<(), WorkflowV1Error> {
        validate_workflow_id(lease_id)?;
        if self.revoked_leases.len() >= MAX_SEEN_NONCES {
            return Err(WorkflowV1Error::InvalidLease("revocation set full"));
        }
        self.revoked_leases.insert(lease_id.to_string());
        Ok(())
    }

    /// Verifies and consumes a worker lease nonce (fail-closed; rejects replays and regressions).
    pub fn verify_lease(
        &mut self,
        lease: &SignedWorkerLease,
        expected_job_id: &str,
        expected_task_id: &str,
        expected_principal: &str,
        required_caps: &[&str],
        now_ms: i64,
    ) -> Result<(), WorkflowV1Error> {
        validate_lease_fields(lease)?;
        if self.revoked_leases.contains(&lease.lease_id) {
            return Err(WorkflowV1Error::LeaseRevoked);
        }
        // SECURITY: bind lease to expected job, task, and authenticated principal (`CWE-639`).
        if lease.job_id != expected_job_id
            || lease.task_id != expected_task_id
            || lease.principal != expected_principal
        {
            return Err(WorkflowV1Error::CrossTenantAccess);
        }
        let ttl = lease.expires_at_ms.saturating_sub(lease.issued_at_ms);
        if ttl > self.max_ttl_ms {
            return Err(WorkflowV1Error::InvalidLease("lease TTL exceeds ceiling"));
        }
        if lease.issued_at_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS)
            || now_ms >= lease.expires_at_ms
        {
            return Err(WorkflowV1Error::LeaseExpired);
        }
        // Least privilege: verify every required capability is explicitly granted.
        let granted: BTreeSet<&str> = lease.capabilities.iter().map(String::as_str).collect();
        if required_caps.iter().any(|cap| !granted.contains(cap)) {
            return Err(WorkflowV1Error::MissingCapability);
        }

        // Verify HMAC-SHA256 signature using constant-time `verify_slice`.
        let mut sig_bytes = [0u8; 32];
        if lease.signature_hex.len() != 64 {
            return Err(WorkflowV1Error::BadLeaseSignature);
        }
        hex::decode_to_slice(&lease.signature_hex, &mut sig_bytes)
            .map_err(|_| WorkflowV1Error::BadLeaseSignature)?;
        let mut mac = HmacSha256::new_from_slice(&self.secret)
            .map_err(|_| WorkflowV1Error::BadLeaseSignature)?;
        mac.update(&canonical_lease_bytes(lease));
        mac.verify_slice(&sig_bytes)
            .map_err(|_| WorkflowV1Error::BadLeaseSignature)?;

        // Prune expired nonces so active replay tracking stays bounded (`CWE-400`).
        self.evict_expired_nonces(now_ms);
        if self.seen_nonces.contains_key(&lease.nonce) {
            return Err(WorkflowV1Error::LeaseReplay);
        }

        let task_key = (lease.job_id.clone(), lease.task_id.clone());
        if let Some(&prev_epoch) = self.high_water_epoch.get(&task_key) {
            if lease.epoch < prev_epoch {
                return Err(WorkflowV1Error::StaleLeaseEpoch);
            }
        }
        if self.seen_nonces.len() >= MAX_SEEN_NONCES {
            return Err(WorkflowV1Error::InvalidLease("nonce cache saturated"));
        }

        // Commit state only after every check succeeds.
        self.seen_nonces
            .insert(lease.nonce.clone(), lease.expires_at_ms);
        self.nonce_order
            .push_back((lease.nonce.clone(), lease.expires_at_ms));
        self.high_water_epoch.insert(task_key, lease.epoch);
        Ok(())
    }

    fn evict_expired_nonces(&mut self, now_ms: i64) {
        let mut retained = VecDeque::with_capacity(self.nonce_order.len());
        while let Some((nonce, exp)) = self.nonce_order.pop_front() {
            if now_ms >= exp {
                self.seen_nonces.remove(&nonce);
            } else {
                retained.push_back((nonce, exp));
            }
        }
        self.nonce_order = retained;
    }
}

// =============================================================================
// WFR-7: Tenant-isolated artifact path confinement, digest & quota verifier
// =============================================================================

/// Rejects traversal, separators, NUL/control bytes, drive prefixes, and Windows device names (`CWE-22`).
pub fn validate_safe_artifact_filename(filename: &str) -> Result<(), WorkflowV1Error> {
    if filename.is_empty() || filename.len() > MAX_FILENAME_LEN {
        return Err(WorkflowV1Error::UnsafeArtifactPath);
    }
    if filename != filename.trim() || filename.ends_with('.') {
        return Err(WorkflowV1Error::UnsafeArtifactPath);
    }
    if filename == "." || filename == ".." || filename.contains("..") {
        return Err(WorkflowV1Error::UnsafeArtifactPath);
    }
    if filename
        .bytes()
        .any(|b| b == b'/' || b == b'\\' || b == b':' || b < 0x20 || b == 0x7f)
    {
        return Err(WorkflowV1Error::UnsafeArtifactPath);
    }
    let stem = filename
        .split('.')
        .next()
        .unwrap_or(filename)
        .to_ascii_uppercase();
    let is_windows_device = matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_windows_device {
        return Err(WorkflowV1Error::UnsafeArtifactPath);
    }
    Ok(())
}

/// Builds a confined relative storage path `<tenant>/<job>/<artifact>/<filename>` (`CWE-22`, `CWE-639`).
pub fn build_tenant_artifact_relpath(
    tenant_id: &str,
    job_id: &str,
    artifact_id: &str,
    filename: &str,
) -> Result<String, WorkflowV1Error> {
    validate_workflow_id(tenant_id)?;
    validate_workflow_id(job_id)?;
    validate_workflow_id(artifact_id)?;
    validate_safe_artifact_filename(filename)?;
    // `validate_workflow_id` already forbids `/` `\` and `..`, so segments are confined.
    Ok(format!("{tenant_id}/{job_id}/{artifact_id}/{filename}"))
}

/// Verified metadata record for a stored tenant-isolated workflow artifact (`WFR-7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRecord {
    pub tenant_id: String,
    pub job_id: String,
    pub artifact_id: String,
    pub relative_path: String,
    pub sha256_digest: String,
    pub size_bytes: u64,
    pub expires_at_ms: i64,
}

/// Tenant-isolated artifact quota and digest verifier (`WFR-7`, `CWE-22`, `CWE-639`).
#[derive(Debug, Clone)]
pub struct ArtifactQuotaLedger {
    max_artifact_bytes: u64,
    max_tenant_bytes: u64,
    tenant_usage: BTreeMap<String, u64>,
    records: BTreeMap<(String, String), ArtifactRecord>,
}

impl Default for ArtifactQuotaLedger {
    fn default() -> Self {
        Self::new(MAX_WORKFLOW_ARTIFACT_BYTES, MAX_TENANT_ARTIFACT_BYTES)
    }
}

impl ArtifactQuotaLedger {
    /// Creates a quota ledger with explicit single-artifact and per-tenant caps.
    #[must_use]
    pub fn new(max_artifact_bytes: u64, max_tenant_bytes: u64) -> Self {
        Self {
            max_artifact_bytes,
            max_tenant_bytes,
            tenant_usage: BTreeMap::new(),
            records: BTreeMap::new(),
        }
    }

    /// Validates path confinement, digest match, size caps, and registers an artifact.
    #[allow(clippy::too_many_arguments)]
    pub fn register_artifact(
        &mut self,
        tenant_id: &str,
        job_id: &str,
        artifact_id: &str,
        filename: &str,
        declared_digest: &str,
        payload: &[u8],
        expires_at_ms: i64,
        now_ms: i64,
    ) -> Result<ArtifactRecord, WorkflowV1Error> {
        let rel = build_tenant_artifact_relpath(tenant_id, job_id, artifact_id, filename)?;
        if expires_at_ms <= now_ms {
            return Err(WorkflowV1Error::ArtifactExpired);
        }
        let expected_bytes = validate_sha256_digest(declared_digest)?;
        let actual_bytes: [u8; 32] = Sha256::digest(payload).into();
        if !ct_eq_32(&expected_bytes, &actual_bytes) {
            return Err(WorkflowV1Error::DigestMismatch);
        }
        let size_bytes = payload.len() as u64;
        if size_bytes > self.max_artifact_bytes {
            return Err(WorkflowV1Error::QuotaExceeded);
        }
        let key = (job_id.to_string(), artifact_id.to_string());
        if let Some(existing) = self.records.get(&key) {
            if existing.tenant_id != tenant_id {
                return Err(WorkflowV1Error::CrossTenantAccess);
            }
            return Err(WorkflowV1Error::DuplicateEventId);
        }
        let used = self.tenant_usage.get(tenant_id).copied().unwrap_or(0);
        let new_total = used
            .checked_add(size_bytes)
            .ok_or(WorkflowV1Error::QuotaExceeded)?;
        if new_total > self.max_tenant_bytes {
            return Err(WorkflowV1Error::QuotaExceeded);
        }
        let record = ArtifactRecord {
            tenant_id: tenant_id.to_string(),
            job_id: job_id.to_string(),
            artifact_id: artifact_id.to_string(),
            relative_path: rel,
            sha256_digest: declared_digest.to_string(),
            size_bytes,
            expires_at_ms,
        };
        self.tenant_usage.insert(tenant_id.to_string(), new_total);
        self.records.insert(key, record.clone());
        Ok(record)
    }

    /// Reads an artifact record strictly enforcing tenant ownership and retention expiry (`CWE-639`).
    pub fn fetch_for_tenant(
        &self,
        requesting_tenant: &str,
        job_id: &str,
        artifact_id: &str,
        now_ms: i64,
    ) -> Result<&ArtifactRecord, WorkflowV1Error> {
        validate_workflow_id(requesting_tenant)?;
        validate_workflow_id(job_id)?;
        validate_workflow_id(artifact_id)?;
        let Some(rec) = self
            .records
            .get(&(job_id.to_string(), artifact_id.to_string()))
        else {
            return Err(WorkflowV1Error::ArtifactNotFound);
        };
        if rec.tenant_id != requesting_tenant {
            return Err(WorkflowV1Error::CrossTenantAccess);
        }
        if now_ms >= rec.expires_at_ms {
            return Err(WorkflowV1Error::ArtifactExpired);
        }
        Ok(rec)
    }

    /// Returns bytes currently accounted to a tenant.
    #[must_use]
    pub fn tenant_used_bytes(&self, tenant_id: &str) -> u64 {
        self.tenant_usage.get(tenant_id).copied().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tasks() -> Vec<WorkflowTaskSpec> {
        vec![
            WorkflowTaskSpec {
                task_id: "t-plan".into(),
                kind: "plan".into(),
                depends_on: vec![],
                required_capabilities: vec!["cap.read".into()],
                read_only: true,
            },
            WorkflowTaskSpec {
                task_id: "t-exec".into(),
                kind: "execute".into(),
                depends_on: vec!["t-plan".into()],
                required_capabilities: vec!["cap.exec".into()],
                read_only: false,
            },
        ]
    }

    #[test]
    fn validates_ids_digests_timestamps_and_dags() {
        assert!(validate_workflow_id("job_01:abc-2.0").is_ok());
        assert!(validate_workflow_id("../evil").is_err());
        assert!(validate_workflow_id("a..b").is_err());
        assert_eq!(
            validate_caller_event_id("srv:abc"),
            Err(WorkflowV1Error::ReservedEventPrefix)
        );
        let d = sha256_prefixed_hex(b"hello");
        assert!(validate_sha256_digest(&d).is_ok());
        assert!(validate_sha256_digest(&d.to_ascii_uppercase()).is_err());
        assert!(validate_rfc3339_utc("2024-02-29T12:00:00Z").is_ok());
        assert!(validate_rfc3339_utc("2023-02-29T12:00:00Z").is_err());

        let order = validate_workflow_dag(&sample_tasks()).unwrap();
        assert_eq!(order, vec!["t-plan", "t-exec"]);

        let cyclic = vec![
            WorkflowTaskSpec {
                task_id: "a".into(),
                kind: "k".into(),
                depends_on: vec!["b".into()],
                required_capabilities: vec![],
                read_only: true,
            },
            WorkflowTaskSpec {
                task_id: "b".into(),
                kind: "k".into(),
                depends_on: vec!["a".into()],
                required_capabilities: vec![],
                read_only: true,
            },
        ];
        assert_eq!(
            validate_workflow_dag(&cyclic),
            Err(WorkflowV1Error::InvalidDag("cycle detected"))
        );
    }

    #[test]
    fn ledger_enforces_cas_dag_unlock_and_independent_verdict() {
        let mut l =
            WorkflowLedger::new_job("job-1", "tenant-a", "owner-1", sample_tasks(), 1000).unwrap();
        assert_eq!(l.task("t-plan").unwrap().status, TaskStatus::Ready);
        assert_eq!(l.task("t-exec").unwrap().status, TaskStatus::Blocked);

        // CAS mismatch fails.
        assert!(matches!(
            l.transition_job(99, JobStatus::Validating, "op-1", Some("ev-1"), 1001, "{}"),
            Err(WorkflowV1Error::VersionConflict { .. })
        ));
        // Direct Succeeded is blocked.
        l.transition_job(1, JobStatus::Validating, "op-1", Some("ev-1"), 1001, "{}")
            .unwrap();
        l.transition_job(2, JobStatus::Planning, "op-1", Some("ev-2"), 1002, "{}")
            .unwrap();
        l.transition_job(3, JobStatus::Running, "op-1", Some("ev-3"), 1003, "{}")
            .unwrap();

        // Claim/run/complete t-plan unlocks t-exec.
        l.transition_task("t-plan", 1, TaskStatus::Claimed, "worker-1", 1004)
            .unwrap();
        l.transition_task("t-plan", 2, TaskStatus::Running, "worker-1", 1005)
            .unwrap();
        let unlocked = l
            .transition_task("t-plan", 3, TaskStatus::Completed, "worker-1", 1006)
            .unwrap();
        assert_eq!(unlocked, vec!["t-exec"]);
        assert_eq!(l.task("t-exec").unwrap().status, TaskStatus::Ready);
        assert_eq!(l.task("t-exec").unwrap().version, 2);

        l.transition_task("t-exec", 2, TaskStatus::Claimed, "worker-1", 1007)
            .unwrap();
        l.transition_task("t-exec", 3, TaskStatus::Running, "worker-1", 1008)
            .unwrap();
        l.transition_task("t-exec", 4, TaskStatus::Completed, "worker-1", 1009)
            .unwrap();

        // Direct Succeeded transition without independent verdict is blocked.
        assert_eq!(
            l.transition_job(4, JobStatus::Succeeded, "op-1", None, 1010, "{}"),
            Err(WorkflowV1Error::IndependentVerdictRequired)
        );
        l.transition_job(4, JobStatus::Verifying, "op-1", None, 1010, "{}")
            .unwrap();
        let ev_digest = sha256_prefixed_hex(b"evidence");
        // Worker cannot verify its own work.
        assert_eq!(
            l.record_independent_verdict(
                5,
                "worker-1",
                VerificationOutcome::Passed,
                &ev_digest,
                1011
            ),
            Err(WorkflowV1Error::SelfVerificationForbidden)
        );
        let final_status = l
            .record_independent_verdict(
                5,
                "auditor-9",
                VerificationOutcome::Passed,
                &ev_digest,
                1012,
            )
            .unwrap();
        assert_eq!(final_status, JobStatus::Succeeded);
        assert_eq!(l.replay_events(0, 100).unwrap().len(), l.event_count());
    }

    #[test]
    fn signed_lease_checks_sig_replay_epoch_expiry_and_caps() {
        let secret = b"0123456789abcdef0123456789abcdef".to_vec();
        let mut verifier = WorkerLeaseVerifier::new(secret.clone(), 60_000).unwrap();
        let mut lease = SignedWorkerLease {
            lease_id: "lease-1".into(),
            job_id: "job-1".into(),
            task_id: "t-1".into(),
            worker_id: "worker-1".into(),
            principal: "svc-worker-a".into(),
            epoch: 2,
            nonce: "nonce-aaa".into(),
            capabilities: vec!["cap.read".into(), "cap.exec".into()],
            issued_at_ms: 10_000,
            expires_at_ms: 40_000,
            signature_hex: String::new(),
        };
        sign_worker_lease(&secret, &mut lease).unwrap();

        // Cross-principal rejected.
        assert_eq!(
            verifier.verify_lease(
                &lease,
                "job-1",
                "t-1",
                "other-principal",
                &["cap.read"],
                12_000
            ),
            Err(WorkflowV1Error::CrossTenantAccess)
        );
        // Missing capability rejected.
        assert_eq!(
            verifier.verify_lease(
                &lease,
                "job-1",
                "t-1",
                "svc-worker-a",
                &["cap.admin"],
                12_000
            ),
            Err(WorkflowV1Error::MissingCapability)
        );
        // Valid lease succeeds once.
        assert!(verifier
            .verify_lease(
                &lease,
                "job-1",
                "t-1",
                "svc-worker-a",
                &["cap.read"],
                12_000
            )
            .is_ok());
        // Replay rejected.
        assert_eq!(
            verifier.verify_lease(
                &lease,
                "job-1",
                "t-1",
                "svc-worker-a",
                &["cap.read"],
                12_001
            ),
            Err(WorkflowV1Error::LeaseReplay)
        );
        // Epoch regression rejected.
        let mut stale = lease.clone();
        stale.epoch = 1;
        stale.nonce = "nonce-bbb".into();
        sign_worker_lease(&secret, &mut stale).unwrap();
        assert_eq!(
            verifier.verify_lease(
                &stale,
                "job-1",
                "t-1",
                "svc-worker-a",
                &["cap.read"],
                12_002
            ),
            Err(WorkflowV1Error::StaleLeaseEpoch)
        );
        // Expiry rejected.
        let mut fresh = lease;
        fresh.nonce = "nonce-ccc".into();
        sign_worker_lease(&secret, &mut fresh).unwrap();
        assert_eq!(
            verifier.verify_lease(
                &fresh,
                "job-1",
                "t-1",
                "svc-worker-a",
                &["cap.read"],
                40_000
            ),
            Err(WorkflowV1Error::LeaseExpired)
        );
    }

    #[test]
    fn artifact_ledger_blocks_traversal_cross_tenant_digest_and_quota() {
        assert!(validate_safe_artifact_filename("report-v1.json").is_ok());
        assert!(validate_safe_artifact_filename("../secret").is_err());
        assert!(validate_safe_artifact_filename("sub/file.txt").is_err());
        assert!(validate_safe_artifact_filename("CON.txt").is_err());
        assert!(validate_safe_artifact_filename("trail.").is_err());

        let mut ledger = ArtifactQuotaLedger::new(10, 12);
        let payload = b"0123456789";
        let digest = sha256_prefixed_hex(payload);

        let rec = ledger
            .register_artifact(
                "tenant-a", "job-1", "art-1", "out.bin", &digest, payload, 5000, 1000,
            )
            .unwrap();
        assert_eq!(rec.relative_path, "tenant-a/job-1/art-1/out.bin");
        assert_eq!(ledger.tenant_used_bytes("tenant-a"), 10);

        // Cross-tenant read denied (`CWE-639`).
        assert_eq!(
            ledger.fetch_for_tenant("tenant-b", "job-1", "art-1", 2000),
            Err(WorkflowV1Error::CrossTenantAccess)
        );
        // Quota exceeded denied.
        let p2 = b"abc";
        let d2 = sha256_prefixed_hex(p2);
        assert_eq!(
            ledger.register_artifact("tenant-a", "job-1", "art-2", "b.bin", &d2, p2, 5000, 1000),
            Err(WorkflowV1Error::QuotaExceeded)
        );
        // Digest mismatch denied.
        assert_eq!(
            ledger.register_artifact(
                "tenant-b", "job-1", "art-3", "c.bin", &digest, b"wrong", 5000, 1000
            ),
            Err(WorkflowV1Error::DigestMismatch)
        );
    }
}
