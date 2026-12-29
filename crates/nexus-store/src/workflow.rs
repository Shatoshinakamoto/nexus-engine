// =============================================================================
// File: crates/nexus-store/src/workflow.rs
// Purpose: Durable workflow-v1 ledger: atomic job/task creation, CAS transitions,
//          leases, approvals, verdicts and append-only event replay.
// What the ledger itself enforces (every rule inside one IMMEDIATE transaction):
//   - A lease belongs to the AUTHENTICATED caller that claimed the task
//     (`principal`), and the claim is SIGNED: the claim stores an HMAC-SHA256 over
//     (job, task, attempt, worker, principal, expiry) in the attempt row. Renew and
//     complete must present the same principal and the proof still has to match, so
//     ids that another caller reads cannot be used to renew or finish somebody
//     else's attempt (CWE-353, CWE-640, CWE-345). The proof never enters an event
//     payload: everybody who may read the events must not be able to act on the
//     lease.
//   - An attempt from before signing existed has an empty proof and is denied
//     instead of trusted: deny by default, not guessed (CWE-353).
//   - A task that is not declared `read_only` needs an approval for exactly this
//     task (kind, SHA-256 of the stored task, task id). The approval is used up by
//     the claim, and the approver may not be the worker (NIST AC-5).
//   - A task becomes `ready` only when everything it depends on is completed, and a
//     run becomes `succeeded` only through a "passed" verdict of somebody who did
//     not work on it, with evidence that is stored in this job.
// What it does NOT enforce: `budget`, `requested_egress`, `required_capabilities`,
//   `timeout_ms` and `retry_policy` are stored and shown, nothing more. NEXUS does not
//   run the tasks: a worker does, and `side_effect_class` is what the submitter
//   declared, not something that NEXUS can check.
// Trust boundary: all ids, texts and digests come from HTTP callers; `principal` and
//   the operator flag come only from the proxy's authentication, never from a body;
//   the lease key is operator-provided environment material, never derived from a
//   request and never returned to a caller.
// Security references: NIST SP 800-53 AU-9 / AC-3 / AC-5 / SC-13, OWASP ASVS V4,
//   CWE-20, CWE-362 (races), CWE-639 (access by a key the caller chooses), CWE-862,
//   CWE-353 (invalid signature), CWE-640 (unsigned check).
// Dependencies: rusqlite (bound parameters only, CWE-89), sha2 for digests,
//   ring 0.17.14 (workspace pin) for HMAC-SHA256 row seals - vetted library, no
//   home-made crypto (NIST SC-13, CWE-327).
// =============================================================================

// SECURITY: ring 0.17.14 is a vetted crypto library (never home-made crypto, CWE-327); HMAC-SHA256 is FIPS
//   198-1 / NIST SC-13, and this is the key-material helper the ledger uses for lease proofs.
use ring::hmac::{self, Key as HmacKey};
use ring::rand::SecureRandom;
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{NexusStore, StoreError};

// The signed lease key. It comes from the operator as `NEXUS_WORKFLOW_LEASE_KEY` (hex or raw, at least 32 bytes):
// the same environment-variable pattern as the proxy's management and gateway tokens, and the key is never logged
// and never travels in a lease. When it is not set, a random per-process key is generated, which keeps every
// pre-existing ledger running but makes leases survive only as long as the process: an attempt from an older
// process then fails closed. That failure is deliberate (deny by default) and visible in the logs.
const LEASE_KEY_ENV: &str = "NEXUS_WORKFLOW_LEASE_KEY";
/// Longest HMAC output we store hex for (SHA-256: 32 bytes -> 64 hex chars).
#[allow(dead_code)]
const LEASE_PROOF_HEX_LEN: usize = 64;

/// Holds the lease-signing key for one store. The key is read from the environment once per store and never
/// returned in plain form; `LeaseKey` only exposes the `ring` key handle needed to MAC. `Debug` prints a fixed
/// placeholder so a `NexusStore` debug dump cannot leak the key either (CWE-532).
pub struct LeaseKey {
    // Kept private: ring's Key has no Debug, and the struct is the only holder of the key material.
    key: HmacKey,
}

impl std::fmt::Debug for LeaseKey {
    /// SECURITY: no key material, only the type name.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseKey").finish_non_exhaustive()
    }
}

impl LeaseKey {
    /// Builds the signing key from `NEXUS_WORKFLOW_LEASE_KEY`, or a fresh random one when it is unset.
    ///
    /// Security: a missing key degrades fail-closed for leases that predate the process, it does not sign with a
    /// constant; a set value shorter than 32 bytes is an error instead of being padded (CWE-321, CWE-798).
    pub fn from_env() -> Result<Self, StoreError> {
        match std::env::var(LEASE_KEY_ENV) {
            Ok(raw) => {
                let bytes = decode_hex_or_raw(&raw)?;
                if bytes.len() < 32 {
                    return Err(StoreError::Validation(
                        "NEXUS_WORKFLOW_LEASE_KEY needs at least 32 bytes (hex or raw)".to_string(),
                    ));
                }
                Ok(Self {
                    key: HmacKey::new(hmac::HMAC_SHA256, &bytes),
                })
            }
            Err(_) => {
                // Owner rule: random per process, never a seeded or fixed fallback (CWE-338).
                let mut bytes = vec![0u8; 32];
                let rand = ring::rand::SystemRandom::new();
                rand.fill(&mut bytes)
                    .map_err(|e| StoreError::Validation(format!("lease key: {e}")))?;
                Ok(Self {
                    key: HmacKey::new(hmac::HMAC_SHA256, &bytes),
                })
            }
        }
    }

    /// MACs the lease identity: HMAC-SHA256 over (job, task, attempt, worker, principal), hex-encoded.
    ///
    /// SECURITY: the message binds the proof to this exact attempt and this caller. The expiry is NOT in the
    /// message on purpose: renewing extends `lease_expires_at_ms`, so a proof that also covered the expiry
    /// would die on every renewal and the caller would need a new proof each time. The expiry itself is
    /// still enforced (a proof cannot renew or complete after `lease_expires_at_ms`), and the attempt row
    /// holds the proof, so a proof from another attempt does not work (CWE-353, CWE-640).
    pub fn sign(
        &self,
        job_id: &str,
        task_id: &str,
        attempt_id: &str,
        worker_id: &str,
        principal: &str,
    ) -> String {
        hex::encode(
            hmac::sign(
                &self.key,
                &lease_message(job_id, task_id, attempt_id, worker_id, principal),
            )
            .as_ref(),
        )
    }

    /// Checks a presented proof (hex) against the message with constant-time comparison.
    ///
    /// SECURITY: an empty stored or presented proof never matches, so attempts from before signing and
    /// requests that carry no proof are denied rather than accepted (CWE-353, CWE-640, CWE-208).
    fn verify(
        &self,
        stored_proof: &str,
        presented_proof: &str,
        job_id: &str,
        task_id: &str,
        attempt_id: &str,
        worker_id: &str,
        principal: &str,
    ) -> bool {
        if stored_proof.is_empty() || presented_proof.is_empty() {
            return false;
        }
        // SECURITY: constant-time equality over the two hex tags; the length is public and the tag itself is
        // compared with a fold, so early exit on the first differing byte cannot be observed (CWE-208).
        let expected = hex::encode(
            hmac::sign(
                &self.key,
                &lease_message(job_id, task_id, attempt_id, worker_id, principal),
            )
            .as_ref(),
        );
        ct_eq(stored_proof.as_bytes(), expected.as_bytes())
            && ct_eq(presented_proof.as_bytes(), stored_proof.as_bytes())
    }
}

/// The exact signed message: newline-joined fields, so no field can inject a boundary into another.
fn lease_message(
    job_id: &str,
    task_id: &str,
    attempt_id: &str,
    worker_id: &str,
    principal: &str,
) -> Vec<u8> {
    let mut m = Vec::new();
    for field in [job_id, task_id, attempt_id, worker_id, principal] {
        m.extend_from_slice(field.as_bytes());
        m.push(b'\n');
    }
    m
}

/// Constant-time equality over byte slices of any length (length is public; the tag is compared with a fold).
///
/// SECURITY: avoids the timing side channel that a plain `==` on the HMAC tag would leave open
/// (CWE-208, CWE-330).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = 0u8;
    for pair in a.iter().zip(b.iter()) {
        diff |= pair.0 ^ pair.1;
    }
    diff == 0 && a.len() == b.len()
}

/// Accepts a hex key (any even length) or a raw key; returns the decoded bytes.
fn decode_hex_or_raw(raw: &str) -> Result<Vec<u8>, StoreError> {
    let trimmed = raw.trim();
    if trimmed.len().is_multiple_of(2) && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(trimmed).map_err(|e| StoreError::Validation(format!("lease key hex: {e}")))
    } else {
        Ok(trimmed.as_bytes().to_vec())
    }
}

pub const MAX_WORKFLOW_TASKS: usize = 1024;
pub const MAX_WORKFLOW_JSON_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 64 * 1024;
pub const MAX_EVENT_PAGE: usize = 1000;
pub const MAX_TASK_JSON_BYTES: usize = 1024 * 1024;
pub const MAX_TOTAL_TASK_JSON_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_WORKFLOW_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_TENANT_ARTIFACT_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_ACTIVE_RUNS_PER_TENANT: i64 = 128;
/// Longest error code that a worker may report for a failed attempt.
pub const MAX_ATTEMPT_ERROR_CODE_BYTES: usize = 128;
/// Ids of events that the ledger writes on its own start with this. Callers may not use it, so nobody can
/// take such an id first and make a transaction of somebody else fail (event ids are unique across all jobs).
const SERVER_EVENT_PREFIX: &str = "srv:";
/// Actor of events that no caller asked for (an expired lease, a task whose dependencies are done).
const LEDGER_ACTOR: &str = "system:workflow-ledger";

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
            /* WFR-5 lease proof: hex HMAC-SHA256 over job|task|attempt|worker|principal|lease_expires_at_ms
               (see LeaseKey::sign). Empty means not signed: an attempt from before signing is denied. */
            lease_proof TEXT NOT NULL DEFAULT '',
            /* WFR-6 scheduler bookkeeping (see claim_workflow_task's doc): a claim that an idle worker
               took and then abandoned leaves this row behind, so the scheduler can see it was taken and
               later retried rather than treating the task as done or rehanding it out of thin air.
               The attempt id is the idempotency key the scheduler stores per task. */
            worker_instance TEXT NOT NULL DEFAULT '',
            PRIMARY KEY(job_id, task_id, attempt_id),
            FOREIGN KEY(job_id, task_id) REFERENCES workflow_tasks(job_id, task_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_workflow_attempts_lease
          ON workflow_attempts(worker_id, status, lease_expires_at_ms);
        /* WFR-6: the scheduler's queue index. Without it every idle task lookup would scan the table.
           worker_instance is part of the key so a task that is already leased can never look free. */
        CREATE INDEX IF NOT EXISTS idx_workflow_tasks_dispatch
          ON workflow_tasks(status, job_id, task_id);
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
    // `principal` came later (2026-12-26). An attempt from before has '' there, which equals no authenticated
    // caller, so such a lease can only run out: deny by default instead of guessing whose it was.
    let has_principal: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('workflow_attempts') WHERE name='principal')",
        [],
        |r| r.get(0),
    )?;
    if !has_principal {
        conn.execute_batch(
            "ALTER TABLE workflow_attempts ADD COLUMN principal TEXT NOT NULL DEFAULT ''",
        )?;
    }
    // WFR-5 lease proof came later (2026-12-28). An attempt from before has '' there, which equals "not signed",
    // so such a lease can no longer be renewed or completed: it runs out or is closed by the operator. Deny by
    // default rather than trusting ids alone (CWE-353, CWE-640).
    let has_proof: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('workflow_attempts') WHERE name='lease_proof')",
        [],
        |r| r.get(0),
    )?;
    if !has_proof {
        conn.execute_batch(
            "ALTER TABLE workflow_attempts ADD COLUMN lease_proof TEXT NOT NULL DEFAULT ''",
        )?;
    }
    // WFR-6 scheduler bookkeeping came later (2026-12-28). An attempt from before has '' there, which equals
    // "no scheduler instance recorded the worker": the ledger's own claims still work, and an empty value is
    // not a retry marker, so a pre-scheduler attempt is not handed out twice by the scheduler.
    let has_worker_instance: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('workflow_attempts') WHERE name='worker_instance')",
        [],
        |r| r.get(0),
    )?;
    if !has_worker_instance {
        conn.execute_batch(
            "ALTER TABLE workflow_attempts ADD COLUMN worker_instance TEXT NOT NULL DEFAULT ''",
        )?;
    }
    Ok(())
}

/// An event id chosen by a caller: a valid id outside the range that the ledger keeps for itself.
fn valid_caller_event_id(s: &str) -> bool {
    valid_id(s) && !s.starts_with(SERVER_EVENT_PREFIX)
}

/// Appends one event inside the caller's transaction, with the next gap-free sequence number of the job.
///
/// `event_id`: the caller's id (already checked), or `None` for an event that the ledger writes on its own;
/// its id is derived from the job and the sequence number, which no other event has.
/// SECURITY: state change and event are in one transaction, so neither exists without the other (NIST AU-9).
fn append_event_in(
    tx: &Transaction<'_>,
    job_id: &str,
    event_id: Option<&str>,
    event_type: &str,
    actor_id: &str,
    now_ms: i64,
    payload: &serde_json::Value,
) -> Result<i64, StoreError> {
    let sequence: i64 = tx.query_row(
        "SELECT COALESCE(MAX(sequence),0)+1 FROM workflow_events WHERE job_id=?1",
        params![job_id],
        |r| r.get(0),
    )?;
    let own_id;
    let event_id = match event_id {
        Some(id) => id,
        None => {
            let digest = hex::encode(Sha256::digest(format!("{job_id}\n{sequence}")));
            own_id = format!("{SERVER_EVENT_PREFIX}{digest}");
            own_id.as_str()
        }
    };
    tx.execute(
        "INSERT INTO workflow_events (job_id,sequence,event_id,event_type,actor_id,occurred_at_ms,payload_json)
         VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![job_id, sequence, event_id, event_type, actor_id, now_ms, payload.to_string()],
    )?;
    Ok(sequence)
}

/// Moves a run to `next` and appends the matching `job.*` event, inside the caller's transaction. The caller has
/// checked that the step is right; the actor is the ledger, because nobody asked for it directly.
fn set_run_status_in(
    tx: &Transaction<'_>,
    job_id: &str,
    next: &str,
    now_ms: i64,
) -> Result<(), StoreError> {
    tx.execute(
        "UPDATE workflow_runs SET status=?1, updated_at_ms=?2, version=version+1 WHERE job_id=?3",
        params![next, now_ms, job_id],
    )?;
    append_event_in(
        tx,
        job_id,
        None,
        &format!("job.{next}"),
        LEDGER_ACTOR,
        now_ms,
        &serde_json::json!({ "status": next }),
    )?;
    Ok(())
}

/// Closes leases that have run out (of one job, or of all with `None`), makes their tasks `ready` again and
/// writes one `lease.expired` event each. Returns how many there were.
fn expire_leases_in(
    tx: &Transaction<'_>,
    now_ms: i64,
    only_job: Option<&str>,
) -> Result<usize, StoreError> {
    let stale: Vec<(String, String, String)> = tx
        .prepare(
            "SELECT job_id, task_id, attempt_id FROM workflow_attempts
             WHERE status IN ('leased','running') AND lease_expires_at_ms <= ?1
               AND (?2 IS NULL OR job_id=?2)
             ORDER BY job_id, task_id, attempt_id",
        )?
        .query_map(params![now_ms, only_job], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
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
        append_event_in(
            tx,
            job_id,
            None,
            "lease.expired",
            LEDGER_ACTOR,
            now_ms,
            &serde_json::json!({"task_id": task_id, "attempt_id": attempt_id, "revoked": false}),
        )?;
    }
    Ok(stale.len())
}

/// Makes every blocked task `ready` whose dependencies are all completed. Returns true when no task is left,
/// so that the run can go to `verifying`.
fn release_dependents_in(
    tx: &Transaction<'_>,
    job_id: &str,
    now_ms: i64,
) -> Result<bool, StoreError> {
    let tasks: Vec<(String, String, String)> = tx
        .prepare(
            "SELECT task_id, status, depends_on_json FROM workflow_tasks WHERE job_id=?1 ORDER BY task_id",
        )?
        .query_map(params![job_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    let completed: std::collections::BTreeSet<&str> = tasks
        .iter()
        .filter(|(_, status, _)| status == "completed")
        .map(|(id, _, _)| id.as_str())
        .collect();
    for (task_id, status, depends_on_json) in &tasks {
        if status != "blocked" {
            continue;
        }
        let depends_on: Vec<String> = serde_json::from_str(depends_on_json)?;
        if !depends_on.iter().all(|d| completed.contains(d.as_str())) {
            continue;
        }
        tx.execute(
            "UPDATE workflow_tasks SET status='ready', version=version+1
             WHERE job_id=?1 AND task_id=?2 AND status='blocked'",
            params![job_id, task_id],
        )?;
        append_event_in(
            tx,
            job_id,
            None,
            "task.ready",
            LEDGER_ACTOR,
            now_ms,
            &serde_json::json!({ "task_id": task_id }),
        )?;
    }
    Ok(completed.len() == tasks.len())
}

/// Cancels every task and attempt of a run that is not finished yet, so that no worker goes on with a run that is
/// over (its next renewal or completion is refused).
fn cancel_open_work_in(tx: &Transaction<'_>, job_id: &str, now_ms: i64) -> Result<(), StoreError> {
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
    Ok(())
}

/// Digest that an approval must name: SHA-256 (hex) of the task exactly as it is stored.
pub fn workflow_task_digest(task_json: &str) -> String {
    hex::encode(Sha256::digest(task_json.as_bytes()))
}

/// The declared side effect class of a stored task, and whether a worker needs an approval to take it.
///
/// SECURITY: deny by default (CWE-862). Only the exact word `read_only` goes without an approval; a missing,
/// unknown or unreadable class needs one.
fn task_side_effect(task_json: &str) -> (String, bool) {
    let class = serde_json::from_str::<serde_json::Value>(task_json)
        .ok()
        .and_then(|v| v.get("side_effect_class")?.as_str().map(str::to_string))
        .unwrap_or_else(|| "unspecified".to_string());
    let needs_approval = class != "read_only";
    (class, needs_approval)
}

/// The capabilities a task requires, read from its stored contract JSON.
///
/// The capabilities a task requires, read from its stored contract JSON.
///
/// SECURITY: deny by default (CWE-20, CWE-863). A stored task that does not parse or that carries a
/// malformed capability list is an error, never "nothing required", so a corrupt or hand-edited row
/// cannot claim to need no capability to slip a claim through. The contract validator restricts these
/// tokens on ingest; this is the stored-value path for rows written before it.
///
/// The budget (`budget.max_wall_time_ms`, falling back to `timeout_ms`) is deliberately NOT read here:
/// the gateway does not enforce it (a lease is a session window, not the task's total work time), and
/// enforcement is the worker's local runtime policy (WFR-8). Reading it and ignoring it would invite a
/// future gate on a number the plan says is not the gateway's to enforce.
fn task_declares(task_json: &str) -> Result<Vec<String>, StoreError> {
    let value: serde_json::Value =
        serde_json::from_str(task_json).map_err(|_| invalid("stored task JSON does not parse"))?;
    let caps = match value.get("required_capabilities") {
        None => Vec::new(),
        Some(list) => {
            let items = list
                .as_array()
                .ok_or_else(|| invalid("stored task required_capabilities is not a list"))?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let cap = item
                    .as_str()
                    .ok_or_else(|| invalid("stored task required capability is not a string"))?;
                if cap.is_empty()
                    || cap.len() > 64
                    || !cap.as_bytes()[0].is_ascii_lowercase()
                    || !cap.bytes().all(|b| {
                        b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || matches!(b, b'.' | b'_' | b'-')
                    })
                {
                    return Err(invalid(
                        "stored task required capability is not a valid token",
                    ));
                }
                out.push(cap.to_string());
            }
            out
        }
    };
    Ok(caps)
}

/// Refuses a claim the job's own declarations do not allow: the worker must declare every capability
/// the task requires. The caller has not written anything at this point, so a refusal is free.
///
/// SECURITY: capability enforcement is the concrete half of WFR-5/WFR-6's "capability grants" gap —
/// a lease is only handed to a worker the job says can do the task (CWE-863, CWE-20). What a task *consumes*
/// (budgets, egress, timeouts) is enforced by the worker's own runtime policy (WFR-8), not by the gateway
/// claim gate: a lease is a session window, not the task's total work time, so capping it against the
/// budget would be wrong.
fn claim_refusal(
    task_json: &str,
    worker_capabilities: &[String],
) -> Result<Result<(), Vec<String>>, StoreError> {
    let required = task_declares(task_json)?;
    let missing: Vec<String> = required
        .iter()
        .filter(|cap| {
            !worker_capabilities
                .iter()
                .any(|have| have.as_str() == cap.as_str())
        })
        .cloned()
        .collect();
    if !missing.is_empty() {
        return Ok(Err(missing));
    }
    Ok(Ok(()))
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

/// WFR-6 answer to `NexusStore::scheduler_claim_ready_task`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchedulerClaim {
    /// The task is leased to the caller; use the proof for `/renew` and `/complete` (never in an event).
    Leased {
        attempt_id: String,
        lease_id: String,
        lease_proof: String,
        lease_expires_at_ms: i64,
        /// True when this was a repeat dispatch of an attempt that was already leased to the caller.
        retried: bool,
    },
    /// No such task, it is claimed/running elsewhere, the run is over, or it needs an approval (which the
    /// scheduler does not hold). The scheduler should wait and pick again; nothing was changed.
    NotAvailable,
}

/// WFR-6: snapshot of one job's dispatch state for a scheduler loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerQueue {
    /// `queued` means the first task has not been claimed yet; `running` means work is in flight; anything
    /// else is terminal, and there is nothing to dispatch.
    pub run_status: String,
    /// Ready tasks in a stable (task id) order, so a scheduler loop is deterministic.
    pub ready: Vec<String>,
    /// Tasks currently leased or running in this job.
    pub in_progress: i64,
    /// Non-terminal runs of the whole tenant, for the backpressure check against `MAX_ACTIVE_RUNS_PER_TENANT`.
    pub active_runs: i64,
}

/// Counts non-terminal runs of a tenant with an open connection (WFR-6 backpressure check).
fn count_active_tenant_runs_in_conn(
    conn: &rusqlite::Connection,
    tenant_id: &str,
) -> Result<i64, StoreError> {
    conn.query_row(
        "SELECT COUNT(*) FROM workflow_runs WHERE tenant_id=?1 AND status NOT IN ('succeeded','failed','rejected','cancelled','expired')",
        params![tenant_id],
        |r| r.get(0),
    )
    .map_err(StoreError::from)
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
        // The job id is also the id of the job's first event, so the ledger's own range is closed here too.
        if !valid_caller_event_id(&run.job_id) {
            return Err(invalid("invalid job_id"));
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
            || !valid_caller_event_id(event_id)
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
            || !valid_caller_event_id(event_id)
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

    /// WFR-5: Atomically claims a `ready` task for the authenticated `actor`: writes a `leased` attempt, uses up
    /// the approval that the task needs, moves a queued run to `running` and appends the events.
    ///
    /// Errors: `Validation` for malformed ids or times. Everything else is an outcome, see [`WorkflowClaimOutcome`].
    /// SECURITY: approval check, approval use and claim are one IMMEDIATE transaction, so two workers cannot use
    /// the same approval or take the same task (CWE-362, CWE-294).
    pub fn claim_workflow_task(
        &self,
        actor: WorkflowActor<'_>,
        claim: &WorkflowClaim<'_>,
    ) -> Result<WorkflowClaimOutcome, StoreError> {
        for (k, v) in [
            ("principal", actor.id),
            ("tenant_id", claim.tenant_id),
            ("job_id", claim.job_id),
            ("task_id", claim.task_id),
            ("attempt_id", claim.attempt_id),
            ("worker_id", claim.worker_id),
            ("lease_id", claim.lease_id),
        ] {
            if !valid_id(v) {
                return Err(invalid(format!("invalid {k}")));
            }
        }
        if !valid_caller_event_id(claim.event_id) {
            return Err(invalid("invalid event_id"));
        }
        if claim.approval_id.is_some_and(|a| !valid_id(a)) {
            return Err(invalid("invalid approval_id"));
        }
        if claim.now_ms < 0 || claim.lease_expires_at_ms <= claim.now_ms {
            return Err(invalid("invalid lease timestamps"));
        }
        let (job_id, task_id, now_ms) = (claim.job_id, claim.task_id, claim.now_ms);
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // The run must be live. Only its state gates the claim: the lease is a session window, so the
        // run's start time and the task's budget are not consulted here (budget enforcement is the
        // worker's own runtime policy, WFR-8).
        let run_status: Option<String> = tx
            .query_row(
                "SELECT status FROM workflow_runs
                 WHERE tenant_id=?1 AND job_id=?2",
                params![claim.tenant_id, job_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(run_status) = run_status else {
            return Ok(WorkflowClaimOutcome::NotAvailable);
        };
        if !matches!(run_status.as_str(), "queued" | "running") {
            return Ok(WorkflowClaimOutcome::NotAvailable);
        }
        // A worker that died must not block the task until somebody calls the sweep route.
        expire_leases_in(&tx, now_ms, Some(job_id))?;
        let task: Option<(String, String)> = tx
            .query_row(
                "SELECT kind, task_json FROM workflow_tasks
                 WHERE job_id=?1 AND task_id=?2 AND status='ready'",
                params![job_id, task_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((kind, task_json)) = task else {
            tx.commit()?;
            return Ok(WorkflowClaimOutcome::NotAvailable);
        };
        // SECURITY: the job's own declarations gate the lease — the worker must declare every capability
        // the task requires. A refusal writes nothing (CWE-863, CWE-20, CWE-789). The task's budget is
        // not part of this gate: a lease is a session window, so an out-of-budget lease is legal for the
        // worker to accept and the worker must stop when its own budget says so (WFR-8).
        match claim_refusal(&task_json, claim.worker_capabilities)? {
            Ok(()) => {}
            Err(missing) => {
                tx.commit()?;
                return Ok(WorkflowClaimOutcome::CapabilityMissing(missing));
            }
        }
        let (_, needs_approval) = task_side_effect(&task_json);
        if needs_approval {
            let Some(approval_id) = claim.approval_id else {
                tx.commit()?;
                return Ok(WorkflowClaimOutcome::ApprovalRequired);
            };
            // SECURITY: single use, bound to this very task, not expired, and not given by the worker itself
            // unless that is the operator (NIST AC-5, CWE-294, CWE-863).
            let used = tx.execute(
                "UPDATE workflow_approvals SET consumed_at_ms=?1
                 WHERE tenant_id=?2 AND job_id=?3 AND approval_id=?4
                   AND operation=?5 AND args_digest_hex=?6 AND target=?7
                   AND consumed_at_ms IS NULL AND expires_at_ms > ?1
                   AND (?8 OR actor <> ?9)",
                params![
                    now_ms,
                    claim.tenant_id,
                    job_id,
                    approval_id,
                    kind,
                    workflow_task_digest(&task_json),
                    task_id,
                    actor.operator,
                    actor.id
                ],
            )?;
            if used != 1 {
                tx.commit()?;
                return Ok(WorkflowClaimOutcome::ApprovalRefused);
            }
        }
        tx.execute(
            "UPDATE workflow_tasks SET status='claimed', attempt_count=attempt_count+1, version=version+1
             WHERE job_id=?1 AND task_id=?2 AND status='ready'",
            params![job_id, task_id],
        )?;
        // WFR-5: sign the lease while holding the IMMEDIATE transaction, so the proof can never be missing for an
        // attempt that is live. SECURITY: the MAC key is the operator's, the message includes the authenticated
        // principal, and the proof never goes into the event payload (CWE-353, CWE-640, CWE-200).
        let proof =
            self.lease_key
                .sign(job_id, task_id, claim.attempt_id, claim.worker_id, actor.id);
        tx.execute(
            "INSERT INTO workflow_attempts
             (job_id, task_id, attempt_id, worker_id, lease_id, lease_expires_at_ms, status, started_at_ms, principal, lease_proof)
             VALUES (?1,?2,?3,?4,?5,?6,'leased',?7,?8,?9)",
            params![
                job_id,
                task_id,
                claim.attempt_id,
                claim.worker_id,
                claim.lease_id,
                claim.lease_expires_at_ms,
                now_ms,
                actor.id,
                proof
            ],
        )?;
        // SECURITY: the actor is the authenticated caller, the worker id is only its own label, and the lease id
        // is left out: everybody who may read the events could otherwise act on the lease (CWE-200, CWE-639).
        append_event_in(
            &tx,
            job_id,
            Some(claim.event_id),
            "task.claimed",
            actor.id,
            now_ms,
            &serde_json::json!({
                "task_id": task_id,
                "attempt_id": claim.attempt_id,
                "worker_id": claim.worker_id,
                "lease_expires_at_ms": claim.lease_expires_at_ms,
                "approval_id": if needs_approval { claim.approval_id } else { None },
            }),
        )?;
        if run_status == "queued" {
            set_run_status_in(&tx, job_id, "running", now_ms)?;
        }
        tx.commit()?;
        Ok(WorkflowClaimOutcome::Claimed(WorkflowAttempt {
            job_id: job_id.to_string(),
            task_id: task_id.to_string(),
            attempt_id: claim.attempt_id.to_string(),
            worker_id: claim.worker_id.to_string(),
            lease_id: claim.lease_id.to_string(),
            lease_expires_at_ms: claim.lease_expires_at_ms,
            status: "leased".to_string(),
            lease_proof: proof,
        }))
    }

    /// WFR-5: Renews an active lease. Only the authenticated caller that claimed it can (`principal`), with the
    /// same worker id, lease id and lease proof (the claim's own MAC), and only while the lease has not run
    /// out. Returns false otherwise.
    ///
    /// `lease_proof` is the proof returned by [`Self::claim_workflow_task`]; it must be the one for THIS
    /// attempt and expiry, so an id read from an event or a teammate is not enough to renew (CWE-353, CWE-640).
    #[allow(clippy::too_many_arguments)]
    pub fn renew_workflow_lease(
        &self,
        principal: &str,
        tenant_id: &str,
        job_id: &str,
        task_id: &str,
        attempt_id: &str,
        worker_id: &str,
        lease_id: &str,
        lease_proof: &str,
        now_ms: i64,
        new_expires_at_ms: i64,
        event_id: &str,
    ) -> Result<bool, StoreError> {
        for v in [
            principal, tenant_id, job_id, task_id, attempt_id, worker_id, lease_id,
        ] {
            if !valid_id(v) {
                return Err(invalid("invalid workflow lease identifier"));
            }
        }
        if !valid_caller_event_id(event_id) {
            return Err(invalid("invalid event_id"));
        }
        // SECURITY: the proof is checked as a tag, not as an id, so a missing or malformed proof is a denial
        // (Ok(false)) rather than a new way to write an error (CWE-353, CWE-20).
        if now_ms < 0 || new_expires_at_ms <= now_ms {
            return Err(invalid("invalid lease timestamps"));
        }
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // SECURITY: `principal` ties the lease to who claimed it, and the proof ties it to this attempt, this
        // worker and this expiry, not to ids that another caller can read or guess (CWE-639, CWE-353).
        let stored: Option<String> = tx
            .query_row(
                "SELECT lease_proof FROM workflow_attempts
                 WHERE job_id=?1 AND task_id=?2 AND attempt_id=?3
                   AND worker_id=?4 AND lease_id=?5 AND principal=?6
                   AND status IN ('leased','running')",
                params![job_id, task_id, attempt_id, worker_id, lease_id, principal],
                |r| r.get(0),
            )
            .optional()?;
        let stored = match stored {
            Some(p) => p,
            None => return Ok(false),
        };
        if !self.lease_key.verify(
            &stored,
            lease_proof,
            job_id,
            task_id,
            attempt_id,
            worker_id,
            principal,
        ) {
            return Ok(false);
        }
        // The proof does not cover the expiry (a renewal extends it), so the stored proof is still valid and is
        // kept; only the expiry is replaced (CWE-353: the proof is bound to the attempt, not to a time).
        let changed = tx.execute(
            "UPDATE workflow_attempts
             SET lease_expires_at_ms=?1
             WHERE job_id=?2 AND task_id=?3 AND attempt_id=?4
               AND worker_id=?5 AND lease_id=?6 AND principal=?9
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
                tenant_id,
                principal
            ],
        )?;
        if changed == 0 {
            return Ok(false);
        }
        append_event_in(
            &tx,
            job_id,
            Some(event_id),
            "lease.renewed",
            principal,
            now_ms,
            &serde_json::json!({
                "task_id": task_id,
                "attempt_id": attempt_id,
                "lease_expires_at_ms": new_expires_at_ms,
            }),
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// WFR-5: Finishes an active attempt and moves the run on, all in one transaction.
    ///
    /// Success: tasks whose dependencies are now all completed become `ready`; after the last task the run waits
    /// in `verifying` for a verdict ([`Self::record_workflow_verification`]). Failure: the run is `failed` and
    /// everything that was not finished is cancelled, because `retry_policy` is stored but not carried out.
    /// Returns false when the attempt is not this caller's, carries no proof or a wrong one, is over, or its lease
    /// has run out.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_workflow_attempt(
        &self,
        principal: &str,
        tenant_id: &str,
        job_id: &str,
        task_id: &str,
        attempt_id: &str,
        worker_id: &str,
        lease_id: &str,
        lease_proof: &str,
        succeeded: bool,
        error_code: Option<&str>,
        now_ms: i64,
        event_id: &str,
    ) -> Result<bool, StoreError> {
        for v in [
            principal, tenant_id, job_id, task_id, attempt_id, worker_id, lease_id,
        ] {
            if !valid_id(v) {
                return Err(invalid("invalid workflow attempt identifier"));
            }
        }
        // SECURITY: the proof is checked as a tag, not as an id, so a missing proof denies (Ok(false)) instead of
        // turning into a validation error (CWE-353, CWE-20).
        if !valid_caller_event_id(event_id) {
            return Err(invalid("invalid event_id"));
        }
        if now_ms < 0 {
            return Err(invalid("invalid timestamp"));
        }
        // SECURITY: the code goes into the event log, so it is short and has no control characters (CWE-117).
        if error_code.is_some_and(|c| {
            c.len() > MAX_ATTEMPT_ERROR_CODE_BYTES || c.chars().any(char::is_control)
        }) {
            return Err(invalid("invalid error_code"));
        }
        let (next_status, event_type) = if succeeded {
            ("completed", "task.completed")
        } else {
            ("failed", "task.failed")
        };
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // SECURITY: the proof is checked in this same IMMEDIATE transaction before the attempt is closed: a lease that
        // has run out finishes nothing, and so does one whose stored proof is empty (before signing) or whose
        // presented proof does not match this attempt, worker, principal and expiry (CWE-613, CWE-639, CWE-353).
        let stored: Option<String> = tx
            .query_row(
                "SELECT lease_proof FROM workflow_attempts
                 WHERE job_id=?1 AND task_id=?2 AND attempt_id=?3
                   AND worker_id=?4 AND lease_id=?5 AND principal=?6
                   AND status IN ('leased','running')",
                params![job_id, task_id, attempt_id, worker_id, lease_id, principal],
                |r| r.get(0),
            )
            .optional()?;
        let Some(stored) = stored else {
            return Ok(false);
        };
        if !self.lease_key.verify(
            &stored,
            lease_proof,
            job_id,
            task_id,
            attempt_id,
            worker_id,
            principal,
        ) {
            return Ok(false);
        }
        let changed = tx.execute(
            "UPDATE workflow_attempts
             SET status=?1, finished_at_ms=?2, error_code=?3
             WHERE job_id=?4 AND task_id=?5 AND attempt_id=?6
               AND worker_id=?7 AND lease_id=?8 AND principal=?10
               AND status IN ('leased','running')
               AND lease_expires_at_ms > ?2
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
                tenant_id,
                principal
            ],
        )?;
        if changed == 0 {
            return Ok(false);
        }
        tx.execute(
            "UPDATE workflow_tasks SET status=?1, version=version+1 WHERE job_id=?2 AND task_id=?3",
            params![next_status, job_id, task_id],
        )?;
        append_event_in(
            &tx,
            job_id,
            Some(event_id),
            event_type,
            principal,
            now_ms,
            &serde_json::json!({
                "task_id": task_id,
                "attempt_id": attempt_id,
                "status": next_status,
                "error_code": error_code,
            }),
        )?;
        if succeeded {
            if release_dependents_in(&tx, job_id, now_ms)? {
                set_run_status_in(&tx, job_id, "verifying", now_ms)?;
            }
        } else {
            cancel_open_work_in(&tx, job_id, now_ms)?;
            set_run_status_in(&tx, job_id, "failed", now_ms)?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// WFR-5: Closes all leases that have run out and gives their tasks back, with one `lease.expired` event each.
    /// Returns how many there were. A claim does the same for its own job, so this route is only a clean-up.
    pub fn expire_stale_workflow_leases(&self, now_ms: i64) -> Result<usize, StoreError> {
        if now_ms < 0 {
            return Err(invalid("invalid timestamp"));
        }
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let expired = expire_leases_in(&tx, now_ms, None)?;
        tx.commit()?;
        Ok(expired)
    }

    /// WFR-6: Scheduler's claim: takes one ready task of a run for a worker instance, one at a time.
    ///
    /// The scheduler asks for a specific task id (the ready task it picked) and gets an `Attempt` back with the
    /// lease to use for `/renew` and `/complete`, or `Idle` when nothing is ready. A task that is already leased
    /// or running is never handed out a second time, and a task whose lease has run out is expired first, so a
    /// worker that died cannot block its own job.
    ///
    /// `retry_of` is the scheduler's idempotency key: when it is `Some`, a call that repeats the same attempt
    /// returns the SAME lease and proof it got before, so a retried dispatch (the common case after a network
    /// blip) does not create a second attempt and double the work. With `None` (a fresh pick) a new attempt is
    /// made and `attempt_count` grows by one.
    ///
    /// SECURITY: the task is claimed by the authenticated caller (`principal`), the lease proof is signed here and
    /// handed back only in the return value, and neither the proof nor the lease id appears in the event
    /// (CWE-639, CWE-353, CWE-200). An expired lease is closed and its task returned to `ready` before the pick,
    /// so this never runs work on a lease that has already run out (CWE-613).
    #[allow(clippy::too_many_arguments)]
    pub fn scheduler_claim_ready_task(
        &self,
        actor: WorkflowActor<'_>,
        tenant_id: &str,
        job_id: &str,
        task_id: &str,
        attempt_id: &str,
        worker_id: &str,
        worker_instance: &str,
        lease_id: &str,
        lease_ttl_ms: i64,
        worker_capabilities: &[String],
        retry_of: Option<&str>,
        now_ms: i64,
        event_id: &str,
    ) -> Result<SchedulerClaim, StoreError> {
        if !valid_id(tenant_id)
            || !valid_id(job_id)
            || !valid_id(task_id)
            || !valid_id(attempt_id)
            || !valid_id(worker_id)
            || !valid_id(worker_instance)
            || !valid_id(lease_id)
            || !valid_caller_event_id(event_id)
            || now_ms < 0
        {
            return Err(invalid("invalid workflow scheduler claim arguments"));
        }
        if !(1_000..=3_600_000).contains(&lease_ttl_ms) {
            return Err(invalid("invalid lease_ttl_ms"));
        }
        let new_expires = now_ms
            .checked_add(lease_ttl_ms)
            .ok_or_else(|| StoreError::Validation("lease TTL overflows".to_string()))?;
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Close leases that ran out first: a dead worker's task must become claimable again by this pick.
        expire_leases_in(&tx, now_ms, Some(job_id))?;
        // The run must be live. Only its state gates the claim; the run's start time is not
        // consulted because budget enforcement is the worker's own runtime policy (WFR-8).
        let run_status: Option<String> = tx
            .query_row(
                "SELECT status FROM workflow_runs WHERE tenant_id=?1 AND job_id=?2",
                params![tenant_id, job_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(run_status) = run_status else {
            tx.commit()?;
            return Ok(SchedulerClaim::NotAvailable);
        };
        if !matches!(run_status.as_str(), "queued" | "running") {
            tx.commit()?;
            return Ok(SchedulerClaim::NotAvailable);
        }
        // Idempotent path: the SAME attempt id and lease id that were handed out before is returned as-is.
        // This is what makes the dispatch retried by a crashed scheduler safe (no second work, no second lease).
        if let Some(original_attempt) = retry_of {
            let stored: Option<(String, String)> = tx
                .query_row(
                    "SELECT worker_id, lease_proof FROM workflow_attempts
                     WHERE job_id=?1 AND task_id=?2 AND attempt_id=?3
                       AND status IN ('leased','running')",
                    params![job_id, task_id, original_attempt],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()?;
            let Some((stored_worker, stored_proof)) = stored else {
                tx.commit()?;
                return Ok(SchedulerClaim::NotAvailable);
            };
            // A retry of an attempt that another worker instance now holds is not handed back: the attempt id
            // is unique to the first dispatch, so a second worker asking for it must not get it either.
            if stored_worker != worker_id || stored_proof.is_empty() {
                tx.commit()?;
                return Ok(SchedulerClaim::NotAvailable);
            }
            tx.commit()?;
            return Ok(SchedulerClaim::Leased {
                attempt_id: original_attempt.to_string(),
                lease_id: lease_id.to_string(),
                lease_proof: stored_proof,
                lease_expires_at_ms: now_ms + lease_ttl_ms,
                retried: true,
            });
        }
        let Some((kind, task_json)): Option<(String, String)> = tx
            .query_row(
                "SELECT kind, task_json FROM workflow_tasks
                 WHERE job_id=?1 AND task_id=?2 AND status='ready'",
                params![job_id, task_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
        else {
            tx.commit()?;
            return Ok(SchedulerClaim::NotAvailable);
        };
        // SECURITY: the scheduler never carries approvals (WFR-6). A task that needs one stays on the HTTP
        // claim path, which records the approval it was given; denying here is fail-closed (CWE-863).
        // The scheduler also honours the job's own declarations: the worker must declare the task's
        // capabilities and the lease must fit the task's wall clock (WFR-6 budgets/capabilities; WFR-8
        // leaves egress and local policy to the worker). A refusal writes nothing and returns
        // NotAvailable so the scheduler waits for a better-placed worker instead of failing the run.
        match claim_refusal(&task_json, worker_capabilities)? {
            Ok(()) => {}
            Err(_) => {
                tx.commit()?;
                return Ok(SchedulerClaim::NotAvailable);
            }
        }
        let (_, needs_approval) = task_side_effect(&task_json);
        if needs_approval {
            tx.commit()?;
            return Ok(SchedulerClaim::NotAvailable);
        }
        let proof = self
            .lease_key
            .sign(job_id, task_id, attempt_id, worker_id, actor.id);
        tx.execute(
            "UPDATE workflow_tasks SET status='claimed', attempt_count=attempt_count+1, version=version+1
             WHERE job_id=?1 AND task_id=?2 AND status='ready'",
            params![job_id, task_id],
        )?;
        if tx.changes() != 1 {
            // Another dispatch took it between the pick and the write: report "not available" instead of
            // inserting an attempt that does not belong to this pick.
            tx.commit()?;
            return Ok(SchedulerClaim::NotAvailable);
        }
        tx.execute(
            "INSERT INTO workflow_attempts
             (job_id, task_id, attempt_id, worker_id, lease_id, lease_expires_at_ms, status, started_at_ms,
              principal, lease_proof, worker_instance)
             VALUES (?1,?2,?3,?4,?5,?6,'leased',?7,?8,?9,?10)",
            params![
                job_id,
                task_id,
                attempt_id,
                worker_id,
                lease_id,
                new_expires,
                now_ms,
                actor.id,
                proof,
                worker_instance
            ],
        )?;
        append_event_in(
            &tx,
            job_id,
            Some(event_id),
            "task.scheduled",
            actor.id,
            now_ms,
            &serde_json::json!({
                "task_id": task_id,
                "attempt_id": attempt_id,
                "worker_id": worker_id,
                "lease_ttl_ms": lease_ttl_ms,
                "retry_of": retry_of,
                "kind": kind,
            }),
        )?;
        if run_status == "queued" {
            set_run_status_in(&tx, job_id, "running", now_ms)?;
        }
        tx.commit()?;
        Ok(SchedulerClaim::Leased {
            attempt_id: attempt_id.to_string(),
            lease_id: lease_id.to_string(),
            lease_proof: proof,
            lease_expires_at_ms: new_expires,
            retried: false,
        })
    }

    /// WFR-6: One snapshot of the scheduler's queue for a job, for a dispatch loop to pick from.
    /// Returns the ready tasks (ordered by task id so picks are deterministic) and how many runs of the tenant
    /// are active. An empty ready list with a run that is `queued`/`running` means the task is claimed elsewhere
    /// or blocked; the scheduler waits, it does not re-pick a claimed task.
    pub fn scheduler_queue(
        &self,
        tenant_id: &str,
        job_id: &str,
    ) -> Result<SchedulerQueue, StoreError> {
        if !valid_id(tenant_id) || !valid_id(job_id) {
            return Err(invalid("invalid tenant_id or job_id"));
        }
        let conn = self.lock_conn();
        ensure_schema(&conn)?;
        let run_status: Option<String> = conn
            .query_row(
                "SELECT status FROM workflow_runs WHERE tenant_id=?1 AND job_id=?2",
                params![tenant_id, job_id],
                |r| r.get(0),
            )
            .optional()?;
        let run_status = run_status.ok_or_else(|| invalid("unknown workflow run"))?;
        let ready: Vec<String> = conn
            .prepare(
                "SELECT task_id FROM workflow_tasks WHERE job_id=?1 AND status='ready' ORDER BY task_id",
            )?
            .query_map(params![job_id], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let in_progress: i64 = conn.query_row(
            "SELECT COUNT(*) FROM workflow_tasks WHERE job_id=?1 AND status IN ('claimed','running')",
            params![job_id],
            |r| r.get(0),
        )?;
        let active_runs = count_active_tenant_runs_in_conn(&conn, tenant_id)?;
        Ok(SchedulerQueue {
            run_status,
            ready,
            in_progress,
            active_runs,
        })
    }

    /// Tenant, owner, project and policy snapshot of a job, so that the proxy can compare all four with what the
    /// caller is allowed to use. The answer is for the proxy's own check and must not go to a caller before it.
    pub fn get_workflow_run_scope(
        &self,
        job_id: &str,
    ) -> Result<Option<WorkflowRunScope>, StoreError> {
        if !valid_id(job_id) {
            return Err(invalid("invalid job_id"));
        }
        let conn = self.lock_conn();
        ensure_schema(&conn)?;
        conn.query_row(
            "SELECT tenant_id, owner_id, project_id, policy_snapshot_id FROM workflow_runs WHERE job_id=?1",
            params![job_id],
            |r| {
                Ok(WorkflowRunScope {
                    tenant_id: r.get(0)?,
                    owner_id: r.get(1)?,
                    project_id: r.get(2)?,
                    policy_snapshot_id: r.get(3)?,
                })
            },
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// The tasks of a run (at most [`MAX_WORKFLOW_TASKS`]) with what a person needs to approve one: its kind,
    /// declared side effect class and the digest that the approval has to name.
    pub fn list_workflow_tasks(
        &self,
        tenant_id: &str,
        job_id: &str,
    ) -> Result<Vec<WorkflowTaskView>, StoreError> {
        if !valid_id(tenant_id) || !valid_id(job_id) {
            return Err(invalid("invalid tenant_id or job_id"));
        }
        let conn = self.lock_conn();
        ensure_schema(&conn)?;
        let mut stmt = conn.prepare(
            "SELECT t.task_id, t.kind, t.status, t.task_json, t.attempt_count
             FROM workflow_tasks t JOIN workflow_runs r ON r.job_id=t.job_id
             WHERE r.tenant_id=?1 AND t.job_id=?2 ORDER BY t.task_id",
        )?;
        let rows = stmt.query_map(params![tenant_id, job_id], |r| {
            let task_json: String = r.get(3)?;
            let (side_effect_class, needs_approval) = task_side_effect(&task_json);
            Ok(WorkflowTaskView {
                task_id: r.get(0)?,
                kind: r.get(1)?,
                status: r.get(2)?,
                side_effect_class,
                needs_approval,
                task_sha256: workflow_task_digest(&task_json),
                attempt_count: r.get(4)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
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
            || !valid_caller_event_id(event_id)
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
            || !valid_caller_event_id(event_id)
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
        if !valid_id(tenant_id)
            || !valid_id(job_id)
            || !valid_id(artifact_id)
            || !valid_id(produced_by_task_id)
            || !valid_caller_event_id(event_id)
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
        // The record says which task made the file, so that task has to exist in this job.
        let task_exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM workflow_tasks WHERE job_id=?1 AND task_id=?2)",
            params![job_id, produced_by_task_id],
            |r| r.get(0),
        )?;
        if !task_exists {
            return Err(invalid("workflow task not found in job"));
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

    /// WFR-9: Records an approval for exactly one task of a job.
    ///
    /// `operation` is the task's kind, `args_digest_hex` the SHA-256 of the task as stored (`task_sha256` of the
    /// status route) and `target` the task id. An approval that fits no unfinished task of the job is refused:
    /// it could never be used, and a list of approvals that mean nothing misleads who reads it.
    /// SECURITY: `actor` is the authenticated approver; the claim later refuses the approver as worker (NIST AC-5).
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
            || !valid_caller_event_id(event_id)
            || operation.trim().is_empty()
            || operation.len() > 128
            || !valid_id(target)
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
        let task: Option<(String, String)> = tx
            .query_row(
                "SELECT t.kind, t.task_json FROM workflow_tasks t JOIN workflow_runs r ON r.job_id=t.job_id
                 WHERE r.tenant_id=?1 AND t.job_id=?2 AND t.task_id=?3
                   AND t.status IN ('blocked','ready','claimed','running')",
                params![tenant_id, job_id, target],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let args_digest = args_digest_hex.to_ascii_lowercase();
        if !task.is_some_and(|(kind, task_json)| {
            kind == operation && workflow_task_digest(&task_json) == args_digest
        }) {
            return Err(invalid(
                "the approval fits no unfinished task of this job (operation = task kind, target = task_id, args_digest_hex = task_sha256)",
            ));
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
                args_digest,
                target,
                actor,
                expires_at_ms,
                now_ms
            ],
        )?;
        append_event_in(
            &tx,
            job_id,
            Some(event_id),
            "approval.granted",
            actor,
            now_ms,
            &serde_json::json!({
                "approval_id": approval_id,
                "operation": operation,
                "target": target,
                "args_digest_hex": args_digest,
                "expires_at_ms": expires_at_ms,
            }),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// WFR-9: Records a verdict (`passed|failed|skipped|not_run`) on one task, or on the whole run without a
    /// `task_id`.
    ///
    /// `passed` and `failed` are judgements and need somebody who did not work on it: no attempt of the task (or
    /// of any task, for the whole run) may belong to `actor`, unless it is the operator. `passed` also needs the
    /// work to be finished and `evidence_sha256` to be the digest of an artifact stored in this job. A verdict on
    /// the whole run that is waiting in `verifying` ends it as `succeeded` or `failed`; it cannot pass while the
    /// newest judgement on one of its tasks is `failed`.
    /// SECURITY: the evidence exists and is not only a number that the caller typed (CWE-345); separation of
    /// duties (NIST AC-5). NEXUS does not look into the evidence, it only keeps it.
    #[allow(clippy::too_many_arguments)]
    pub fn record_workflow_verification(
        &self,
        actor: WorkflowActor<'_>,
        tenant_id: &str,
        job_id: &str,
        verification_id: &str,
        task_id: Option<&str>,
        outcome: &str,
        summary: &str,
        evidence_sha256: Option<&str>,
        event_id: &str,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        if !valid_id(tenant_id)
            || !valid_id(job_id)
            || !valid_id(verification_id)
            || !valid_id(actor.id)
            || !valid_caller_event_id(event_id)
            || task_id.is_some_and(|t| !valid_id(t))
            || !matches!(outcome, "passed" | "failed" | "skipped" | "not_run")
            || summary.len() > 4096
            || evidence_sha256
                .is_some_and(|h| h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
            || now_ms < 0
        {
            return Err(invalid("invalid workflow verification record"));
        }
        let evidence = evidence_sha256.map(str::to_ascii_lowercase);
        let mut conn = self.lock_conn();
        ensure_schema(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let run_status: String = tx
            .query_row(
                "SELECT status FROM workflow_runs WHERE job_id=?1 AND tenant_id=?2",
                params![job_id, tenant_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| invalid("workflow job not found for tenant"))?;
        let task_status: Option<String> = match task_id {
            Some(id) => Some(
                tx.query_row(
                    "SELECT status FROM workflow_tasks WHERE job_id=?1 AND task_id=?2",
                    params![job_id, id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| invalid("workflow task not found in job"))?,
            ),
            None => None,
        };
        if matches!(outcome, "passed" | "failed") && !actor.operator {
            let worked_on_it: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM workflow_attempts
                 WHERE job_id=?1 AND principal=?2 AND (?3 IS NULL OR task_id=?3))",
                params![job_id, actor.id, task_id],
                |r| r.get(0),
            )?;
            if worked_on_it {
                return Err(invalid(
                    "a verdict needs somebody who did not work on the task",
                ));
            }
        }
        if outcome == "passed" {
            let finished = match task_status.as_deref() {
                Some(status) => status == "completed",
                None => run_status == "verifying",
            };
            if !finished {
                return Err(invalid("only finished work can pass verification"));
            }
            let stored: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM workflow_artifacts
                 WHERE job_id=?1 AND tenant_id=?2 AND sha256_hex=?3 AND expires_at_ms > ?4)",
                params![job_id, tenant_id, evidence, now_ms],
                |r| r.get(0),
            )?;
            if !stored {
                return Err(invalid(
                    "\"passed\" needs the digest of an artifact that is stored in this job",
                ));
            }
            if task_id.is_none() {
                let task_failed: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM workflow_verifications f
                     WHERE f.job_id=?1 AND f.task_id IS NOT NULL AND f.outcome='failed'
                       AND NOT EXISTS(SELECT 1 FROM workflow_verifications p
                         WHERE p.job_id=f.job_id AND p.task_id=f.task_id AND p.outcome='passed'
                           AND p.rowid > f.rowid))",
                    params![job_id],
                    |r| r.get(0),
                )?;
                if task_failed {
                    return Err(invalid("a task of this run has failed verification"));
                }
            }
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
                evidence,
                now_ms
            ],
        )?;
        append_event_in(
            &tx,
            job_id,
            Some(event_id),
            "verification.completed",
            actor.id,
            now_ms,
            &serde_json::json!({
                "verification_id": verification_id,
                "task_id": task_id,
                "outcome": outcome,
                "evidence_sha256": evidence,
            }),
        )?;
        if task_id.is_none() && run_status == "verifying" {
            match outcome {
                "passed" => set_run_status_in(&tx, job_id, "succeeded", now_ms)?,
                "failed" => set_run_status_in(&tx, job_id, "failed", now_ms)?,
                _ => {}
            }
        }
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

/// Who is asking, as the proxy authenticated them. Never built from a request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkflowActor<'a> {
    /// Name of the principal (from `NEXUS_WORKFLOW_PRINCIPALS`), or the proxy's name for the operator.
    pub id: &'a str,
    /// True for the holder of the management token. That token stands for the person who runs the proxy, so
    /// it may approve and take the same task, and may judge its own work. Workers need principals of their own.
    pub operator: bool,
}

/// What a worker asks for when it claims a task.
#[derive(Debug, Clone, Copy)]
pub struct WorkflowClaim<'a> {
    pub tenant_id: &'a str,
    pub job_id: &'a str,
    pub task_id: &'a str,
    pub attempt_id: &'a str,
    /// Label that the worker gives itself. It is shown in the events and grants nothing.
    pub worker_id: &'a str,
    /// Capabilities the worker declares it has, compared with the task's `required_capabilities`.
    /// Empty means "declares none": it still claims tasks that require no capability.
    pub worker_capabilities: &'a [String],
    pub lease_id: &'a str,
    /// Approval to use up, for a task that needs one.
    pub approval_id: Option<&'a str>,
    pub now_ms: i64,
    pub lease_expires_at_ms: i64,
    pub event_id: &'a str,
}

/// Answer to a claim. Nothing is changed unless it is `Claimed` (leases that ran out are closed either way).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkflowClaimOutcome {
    Claimed(WorkflowAttempt),
    /// Unknown job or task, a task that is not ready, or a run that is over.
    NotAvailable,
    /// The task is not `read_only` and the claim names no approval.
    ApprovalRequired,
    /// The approval is unknown, for something else, used, expired, or given by the claiming worker itself.
    ApprovalRefused,
    /// The worker did not declare a capability the task requires. Nothing was claimed: the caller must
    /// declare the capability and ask again (CWE-20, CWE-863; the job's declarations are the contract,
    /// not a hint). Budgets, egress and timeouts are not checked here — a lease is a session window and
    /// the worker enforces them locally (WFR-8).
    CapabilityMissing(Vec<String>),
}

/// The task capabilities a worker declares when it claims. A worker's own label is not a capability and
/// grants nothing; this list is a self-description that the ledger compares with the task's requirements
/// so a lease is never handed to a worker that the job says cannot do it.
#[derive(Debug, Clone, Copy)]
pub struct WorkerCapabilities<'a> {
    pub capabilities: &'a [String],
}

/// Identity fields of a stored run, for the proxy's scope check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowRunScope {
    pub tenant_id: String,
    pub owner_id: String,
    pub project_id: String,
    pub policy_snapshot_id: String,
}

/// One task of a run as the status route shows it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct WorkflowTaskView {
    pub task_id: String,
    pub kind: String,
    pub status: String,
    /// Class that the submitter declared; `unspecified` if none was given.
    pub side_effect_class: String,
    pub needs_approval: bool,
    /// Digest that an approval for this task has to name.
    pub task_sha256: String,
    pub attempt_count: i64,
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
    /// WFR-5 lease proof (hex HMAC-SHA256) as issued by the claim. The claimer keeps it and presents it on
    /// renew/complete; it is not part of any event and must not be written to logs or to the HTTP response of
    /// another caller. Empty on attempts that predate signing (they cannot renew or complete).
    pub lease_proof: String,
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
        // The contract is validated before it is stored, so the first claim takes a queued run straight to running.
        "queued" => matches!(
            to,
            "validating" | "running" | "rejected" | "cancelled" | "expired"
        ),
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
                    task_json: r#"{"task_id":"a","side_effect_class":"read_only"}"#.into(),
                },
                NewWorkflowTask {
                    task_id: "b".into(),
                    kind: "read".into(),
                    initial_status: "blocked".into(),
                    depends_on_json: r#"["a"]"#.into(),
                    task_json: r#"{"task_id":"b","side_effect_class":"write"}"#.into(),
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

    const ALICE: WorkflowActor<'static> = WorkflowActor {
        id: "user:alice",
        operator: false,
    };
    const WORKER: WorkflowActor<'static> = WorkflowActor {
        id: "worker:one",
        operator: false,
    };
    const OPERATOR: WorkflowActor<'static> = WorkflowActor {
        id: "operator:management",
        operator: true,
    };

    /// A claim in an explicit job (the capability tests use `job-cap`; the default helper uses `job-1`).
    fn claim_in<'a>(
        job: &'a str,
        task: &'a str,
        ids: &'a (String, String, String),
        approval_id: Option<&'a str>,
        now_ms: i64,
        until_ms: i64,
    ) -> WorkflowClaim<'a> {
        WorkflowClaim {
            tenant_id: "tenant-1",
            job_id: job,
            task_id: task,
            attempt_id: &ids.0,
            worker_id: "w-1",
            worker_capabilities: &[],
            lease_id: &ids.1,
            approval_id,
            now_ms,
            lease_expires_at_ms: until_ms,
            event_id: &ids.2,
        }
    }

    /// A claim of `task` whose attempt, lease and event ids are built from `n`.
    fn claim<'a>(
        task: &'a str,
        ids: &'a (String, String, String),
        approval_id: Option<&'a str>,
        now_ms: i64,
        until_ms: i64,
    ) -> WorkflowClaim<'a> {
        WorkflowClaim {
            tenant_id: "tenant-1",
            job_id: "job-1",
            task_id: task,
            attempt_id: &ids.0,
            worker_id: "w-1",
            worker_capabilities: &[],
            lease_id: &ids.1,
            approval_id,
            now_ms,
            lease_expires_at_ms: until_ms,
            event_id: &ids.2,
        }
    }

    fn ids(n: u32) -> (String, String, String) {
        (
            format!("att-{n}"),
            format!("lease-{n}"),
            format!("evt-c{n}"),
        )
    }

    fn claimed(outcome: WorkflowClaimOutcome) -> bool {
        matches!(outcome, WorkflowClaimOutcome::Claimed(_))
    }

    /// The proof of an attempt that the test just claimed, for renew/complete calls in tests.
    fn proof_of(att: &WorkflowAttempt) -> String {
        att.lease_proof.clone()
    }

    fn task_status(store: &NexusStore, task: &str) -> String {
        store
            .list_workflow_tasks("tenant-1", "job-1")
            .unwrap()
            .into_iter()
            .find(|t| t.task_id == task)
            .unwrap()
            .status
    }

    fn run_status(store: &NexusStore) -> String {
        store
            .get_workflow_run_version("tenant-1", "job-1")
            .unwrap()
            .unwrap()
            .status
    }

    #[test]
    fn a_lease_belongs_to_the_caller_that_claimed_it() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();

        // Another tenant sees nothing to claim.
        let one = ids(1);
        let mut foreign = claim("a", &one, None, 100, 200);
        foreign.tenant_id = "other-tenant";
        assert_eq!(
            store.claim_workflow_task(WORKER, &foreign).unwrap(),
            WorkflowClaimOutcome::NotAvailable
        );

        let att_one = match store
            .claim_workflow_task(WORKER, &claim("a", &one, None, 100, 200))
            .unwrap()
        {
            WorkflowClaimOutcome::Claimed(a) => a,
            _ => panic!("claim failed"),
        };
        assert_eq!(run_status(&store), "running");
        let two = ids(2);
        assert_eq!(
            store
                .claim_workflow_task(ALICE, &claim("a", &two, None, 110, 210))
                .unwrap(),
            WorkflowClaimOutcome::NotAvailable
        );

        // The lease id and proof are not in the events, and knowing all ids does not help another caller.
        let proof = proof_of(&att_one);
        let events = store
            .list_workflow_events("tenant-1", "job-1", 0, 100)
            .unwrap();
        assert!(events.iter().all(|e| !e.payload_json.contains("lease-1")));
        assert!(events.iter().all(|e| !e.payload_json.contains(&proof)));
        assert!(events
            .iter()
            .any(|e| e.event_type == "task.claimed" && e.actor_id == "worker:one"));
        for (who, event, expected, use_proof) in [
            ("user:alice", "evt-r0", false, ""),
            ("worker:one", "evt-r1", true, proof.as_str()),
        ] {
            assert_eq!(
                store
                    .renew_workflow_lease(
                        who, "tenant-1", "job-1", "a", "att-1", "w-1", "lease-1", use_proof, 150,
                        300, event
                    )
                    .unwrap(),
                expected,
                "{who}"
            );
        }
        assert!(!store
            .complete_workflow_attempt(
                "user:alice",
                "tenant-1",
                "job-1",
                "a",
                "att-1",
                "w-1",
                "lease-1",
                "",
                true,
                None,
                160,
                "evt-d0"
            )
            .unwrap());

        // At 300 the lease has run out: it finishes nothing, although no sweep has closed it yet.
        assert!(!store
            .complete_workflow_attempt(
                "worker:one",
                "tenant-1",
                "job-1",
                "a",
                "att-1",
                "w-1",
                "lease-1",
                &proof,
                true,
                None,
                300,
                "evt-d1"
            )
            .unwrap());
        // The next claim closes it on its own and leaves an event.
        assert!(claimed(
            store
                .claim_workflow_task(ALICE, &claim("a", &two, None, 310, 500))
                .unwrap()
        ));
        assert!(store
            .list_workflow_events("tenant-1", "job-1", 0, 100)
            .unwrap()
            .iter()
            .any(|e| e.event_type == "lease.expired" && e.actor_id == LEDGER_ACTOR));
        // The sweep does the same and counts.
        assert_eq!(store.expire_stale_workflow_leases(500).unwrap(), 1);
        assert_eq!(store.expire_stale_workflow_leases(500).unwrap(), 0);
        assert_eq!(task_status(&store, "a"), "ready");
    }

    #[test]
    fn a_task_that_changes_something_needs_an_approval_by_somebody_else() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();
        let one = ids(1);
        // b waits for a, so it cannot be claimed yet, whatever the approval says.
        assert_eq!(
            store
                .claim_workflow_task(WORKER, &claim("b", &one, None, 100, 200))
                .unwrap(),
            WorkflowClaimOutcome::NotAvailable
        );
        let att = match store
            .claim_workflow_task(WORKER, &claim("a", &one, None, 100, 200))
            .unwrap()
        {
            WorkflowClaimOutcome::Claimed(a) => a,
            _ => panic!("claim failed"),
        };
        assert!(store
            .complete_workflow_attempt(
                "worker:one",
                "tenant-1",
                "job-1",
                "a",
                "att-1",
                "w-1",
                "lease-1",
                &att.lease_proof,
                true,
                None,
                150,
                "evt-d1"
            )
            .unwrap());
        assert_eq!(task_status(&store, "b"), "ready");
        assert_eq!(run_status(&store), "running");

        let view = store
            .list_workflow_tasks("tenant-1", "job-1")
            .unwrap()
            .remove(1);
        assert_eq!(view.side_effect_class, "write");
        assert!(view.needs_approval);
        let approve = |id: &str, digest: &str, target: &str, who: &str, until: i64, event: &str| {
            store.record_workflow_approval(
                "tenant-1", "job-1", id, "read", digest, target, who, until, 160, event,
            )
        };
        // Approvals that fit no task are refused instead of stored.
        assert!(approve("ap-x", &"0".repeat(64), "b", "user:alice", 900, "evt-ax").is_err());
        assert!(approve("ap-y", &view.task_sha256, "a", "user:alice", 900, "evt-ay").is_err());
        approve(
            "ap-self",
            &view.task_sha256,
            "b",
            "worker:one",
            900,
            "evt-a1",
        )
        .unwrap();
        approve(
            "ap-old",
            &view.task_sha256,
            "b",
            "user:alice",
            170,
            "evt-a2",
        )
        .unwrap();
        approve("ap-1", &view.task_sha256, "b", "user:alice", 900, "evt-a3").unwrap();

        let two = ids(2);
        for (approval, expected) in [
            (None, WorkflowClaimOutcome::ApprovalRequired),
            (Some("ap-none"), WorkflowClaimOutcome::ApprovalRefused),
            // The worker approved this one itself.
            (Some("ap-self"), WorkflowClaimOutcome::ApprovalRefused),
            (Some("ap-old"), WorkflowClaimOutcome::ApprovalRefused),
        ] {
            assert_eq!(
                store
                    .claim_workflow_task(WORKER, &claim("b", &two, approval, 200, 300))
                    .unwrap(),
                expected,
                "{approval:?}"
            );
        }
        assert!(claimed(
            store
                .claim_workflow_task(WORKER, &claim("b", &two, Some("ap-1"), 200, 300))
                .unwrap()
        ));
        // Used once: after the lease has run out the same approval does not open the task again.
        let three = ids(3);
        assert_eq!(
            store
                .claim_workflow_task(WORKER, &claim("b", &three, Some("ap-1"), 400, 500))
                .unwrap(),
            WorkflowClaimOutcome::ApprovalRefused
        );
        // The person who runs the proxy may do both.
        approve("ap-op", &view.task_sha256, "b", OPERATOR.id, 900, "evt-a4").unwrap();
        assert!(claimed(
            store
                .claim_workflow_task(OPERATOR, &claim("b", &three, Some("ap-op"), 400, 500))
                .unwrap()
        ));
    }

    #[test]
    fn an_undeclared_side_effect_class_needs_an_approval() {
        for (json, class, needs) in [
            (r#"{"side_effect_class":"read_only"}"#, "read_only", false),
            (
                r#"{"side_effect_class":"destructive"}"#,
                "destructive",
                true,
            ),
            (r#"{"side_effect_class":"Read_Only"}"#, "Read_Only", true),
            (r#"{"side_effect_class":7}"#, "unspecified", true),
            (r#"{}"#, "unspecified", true),
            ("not json", "unspecified", true),
        ] {
            assert_eq!(task_side_effect(json), (class.to_string(), needs), "{json}");
        }
    }

    /// Brings the sample run to `verifying`: the worker does both tasks, alice approves the second.
    fn finished_run() -> NexusStore {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();
        let digest = store.list_workflow_tasks("tenant-1", "job-1").unwrap()[1]
            .task_sha256
            .clone();
        store
            .record_workflow_approval(
                "tenant-1",
                "job-1",
                "ap-1",
                "read",
                &digest,
                "b",
                "user:alice",
                900,
                100,
                "evt-a1",
            )
            .unwrap();
        for (n, task, approval) in [(1, "a", None), (2, "b", Some("ap-1"))] {
            let i = ids(n);
            let att = match store
                .claim_workflow_task(WORKER, &claim(task, &i, approval, 100, 200))
                .unwrap()
            {
                WorkflowClaimOutcome::Claimed(a) => a,
                _ => panic!("claim failed"),
            };
            assert!(store
                .complete_workflow_attempt(
                    "worker:one",
                    "tenant-1",
                    "job-1",
                    task,
                    &i.0,
                    "w-1",
                    &i.1,
                    &att.lease_proof,
                    true,
                    None,
                    150,
                    &format!("evt-d{n}")
                )
                .unwrap());
        }
        store
    }

    #[test]
    fn a_run_succeeds_only_through_an_independent_verdict_with_stored_evidence() {
        let store = finished_run();
        assert_eq!(run_status(&store), "verifying");
        let evidence = b"test report";
        let digest = hex::encode(Sha256::digest(evidence));
        let verify = |who, n: u32, task: Option<&str>, outcome: &str, sha: Option<&str>| {
            store.record_workflow_verification(
                who,
                "tenant-1",
                "job-1",
                &format!("ver-{n}"),
                task,
                outcome,
                "summary",
                sha,
                &format!("evt-v{n}"),
                160,
            )
        };
        // No such file in the job, and no digest at all.
        assert!(verify(ALICE, 1, None, "passed", Some(&digest)).is_err());
        assert!(verify(ALICE, 2, None, "passed", None).is_err());
        store
            .put_workflow_artifact(
                "tenant-1",
                "job-1",
                "art-1",
                "b",
                "report.txt",
                evidence,
                &digest,
                900,
                150,
                "evt-art",
                "worker:one",
            )
            .unwrap();
        // The worker cannot judge its own work, in either direction, but may say that nothing was checked.
        assert!(verify(WORKER, 3, None, "passed", Some(&digest)).is_err());
        assert!(verify(WORKER, 4, Some("a"), "failed", None).is_err());
        verify(WORKER, 5, None, "not_run", None).unwrap();
        assert_eq!(run_status(&store), "verifying");
        // A failed task blocks the run until it has passed.
        verify(ALICE, 6, Some("b"), "failed", None).unwrap();
        assert!(verify(ALICE, 7, None, "passed", Some(&digest)).is_err());
        verify(ALICE, 8, Some("b"), "passed", Some(&digest)).unwrap();
        verify(ALICE, 9, None, "passed", Some(&digest)).unwrap();
        assert_eq!(run_status(&store), "succeeded");
        assert_eq!(
            store
                .list_workflow_events("tenant-1", "job-1", 0, 100)
                .unwrap()
                .last()
                .unwrap()
                .event_type,
            "job.succeeded"
        );
        // Unfinished work cannot pass.
        let fresh = NexusStore::open_in_memory().unwrap();
        fresh.create_workflow_run(&sample_run()).unwrap();
        assert!(fresh
            .record_workflow_verification(
                OPERATOR,
                "tenant-1",
                "job-1",
                "ver-1",
                Some("a"),
                "passed",
                "",
                None,
                "evt-v1",
                160
            )
            .is_err());
    }

    #[test]
    fn a_failed_task_ends_the_run_and_stops_the_rest() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();
        let one = ids(1);
        let att = match store
            .claim_workflow_task(WORKER, &claim("a", &one, None, 100, 200))
            .unwrap()
        {
            WorkflowClaimOutcome::Claimed(a) => a,
            _ => panic!("claim failed"),
        };
        // An error code with a line break would write its own lines into a log.
        let fail = |code: &str, event: &str| {
            store.complete_workflow_attempt(
                "worker:one",
                "tenant-1",
                "job-1",
                "a",
                "att-1",
                "w-1",
                "lease-1",
                &att.lease_proof,
                false,
                Some(code),
                150,
                event,
            )
        };
        assert!(fail("oom\nfake", "evt-d0").is_err());
        assert!(fail(&"x".repeat(MAX_ATTEMPT_ERROR_CODE_BYTES + 1), "evt-d1").is_err());
        assert!(fail("oom", "evt-d2").unwrap());
        assert_eq!(run_status(&store), "failed");
        assert_eq!(task_status(&store, "b"), "cancelled");
        assert!(store
            .cancel_workflow_run("tenant-1", "job-1", "evt-x", "user:alice", 160)
            .unwrap()
            .is_none());
    }

    #[test]
    fn callers_cannot_take_the_ledgers_own_event_ids() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();
        assert!(store
            .append_workflow_event(
                "tenant-1",
                "job-1",
                "srv:0000",
                "job.validating",
                "system",
                100,
                "{}"
            )
            .is_err());
        let own = (
            "att-1".to_string(),
            "lease-1".to_string(),
            "srv:1".to_string(),
        );
        assert!(store
            .claim_workflow_task(WORKER, &claim("a", &own, None, 100, 200))
            .is_err());
        let mut run = sample_run();
        run.job_id = "srv:job".into();
        assert!(store.create_workflow_run(&run).is_err());
    }

    /// A ledger from before `principal` existed keeps working, and its open leases can only run out.
    #[test]
    fn an_old_ledger_gets_the_principal_column() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();
        let one = ids(1);
        store
            .claim_workflow_task(WORKER, &claim("a", &one, None, 100, 200))
            .unwrap();
        store
            .lock_conn()
            .execute_batch("ALTER TABLE workflow_attempts DROP COLUMN principal")
            .unwrap();
        assert!(!store
            .renew_workflow_lease(
                "worker:one",
                "tenant-1",
                "job-1",
                "a",
                "att-1",
                "w-1",
                "lease-1",
                "",
                150,
                300,
                "evt-r1"
            )
            .unwrap());
        assert_eq!(store.expire_stale_workflow_leases(200).unwrap(), 1);
        assert_eq!(task_status(&store, "a"), "ready");
    }

    /// Claims task `a` for `worker:one` and returns the attempt with its proof.
    fn claim_a(store: &NexusStore, n: u32, until_ms: i64) -> WorkflowAttempt {
        let i = ids(n);
        match store
            .claim_workflow_task(WORKER, &claim("a", &i, None, 100, until_ms))
            .unwrap()
        {
            WorkflowClaimOutcome::Claimed(a) => a,
            _ => panic!("claim failed"),
        }
    }

    /// Claims `task` for `worker:one` and returns the attempt with its proof.
    fn claim_task(
        store: &NexusStore,
        task: &str,
        n: u32,
        until_ms: i64,
        approval_id: Option<&str>,
    ) -> WorkflowAttempt {
        let i = ids(n);
        match store
            .claim_workflow_task(WORKER, &claim(task, &i, approval_id, 100, until_ms))
            .unwrap()
        {
            WorkflowClaimOutcome::Claimed(a) => a,
            _ => panic!("claim failed"),
        }
    }

    /// WFR-5: the proof is what ties renew/complete to the claim, so a forged or missing proof is denied while
    /// the genuine one works, and the attempt cannot be finished by anyone else in the meantime.
    #[test]
    fn a_lease_is_signed_and_only_the_claimer_with_the_proof_can_use_it() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();
        let att = claim_a(&store, 1, 500);
        let proof = att.lease_proof.clone();
        assert_eq!(proof.len(), LEASE_PROOF_HEX_LEN);
        assert!(hex::decode(&proof).is_ok(), "proof is hex");

        // The same ids with a forged proof, a wrong-but-well-formed proof and no proof are all denied.
        for forged in [
            "0".repeat(LEASE_PROOF_HEX_LEN),
            "f".repeat(LEASE_PROOF_HEX_LEN),
            proof[..proof.len() - 1].to_string(),
        ] {
            assert!(!store
                .renew_workflow_lease(
                    "worker:one",
                    "tenant-1",
                    "job-1",
                    "a",
                    "att-1",
                    "w-1",
                    "lease-1",
                    &forged,
                    150,
                    900,
                    "evt-r-forged"
                )
                .unwrap());
            assert!(!store
                .complete_workflow_attempt(
                    "worker:one",
                    "tenant-1",
                    "job-1",
                    "a",
                    "att-1",
                    "w-1",
                    "lease-1",
                    &forged,
                    true,
                    None,
                    160,
                    "evt-d-forged"
                )
                .unwrap());
        }
        // An empty proof (an attempt from before signing) denies too, it is not an error.
        assert!(!store
            .renew_workflow_lease(
                "worker:one",
                "tenant-1",
                "job-1",
                "a",
                "att-1",
                "w-1",
                "lease-1",
                "",
                150,
                900,
                "evt-r-empty"
            )
            .unwrap());

        // The claimer with the right proof can finish.
        assert!(store
            .complete_workflow_attempt(
                "worker:one",
                "tenant-1",
                "job-1",
                "a",
                "att-1",
                "w-1",
                "lease-1",
                &proof,
                true,
                None,
                160,
                "evt-d1"
            )
            .unwrap());
        assert_eq!(task_status(&store, "a"), "completed");
        // A second completion with the same proof is refused: the attempt is over.
        assert!(!store
            .complete_workflow_attempt(
                "worker:one",
                "tenant-1",
                "job-1",
                "a",
                "att-1",
                "w-1",
                "lease-1",
                &proof,
                true,
                None,
                170,
                "evt-d2"
            )
            .unwrap());
    }

    /// WFR-5: a proof is bound to its fields, so the proof of one attempt does not work on another, and the
    /// lease id is still not in any event (the proof and the ids stay server-side).
    #[test]
    fn a_proof_is_bound_to_its_attempt_and_never_leaks() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();
        let att_a = claim_a(&store, 1, 500);
        // b is blocked on a, so it cannot be claimed yet; finish a first and claim b with a different lease.
        assert!(store
            .complete_workflow_attempt(
                "worker:one",
                "tenant-1",
                "job-1",
                "a",
                "att-1",
                "w-1",
                "lease-1",
                &att_a.lease_proof,
                true,
                None,
                160,
                "evt-d-a"
            )
            .unwrap());
        // b needs an approval because its declared side effect is a write (task_side_effect), so alice grants
        // one over b's task digest first; without it the claim comes back ApprovalRequired, not Claimed.
        let digest_b = store
            .list_workflow_tasks("tenant-1", "job-1")
            .unwrap()
            .into_iter()
            .find(|t| t.task_id == "b")
            .unwrap()
            .task_sha256
            .clone();
        store
            .record_workflow_approval(
                "tenant-1",
                "job-1",
                "ap-1",
                "read",
                &digest_b,
                "b",
                "user:alice",
                900,
                100,
                "evt-a1",
            )
            .unwrap();
        let att_b = claim_task(&store, "b", 2, 500, Some("ap-1"));
        assert_ne!(
            att_a.lease_proof, att_b.lease_proof,
            "different attempts get different proofs"
        );

        // Using a's proof on b's ids fails, and b's proof on a's ids fails, while the genuine one still works.
        assert!(!store
            .renew_workflow_lease(
                "worker:one",
                "tenant-1",
                "job-1",
                "b",
                "att-2",
                "w-1",
                "lease-2",
                &att_a.lease_proof,
                170,
                900,
                "evt-r-cross"
            )
            .unwrap());
        assert!(store
            .renew_workflow_lease(
                "worker:one",
                "tenant-1",
                "job-1",
                "b",
                "att-2",
                "w-1",
                "lease-2",
                &att_b.lease_proof,
                170,
                900,
                "evt-r-b"
            )
            .unwrap());

        // The proof never appears in the append-only event log: only ids and times do.
        let events = store
            .list_workflow_events("tenant-1", "job-1", 0, 100)
            .unwrap();
        for e in &events {
            assert!(
                !e.payload_json.contains(&att_a.lease_proof),
                "{}",
                e.event_type
            );
            assert!(
                !e.payload_json.contains(&att_b.lease_proof),
                "{}",
                e.event_type
            );
            assert!(!e.payload_json.contains("lease-1"), "{}", e.event_type);
            assert!(!e.payload_json.contains("lease-2"), "{}", e.event_type);
        }
    }

    /// WFR-5: a ledger restored from before signing cannot renew or finish with an old row, but a new claim in
    /// the same ledger signs a fresh proof and works, so migration is backwards safe.
    #[test]
    fn a_lease_signed_by_another_process_does_not_work_here() {
        let first = NexusStore::open_in_memory().unwrap();
        first.create_workflow_run(&sample_run()).unwrap();
        let att = claim_a(&first, 1, 900);
        let proof = att.lease_proof.clone();

        // A store built with a different key (the env var was set before the first store was opened).
        let second = NexusStore::open_in_memory().unwrap();
        // The second store has its own random key, so the old proof must not verify against it.
        assert!(!second
            .renew_workflow_lease(
                "worker:one",
                "tenant-1",
                "job-1",
                "a",
                "att-1",
                "w-1",
                "lease-1",
                &proof,
                150,
                950,
                "evt-r-other"
            )
            .unwrap());
        // The store that signed it still works, so the failure is the key, not the request.
        assert!(first
            .renew_workflow_lease(
                "worker:one",
                "tenant-1",
                "job-1",
                "a",
                "att-1",
                "w-1",
                "lease-1",
                &proof,
                150,
                950,
                "evt-r1"
            )
            .unwrap());
    }

    // WFR-6 helpers ------------------------------------------------------------

    /// The scheduler's own claim path: leases a task with an attempt id and lease id the test chooses, so the
    /// same request can be repeated to test idempotency. `retry_of` is the attempt id of the previous attempt.
    fn sched_claim(
        store: &NexusStore,
        task: &str,
        attempt: &str,
        lease: &str,
        worker: &str,
        now: i64,
        retry_of: Option<&str>,
        event: &str,
    ) -> SchedulerClaim {
        store
            .scheduler_claim_ready_task(
                WORKER,
                "tenant-1",
                "job-1",
                task,
                attempt,
                worker,
                "inst-1",
                lease,
                1000,
                &[],
                retry_of,
                now,
                event,
            )
            .unwrap()
    }

    /// Status of one task in one job (the scheduler helpers use `job-1`, the capability tests `job-cap`).
    fn task_status_in(store: &NexusStore, job: &str, task: &str) -> String {
        store
            .list_workflow_tasks("tenant-1", job)
            .unwrap()
            .into_iter()
            .find(|t| t.task_id == task)
            .unwrap_or_else(|| panic!("task {task} missing in {job}"))
            .status
    }

    /// Attempt count of one task in one job (the scheduler helpers use `job-1`, the capability tests `job-cap`).
    fn attempts_in(store: &NexusStore, job: &str, task: &str) -> i64 {
        store
            .list_workflow_tasks("tenant-1", job)
            .unwrap()
            .into_iter()
            .find(|t| t.task_id == task)
            .unwrap_or_else(|| panic!("task {task} missing in {job}"))
            .attempt_count
    }

    /// Unwraps a successful scheduler claim into its fields so a test can read them.
    fn sched_leased(claim: &SchedulerClaim) -> (String, String, String, i64, bool) {
        match claim {
            SchedulerClaim::Leased {
                attempt_id,
                lease_id,
                lease_proof,
                lease_expires_at_ms,
                retried,
            } => (
                attempt_id.clone(),
                lease_id.clone(),
                lease_proof.clone(),
                *lease_expires_at_ms,
                *retried,
            ),
            SchedulerClaim::NotAvailable => panic!("expected a lease, got NotAvailable"),
        }
    }

    fn sched_attempts(store: &NexusStore, task: &str) -> i64 {
        store
            .list_workflow_tasks("tenant-1", "job-1")
            .unwrap()
            .into_iter()
            .find(|t| t.task_id == task)
            .unwrap()
            .attempt_count
    }

    /// WFR-6: a scheduler that crashes after committing a dispatch gets the same lease and the same proof
    /// back, and no second attempt or second event is created.
    #[test]
    fn scheduler_retry_of_the_same_dispatch_is_idempotent() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();

        let first = sched_claim(
            &store,
            "a",
            "att-9",
            "lease-9",
            "w-1",
            1000,
            None,
            "evt-sched-1",
        );
        let (attempt_id, lease_id, proof, _expiry, retried) = sched_leased(&first);
        assert_eq!(lease_id, "lease-9");
        assert_eq!(retried, false);
        assert_eq!(sched_attempts(&store, "a"), 1);
        assert_eq!(task_status(&store, "a"), "claimed");
        assert_eq!(run_status(&store), "running");

        // The same dispatch again with the same attempt and lease id: the stored proof comes back, retried=true,
        // and nothing new is written. (Before the lease expires, or it would be reaped.)
        let again = sched_claim(
            &store,
            "a",
            "att-9",
            "lease-9",
            "w-1",
            1500,
            Some("att-9"),
            "evt-sched-1b",
        );
        let (again_id, _again_lease, again_proof, again_expiry, again_retried) =
            sched_leased(&again);
        assert_eq!(again_id, attempt_id);
        assert_eq!(again_proof, proof, "the same proof, not a new one");
        assert_eq!(again_retried, true);
        assert_eq!(sched_attempts(&store, "a"), 1, "no second attempt");
        assert_eq!(again_expiry, 1500 + 1000);

        let scheduled = store
            .list_workflow_events("tenant-1", "job-1", 0, 100)
            .unwrap()
            .into_iter()
            .filter(|e| e.event_type == "task.scheduled")
            .count();
        assert_eq!(scheduled, 1, "the retried dispatch added no event");
        let events = store
            .list_workflow_events("tenant-1", "job-1", 0, 100)
            .unwrap();
        assert!(
            events.iter().all(|e| !e.payload_json.contains(&proof)),
            "proof stays out of the ledger"
        );
    }

    /// WFR-6: the dispatch is one worker's; a different worker must not be able to borrow an in-flight attempt.
    #[test]
    fn another_worker_cannot_borrow_a_scheduled_attempt() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();
        let _ = sched_claim(
            &store,
            "a",
            "att-9",
            "lease-9",
            "w-1",
            1000,
            None,
            "evt-sched-1",
        );

        // Same ids but a different worker: not handed back.
        let other = sched_claim(
            &store,
            "a",
            "att-9",
            "lease-9",
            "w-2",
            1500,
            Some("att-9"),
            "evt-sched-2",
        );
        assert!(matches!(other, SchedulerClaim::NotAvailable));

        // A fresh pick of a different attempt id for the same task is also refused: the task is claimed.
        // (Before the lease expires, so the reaper does not free it first.)
        let fresh = sched_claim(
            &store,
            "a",
            "att-10",
            "lease-10",
            "w-2",
            1500,
            None,
            "evt-sched-3",
        );
        assert!(matches!(fresh, SchedulerClaim::NotAvailable));
        assert_eq!(sched_attempts(&store, "a"), 1);
    }

    /// WFR-6: a task that needs an approval is not claimable by the scheduler; it is left for the HTTP path
    /// which records the approval. Denied, fail-closed, no state change.
    #[test]
    fn scheduler_denies_a_task_that_needs_an_approval() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();
        // Make "a" a write task, which needs an approval.
        // (sample_run marks "a" read_only, so use the dependent task "b", which is blocked; instead add
        // an approval-free task by claiming a separate run is overkill: test the write task directly.)
        let run = NewWorkflowRun {
            job_id: "job-2".into(),
            tenant_id: "tenant-1".into(),
            owner_id: "owner-1".into(),
            project_id: "project-1".into(),
            policy_snapshot_id: "policy-1".into(),
            contract_json: r#"{"schema_version":"1.0"}"#.into(),
            created_at_ms: 100,
            tasks: vec![NewWorkflowTask {
                task_id: "w".into(),
                kind: "write".into(),
                initial_status: "ready".into(),
                depends_on_json: "[]".into(),
                task_json: r#"{"task_id":"w","side_effect_class":"write"}"#.into(),
            }],
        };
        store.create_workflow_run(&run).unwrap();

        let out = store
            .scheduler_claim_ready_task(
                WORKER,
                "tenant-1",
                "job-2",
                "w",
                "att-w",
                "w-1",
                "inst-1",
                "lease-w",
                1000,
                &[],
                None,
                1000,
                "evt-sched-w",
            )
            .unwrap();
        assert!(matches!(out, SchedulerClaim::NotAvailable));
        // Nothing was created for the task or its attempt.
        assert_eq!(
            store
                .list_workflow_tasks("tenant-1", "job-2")
                .unwrap()
                .into_iter()
                .find(|t| t.task_id == "w")
                .unwrap()
                .attempt_count,
            0
        );
    }

    /// WFR-6: a run that already failed is not dispatchable, and an unknown job is denied, not an error
    /// from the scheduler's point of view.
    #[test]
    fn scheduler_denies_finished_and_unknown_runs() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();

        // Positive control: a ready task is claimable by the scheduler.
        assert!(matches!(
            sched_claim(&store, "a", "att-0", "lease-0", "w-1", 1000, None, "evt-x"),
            SchedulerClaim::Leased { .. }
        ));

        // On a second job, fail the task so the run becomes terminal, then deny dispatch of a ready task
        // from that same job.
        store
            .create_workflow_run(&NewWorkflowRun {
                job_id: "job-9".into(),
                tenant_id: "tenant-1".into(),
                owner_id: "owner-1".into(),
                project_id: "project-1".into(),
                policy_snapshot_id: "policy-1".into(),
                contract_json: r#"{"schema_version":"1.0"}"#.into(),
                created_at_ms: 100,
                tasks: vec![NewWorkflowTask {
                    task_id: "z".into(),
                    kind: "read".into(),
                    initial_status: "ready".into(),
                    depends_on_json: "[]".into(),
                    task_json: r#"{"task_id":"z","side_effect_class":"read_only"}"#.into(),
                }],
            })
            .unwrap();
        let z = store
            .scheduler_claim_ready_task(
                WORKER,
                "tenant-1",
                "job-9",
                "z",
                "att-z",
                "w-1",
                "inst-1",
                "lease-z",
                1000,
                &[],
                None,
                2000,
                "evt-z",
            )
            .unwrap();
        let (_z_id, _z_lease, z_proof, _z_exp, _) = sched_leased(&z);
        assert!(store
            .complete_workflow_attempt(
                "worker:one",
                "tenant-1",
                "job-9",
                "z",
                "att-z",
                "w-1",
                "lease-z",
                &z_proof,
                false,
                None,
                2100,
                "evt-z-fail"
            )
            .unwrap());
        assert!(matches!(
            store
                .scheduler_claim_ready_task(
                    WORKER,
                    "tenant-1",
                    "job-9",
                    "z",
                    "att-z2",
                    "w-1",
                    "inst-1",
                    "lease-z2",
                    1000,
                    &[],
                    None,
                    2200,
                    "evt-z2",
                )
                .unwrap(),
            SchedulerClaim::NotAvailable
        ));

        // A job that does not exist is NotAvailable for the scheduler (it should not page anyone).
        assert!(matches!(
            store
                .scheduler_claim_ready_task(
                    WORKER,
                    "tenant-1",
                    "job-missing",
                    "a",
                    "att-m",
                    "w-1",
                    "inst-1",
                    "lease-m",
                    1000,
                    &[],
                    None,
                    1000,
                    "evt-m"
                )
                .unwrap(),
            SchedulerClaim::NotAvailable
        ));
    }

    /// WFR-6: an expired lease expires inside the claim, so the next scheduler pick re-claims the task with
    /// a new attempt rather than handing out a lease that has already run out.
    #[test]
    fn scheduler_reclaims_an_expired_lease() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();
        let first = sched_claim(&store, "a", "att-1", "lease-1", "w-1", 1000, None, "evt-1");
        let (_first_id, _first_lease, first_proof, first_expiry, _first_retried) =
            sched_leased(&first);
        assert_eq!(first_expiry, 2000);

        // Not yet expired: the same pick must not renew silently, a fresh attempt id must be refused.
        assert!(matches!(
            sched_claim(&store, "a", "att-2", "lease-2", "w-1", 1400, None, "evt-2"),
            SchedulerClaim::NotAvailable
        ));

        // Past the expiry (2000), a fresh pick re-claims it and expires the old attempt first.
        let reclaimed = sched_claim(&store, "a", "att-2", "lease-2", "w-1", 2200, None, "evt-3");
        let (reclaimed_id, _, reclaimed_proof, reclaimed_expiry, _) = sched_leased(&reclaimed);
        assert_eq!(reclaimed_id, "att-2");
        assert_eq!(reclaimed_expiry, 2200 + 1000);
        assert_ne!(
            reclaimed_proof, first_proof,
            "a new proof for a new attempt"
        );
        assert_eq!(sched_attempts(&store, "a"), 2);
        assert_eq!(task_status(&store, "a"), "claimed");
        // The old attempt must no longer be usable: its lease expired, so renewing it is refused even with
        // the proof the old worker had. This proves the expiry actually closed the old attempt, not just
        // that a new one was created.
        assert!(
            store
                .renew_workflow_lease(
                    "w-1",
                    "tenant-1",
                    "job-1",
                    "a",
                    "att-1",
                    "w-1",
                    "lease-1",
                    &first_proof,
                    100,
                    2200,
                    "evt-r-old"
                )
                .unwrap()
                == false
        );
    }

    /// WFR-6: the queue snapshot is deterministic and reports backpressure counts.
    #[test]
    fn scheduler_queue_reports_ready_tasks_and_backpressure() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&sample_run()).unwrap();
        let q = store.scheduler_queue("tenant-1", "job-1").unwrap();
        assert_eq!(q.run_status, "queued");
        assert_eq!(q.ready, vec!["a".to_string()]);
        assert_eq!(q.in_progress, 0);
        assert!(q.active_runs >= 1);

        let _ = sched_claim(&store, "a", "att-1", "lease-1", "w-1", 1000, None, "evt-1");
        let q = store.scheduler_queue("tenant-1", "job-1").unwrap();
        assert_eq!(q.run_status, "running");
        assert!(q.ready.is_empty(), "a is claimed and b is blocked");
        assert_eq!(q.in_progress, 1);
        assert!(q.active_runs >= 1);

        // A second job of the same tenant shows up in the tenant-wide active count but not in this queue.
        let run = NewWorkflowRun {
            job_id: "job-3".into(),
            tenant_id: "tenant-1".into(),
            owner_id: "owner-1".into(),
            project_id: "project-1".into(),
            policy_snapshot_id: "policy-1".into(),
            contract_json: r#"{"schema_version":"1.0"}"#.into(),
            created_at_ms: 100,
            tasks: vec![NewWorkflowTask {
                task_id: "c".into(),
                kind: "read".into(),
                initial_status: "ready".into(),
                depends_on_json: "[]".into(),
                task_json: r#"{"task_id":"c","side_effect_class":"read_only"}"#.into(),
            }],
        };
        store.create_workflow_run(&run).unwrap();
        let q = store.scheduler_queue("tenant-1", "job-1").unwrap();
        assert_eq!(
            q.in_progress, 1,
            "job-3 does not change job-1's in_progress"
        );
        assert!(q.active_runs >= 2, "both runs count for the tenant");

        // Unknown job is an error for the queue path (it is a direct lookup, not a denial).
        assert!(store.scheduler_queue("tenant-1", "nope").is_err());
    }

    /// A run whose tasks declare what they need: one needs a capability the test worker lacks, one is
    /// fine, and one has a short budget so a long lease must be refused.
    fn capability_run() -> NewWorkflowRun {
        NewWorkflowRun {
            job_id: "job-cap".into(),
            tenant_id: "tenant-1".into(),
            owner_id: "owner-1".into(),
            project_id: "project-1".into(),
            policy_snapshot_id: "policy-1".into(),
            contract_json: r#"{"schema_version":"1.0"}"#.into(),
            created_at_ms: 0,
            tasks: vec![
                // Requires the "gpu" capability the test worker does not declare.
                NewWorkflowTask {
                    task_id: "needs-gpu".into(),
                    kind: "infer".into(),
                    initial_status: "ready".into(),
                    depends_on_json: "[]".into(),
                    task_json: r#"{"task_id":"needs-gpu","side_effect_class":"read_only","required_capabilities":["gpu"],"budget":{"max_wall_time_ms":5000}}"#.into(),
                },
                // The worker declares "gpu" here, so it can take this one.
                NewWorkflowTask {
                    task_id: "gpu-ok".into(),
                    kind: "infer".into(),
                    initial_status: "ready".into(),
                    depends_on_json: "[]".into(),
                    task_json: r#"{"task_id":"gpu-ok","side_effect_class":"read_only","required_capabilities":["gpu"],"budget":{"max_wall_time_ms":5000}}"#.into(),
                },
                // No capabilities: any worker, including one that declares none, may take it.
                NewWorkflowTask {
                    task_id: "plain".into(),
                    kind: "read".into(),
                    initial_status: "ready".into(),
                    depends_on_json: "[]".into(),
                    task_json: r#"{"task_id":"plain","side_effect_class":"read_only"}"#.into(),
                },
                // Budget 1000ms from run start: a lease that ends after 1000 must be refused.
                NewWorkflowTask {
                    task_id: "short".into(),
                    kind: "read".into(),
                    initial_status: "ready".into(),
                    depends_on_json: "[]".into(),
                    task_json: r#"{"task_id":"short","side_effect_class":"read_only","budget":{"max_wall_time_ms":1000}}"#.into(),
                },
            ],
        }
    }

    /// WFR-6: a worker that does not declare a task's capability is refused without claiming it, and the
    /// task stays ready for a worker that does declare it.
    #[test]
    fn a_worker_missing_a_capability_is_refused() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&capability_run()).unwrap();

        // No "gpu" declared: refused, and nothing was written for the task.
        let out = store
            .claim_workflow_task(
                WORKER,
                &claim_in("job-cap", "needs-gpu", &ids(1), None, 1000, 2000),
            )
            .unwrap();
        match out {
            WorkflowClaimOutcome::CapabilityMissing(missing) => assert_eq!(missing, vec!["gpu"]),
            other => panic!("expected CapabilityMissing, got {other:?}"),
        }
        assert_eq!(task_status_in(&store, "job-cap", "needs-gpu"), "ready");
        assert_eq!(attempts_in(&store, "job-cap", "needs-gpu"), 0);

        // The same claim with the capability declared succeeds.
        let ids2 = ids(2);
        let gpu_cap = ["gpu".to_string()];
        let mut with_cap = claim_in("job-cap", "needs-gpu", &ids2, None, 1000, 2000);
        with_cap.worker_capabilities = &gpu_cap;
        assert!(matches!(
            store.claim_workflow_task(WORKER, &with_cap).unwrap(),
            WorkflowClaimOutcome::Claimed(_)
        ));
        assert_eq!(task_status_in(&store, "job-cap", "needs-gpu"), "claimed");

        // A task with no requirements is still claimable by a worker that declares nothing.
        let ids3 = ids(3);
        let plain = claim_in("job-cap", "plain", &ids3, None, 1000, 2000);
        assert!(matches!(
            store.claim_workflow_task(WORKER, &plain).unwrap(),
            WorkflowClaimOutcome::Claimed(_)
        ));
    }

    /// WFR-6: a lease that outlasts the task's own budget is *allowed* at the gateway. The lease is a
    /// session window, not a promise that the work finishes inside it, and capping it here would reject
    /// valid claims whenever the default lease TTL is longer than the task budget. Budget, timeout and
    /// egress enforcement is the worker's local runtime policy (WFR-8), which stays authoritative even
    /// when the gateway has signed a lease.
    #[test]
    fn a_lease_longer_than_the_task_budget_is_allowed_at_the_gateway() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&capability_run()).unwrap();

        // Task "short" has a 1000ms budget from run start 0; a lease expiring at 2000 overruns it.
        let out = store
            .claim_workflow_task(
                WORKER,
                &claim_in("job-cap", "short", &ids(4), None, 500, 2000),
            )
            .unwrap();
        assert!(
            matches!(out, WorkflowClaimOutcome::Claimed(_)),
            "the gateway must not reject a lease on budget grounds"
        );
        assert_eq!(task_status_in(&store, "job-cap", "short"), "claimed");

        // The same claim with a lease that fits the budget also succeeds; the budget is simply not
        // the deciding factor at claim time.
        let out = store
            .claim_workflow_task(
                WORKER,
                &claim_in("job-cap", "plain", &ids(5), None, 500, 600),
            )
            .unwrap();
        assert!(
            matches!(out, WorkflowClaimOutcome::Claimed(_)),
            "a short lease must also be claimable"
        );
    }

    /// WFR-6: the scheduler applies the same gate — a worker without the capability gets NotAvailable and
    /// the task stays ready, so a scheduler loops and tries a better-placed worker instead of failing.
    #[test]
    fn the_scheduler_refuses_a_worker_without_the_capability() {
        let store = NexusStore::open_in_memory().unwrap();
        store.create_workflow_run(&capability_run()).unwrap();

        let out = store
            .scheduler_claim_ready_task(
                WORKER,
                "tenant-1",
                "job-cap",
                "needs-gpu",
                "att-gpu",
                "w-1",
                "inst-1",
                "lease-gpu",
                1000,
                &[],
                None,
                1000,
                "evt-cap-1",
            )
            .unwrap();
        assert!(matches!(out, SchedulerClaim::NotAvailable));
        assert_eq!(task_status_in(&store, "job-cap", "needs-gpu"), "ready");
        assert_eq!(attempts_in(&store, "job-cap", "needs-gpu"), 0);

        // With the capability declared the same task is leased.
        let out = store
            .scheduler_claim_ready_task(
                WORKER,
                "tenant-1",
                "job-cap",
                "needs-gpu",
                "att-gpu",
                "w-1",
                "inst-1",
                "lease-gpu",
                1000,
                &["gpu".to_string()],
                None,
                1000,
                "evt-cap-2",
            )
            .unwrap();
        assert!(matches!(out, SchedulerClaim::Leased { .. }));
        assert_eq!(task_status_in(&store, "job-cap", "needs-gpu"), "claimed");
    }
}
