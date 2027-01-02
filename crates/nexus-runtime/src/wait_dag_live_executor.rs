// =============================================================================
// File: crates/nexus-runtime/src/wait_dag_live_executor.rs
// Purpose: Wave N2+N3 live non-interrupting parallel `WaitDAG` coordinator
//          (`WAIT-06..10`), `Black-Hole v7.1` physics telemetry evaluator
//          (`NXH-PROD-03/04`), and `NTI-69` raw-action-first approval binding
//          (`NXH-ENT-03`). Conforms directly to
//          `docs/standards/fixtures/cross-language-contracts-v1.json`.
// Security: CWE-20 (bounded IDs, durations, finite floats), CWE-400 (<= 32
//           parallel active timers, <= 128 subtasks), CCR-1 (skipping
//           `interrupts_foreground: true` branches), CWE-209/CWE-532 (digest-
//           bound raw actions without secret leakage).
// =============================================================================

//! Live non-interrupting parallel `WaitDAG` executor & cross-language contracts.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::wait_dag_scheduler::{
    ParallelSubtask, WaitStateEnvelopeV1, WaitTimerSpec, MAX_PARALLEL_TIMERS_PER_SESSION,
    MAX_SUBTASKS_PER_PLAN, MAX_WAIT_TIMER_SECS, WAIT_STATE_SCHEMA_V1,
};

/// Default empirical M/G/1 service-time squared coefficient of variation (`Black-Hole v7.1`).
pub const MG1_CS2_DEFAULT: f64 = 5.06;
/// M/G/1 utilization saturation knee where `429 Retry-After` load-shedding engages.
pub const RHO_LOAD_SHED_THRESHOLD: f64 = 0.80;
/// Minimum free OS RAM floor in MiB (`FLM-05`).
pub const MIN_FREE_OS_RAM_MIB: u64 = 1_024;
/// Minimum NVMe write-buffer floor in GiB (`DRV-13`).
pub const NVME_MIN_WRITE_BUFFER_GIB: u64 = 16;

/// Result of advancing the live `WaitDAG` coordinator by one tick or event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveDispatchOutcome {
    pub selected_subtask_id: Option<String>,
    pub active_timer_ids: Vec<String>,
    pub woken_timer_ids: Vec<String>,
    pub expired_timer_ids: Vec<String>,
    pub skipped_interrupting: usize,
    pub stalls_llm_generation: bool,
}

/// Versioned on-disk DTO for a single [`WaitDagLiveExecutor`] session (`NXH-W7-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitDagExecutorDiskV1 {
    pub session_id: String,
    pub timers: Vec<WaitTimerSpec>,
    pub subtasks: Vec<ParallelSubtask>,
}

/// Stateful, non-interrupting multi-timer `WaitDAG` execution coordinator (`WAIT-06..10`).
#[derive(Debug, Clone)]
pub struct WaitDagLiveExecutor {
    session_id: String,
    timers: BTreeMap<String, WaitTimerSpec>,
    subtasks: BTreeMap<String, ParallelSubtask>,
}

fn valid_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl WaitDagLiveExecutor {
    /// Creates an empty coordinator for `session_id`.
    pub fn new(session_id: impl Into<String>) -> Result<Self, String> {
        let session_id = session_id.into();
        if !valid_id(&session_id) {
            return Err("invalid_session_id".to_string());
        }
        Ok(Self {
            session_id,
            timers: BTreeMap::new(),
            subtasks: BTreeMap::new(),
        })
    }

    /// Registers a parallel timer (`1..=900 s` cap, max `32` active timers per session).
    pub fn add_timer(&mut self, timer: WaitTimerSpec) -> Result<(), String> {
        if !valid_id(&timer.timer_id) {
            return Err("invalid_timer_id".to_string());
        }
        if timer.duration_secs == 0 {
            return Err("duration_must_be_positive".to_string());
        }
        if timer.duration_secs > MAX_WAIT_TIMER_SECS {
            return Err("duration_exceeds_max_900s".to_string());
        }
        if timer.remaining_secs > timer.duration_secs {
            return Err("remaining_exceeds_duration".to_string());
        }
        let active_count = self.timers.values().filter(|t| t.active).count();
        let replacing_active = self
            .timers
            .get(&timer.timer_id)
            .is_some_and(|prev| prev.active);
        if timer.active && !replacing_active && active_count >= MAX_PARALLEL_TIMERS_PER_SESSION {
            return Err("parallel_timer_limit_exceeded_32".to_string());
        }
        self.timers.insert(timer.timer_id.clone(), timer);
        Ok(())
    }

    /// Registers a subtask (`<= 128` subtasks per session).
    pub fn add_subtask(&mut self, subtask: ParallelSubtask) -> Result<(), String> {
        if !valid_id(&subtask.subtask_id) {
            return Err("invalid_subtask_id".to_string());
        }
        if !self.subtasks.contains_key(&subtask.subtask_id)
            && self.subtasks.len() >= MAX_SUBTASKS_PER_PLAN
        {
            return Err("subtask_limit_exceeded_128".to_string());
        }
        self.subtasks.insert(subtask.subtask_id.clone(), subtask);
        Ok(())
    }

    /// Marks a subtask completed so downstream DAG dependencies unlock.
    pub fn mark_completed(&mut self, subtask_id: &str) -> Result<(), String> {
        let s = self
            .subtasks
            .get_mut(subtask_id)
            .ok_or_else(|| "unknown_subtask_id".to_string())?;
        s.completed = true;
        Ok(())
    }

    /// Advances all active timers by `elapsed_secs`, fires early `wake_on` event
    /// cancellations, and selects the highest-priority unblocked `CCR-1`-safe
    /// sibling route without stalling generation.
    pub fn advance_and_dispatch(
        &mut self,
        elapsed_secs: u64,
        fired_events: &[&str],
    ) -> LiveDispatchOutcome {
        let event_set: BTreeSet<&str> = fired_events.iter().copied().collect();
        let mut woken_timer_ids = Vec::new();
        let mut expired_timer_ids = Vec::new();

        for timer in self.timers.values_mut() {
            if !timer.active {
                continue;
            }
            if timer
                .wake_on
                .iter()
                .any(|ev| event_set.contains(ev.as_str()))
            {
                timer.active = false;
                timer.remaining_secs = 0;
                woken_timer_ids.push(timer.timer_id.clone());
                continue;
            }
            timer.remaining_secs = timer.remaining_secs.saturating_sub(elapsed_secs);
            if timer.remaining_secs == 0 {
                timer.active = false;
                expired_timer_ids.push(timer.timer_id.clone());
            }
        }

        let active_timer_ids: Vec<String> = self
            .timers
            .values()
            .filter(|t| t.active)
            .map(|t| t.timer_id.clone())
            .collect();
        let active_set: BTreeSet<&str> = active_timer_ids.iter().map(String::as_str).collect();
        let completed_set: BTreeSet<&str> = self
            .subtasks
            .values()
            .filter(|s| s.completed)
            .map(|s| s.subtask_id.as_str())
            .collect();

        let mut skipped_interrupting = 0usize;
        let mut best: Option<&ParallelSubtask> = None;

        for task in self.subtasks.values() {
            if task.completed {
                continue;
            }
            if !task
                .depends_on
                .iter()
                .all(|dep| completed_set.contains(dep.as_str()))
            {
                continue;
            }
            if task
                .blocked_by_timers
                .iter()
                .any(|tid| active_set.contains(tid.as_str()))
            {
                continue;
            }
            if task.interrupts_foreground {
                skipped_interrupting += 1;
                continue;
            }
            best = match best {
                None => Some(task),
                Some(cur) => {
                    if task.priority > cur.priority
                        || (task.priority == cur.priority && task.subtask_id < cur.subtask_id)
                    {
                        Some(task)
                    } else {
                        Some(cur)
                    }
                }
            };
        }

        LiveDispatchOutcome {
            selected_subtask_id: best.map(|t| t.subtask_id.clone()),
            active_timer_ids,
            woken_timer_ids,
            expired_timer_ids,
            skipped_interrupting,
            stalls_llm_generation: false,
        }
    }

    /// Exports a portable `nexus.wait_state.v1` snapshot for `nexus-p2p-network` / IDEs.
    pub fn export_snapshot(
        &self,
        exported_at_ms: u64,
        station_wip_bound: usize,
    ) -> WaitStateEnvelopeV1 {
        let mut active_timers: Vec<WaitTimerSpec> =
            self.timers.values().filter(|t| t.active).cloned().collect();
        active_timers.sort_by(|a, b| a.timer_id.cmp(&b.timer_id));
        let active_set: BTreeSet<&str> =
            active_timers.iter().map(|t| t.timer_id.as_str()).collect();
        let completed_set: BTreeSet<&str> = self
            .subtasks
            .values()
            .filter(|s| s.completed)
            .map(|s| s.subtask_id.as_str())
            .collect();
        let ready_subtask_ids: Vec<String> = self
            .subtasks
            .values()
            .filter(|t| {
                !t.completed
                    && !t.interrupts_foreground
                    && t.depends_on
                        .iter()
                        .all(|d| completed_set.contains(d.as_str()))
                    && t.blocked_by_timers
                        .iter()
                        .all(|tid| !active_set.contains(tid.as_str()))
            })
            .map(|t| t.subtask_id.clone())
            .collect();
        WaitStateEnvelopeV1 {
            schema: WAIT_STATE_SCHEMA_V1.to_string(),
            session_id: self.session_id.clone(),
            exported_at_ms,
            max_timer_secs: MAX_WAIT_TIMER_SECS,
            max_parallel_timers: MAX_PARALLEL_TIMERS_PER_SESSION,
            active_timers,
            ready_subtask_ids,
            station_wip_bound: station_wip_bound.max(1),
        }
    }

    /// Exports this session's full state for atomic disk checkpointing (`NXH-W7-03`).
    #[must_use]
    pub fn to_disk_entry(&self) -> WaitDagExecutorDiskV1 {
        WaitDagExecutorDiskV1 {
            session_id: self.session_id.clone(),
            timers: self.timers.values().cloned().collect(),
            subtasks: self.subtasks.values().cloned().collect(),
        }
    }

    /// Restores a session from disk, re-validating every ID, timer bound, and subtask cap (`CWE-20`, `CWE-400`).
    pub fn from_disk_entry(entry: WaitDagExecutorDiskV1) -> Result<Self, String> {
        let mut exec = Self::new(entry.session_id)?;
        if entry.timers.len() > MAX_SUBTASKS_PER_PLAN {
            return Err("timer_history_limit_exceeded_128".to_string());
        }
        if entry.subtasks.len() > MAX_SUBTASKS_PER_PLAN {
            return Err("subtask_limit_exceeded_128".to_string());
        }
        let mut seen_timers = BTreeSet::new();
        for timer in entry.timers {
            if !seen_timers.insert(timer.timer_id.clone()) {
                return Err("duplicate_timer_id".to_string());
            }
            if !timer.wake_on.iter().all(|ev| valid_id(ev)) {
                return Err("invalid_wake_event_id".to_string());
            }
            exec.add_timer(timer)?;
        }
        let mut seen_subtasks = BTreeSet::new();
        for subtask in entry.subtasks {
            if !seen_subtasks.insert(subtask.subtask_id.clone()) {
                return Err("duplicate_subtask_id".to_string());
            }
            if !subtask.depends_on.iter().all(|dep| valid_id(dep)) {
                return Err("invalid_dependency_id".to_string());
            }
            if !subtask.blocked_by_timers.iter().all(|tid| valid_id(tid)) {
                return Err("invalid_blocker_timer_id".to_string());
            }
            exec.add_subtask(subtask)?;
        }
        Ok(exec)
    }
}

/// Honest 4-bucket KV memory accounting (`HKV/issues/1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FourBucketKvBytes {
    pub weights: u64,
    pub ssm: u64,
    pub hot_kv: u64,
    pub cold_ssd: u64,
}

impl FourBucketKvBytes {
    pub fn total_checked(self) -> Option<u64> {
        self.weights
            .checked_add(self.ssm)?
            .checked_add(self.hot_kv)?
            .checked_add(self.cold_ssd)
    }
}

/// Input to `evaluate_physics_telemetry` (`nexus.physics_telemetry.v1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhysicsTelemetryInput {
    pub utilization_rho: f64,
    pub cs2: f64,
    pub free_os_ram_mib: u64,
    pub nvme_free_gib: u64,
    pub loop_counts_in_batch: Vec<u32>,
    pub kv_buckets_bytes: FourBucketKvBytes,
}

/// Output verdict enforcing `Black-Hole v7.1` & 4-Corner Square Gate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PhysicsTelemetryVerdict {
    pub total_kv_bytes: u64,
    pub load_shed_429: bool,
    pub retry_after_secs: u64,
    pub mg1_wait_multiplier: f64,
    pub flm05_paused: bool,
    pub nvme_throttle: bool,
    pub k_pool_homogeneous: bool,
}

/// Evaluates `M/G/1` Pollaczek-Khinchine queue growth, `FLM-05` `1 GiB` floor,
/// `DRV-13` `16 GiB` NVMe buffer floor, 4-bucket KV sum, and `Dory 2.0` `k`-pools.
pub fn evaluate_physics_telemetry(
    input: &PhysicsTelemetryInput,
) -> Result<PhysicsTelemetryVerdict, String> {
    if !input.utilization_rho.is_finite()
        || input.utilization_rho < 0.0
        || input.utilization_rho >= 1.0
    {
        return Err("invalid_utilization_rho".to_string());
    }
    if !input.cs2.is_finite() || input.cs2 < 0.0 {
        return Err("invalid_cs2".to_string());
    }
    let total_kv_bytes = input
        .kv_buckets_bytes
        .total_checked()
        .ok_or_else(|| "kv_bucket_overflow".to_string())?;
    let load_shed_429 = input.utilization_rho >= RHO_LOAD_SHED_THRESHOLD;
    let mg1_wait_multiplier =
        0.5 * (1.0 + input.cs2) * (input.utilization_rho / (1.0 - input.utilization_rho));
    let retry_after_secs = if load_shed_429 {
        ((input.utilization_rho - RHO_LOAD_SHED_THRESHOLD) * 30.0).ceil() as u64 + 1
    } else {
        0
    };
    let k_pool_homogeneous = match input.loop_counts_in_batch.first() {
        None => true,
        Some(first) => input.loop_counts_in_batch.iter().all(|k| k == first),
    };
    Ok(PhysicsTelemetryVerdict {
        total_kv_bytes,
        load_shed_429,
        retry_after_secs,
        mg1_wait_multiplier,
        flm05_paused: input.free_os_ram_mib < MIN_FREE_OS_RAM_MIB,
        nvme_throttle: input.nvme_free_gib < NVME_MIN_WRITE_BUFFER_GIB,
        k_pool_homogeneous,
    })
}

/// Raw-action-first `NTI-69` approval envelope (`nexus.approval_nti69.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Nti69ApprovalCard {
    pub raw_action: String,
    pub model_summary: String,
    pub model_summary_label: String,
    pub raw_action_first: bool,
    pub action_sha256: String,
    pub nonce: String,
    pub expires_at_epoch_s: u64,
}

/// Verifies `NTI-69` approval card integrity (raw action first, untrusted summary label, digest, expiry).
pub fn verify_nti69_approval(
    card: &Nti69ApprovalCard,
    now_epoch_s: u64,
) -> Result<(), &'static str> {
    if !card.raw_action_first {
        return Err("raw_action_must_be_displayed_first");
    }
    if card.model_summary_label != "untrusted_model_summary" {
        return Err("model_summary_must_be_labeled_untrusted");
    }
    if card.raw_action.trim().is_empty() || card.nonce.trim().is_empty() {
        return Err("empty_raw_action_or_nonce");
    }
    if now_epoch_s >= card.expires_at_epoch_s {
        return Err("approval_expired");
    }
    let expected = hex::encode(Sha256::digest(card.raw_action.as_bytes()));
    if !card.action_sha256.eq_ignore_ascii_case(&expected) {
        return Err("action_digest_mismatch");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external_model_audit::{
        audit_external_model_candidate_text, audit_external_model_entry,
    };
    use crate::wait_dag_scheduler::SubtaskKind;

    #[test]
    fn canonical_parallel_waitdag_and_early_wake() {
        let mut exec = WaitDagLiveExecutor::new("sess-alpha-01").unwrap();
        exec.add_timer(WaitTimerSpec {
            timer_id: "t-ci-build".into(),
            duration_secs: 300,
            remaining_secs: 180,
            wake_on: vec!["ci_build_done".into()],
            active: true,
        })
        .unwrap();
        exec.add_timer(WaitTimerSpec {
            timer_id: "t-mcp-scrape".into(),
            duration_secs: 900,
            remaining_secs: 840,
            wake_on: vec!["scrape_ready".into(), "user_abort".into()],
            active: true,
        })
        .unwrap();
        exec.add_subtask(ParallelSubtask {
            subtask_id: "sub-blocked-merge".into(),
            kind: SubtaskKind::P2pMapMerge,
            depends_on: vec![],
            blocked_by_timers: vec!["t-ci-build".into()],
            priority: 100,
            interrupts_foreground: false,
            completed: false,
        })
        .unwrap();
        exec.add_subtask(ParallelSubtask {
            subtask_id: "sub-fg-noisy".into(),
            kind: SubtaskKind::DagRoute,
            depends_on: vec![],
            blocked_by_timers: vec![],
            priority: 99,
            interrupts_foreground: true,
            completed: false,
        })
        .unwrap();
        exec.add_subtask(ParallelSubtask {
            subtask_id: "sub-ready-docs".into(),
            kind: SubtaskKind::DagRoute,
            depends_on: vec![],
            blocked_by_timers: vec![],
            priority: 50,
            interrupts_foreground: false,
            completed: false,
        })
        .unwrap();

        let step1 = exec.advance_and_dispatch(0, &[]);
        assert_eq!(step1.selected_subtask_id.as_deref(), Some("sub-ready-docs"));
        assert_eq!(step1.skipped_interrupting, 1);
        assert!(!step1.stalls_llm_generation);

        let step2 = exec.advance_and_dispatch(1, &["ci_build_done"]);
        assert_eq!(step2.woken_timer_ids, vec!["t-ci-build"]);
        assert_eq!(
            step2.selected_subtask_id.as_deref(),
            Some("sub-blocked-merge")
        );

        let snap = exec.export_snapshot(1_798_814_000_000, 4);
        assert_eq!(snap.schema, "nexus.wait_state.v1");
        assert_eq!(snap.active_timers.len(), 1);
    }

    #[test]
    fn waitdag_rejects_over_cap_and_zero_duration() {
        let mut exec = WaitDagLiveExecutor::new("sess-bounds").unwrap();
        assert_eq!(
            exec.add_timer(WaitTimerSpec {
                timer_id: "t-too-long".into(),
                duration_secs: 901,
                remaining_secs: 901,
                wake_on: vec![],
                active: true,
            }),
            Err("duration_exceeds_max_900s".into())
        );
        assert_eq!(
            exec.add_timer(WaitTimerSpec {
                timer_id: "t-zero".into(),
                duration_secs: 0,
                remaining_secs: 0,
                wake_on: vec![],
                active: true,
            }),
            Err("duration_must_be_positive".into())
        );
        for i in 0..MAX_PARALLEL_TIMERS_PER_SESSION {
            exec.add_timer(WaitTimerSpec {
                timer_id: format!("t-{i:02}"),
                duration_secs: 60,
                remaining_secs: 60,
                wake_on: vec![],
                active: true,
            })
            .unwrap();
        }
        assert_eq!(
            exec.add_timer(WaitTimerSpec {
                timer_id: "t-33".into(),
                duration_secs: 60,
                remaining_secs: 60,
                wake_on: vec![],
                active: true,
            }),
            Err("parallel_timer_limit_exceeded_32".into())
        );
    }

    #[test]
    fn physics_telemetry_and_nti69_match_cross_language_fixtures() {
        let healthy = evaluate_physics_telemetry(&PhysicsTelemetryInput {
            utilization_rho: 0.55,
            cs2: MG1_CS2_DEFAULT,
            free_os_ram_mib: 4_096,
            nvme_free_gib: 64,
            loop_counts_in_batch: vec![2, 2, 2],
            kv_buckets_bytes: FourBucketKvBytes {
                weights: 2_147_483_648,
                ssm: 33_554_432,
                hot_kv: 268_435_456,
                cold_ssd: 1_073_741_824,
            },
        })
        .unwrap();
        assert_eq!(healthy.total_kv_bytes, 3_523_215_360);
        assert!(!healthy.load_shed_429);
        assert!(!healthy.flm05_paused);
        assert!(!healthy.nvme_throttle);
        assert!(healthy.k_pool_homogeneous);

        let stressed = evaluate_physics_telemetry(&PhysicsTelemetryInput {
            utilization_rho: 0.82,
            cs2: MG1_CS2_DEFAULT,
            free_os_ram_mib: 512,
            nvme_free_gib: 12,
            loop_counts_in_batch: vec![2, 4, 2],
            kv_buckets_bytes: FourBucketKvBytes {
                weights: 1,
                ssm: 2,
                hot_kv: 3,
                cold_ssd: 4,
            },
        })
        .unwrap();
        assert!(stressed.load_shed_429);
        assert!(stressed.retry_after_secs >= 1);
        assert!(stressed.flm05_paused);
        assert!(stressed.nvme_throttle);
        assert!(!stressed.k_pool_homogeneous);

        let raw = "rm -rf ./tmp-build";
        let digest = hex::encode(Sha256::digest(raw.as_bytes()));
        let good = Nti69ApprovalCard {
            raw_action: raw.into(),
            model_summary: "Removes temporary build artifacts inside ./tmp-build.".into(),
            model_summary_label: "untrusted_model_summary".into(),
            raw_action_first: true,
            action_sha256: digest.clone(),
            nonce: "n-20270101-0001".into(),
            expires_at_epoch_s: 1_893_456_000,
        };
        assert_eq!(verify_nti69_approval(&good, 1_798_814_000), Ok(()));
        let mut bad_first = good.clone();
        bad_first.raw_action_first = false;
        assert_eq!(
            verify_nti69_approval(&bad_first, 1_798_814_000),
            Err("raw_action_must_be_displayed_first")
        );
        assert_eq!(
            verify_nti69_approval(&good, 1_893_456_000),
            Err("approval_expired")
        );
        let mut bad_dig = good;
        bad_dig.action_sha256 = "00".repeat(32);
        assert_eq!(
            verify_nti69_approval(&bad_dig, 1_798_814_000),
            Err("action_digest_mismatch")
        );
    }

    #[test]
    fn external_model_12_hostile_vectors_and_custom_drive_pass() {
        let roots = vec![r"A:\OllamaModels".to_string()];
        let ok_ollama = audit_external_model_candidate_text(
            &roots,
            r"A:\OllamaModels\manifests\registry.ollama.ai\library\qwen2.5\latest",
        );
        assert!(ok_ollama.accepted);
        let ok_lm = audit_external_model_candidate_text(
            &[r"E:\LMStudio\models".to_string()],
            r"E:\LMStudio\models\pub\repo\model.gguf",
        );
        assert!(ok_lm.accepted);

        for bad in [
            r"A:\OllamaModels\..\secret.gguf",
            r"A:\OllamaModels\foo\..\..\secret.gguf",
            "A:\\OllamaModels\\a\0.gguf",
            r"\\attacker\share\m.gguf",
            "//attacker/share/m.gguf",
            r"\\?\UNC\attacker\share\m.gguf",
            r"\\.\C:\m.gguf",
            r"A:\OllamaModels\bad.pkl",
            r"A:\OllamaModels\m.gguf:stream",
            r"A:\OllamaModels\%2e%2e\secret.gguf",
            r"C:\Windows\System32\cmd.exe",
            r"A:relative\m.gguf",
        ] {
            let res = audit_external_model_candidate_text(&roots, bad);
            assert!(!res.accepted, "expected refusal for hostile vector: {bad}");
        }

        // Canonicalization check against real temp directory (verifies Windows `\\?\` parity).
        let dir = std::env::temp_dir().join(format!("nexus_ext_audit_{}", std::process::id()));
        let model_dir = dir.join("pub").join("model");
        std::fs::create_dir_all(&model_dir).unwrap();
        let file = model_dir.join("test.gguf");
        std::fs::write(&file, b"GGUF").unwrap();
        let canon_res =
            audit_external_model_entry(std::slice::from_ref(&dir), file.to_str().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
        assert!(canon_res.accepted);
    }
}
