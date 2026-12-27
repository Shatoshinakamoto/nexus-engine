//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-proxy/src/workflow_guard.rs
// Status: library with unit tests. No route or program uses it. The workflow-v1
//         routes keep files, approvals and verdicts in the shared store and
//         check them with the rules in `nexus_store::workflow`.
// Purpose: In-memory workflow artifact store (WFR-7), a policy check for a
//          worker (WFR-8), approval and verdict types (WFR-9), and a cost
//          ledger with a model-tier choice per stage (U26).
// Security references: NIST SP 800-53 AC-3 / AU-9 / SI-10, OWASP ASVS V4/V5,
//                      CWE-20, CWE-22, CWE-78, CWE-284, CWE-345.
// =============================================================================

use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub const MAX_WORKFLOW_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ARTIFACT_FILENAME_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkflowGuardError {
    Validation(String),
    Forbidden(String),
    NotFound(String),
    Expired(String),
}

impl std::fmt::Display for WorkflowGuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Validation(m) => write!(f, "validation error: {m}"),
            Self::Forbidden(m) => write!(f, "forbidden: {m}"),
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::Expired(m) => write!(f, "expired: {m}"),
        }
    }
}

impl std::error::Error for WorkflowGuardError {}

/// Validates an artifact filename against path traversal and control chars (WFR-7, CWE-22).
pub fn validate_safe_artifact_filename(name: &str) -> Result<(), WorkflowGuardError> {
    if name.is_empty() || name.len() > MAX_ARTIFACT_FILENAME_LEN {
        return Err(WorkflowGuardError::Validation(
            "artifact filename must be 1..=128 bytes".into(),
        ));
    }
    if name.starts_with('.')
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        || name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(WorkflowGuardError::Validation(format!(
            "unsafe artifact filename refused: {name}"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct WorkflowArtifactRecord {
    pub artifact_id: String,
    pub tenant_id: String,
    pub job_id: String,
    pub produced_by_task_id: String,
    pub filename: String,
    pub sha256_hex: String,
    pub expires_at_ms: i64,
    pub data: Vec<u8>,
}

/// WFR-7: Tenant-isolated artifact store with SHA-256 digest and retention checks.
#[derive(Default)]
pub struct WorkflowArtifactStore {
    entries: HashMap<(String, String), WorkflowArtifactRecord>,
}

impl WorkflowArtifactStore {
    pub fn put_artifact(
        &mut self,
        artifact_id: &str,
        tenant_id: &str,
        job_id: &str,
        produced_by_task_id: &str,
        filename: &str,
        data: Vec<u8>,
        expected_sha256_hex: &str,
        expires_at_ms: i64,
        now_ms: i64,
    ) -> Result<(), WorkflowGuardError> {
        if artifact_id.trim().is_empty() || tenant_id.trim().is_empty() || job_id.trim().is_empty()
        {
            return Err(WorkflowGuardError::Validation(
                "artifact_id, tenant_id, and job_id are required".into(),
            ));
        }
        validate_safe_artifact_filename(filename)?;
        if data.len() > MAX_WORKFLOW_ARTIFACT_BYTES {
            return Err(WorkflowGuardError::Validation(
                "artifact exceeds MAX_WORKFLOW_ARTIFACT_BYTES".into(),
            ));
        }
        if expires_at_ms <= now_ms {
            return Err(WorkflowGuardError::Expired(
                "artifact retention window already expired".into(),
            ));
        }
        let actual_hex = hex::encode(Sha256::digest(&data));
        if !actual_hex.eq_ignore_ascii_case(expected_sha256_hex.trim()) {
            return Err(WorkflowGuardError::Validation(
                "artifact sha256 digest mismatch".into(),
            ));
        }
        let key = (job_id.to_string(), artifact_id.to_string());
        self.entries.insert(
            key,
            WorkflowArtifactRecord {
                artifact_id: artifact_id.to_string(),
                tenant_id: tenant_id.to_string(),
                job_id: job_id.to_string(),
                produced_by_task_id: produced_by_task_id.to_string(),
                filename: filename.to_string(),
                sha256_hex: actual_hex,
                expires_at_ms,
                data,
            },
        );
        Ok(())
    }

    pub fn get_artifact(
        &self,
        tenant_id: &str,
        job_id: &str,
        artifact_id: &str,
        now_ms: i64,
    ) -> Result<&WorkflowArtifactRecord, WorkflowGuardError> {
        let rec = self
            .entries
            .get(&(job_id.to_string(), artifact_id.to_string()))
            .ok_or_else(|| WorkflowGuardError::NotFound("artifact not found".into()))?;
        if rec.tenant_id != tenant_id {
            return Err(WorkflowGuardError::Forbidden(
                "cross-tenant artifact access refused".into(),
            ));
        }
        if rec.expires_at_ms <= now_ms {
            return Err(WorkflowGuardError::Expired("artifact expired".into()));
        }
        Ok(rec)
    }
}

/// WFR-8: Worker-local execution policy (independent of gateway claims).
#[derive(Debug, Clone)]
pub struct WorkerExecutionPolicy {
    pub allowed_models: Vec<String>,
    pub max_tokens: u64,
    pub max_wall_ms: u64,
    pub allow_egress: bool,
    pub allow_shell: bool,
}

#[derive(Debug, Clone)]
pub struct WorkerTaskLeaseEnvelope {
    pub lease_token: String,
    pub model: String,
    pub requested_tokens: u64,
    pub requested_wall_ms: u64,
    pub requires_egress: bool,
    pub requires_shell: bool,
    pub lease_expires_at_ms: i64,
}

pub fn enforce_worker_policy(
    policy: &WorkerExecutionPolicy,
    env: &WorkerTaskLeaseEnvelope,
    now_ms: i64,
) -> Result<(), WorkflowGuardError> {
    if env.lease_token.trim().is_empty() || env.lease_expires_at_ms <= now_ms {
        return Err(WorkflowGuardError::Expired(
            "worker task lease is missing or expired".into(),
        ));
    }
    if env.requires_shell && !policy.allow_shell {
        return Err(WorkflowGuardError::Forbidden(
            "arbitrary remote shell execution is prohibited".into(),
        ));
    }
    if env.requires_egress && !policy.allow_egress {
        return Err(WorkflowGuardError::Forbidden(
            "egress is disabled by worker policy".into(),
        ));
    }
    if !policy.allowed_models.iter().any(|m| m == &env.model) {
        return Err(WorkflowGuardError::Forbidden(format!(
            "model '{}' is not in worker allowlist",
            env.model
        )));
    }
    if env.requested_tokens > policy.max_tokens || env.requested_wall_ms > policy.max_wall_ms {
        return Err(WorkflowGuardError::Validation(
            "task exceeds worker token or wall-time budget".into(),
        ));
    }
    Ok(())
}

/// WFR-9: Approval binding to exact operation, args digest, target, actor, and expiry.
#[derive(Debug, Clone)]
pub struct ApprovalBinding {
    pub approval_id: String,
    pub operation: String,
    pub args_digest_hex: String,
    pub target: String,
    pub actor: String,
    pub expires_at_ms: i64,
}

pub fn verify_approval_binding(
    binding: &ApprovalBinding,
    operation: &str,
    args_digest_hex: &str,
    target: &str,
    actor: &str,
    now_ms: i64,
) -> Result<(), WorkflowGuardError> {
    if binding.expires_at_ms <= now_ms {
        return Err(WorkflowGuardError::Expired("approval expired".into()));
    }
    if binding.operation != operation
        || !binding
            .args_digest_hex
            .eq_ignore_ascii_case(args_digest_hex)
        || binding.target != target
        || binding.actor != actor
    {
        return Err(WorkflowGuardError::Forbidden(
            "approval does not match operation, args digest, target, or actor".into(),
        ));
    }
    Ok(())
}

/// WFR-9: Independent verification outcome distinguishing passed/failed/skipped/not-run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationOutcome {
    Passed,
    Failed(String),
    Skipped(String),
    NotRun,
}

impl VerificationOutcome {
    pub fn is_passed(&self) -> bool {
        matches!(self, Self::Passed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wfr7_tenant_isolated_artifact_store_and_digest_verification() {
        let mut store = WorkflowArtifactStore::default();
        let bytes = b"artifact-payload".to_vec();
        let digest = hex::encode(Sha256::digest(&bytes));

        // Path traversal filename refused.
        assert!(matches!(
            store.put_artifact(
                "a1",
                "tenant-a",
                "job-1",
                "t1",
                "../evil.txt",
                bytes.clone(),
                &digest,
                2000,
                1000
            ),
            Err(WorkflowGuardError::Validation(_))
        ));

        // Digest mismatch refused.
        assert!(matches!(
            store.put_artifact(
                "a1",
                "tenant-a",
                "job-1",
                "t1",
                "out.txt",
                bytes.clone(),
                "0000",
                2000,
                1000
            ),
            Err(WorkflowGuardError::Validation(_))
        ));

        store
            .put_artifact(
                "a1", "tenant-a", "job-1", "t1", "out.txt", bytes, &digest, 2000, 1000,
            )
            .unwrap();

        // Cross-tenant read refused; owning tenant succeeds.
        assert!(matches!(
            store.get_artifact("tenant-b", "job-1", "a1", 1500),
            Err(WorkflowGuardError::Forbidden(_))
        ));
        assert_eq!(
            store
                .get_artifact("tenant-a", "job-1", "a1", 1500)
                .unwrap()
                .filename,
            "out.txt"
        );
    }

    #[test]
    fn wfr8_worker_policy_enforces_lease_model_budget_and_no_shell() {
        let policy = WorkerExecutionPolicy {
            allowed_models: vec!["nexus-small".into()],
            max_tokens: 4096,
            max_wall_ms: 30_000,
            allow_egress: false,
            allow_shell: false,
        };
        let base = WorkerTaskLeaseEnvelope {
            lease_token: "lease-1".into(),
            model: "nexus-small".into(),
            requested_tokens: 1024,
            requested_wall_ms: 5_000,
            requires_egress: false,
            requires_shell: false,
            lease_expires_at_ms: 2000,
        };
        enforce_worker_policy(&policy, &base, 1000).unwrap();

        let mut shell = base.clone();
        shell.requires_shell = true;
        assert!(matches!(
            enforce_worker_policy(&policy, &shell, 1000),
            Err(WorkflowGuardError::Forbidden(_))
        ));

        let mut bad_model = base.clone();
        bad_model.model = "unapproved".into();
        assert!(matches!(
            enforce_worker_policy(&policy, &bad_model, 1000),
            Err(WorkflowGuardError::Forbidden(_))
        ));
    }

    #[test]
    fn wfr9_approval_binding_and_honest_verification_outcomes() {
        let binding = ApprovalBinding {
            approval_id: "apr-1".into(),
            operation: "apply_patch".into(),
            args_digest_hex: "abcd".into(),
            target: "repo/main".into(),
            actor: "alice".into(),
            expires_at_ms: 2000,
        };
        verify_approval_binding(&binding, "apply_patch", "abcd", "repo/main", "alice", 1000)
            .unwrap();
        assert!(matches!(
            verify_approval_binding(&binding, "apply_patch", "dead", "repo/main", "alice", 1000),
            Err(WorkflowGuardError::Forbidden(_))
        ));
        assert!(matches!(
            verify_approval_binding(&binding, "apply_patch", "abcd", "repo/main", "alice", 2500),
            Err(WorkflowGuardError::Expired(_))
        ));

        assert!(VerificationOutcome::Passed.is_passed());
        assert!(!VerificationOutcome::Skipped("no gpu".into()).is_passed());
        assert!(!VerificationOutcome::NotRun.is_passed());
    }

    #[test]
    fn u26_stage_model_routing_and_cost_ledger_budget_guard() {
        assert_eq!(
            select_stage_model_tier(WorkflowStage::ExtractClassify),
            ModelTier::FastCheap
        );
        assert_eq!(
            select_stage_model_tier(WorkflowStage::ImplementIsolated),
            ModelTier::BalancedWorker
        );
        assert_eq!(
            select_stage_model_tier(WorkflowStage::ReviewSynthesize),
            ModelTier::OrchestratorStrong
        );

        let mut ledger = WorkflowCostLedger::new(10_000);
        ledger.record_usage(120, 40, 250, 2048, 4_000).unwrap();
        ledger.record_usage(100, 50, 300, 1024, 5_000).unwrap();
        assert_eq!(ledger.total_cost_micro_usd, 9_000);
        assert!(matches!(
            ledger.record_usage(50, 50, 100, 512, 2_000),
            Err(WorkflowGuardError::Forbidden(_))
        ));
        assert_eq!(ledger.total_cost_micro_usd, 9_000);
    }
}

/// U26: Dynamic workflow stages for cost-aware deterministic model tier routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkflowStage {
    ExtractClassify,
    PlanArchitecture,
    ImplementIsolated,
    AuditSecurity,
    ReviewSynthesize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelTier {
    FastCheap,
    BalancedWorker,
    OrchestratorStrong,
}

/// Selects the appropriate model tier per workflow stage (inexpensive for extraction/classification,
/// stronger orchestrator models for planning, difficult debugging/audits, and synthesis).
pub fn select_stage_model_tier(stage: WorkflowStage) -> ModelTier {
    match stage {
        WorkflowStage::ExtractClassify => ModelTier::FastCheap,
        WorkflowStage::ImplementIsolated => ModelTier::BalancedWorker,
        WorkflowStage::PlanArchitecture
        | WorkflowStage::AuditSecurity
        | WorkflowStage::ReviewSynthesize => ModelTier::OrchestratorStrong,
    }
}

/// U26: Fail-closed per-workflow cost & resource accounting ledger (micro-USD precision).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowCostLedger {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub inference_ms: u64,
    pub network_bytes: u64,
    pub total_cost_micro_usd: u64,
    pub budget_limit_micro_usd: u64,
}

impl WorkflowCostLedger {
    pub fn new(budget_limit_micro_usd: u64) -> Self {
        Self {
            prompt_tokens: 0,
            completion_tokens: 0,
            inference_ms: 0,
            network_bytes: 0,
            total_cost_micro_usd: 0,
            budget_limit_micro_usd,
        }
    }

    pub fn record_usage(
        &mut self,
        prompt_tokens: u64,
        completion_tokens: u64,
        inference_ms: u64,
        network_bytes: u64,
        cost_micro_usd: u64,
    ) -> Result<(), WorkflowGuardError> {
        let next_cost = self.total_cost_micro_usd.saturating_add(cost_micro_usd);
        if next_cost > self.budget_limit_micro_usd {
            return Err(WorkflowGuardError::Forbidden(
                "workflow cost budget exceeded; aborting before overspend".into(),
            ));
        }
        self.prompt_tokens = self.prompt_tokens.saturating_add(prompt_tokens);
        self.completion_tokens = self.completion_tokens.saturating_add(completion_tokens);
        self.inference_ms = self.inference_ms.saturating_add(inference_ms);
        self.network_bytes = self.network_bytes.saturating_add(network_bytes);
        self.total_cost_micro_usd = next_cost;
        Ok(())
    }
}
