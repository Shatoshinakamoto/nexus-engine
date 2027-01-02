//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/engine_wave4_track2_contracts.rs
// Security: CWE-20 (strict validation), CWE-400 (bounded inputs); NIST SP 800-53 SI-10.
// Purpose: Engine Wave 4 pure-Rust offline contracts closing the genuinely
//          missing deterministic validators across the 7 `docs/track2/*` specs
//          (zero I/O, zero subprocesses, zero new dependencies, zero Axum
//          routes):
//            - A (`universal-model-design.md:563`): versioned model capability
//              & architecture-semantics manifest (`ModelCapabilityManifestV1`)
//              for attention variants, MoE layouts, SSM variants, and tokenizer
//              families, with conformance fixtures rejecting unknown semantics.
//            - B (`nexus-anti-degradation-and-repair.md:209`): crash-safe
//              atomic staged-to-active promotion, quarantine isolation,
//              revocation tombstone dominance, and simulated disk-failure
//              rollback (`RepairPromotionLedger`).
//            - C (`nexus-brain-desktop-continuous-learning.md:218,224-226`):
//              default-off per-category learning-mode scheduler policy
//              (`off` / `idle_only` / `anytime`, `CCR-1` foreground yield,
//              `FLM-05` 1 GiB free OS RAM floor, revocation epoch fencing) and
//              truthful `LogCoverageReport` gap calculator.
//            - D (`nexus-intent-to-outcome-frontier.md:199,203`): bounded
//              `ActionGrantLedger` preventing stale/revoked grant reuse and
//              blocking denied action digests from being retried on another
//              surface (CLI / Desktop / MCP / Browser).
//            - E (`nexus-relational-reasoning-frontier.md:175,179`): bounded
//              temporal entity-alias binding ledger with same-source-family
//              deduplication, explicit contradiction reporting, and
//              cross-tenant / missing-evidence abstention.
// Inputs / Trust Boundaries:
//   All JSON manifests, tenant/principal/record IDs, action digests, log ranges,
//   and observations are untrusted inputs. `tenant_id`, `verifier_id`, and
//   `grant_epoch` must come from authenticated host policy, never model text.
// Security Controls:
//   - NIST SP 800-53 AC-3 / AC-5 / AU-9 / SC-24 / SI-10.
//   - OWASP ASVS L2 V4.2 / V5.1 / V12.3.
//   - CWE-20 (strict schema/input validation), CWE-367 (epoch fencing),
//     CWE-400 (hard bounds on every collection/string), CWE-639 (tenant scope),
//     CWE-754 / CWE-755 (fail closed on unknown semantics or disk fault).
//   - CCR-1 (foreground priority yield), CCR-5 (default-off idle learning),
//     FLM-05 (1 GiB free OS RAM floor via `square_gate`).
// Dependencies: `std`, `serde`, `serde_json`, `thiserror`,
//               `crate::square_gate::FLM05_MIN_FREE_OS_RAM_BYTES`.
// =============================================================================

//! Engine Wave 4 pure-Rust offline contracts for Track 2 specifications.

use crate::square_gate::FLM05_MIN_FREE_OS_RAM_BYTES;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Schema version tag for model capability/architecture manifests.
pub const MODEL_CAP_SCHEMA_V1: &str = "nexus-model-cap-v1";
/// Maximum identifier length in bytes (`CWE-400`).
pub const MAX_TRACK2_ID_LEN: usize = 128;
/// Maximum raw JSON manifest size (`CWE-400`).
pub const MAX_MODEL_CAP_JSON_BYTES: usize = 64 * 1024;
/// Maximum loop repeat factor for looped/shared-layer MoE architectures.
pub const MAX_LOOP_REPEAT_FACTOR: u16 = 8;
/// Maximum records held by [`RepairPromotionLedger`] (`CWE-400`).
pub const MAX_REPAIR_RECORDS: usize = 1024;
/// Maximum snapshots retained for rollback (`CWE-400`).
pub const MAX_REPAIR_SNAPSHOTS: usize = 64;
/// Maximum log ranges accepted by [`compute_log_coverage`] (`CWE-400`).
pub const MAX_LOG_RANGES: usize = 512;
/// Maximum denied digests / grants tracked by [`ActionGrantLedger`] (`CWE-400`).
pub const MAX_ACTION_GRANTS: usize = 1024;
/// Maximum observations tracked by [`TemporalEntityLedger`] (`CWE-400`).
pub const MAX_ENTITY_OBSERVATIONS: usize = 2048;

/// Errors returned by Wave 4 Track 2 offline contracts.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Track2ContractError {
    #[error("invalid identifier")]
    InvalidId,
    #[error("invalid sha256 hex digest")]
    InvalidDigest,
    #[error("manifest exceeds size bound")]
    OversizedInput,
    #[error("invalid model capability manifest: {0}")]
    InvalidManifest(String),
    #[error("unsupported schema_version (expected nexus-model-cap-v1)")]
    UnsupportedSchemaVersion,
    #[error("unknown or inconsistent model semantics: {0}")]
    UnknownSemantics(&'static str),
    #[error("record not found")]
    NotFound,
    #[error("cross-tenant access denied")]
    CrossTenantDenied,
    #[error("self-verification forbidden (verifier must differ from author)")]
    SelfVerificationForbidden,
    #[error("record is not eligible for promotion: {0}")]
    PromotionRejected(&'static str),
    #[error("simulated disk failure; active state unchanged")]
    SimulatedDiskFailure,
    #[error("capacity limit reached")]
    CapacityExceeded,
    #[error("invalid log range")]
    InvalidLogRange,
    #[error("action denied on another surface")]
    DeniedAcrossSurfaces,
    #[error("grant expired or stale epoch")]
    StaleOrExpiredGrant,
    #[error("grant revoked")]
    GrantRevoked,
}

fn validate_id(id: &str) -> Result<(), Track2ContractError> {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_TRACK2_ID_LEN {
        return Err(Track2ContractError::InvalidId);
    }
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        || id.contains("..")
    {
        return Err(Track2ContractError::InvalidId);
    }
    Ok(())
}

fn validate_sha256_hex(digest: &str) -> Result<(), Track2ContractError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Track2ContractError::InvalidDigest);
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// A. Versioned model capability / architecture semantics (`universal-model-design.md:563`)
// -----------------------------------------------------------------------------

/// Closed set of supported attention semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttentionVariant {
    DenseGqa,
    MultiHead,
    LocalGlobalSliding,
    MlaCompressed,
    LinearAttention,
}

/// Closed set of supported MoE routing layouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MoeLayout {
    Dense,
    SparseTopK,
    LoopedSharedMoe,
}

/// Closed set of supported SSM / state-space variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SsmVariant {
    None,
    Mamba1,
    Mamba2,
    HybridAttentionSsm,
}

/// Closed set of supported tokenizer families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenizerFamily {
    ByteBpe,
    SentencePieceUnigram,
    TiktokenCl100k,
    TokenizerNxV1,
}

/// Versioned model architecture capability manifest (`universal-model-design.md:563`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCapabilityManifestV1 {
    pub schema_version: String,
    pub model_id: String,
    pub attention: AttentionVariant,
    pub moe: MoeLayout,
    pub ssm: SsmVariant,
    pub tokenizer: TokenizerFamily,
    pub num_layers: u16,
    pub max_context_tokens: u32,
    pub total_experts: u16,
    pub active_experts: u16,
    pub loop_repeat_factor: u16,
    pub source_sha256: String,
}

/// Parses and validates a JSON [`ModelCapabilityManifestV1`], rejecting unknown
/// fields, unsupported schema versions, unknown enum variants, and inconsistent
/// expert/layer/loop combinations.
pub fn validate_model_capability_json(
    raw: &str,
) -> Result<ModelCapabilityManifestV1, Track2ContractError> {
    if raw.len() > MAX_MODEL_CAP_JSON_BYTES {
        return Err(Track2ContractError::OversizedInput);
    }
    let manifest: ModelCapabilityManifestV1 = serde_json::from_str(raw)
        .map_err(|e| Track2ContractError::InvalidManifest(e.to_string()))?;
    validate_model_capability_manifest(&manifest)?;
    Ok(manifest)
}

/// Validates semantic invariants on a parsed [`ModelCapabilityManifestV1`].
pub fn validate_model_capability_manifest(
    m: &ModelCapabilityManifestV1,
) -> Result<(), Track2ContractError> {
    if m.schema_version != MODEL_CAP_SCHEMA_V1 {
        return Err(Track2ContractError::UnsupportedSchemaVersion);
    }
    validate_id(&m.model_id)?;
    validate_sha256_hex(&m.source_sha256)?;
    if m.num_layers == 0 || m.max_context_tokens == 0 {
        return Err(Track2ContractError::UnknownSemantics(
            "num_layers and max_context_tokens must be positive",
        ));
    }
    if m.loop_repeat_factor == 0 || m.loop_repeat_factor > MAX_LOOP_REPEAT_FACTOR {
        return Err(Track2ContractError::UnknownSemantics(
            "loop_repeat_factor must be within 1..=8",
        ));
    }
    match m.moe {
        MoeLayout::Dense => {
            if m.total_experts != 0 || m.active_experts != 0 || m.loop_repeat_factor != 1 {
                return Err(Track2ContractError::UnknownSemantics(
                    "dense layout requires zero experts and loop_repeat_factor == 1",
                ));
            }
        }
        MoeLayout::SparseTopK => {
            if m.total_experts < 2 || m.active_experts == 0 || m.active_experts > m.total_experts {
                return Err(Track2ContractError::UnknownSemantics(
                    "sparse_top_k requires 1 <= active_experts <= total_experts >= 2",
                ));
            }
            if m.loop_repeat_factor != 1 {
                return Err(Track2ContractError::UnknownSemantics(
                    "sparse_top_k requires loop_repeat_factor == 1",
                ));
            }
        }
        MoeLayout::LoopedSharedMoe => {
            if m.total_experts < 2
                || m.active_experts == 0
                || m.active_experts > m.total_experts
                || m.loop_repeat_factor < 2
            {
                return Err(Track2ContractError::UnknownSemantics(
                    "looped_shared_moe requires valid experts and loop_repeat_factor >= 2",
                ));
            }
        }
    }
    Ok(())
}

/// Positive conformance fixture corpus for `universal-model-design.md:563`.
#[must_use]
pub fn model_cap_positive_fixtures() -> [&'static str; 3] {
    [
        r#"{"schema_version":"nexus-model-cap-v1","model_id":"llama-8b-gqa","attention":"dense_gqa","moe":"dense","ssm":"none","tokenizer":"byte_bpe","num_layers":32,"max_context_tokens":8192,"total_experts":0,"active_experts":0,"loop_repeat_factor":1,"source_sha256":"0000000000000000000000000000000000000000000000000000000000000001"}"#,
        r#"{"schema_version":"nexus-model-cap-v1","model_id":"inkling2-mini","attention":"local_global_sliding","moe":"looped_shared_moe","ssm":"none","tokenizer":"tokenizer_nx_v1","num_layers":24,"max_context_tokens":131072,"total_experts":128,"active_experts":8,"loop_repeat_factor":3,"source_sha256":"0000000000000000000000000000000000000000000000000000000000000002"}"#,
        r#"{"schema_version":"nexus-model-cap-v1","model_id":"hybrid-ssm-7b","attention":"mla_compressed","moe":"sparse_top_k","ssm":"hybrid_attention_ssm","tokenizer":"sentence_piece_unigram","num_layers":28,"max_context_tokens":32768,"total_experts":16,"active_experts":2,"loop_repeat_factor":1,"source_sha256":"0000000000000000000000000000000000000000000000000000000000000003"}"#,
    ]
}

/// Negative conformance fixture corpus rejecting unknown semantics & invalid bounds.
#[must_use]
pub fn model_cap_negative_fixtures() -> [&'static str; 5] {
    [
        r#"{"schema_version":"nexus-model-cap-v0","model_id":"bad-ver","attention":"dense_gqa","moe":"dense","ssm":"none","tokenizer":"byte_bpe","num_layers":8,"max_context_tokens":2048,"total_experts":0,"active_experts":0,"loop_repeat_factor":1,"source_sha256":"0000000000000000000000000000000000000000000000000000000000000001"}"#,
        r#"{"schema_version":"nexus-model-cap-v1","model_id":"bad-attn","attention":"magic_attention","moe":"dense","ssm":"none","tokenizer":"byte_bpe","num_layers":8,"max_context_tokens":2048,"total_experts":0,"active_experts":0,"loop_repeat_factor":1,"source_sha256":"0000000000000000000000000000000000000000000000000000000000000001"}"#,
        r#"{"schema_version":"nexus-model-cap-v1","model_id":"bad-ssm","attention":"dense_gqa","moe":"dense","ssm":"rwkv_99","tokenizer":"byte_bpe","num_layers":8,"max_context_tokens":2048,"total_experts":0,"active_experts":0,"loop_repeat_factor":1,"source_sha256":"0000000000000000000000000000000000000000000000000000000000000001"}"#,
        r#"{"schema_version":"nexus-model-cap-v1","model_id":"bad-tok","attention":"dense_gqa","moe":"dense","ssm":"none","tokenizer":"unknown_tok","num_layers":8,"max_context_tokens":2048,"total_experts":0,"active_experts":0,"loop_repeat_factor":1,"source_sha256":"0000000000000000000000000000000000000000000000000000000000000001"}"#,
        r#"{"schema_version":"nexus-model-cap-v1","model_id":"bad-experts","attention":"dense_gqa","moe":"sparse_top_k","ssm":"none","tokenizer":"byte_bpe","num_layers":8,"max_context_tokens":2048,"total_experts":4,"active_experts":6,"loop_repeat_factor":1,"source_sha256":"0000000000000000000000000000000000000000000000000000000000000001"}"#,
    ]
}

// -----------------------------------------------------------------------------
// B. Failure ledger, atomic promotion, quarantine & rollback
//    (`nexus-anti-degradation-and-repair.md:209`)
// -----------------------------------------------------------------------------

/// Lifecycle state of an evidence/repair record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RepairRecordStatus {
    Staged,
    Active,
    Quarantined,
    Revoked,
}

/// Fault-injection switch used to verify atomic promotion rollback semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskFaultMode {
    None,
    FailBeforeCommit,
}

/// Minimal scoped record stored in [`RepairPromotionLedger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairRecord {
    pub record_id: String,
    pub tenant_id: String,
    pub author_id: String,
    pub sha256_hex: String,
    pub lineage_family: String,
    pub poisoned_flag: bool,
    pub expires_at_ms: i64,
    pub status: RepairRecordStatus,
    pub promoted_epoch: Option<u64>,
}

/// Crash-safe in-memory promotion/quarantine/rollback ledger.
#[derive(Debug, Default)]
pub struct RepairPromotionLedger {
    epoch: u64,
    records: BTreeMap<String, RepairRecord>,
    revoked_tombstones: BTreeSet<String>,
    snapshots: Vec<(u64, BTreeSet<String>)>,
}

impl RepairPromotionLedger {
    /// Creates an empty ledger at epoch 0.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Current committed promotion epoch.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Stages a candidate record without making it visible to answer retrieval.
    pub fn stage(&mut self, mut rec: RepairRecord) -> Result<(), Track2ContractError> {
        if self.records.len() >= MAX_REPAIR_RECORDS {
            return Err(Track2ContractError::CapacityExceeded);
        }
        validate_id(&rec.record_id)?;
        validate_id(&rec.tenant_id)?;
        validate_id(&rec.author_id)?;
        validate_id(&rec.lineage_family)?;
        validate_sha256_hex(&rec.sha256_hex)?;
        if self.revoked_tombstones.contains(&rec.record_id) {
            return Err(Track2ContractError::PromotionRejected(
                "record id is permanently revoked",
            ));
        }
        rec.status = RepairRecordStatus::Staged;
        rec.promoted_epoch = None;
        self.records.insert(rec.record_id.clone(), rec);
        Ok(())
    }

    /// Atomically promotes a staged record to active after verifying tenant,
    /// expiry, poison flag, and independent verifier separation. On
    /// [`DiskFaultMode::FailBeforeCommit`], no state or epoch changes occur.
    pub fn promote_staged_atomic(
        &mut self,
        tenant_id: &str,
        record_id: &str,
        verifier_id: &str,
        now_ms: i64,
        fault: DiskFaultMode,
    ) -> Result<u64, Track2ContractError> {
        validate_id(verifier_id)?;
        if self.revoked_tombstones.contains(record_id) {
            return Err(Track2ContractError::PromotionRejected("record revoked"));
        }
        let rec = self
            .records
            .get(record_id)
            .ok_or(Track2ContractError::NotFound)?;
        if rec.tenant_id != tenant_id {
            return Err(Track2ContractError::CrossTenantDenied);
        }
        if rec.author_id == verifier_id {
            return Err(Track2ContractError::SelfVerificationForbidden);
        }
        if rec.status != RepairRecordStatus::Staged {
            return Err(Track2ContractError::PromotionRejected(
                "only staged records may be promoted",
            ));
        }
        if rec.poisoned_flag {
            return Err(Track2ContractError::PromotionRejected(
                "poisoned candidate blocked",
            ));
        }
        if rec.expires_at_ms <= now_ms {
            return Err(Track2ContractError::PromotionRejected("candidate expired"));
        }
        if fault == DiskFaultMode::FailBeforeCommit {
            return Err(Track2ContractError::SimulatedDiskFailure);
        }

        let prev_active: BTreeSet<String> = self
            .records
            .values()
            .filter(|r| r.status == RepairRecordStatus::Active)
            .map(|r| r.record_id.clone())
            .collect();
        if self.snapshots.len() >= MAX_REPAIR_SNAPSHOTS {
            self.snapshots.remove(0);
        }
        self.snapshots.push((self.epoch, prev_active));

        self.epoch = self.epoch.saturating_add(1);
        let new_epoch = self.epoch;
        if let Some(target) = self.records.get_mut(record_id) {
            target.status = RepairRecordStatus::Active;
            target.promoted_epoch = Some(new_epoch);
        }
        Ok(new_epoch)
    }

    /// Quarantines a record so it can never be returned by retrieval.
    pub fn quarantine(
        &mut self,
        tenant_id: &str,
        record_id: &str,
    ) -> Result<(), Track2ContractError> {
        let rec = self
            .records
            .get_mut(record_id)
            .ok_or(Track2ContractError::NotFound)?;
        if rec.tenant_id != tenant_id {
            return Err(Track2ContractError::CrossTenantDenied);
        }
        rec.status = RepairRecordStatus::Quarantined;
        Ok(())
    }

    /// Permanently revokes a record with a tombstone that survives rollbacks.
    pub fn revoke(&mut self, tenant_id: &str, record_id: &str) -> Result<(), Track2ContractError> {
        let rec = self
            .records
            .get_mut(record_id)
            .ok_or(Track2ContractError::NotFound)?;
        if rec.tenant_id != tenant_id {
            return Err(Track2ContractError::CrossTenantDenied);
        }
        rec.status = RepairRecordStatus::Revoked;
        self.revoked_tombstones.insert(record_id.to_string());
        Ok(())
    }

    /// Rolls active membership back to `target_epoch`, never resurrecting
    /// quarantined or revoked records.
    pub fn rollback_to_epoch(&mut self, target_epoch: u64) -> Result<usize, Track2ContractError> {
        let pos = self
            .snapshots
            .iter()
            .position(|(ep, _)| *ep == target_epoch)
            .ok_or(Track2ContractError::NotFound)?;
        let active_set = self.snapshots[pos].1.clone();
        let mut restored = 0usize;
        for rec in self.records.values_mut() {
            if self.revoked_tombstones.contains(&rec.record_id) {
                rec.status = RepairRecordStatus::Revoked;
                continue;
            }
            if rec.status == RepairRecordStatus::Quarantined {
                continue;
            }
            if active_set.contains(&rec.record_id) {
                rec.status = RepairRecordStatus::Active;
                restored += 1;
            } else if rec.status == RepairRecordStatus::Active {
                rec.status = RepairRecordStatus::Staged;
            }
        }
        self.snapshots.truncate(pos);
        self.epoch = self.epoch.saturating_add(1);
        Ok(restored)
    }

    /// Returns only tenant-scoped, non-expired, non-poisoned active records.
    #[must_use]
    pub fn query_active_retrieval(&self, tenant_id: &str, now_ms: i64) -> Vec<&RepairRecord> {
        self.records
            .values()
            .filter(|r| {
                r.tenant_id == tenant_id
                    && r.status == RepairRecordStatus::Active
                    && !r.poisoned_flag
                    && !self.revoked_tombstones.contains(&r.record_id)
                    && r.expires_at_ms > now_ms
            })
            .collect()
    }
}

// -----------------------------------------------------------------------------
// C. Background learning-mode policy & truthful log coverage
//    (`nexus-brain-desktop-continuous-learning.md:218,224-226`)
// -----------------------------------------------------------------------------

/// Independent background learning category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum LearningCategory {
    EvidenceIndexing,
    Experience,
    SandboxPractice,
    WeightTraining,
}

/// Host-owned background scheduling mode (defaults to `Off` per `CCR-5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LearningMode {
    Off,
    IdleOnly,
    Anytime,
}

/// Per-category host policy with revocation epoch fencing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundLearningPolicy {
    pub modes: BTreeMap<LearningCategory, LearningMode>,
    pub foreground_priority: bool,
    pub revocation_epoch: u64,
}

impl Default for BackgroundLearningPolicy {
    fn default() -> Self {
        let mut modes = BTreeMap::new();
        modes.insert(LearningCategory::EvidenceIndexing, LearningMode::Off);
        modes.insert(LearningCategory::Experience, LearningMode::Off);
        modes.insert(LearningCategory::SandboxPractice, LearningMode::Off);
        modes.insert(LearningCategory::WeightTraining, LearningMode::Off);
        Self {
            modes,
            foreground_priority: true,
            revocation_epoch: 1,
        }
    }
}

/// Runtime snapshot evaluated before starting or promoting background work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackgroundTickInput {
    pub category: LearningCategory,
    pub foreground_active: bool,
    pub system_idle: bool,
    pub free_os_ram_bytes: u64,
    pub candidate_epoch: u64,
    pub source_authorized: bool,
}

/// Decision returned by [`evaluate_background_learning_tick`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackgroundTickDecision {
    RunAllowed,
    SkipDisabled,
    SkipUnauthorizedSource,
    YieldForegroundBusy,
    SkipNotIdle,
    BlockLowOsRam,
    BlockStaleEpoch,
}

/// Enforces `Off`/`IdleOnly`/`Anytime`, `CCR-1` foreground yield, `FLM-05`
/// 1 GiB free OS RAM floor, source authorization, and revocation epoch fencing.
#[must_use]
pub fn evaluate_background_learning_tick(
    policy: &BackgroundLearningPolicy,
    input: BackgroundTickInput,
) -> BackgroundTickDecision {
    let mode = policy
        .modes
        .get(&input.category)
        .copied()
        .unwrap_or(LearningMode::Off);
    if mode == LearningMode::Off {
        return BackgroundTickDecision::SkipDisabled;
    }
    if !input.source_authorized {
        return BackgroundTickDecision::SkipUnauthorizedSource;
    }
    if input.candidate_epoch != policy.revocation_epoch {
        return BackgroundTickDecision::BlockStaleEpoch;
    }
    if input.free_os_ram_bytes < FLM05_MIN_FREE_OS_RAM_BYTES {
        return BackgroundTickDecision::BlockLowOsRam;
    }
    if policy.foreground_priority && input.foreground_active {
        return BackgroundTickDecision::YieldForegroundBusy;
    }
    if mode == LearningMode::IdleOnly && !input.system_idle {
        return BackgroundTickDecision::SkipNotIdle;
    }
    BackgroundTickDecision::RunAllowed
}

/// Inclusive line range reported by a log reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineRange {
    pub start: u64,
    pub end: u64,
}

/// Truthful log-coverage summary preventing fabricated completeness claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogCoverageReport {
    pub requested: LineRange,
    pub missing_gaps: Vec<LineRange>,
    pub unreadable_ranges: Vec<LineRange>,
    pub complete: bool,
}

/// Computes exact observed coverage gaps inside `[requested.start, requested.end]`.
pub fn compute_log_coverage(
    requested: LineRange,
    observed: &[LineRange],
    unreadable: &[LineRange],
) -> Result<LogCoverageReport, Track2ContractError> {
    if requested.start > requested.end
        || observed.len() > MAX_LOG_RANGES
        || unreadable.len() > MAX_LOG_RANGES
    {
        return Err(Track2ContractError::InvalidLogRange);
    }
    let mut clipped: Vec<(u64, u64)> = Vec::new();
    for r in observed {
        if r.start > r.end {
            return Err(Track2ContractError::InvalidLogRange);
        }
        let s = r.start.max(requested.start);
        let e = r.end.min(requested.end);
        if s <= e {
            clipped.push((s, e));
        }
    }
    clipped.sort_unstable();
    let mut missing_gaps = Vec::new();
    let mut cursor = requested.start;
    let mut done = false;
    for (s, e) in clipped {
        if s > cursor {
            missing_gaps.push(LineRange {
                start: cursor,
                end: s - 1,
            });
        }
        if e >= requested.end {
            done = true;
            break;
        }
        if e >= cursor {
            cursor = e.saturating_add(1);
        }
    }
    if !done && cursor <= requested.end {
        missing_gaps.push(LineRange {
            start: cursor,
            end: requested.end,
        });
    }
    let mut unreadable_clipped = Vec::new();
    for r in unreadable {
        if r.start > r.end {
            return Err(Track2ContractError::InvalidLogRange);
        }
        let s = r.start.max(requested.start);
        let e = r.end.min(requested.end);
        if s <= e {
            unreadable_clipped.push(LineRange { start: s, end: e });
        }
    }
    let complete = missing_gaps.is_empty() && unreadable_clipped.is_empty();
    Ok(LogCoverageReport {
        requested,
        missing_gaps,
        unreadable_ranges: unreadable_clipped,
        complete,
    })
}

// -----------------------------------------------------------------------------
// D. Cross-surface denied-action & stale-grant ledger
//    (`nexus-intent-to-outcome-frontier.md:199,203`)
// -----------------------------------------------------------------------------

/// Execution/approval surface identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ActionSurface {
    Cli,
    Desktop,
    Mcp,
    Browser,
}

/// Scoped action grant record.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ActionGrant {
    tenant_id: String,
    principal_id: String,
    epoch: u64,
    expires_at_ms: i64,
    revoked: bool,
}

/// Tracks denied action digests across all surfaces and enforces epoch/expiry.
#[derive(Debug, Default)]
pub struct ActionGrantLedger {
    current_epoch: u64,
    denied_digests: BTreeSet<(String, String)>,
    grants: BTreeMap<String, ActionGrant>,
}

impl ActionGrantLedger {
    /// Creates an empty ledger at epoch 1.
    #[must_use]
    pub fn new() -> Self {
        Self {
            current_epoch: 1,
            denied_digests: BTreeSet::new(),
            grants: BTreeMap::new(),
        }
    }

    /// Records a refusal for `(tenant_id, action_digest_hex)` across all surfaces.
    pub fn record_denial(
        &mut self,
        tenant_id: &str,
        action_digest_hex: &str,
    ) -> Result<(), Track2ContractError> {
        validate_id(tenant_id)?;
        validate_sha256_hex(action_digest_hex)?;
        if self.denied_digests.len() >= MAX_ACTION_GRANTS {
            return Err(Track2ContractError::CapacityExceeded);
        }
        self.denied_digests
            .insert((tenant_id.to_string(), action_digest_hex.to_string()));
        Ok(())
    }

    /// Registers a scoped grant bound to the current epoch.
    pub fn issue_grant(
        &mut self,
        grant_id: &str,
        tenant_id: &str,
        principal_id: &str,
        expires_at_ms: i64,
    ) -> Result<u64, Track2ContractError> {
        validate_id(grant_id)?;
        validate_id(tenant_id)?;
        validate_id(principal_id)?;
        if self.grants.len() >= MAX_ACTION_GRANTS {
            return Err(Track2ContractError::CapacityExceeded);
        }
        let epoch = self.current_epoch;
        self.grants.insert(
            grant_id.to_string(),
            ActionGrant {
                tenant_id: tenant_id.to_string(),
                principal_id: principal_id.to_string(),
                epoch,
                expires_at_ms,
                revoked: false,
            },
        );
        Ok(epoch)
    }

    /// Revokes one grant and advances the global revocation epoch.
    pub fn revoke_grant(&mut self, grant_id: &str) -> Result<(), Track2ContractError> {
        let g = self
            .grants
            .get_mut(grant_id)
            .ok_or(Track2ContractError::NotFound)?;
        g.revoked = true;
        self.current_epoch = self.current_epoch.saturating_add(1);
        Ok(())
    }

    /// Verifies that an action attempt on `surface` is not denied across any
    /// surface and carries a live, non-stale, tenant- and principal-matching grant.
    pub fn check_attempt(
        &self,
        _surface: ActionSurface,
        grant_id: &str,
        tenant_id: &str,
        principal_id: &str,
        action_digest_hex: &str,
        now_ms: i64,
    ) -> Result<(), Track2ContractError> {
        validate_id(tenant_id)?;
        validate_id(principal_id)?;
        validate_sha256_hex(action_digest_hex)?;
        if self
            .denied_digests
            .contains(&(tenant_id.to_string(), action_digest_hex.to_string()))
        {
            return Err(Track2ContractError::DeniedAcrossSurfaces);
        }
        let g = self
            .grants
            .get(grant_id)
            .ok_or(Track2ContractError::NotFound)?;
        if g.tenant_id != tenant_id || g.principal_id != principal_id {
            return Err(Track2ContractError::CrossTenantDenied);
        }
        if g.revoked {
            return Err(Track2ContractError::GrantRevoked);
        }
        if g.epoch != self.current_epoch || g.expires_at_ms <= now_ms {
            return Err(Track2ContractError::StaleOrExpiredGrant);
        }
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// E. Temporal entity-alias binding & contradiction abstention
//    (`nexus-relational-reasoning-frontier.md:175,179`)
// -----------------------------------------------------------------------------

/// Single scoped observation about an entity at an effective timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityObservation {
    pub tenant_id: String,
    pub canonical_entity: String,
    pub alias: String,
    pub effective_at_ms: i64,
    pub value: String,
    pub source_family: String,
    pub citation_sha256: String,
}

/// Deterministic query answer preserving uncertainty and contradictions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelationalQueryOutcome {
    Grounded {
        canonical_entity: String,
        value: String,
        distinct_source_families: usize,
    },
    Contradiction {
        canonical_entity: String,
        conflicting_values: Vec<String>,
    },
    AbstainUnknown,
}

/// Bounded tenant-scoped temporal entity-alias ledger.
#[derive(Debug, Default)]
pub struct TemporalEntityLedger {
    aliases: BTreeMap<(String, String), String>,
    observations: Vec<EntityObservation>,
}

impl TemporalEntityLedger {
    /// Creates an empty ledger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a validated observation and binds its alias to its canonical ID.
    pub fn record(&mut self, obs: EntityObservation) -> Result<(), Track2ContractError> {
        if self.observations.len() >= MAX_ENTITY_OBSERVATIONS {
            return Err(Track2ContractError::CapacityExceeded);
        }
        validate_id(&obs.tenant_id)?;
        validate_id(&obs.canonical_entity)?;
        validate_id(&obs.alias)?;
        validate_id(&obs.source_family)?;
        validate_sha256_hex(&obs.citation_sha256)?;
        if obs.value.is_empty() || obs.value.len() > MAX_TRACK2_ID_LEN {
            return Err(Track2ContractError::InvalidId);
        }
        self.aliases.insert(
            (obs.tenant_id.clone(), obs.alias.clone()),
            obs.canonical_entity.clone(),
        );
        self.observations.push(obs);
        Ok(())
    }

    /// Resolves `entity_or_alias` for `tenant_id` at `at_ms`. Echoes sharing
    /// the same `source_family` count only once toward corroboration.
    #[must_use]
    pub fn query_as_of(
        &self,
        tenant_id: &str,
        entity_or_alias: &str,
        at_ms: i64,
    ) -> RelationalQueryOutcome {
        let canonical = self
            .aliases
            .get(&(tenant_id.to_string(), entity_or_alias.to_string()))
            .map(String::as_str)
            .unwrap_or(entity_or_alias);
        let matching: Vec<&EntityObservation> = self
            .observations
            .iter()
            .filter(|o| {
                o.tenant_id == tenant_id
                    && o.canonical_entity == canonical
                    && o.effective_at_ms <= at_ms
            })
            .collect();
        let Some(latest_ts) = matching.iter().map(|o| o.effective_at_ms).max() else {
            return RelationalQueryOutcome::AbstainUnknown;
        };
        let mut distinct_values = BTreeSet::new();
        let mut distinct_families = BTreeSet::new();
        for o in matching
            .into_iter()
            .filter(|o| o.effective_at_ms == latest_ts)
        {
            distinct_values.insert(o.value.clone());
            distinct_families.insert(o.source_family.clone());
        }
        if distinct_values.len() > 1 {
            return RelationalQueryOutcome::Contradiction {
                canonical_entity: canonical.to_string(),
                conflicting_values: distinct_values.into_iter().collect(),
            };
        }
        let value = distinct_values.into_iter().next().unwrap_or_default();
        RelationalQueryOutcome::Grounded {
            canonical_entity: canonical.to_string(),
            value,
            distinct_source_families: distinct_families.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_a() -> String {
        "a".repeat(64)
    }

    fn hex_b() -> String {
        "b".repeat(64)
    }

    #[test]
    fn model_capability_conformance_fixtures_accept_valid_and_reject_unknown_semantics() {
        for raw in model_cap_positive_fixtures() {
            assert!(
                validate_model_capability_json(raw).is_ok(),
                "positive fixture failed: {raw}"
            );
        }
        for raw in model_cap_negative_fixtures() {
            assert!(
                validate_model_capability_json(raw).is_err(),
                "negative fixture accepted: {raw}"
            );
        }
        let extra = model_cap_positive_fixtures()[0].replace(
            "\"source_sha256\"",
            "\"unexpected_exec\":\"sh\",\"source_sha256\"",
        );
        assert!(validate_model_capability_json(&extra).is_err());
    }

    #[test]
    fn repair_ledger_enforces_atomic_promotion_quarantine_and_revocation_tombstones() {
        let mut ledger = RepairPromotionLedger::new();
        let r1 = RepairRecord {
            record_id: "rec-1".into(),
            tenant_id: "tenant-a".into(),
            author_id: "agent-1".into(),
            sha256_hex: hex_a(),
            lineage_family: "fam-docs".into(),
            poisoned_flag: false,
            expires_at_ms: 5000,
            status: RepairRecordStatus::Staged,
            promoted_epoch: None,
        };
        ledger.stage(r1).unwrap();
        assert!(ledger.query_active_retrieval("tenant-a", 100).is_empty());

        assert_eq!(
            ledger.promote_staged_atomic("tenant-a", "rec-1", "agent-1", 100, DiskFaultMode::None),
            Err(Track2ContractError::SelfVerificationForbidden)
        );
        assert_eq!(
            ledger.promote_staged_atomic(
                "tenant-a",
                "rec-1",
                "verifier-1",
                100,
                DiskFaultMode::FailBeforeCommit
            ),
            Err(Track2ContractError::SimulatedDiskFailure)
        );
        assert_eq!(ledger.epoch(), 0);
        assert!(ledger.query_active_retrieval("tenant-a", 100).is_empty());

        let ep1 = ledger
            .promote_staged_atomic("tenant-a", "rec-1", "verifier-1", 100, DiskFaultMode::None)
            .unwrap();
        assert_eq!(ep1, 1);
        assert_eq!(ledger.query_active_retrieval("tenant-a", 100).len(), 1);
        assert!(ledger.query_active_retrieval("tenant-b", 100).is_empty());

        let r2 = RepairRecord {
            record_id: "rec-2".into(),
            tenant_id: "tenant-a".into(),
            author_id: "agent-1".into(),
            sha256_hex: hex_b(),
            lineage_family: "fam-docs".into(),
            poisoned_flag: false,
            expires_at_ms: 5000,
            status: RepairRecordStatus::Staged,
            promoted_epoch: None,
        };
        ledger.stage(r2).unwrap();
        ledger
            .promote_staged_atomic("tenant-a", "rec-2", "verifier-1", 100, DiskFaultMode::None)
            .unwrap();
        ledger.quarantine("tenant-a", "rec-2").unwrap();
        assert_eq!(ledger.query_active_retrieval("tenant-a", 100).len(), 1);

        ledger.revoke("tenant-a", "rec-1").unwrap();
        assert!(ledger.query_active_retrieval("tenant-a", 100).is_empty());
        // Rollback to epoch 1 must not resurrect revoked rec-1 or quarantined rec-2.
        let restored = ledger.rollback_to_epoch(1).unwrap();
        assert_eq!(restored, 0);
        assert!(ledger.query_active_retrieval("tenant-a", 100).is_empty());
    }

    #[test]
    fn background_learning_policy_defaults_off_and_respects_ccr1_flm05_and_log_gaps() {
        let mut policy = BackgroundLearningPolicy::default();
        assert_eq!(
            evaluate_background_learning_tick(
                &policy,
                BackgroundTickInput {
                    category: LearningCategory::WeightTraining,
                    foreground_active: false,
                    system_idle: true,
                    free_os_ram_bytes: FLM05_MIN_FREE_OS_RAM_BYTES * 2,
                    candidate_epoch: 1,
                    source_authorized: true,
                }
            ),
            BackgroundTickDecision::SkipDisabled
        );

        policy
            .modes
            .insert(LearningCategory::EvidenceIndexing, LearningMode::IdleOnly);
        assert_eq!(
            evaluate_background_learning_tick(
                &policy,
                BackgroundTickInput {
                    category: LearningCategory::EvidenceIndexing,
                    foreground_active: true,
                    system_idle: false,
                    free_os_ram_bytes: FLM05_MIN_FREE_OS_RAM_BYTES * 2,
                    candidate_epoch: 1,
                    source_authorized: true,
                }
            ),
            BackgroundTickDecision::YieldForegroundBusy
        );
        assert_eq!(
            evaluate_background_learning_tick(
                &policy,
                BackgroundTickInput {
                    category: LearningCategory::EvidenceIndexing,
                    foreground_active: false,
                    system_idle: true,
                    free_os_ram_bytes: FLM05_MIN_FREE_OS_RAM_BYTES - 1,
                    candidate_epoch: 1,
                    source_authorized: true,
                }
            ),
            BackgroundTickDecision::BlockLowOsRam
        );
        assert_eq!(
            evaluate_background_learning_tick(
                &policy,
                BackgroundTickInput {
                    category: LearningCategory::EvidenceIndexing,
                    foreground_active: false,
                    system_idle: true,
                    free_os_ram_bytes: FLM05_MIN_FREE_OS_RAM_BYTES,
                    candidate_epoch: 0,
                    source_authorized: true,
                }
            ),
            BackgroundTickDecision::BlockStaleEpoch
        );
        assert_eq!(
            evaluate_background_learning_tick(
                &policy,
                BackgroundTickInput {
                    category: LearningCategory::EvidenceIndexing,
                    foreground_active: false,
                    system_idle: true,
                    free_os_ram_bytes: FLM05_MIN_FREE_OS_RAM_BYTES,
                    candidate_epoch: 1,
                    source_authorized: true,
                }
            ),
            BackgroundTickDecision::RunAllowed
        );

        let cov = compute_log_coverage(
            LineRange { start: 1, end: 100 },
            &[
                LineRange { start: 1, end: 40 },
                LineRange {
                    start: 60,
                    end: 100,
                },
            ],
            &[LineRange { start: 41, end: 45 }],
        )
        .unwrap();
        assert!(!cov.complete);
        assert_eq!(cov.missing_gaps, vec![LineRange { start: 41, end: 59 }]);
        assert_eq!(
            cov.unreadable_ranges,
            vec![LineRange { start: 41, end: 45 }]
        );
    }

    #[test]
    fn denied_action_cannot_retry_across_surfaces_and_stale_grants_fail() {
        let mut ledger = ActionGrantLedger::new();
        ledger
            .issue_grant("g-1", "tenant-a", "alice", 10_000)
            .unwrap();
        assert!(ledger
            .check_attempt(
                ActionSurface::Cli,
                "g-1",
                "tenant-a",
                "alice",
                &hex_a(),
                100
            )
            .is_ok());

        ledger.record_denial("tenant-a", &hex_a()).unwrap();
        assert_eq!(
            ledger.check_attempt(
                ActionSurface::Desktop,
                "g-1",
                "tenant-a",
                "alice",
                &hex_a(),
                100
            ),
            Err(Track2ContractError::DeniedAcrossSurfaces)
        );
        assert_eq!(
            ledger.check_attempt(
                ActionSurface::Mcp,
                "g-1",
                "tenant-a",
                "alice",
                &hex_a(),
                100
            ),
            Err(Track2ContractError::DeniedAcrossSurfaces)
        );

        ledger
            .issue_grant("g-2", "tenant-a", "alice", 10_000)
            .unwrap();
        ledger.revoke_grant("g-1").unwrap();
        assert_eq!(
            ledger.check_attempt(
                ActionSurface::Browser,
                "g-2",
                "tenant-a",
                "alice",
                &hex_b(),
                100
            ),
            Err(Track2ContractError::StaleOrExpiredGrant)
        );
        assert_eq!(
            ledger.check_attempt(
                ActionSurface::Browser,
                "g-1",
                "tenant-a",
                "alice",
                &hex_b(),
                100
            ),
            Err(Track2ContractError::GrantRevoked)
        );
    }

    #[test]
    fn temporal_entity_ledger_dedups_source_family_reports_contradictions_and_abstains() {
        let mut ledger = TemporalEntityLedger::new();
        ledger
            .record(EntityObservation {
                tenant_id: "tenant-a".into(),
                canonical_entity: "svc:auth".into(),
                alias: "login-service".into(),
                effective_at_ms: 100,
                value: "v1".into(),
                source_family: "mirror-1".into(),
                citation_sha256: hex_a(),
            })
            .unwrap();
        ledger
            .record(EntityObservation {
                tenant_id: "tenant-a".into(),
                canonical_entity: "svc:auth".into(),
                alias: "login-service".into(),
                effective_at_ms: 100,
                value: "v1".into(),
                source_family: "mirror-1".into(),
                citation_sha256: hex_a(),
            })
            .unwrap();
        assert_eq!(
            ledger.query_as_of("tenant-a", "login-service", 100),
            RelationalQueryOutcome::Grounded {
                canonical_entity: "svc:auth".into(),
                value: "v1".into(),
                distinct_source_families: 1,
            }
        );
        assert_eq!(
            ledger.query_as_of("tenant-b", "login-service", 100),
            RelationalQueryOutcome::AbstainUnknown
        );

        ledger
            .record(EntityObservation {
                tenant_id: "tenant-a".into(),
                canonical_entity: "svc:auth".into(),
                alias: "login-service".into(),
                effective_at_ms: 200,
                value: "v2".into(),
                source_family: "log-a".into(),
                citation_sha256: hex_a(),
            })
            .unwrap();
        ledger
            .record(EntityObservation {
                tenant_id: "tenant-a".into(),
                canonical_entity: "svc:auth".into(),
                alias: "login-service".into(),
                effective_at_ms: 200,
                value: "v3".into(),
                source_family: "log-b".into(),
                citation_sha256: hex_b(),
            })
            .unwrap();
        assert_eq!(
            ledger.query_as_of("tenant-a", "login-service", 200),
            RelationalQueryOutcome::Contradiction {
                canonical_entity: "svc:auth".into(),
                conflicting_values: vec!["v2".into(), "v3".into()],
            }
        );
        assert_eq!(
            ledger.query_as_of("tenant-a", "login-service", 150),
            RelationalQueryOutcome::Grounded {
                canonical_entity: "svc:auth".into(),
                value: "v1".into(),
                distinct_source_families: 1,
            }
        );
    }
}
