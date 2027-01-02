//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// Security: CWE-400 (bounded buckets and rounds), CWE-532 (paths and ids scrubbed); details below.
// =============================================================================
// File: crates/nexus-runtime/src/error_cluster_and_blackboard.rs
// @security: error text, buckets and rounds are bounded (CWE-400); hints never merge anything.
// Purpose: Complementary pure-Rust, bounded modules extending
//          `blackboard_cliche.rs` with the empirical lessons recorded in
//          `docs/research/lrn-studies.md` (`LRN-PC-2`) and
//          `docs/research/emb9-emb12-studies.md`:
//          - `LRN-10`: normalized token-fingerprint error clustering in bounded
//            buckets that preserves symbol/test names and file basenames (fixing
//            the `LRN-PC-2` collapse), supports `one_slot` ordinary-word
//            hints, and strictly enforces `hints_only: true` (no auto-merge).
//          - `EMB-9`: multi-round specialist hypothesis blackboard controller
//            where verified `TestPassed` hypotheses strictly outrank unverified
//            self-reported confidence.
//          - `EMB-12`: cliché pattern library requiring a permissive license,
//            non-empty test snippet, AND a SHA-256-bound passing test receipt
//            labeled `SandboxVerifiedOnly` vs `VerifiedNative`, with explicit
//            fallback to free edits when no pattern fits cleanly.
// Inputs/Outputs: Untrusted error logs, specialist hypotheses, cliché entries
//                 + test receipts -> bounded buckets, decisions, or errors.
// Trust Boundaries: Agent logs, specialist claims, reusable code templates.
// Security Controls:
//   - NIST SP 800-53 SI-10 / OWASP ASVS V5.1 (input validation, finite scores).
//   - CWE-345 (SHA-256 binding between cliché code+test and passing receipt).
//   - CWE-400 / CCR-5 (bounded buckets, members, rounds, hypotheses, clichés).
//   - CWE-532 (directory prefixes, hex pointers, PIDs, timestamps scrubbed).
// Dependencies: std, `serde`, `sha2`, `hex`, `thiserror`, `blackboard_cliche`.
// =============================================================================

//! Bounded fingerprint error buckets (`LRN-10`), test-gated blackboard
//! controller (`EMB-9`), and passing-test-receipt cliché library (`EMB-12`).

use crate::blackboard_cliche::{
    BlackboardError, CodeCliche, Hypothesis, MAX_CLICHES, MAX_ERROR_CLUSTERS, MAX_HYPOTHESES,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Hard cap on tokens kept in one error fingerprint (`CWE-400`).
pub const MAX_FINGERPRINT_TOKENS: usize = 64;
/// Hard cap on retained error samples per fingerprint bucket (`CWE-400`).
pub const MAX_BUCKET_MEMBERS: usize = 64;
/// Hard cap on raw error text length inspected (`CWE-400`).
pub const MAX_ERROR_TEXT_BYTES: usize = 2048;
/// Hard cap on blackboard deliberation rounds (`CWE-400`).
pub const MAX_CONTROLLER_ROUNDS: usize = 8;

/// Normalized error fingerprint preserving symbols/test names and file basenames (`LRN-10` / `LRN-PC-2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedErrorFingerprint {
    /// Truncated SHA-256 digest (`u64`) of the canonical token sequence.
    pub fingerprint_id: u64,
    /// Scrubbed canonical token sequence (no user paths, hex pointers, or timestamps).
    pub canonical_tokens: Vec<String>,
    /// Tokens safe for `one_slot` substitution hints (excludes file basenames & symbols).
    pub ordinary_token_positions: Vec<usize>,
    /// Display-safe scrubbed summary line.
    pub scrubbed_preview: String,
}

/// Bounded bucket of errors sharing an identical [`NormalizedErrorFingerprint`] (`LRN-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintBucket {
    pub fingerprint: NormalizedErrorFingerprint,
    pub total_seen: usize,
    pub retained_previews: Vec<String>,
}

/// Result returned by [`FingerprintBucketStore::find_similar_hints`] (`LRN-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimilarErrorHint {
    pub fingerprint_id: u64,
    pub total_seen: usize,
    pub match_kind: &'static str,
    pub scrubbed_preview: String,
    /// `LRN-PC-2`: similarity results are hints only and must never auto-merge lessons.
    pub hints_only: bool,
    pub auto_merge_allowed: bool,
}

/// Bounded `BTreeMap` error-fingerprint bucket store (`LRN-10`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintBucketStore {
    buckets: BTreeMap<u64, FingerprintBucket>,
    pub dropped_buckets: usize,
    pub dropped_members: usize,
}

fn is_symbol_or_file(tok: &str) -> bool {
    tok.contains("::")
        || tok.ends_with(".rs")
        || tok.ends_with(".go")
        || tok.ends_with(".py")
        || tok.ends_with(".ts")
        || tok.ends_with(".js")
        || tok.contains('_')
        || tok.starts_with('<')
}

fn scrub_token(raw: &str) -> Option<(String, bool)> {
    let trimmed = raw.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '"'));
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    // Preserve file basename while dropping absolute/user directory prefixes (`CWE-532`, `LRN-PC-2`).
    if lower.contains('/') || lower.contains('\\') {
        let base = lower.rsplit(['/', '\\']).next().unwrap_or("");
        let file_only = base.split(':').next().unwrap_or("");
        if file_only.contains('.') && file_only.len() <= 64 {
            let clean: String = file_only
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                .collect();
            if !clean.is_empty() {
                return Some((clean, true));
            }
        }
        return Some(("<path>".into(), true));
    }
    if lower.starts_with("0x")
        || (lower.len() >= 12 && lower.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Some(("<hex>".into(), true));
    }
    if lower
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, ':' | '-' | '.' | 't' | 'z'))
        && lower.chars().any(|c| c.is_ascii_digit())
    {
        return Some(("<num>".into(), true));
    }
    // Preserve quoted/crate symbols (e.g. `foo::bar`, `my_test_name`) per `LRN-PC-2`.
    let clean: String = lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '.' | '-' | '\''))
        .collect();
    if clean.is_empty() {
        return None;
    }
    let protected = is_symbol_or_file(&clean);
    Some((clean, protected))
}

/// Computes a scrubbed, deterministic error fingerprint (`LRN-10`).
pub fn compute_error_fingerprint(raw: &str) -> NormalizedErrorFingerprint {
    let clipped = if raw.len() > MAX_ERROR_TEXT_BYTES {
        let mut end = MAX_ERROR_TEXT_BYTES;
        while !raw.is_char_boundary(end) {
            end -= 1;
        }
        &raw[..end]
    } else {
        raw
    };
    let mut canonical_tokens = Vec::new();
    let mut ordinary_token_positions = Vec::new();
    for part in clipped.split_whitespace().take(MAX_FINGERPRINT_TOKENS) {
        if let Some((tok, protected)) = scrub_token(part) {
            if !protected {
                ordinary_token_positions.push(canonical_tokens.len());
            }
            canonical_tokens.push(tok);
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(b"NEXUS_ERR_FP_V1:");
    for tok in &canonical_tokens {
        hasher.update((tok.len() as u32).to_le_bytes());
        hasher.update(tok.as_bytes());
    }
    let digest = hasher.finalize();
    let mut id_bytes = [0u8; 8];
    id_bytes.copy_from_slice(&digest[..8]);
    let fingerprint_id = u64::from_le_bytes(id_bytes);
    let scrubbed_preview = canonical_tokens.join(" ");
    NormalizedErrorFingerprint {
        fingerprint_id,
        canonical_tokens,
        ordinary_token_positions,
        scrubbed_preview,
    }
}

fn is_one_slot_ordinary_match(
    a: &NormalizedErrorFingerprint,
    b: &NormalizedErrorFingerprint,
) -> bool {
    if a.canonical_tokens.len() != b.canonical_tokens.len() || a.canonical_tokens.len() < 3 {
        return false;
    }
    let mut diff_pos: Option<usize> = None;
    for (i, (ta, tb)) in a
        .canonical_tokens
        .iter()
        .zip(b.canonical_tokens.iter())
        .enumerate()
    {
        if ta != tb {
            if diff_pos.is_some() {
                return false;
            }
            diff_pos = Some(i);
        }
    }
    let Some(pos) = diff_pos else {
        return false;
    };
    // `LRN-PC-2`: only allow one-slot hints on an ordinary word (never different symbols/files).
    a.ordinary_token_positions.contains(&pos) && b.ordinary_token_positions.contains(&pos)
}

impl FingerprintBucketStore {
    /// Inserts an error into its bounded bucket and returns the bucket's fingerprint id.
    pub fn record(&mut self, raw: &str) -> Option<u64> {
        let fp = compute_error_fingerprint(raw);
        if fp.canonical_tokens.is_empty() {
            return None;
        }
        let id = fp.fingerprint_id;
        if let Some(bucket) = self.buckets.get_mut(&id) {
            bucket.total_seen = bucket.total_seen.saturating_add(1);
            if bucket.retained_previews.len() < MAX_BUCKET_MEMBERS {
                bucket.retained_previews.push(fp.scrubbed_preview);
            } else {
                self.dropped_members = self.dropped_members.saturating_add(1);
            }
            return Some(id);
        }
        if self.buckets.len() >= MAX_ERROR_CLUSTERS {
            self.dropped_buckets = self.dropped_buckets.saturating_add(1);
            return None;
        }
        let preview = fp.scrubbed_preview.clone();
        self.buckets.insert(
            id,
            FingerprintBucket {
                fingerprint: fp,
                total_seen: 1,
                retained_previews: vec![preview],
            },
        );
        Some(id)
    }

    /// Returns bounded exact or `one_slot` ordinary-word hints without auto-merging.
    pub fn find_similar_hints(&self, raw: &str, max_hints: usize) -> Vec<SimilarErrorHint> {
        let fp = compute_error_fingerprint(raw);
        if fp.canonical_tokens.is_empty() || max_hints == 0 {
            return Vec::new();
        }
        let mut hints = Vec::new();
        if let Some(exact) = self.buckets.get(&fp.fingerprint_id) {
            hints.push(SimilarErrorHint {
                fingerprint_id: exact.fingerprint.fingerprint_id,
                total_seen: exact.total_seen,
                match_kind: "exact_fingerprint",
                scrubbed_preview: exact.fingerprint.scrubbed_preview.clone(),
                hints_only: true,
                auto_merge_allowed: false,
            });
        }
        for bucket in self.buckets.values() {
            if hints.len() >= max_hints {
                break;
            }
            if bucket.fingerprint.fingerprint_id == fp.fingerprint_id {
                continue;
            }
            if is_one_slot_ordinary_match(&fp, &bucket.fingerprint) {
                hints.push(SimilarErrorHint {
                    fingerprint_id: bucket.fingerprint.fingerprint_id,
                    total_seen: bucket.total_seen,
                    match_kind: "one_slot_ordinary",
                    scrubbed_preview: bucket.fingerprint.scrubbed_preview.clone(),
                    hints_only: true,
                    auto_merge_allowed: false,
                });
            }
        }
        hints.truncate(max_hints);
        hints
    }

    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }
}

/// Lifecycle state of one blackboard hypothesis (`EMB-9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisStatus {
    Pending,
    TestPassed,
    TestFailed,
    Withdrawn,
    Superseded,
}

/// Tracked hypothesis managed by [`BlackboardController`] (`EMB-9`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrackedHypothesis {
    pub hypothesis: Hypothesis,
    pub round: usize,
    pub status: HypothesisStatus,
    pub diff_lines: usize,
    pub test_ref: Option<String>,
}

/// Policy knobs for [`BlackboardController`] (`EMB-9`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerConfig {
    pub max_rounds: usize,
    pub min_confidence: f64,
    /// Disabled by default per `emb9-emb12-studies.md` (self-reported confidence had no signal).
    pub allow_unverified_confidence: bool,
}

impl Default for ControllerConfig {
    fn default() -> Self {
        Self {
            max_rounds: 3,
            min_confidence: 0.7,
            allow_unverified_confidence: false,
        }
    }
}

/// Action emitted by [`BlackboardController::decide`] (`EMB-9`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ControllerDecision {
    AcceptWinner {
        hypothesis_id: String,
        specialist: String,
        verified_by_test: bool,
        round: usize,
    },
    ContinueNextRound {
        next_round: usize,
        pending_count: usize,
    },
    ExhaustedNoPassing {
        total_hypotheses: usize,
        failed_count: usize,
    },
}

/// Multi-round specialist hypothesis blackboard controller (`EMB-9`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlackboardController {
    config: ControllerConfig,
    current_round: usize,
    entries: Vec<TrackedHypothesis>,
}

impl BlackboardController {
    pub fn new(config: ControllerConfig) -> Result<Self, BlackboardError> {
        if config.max_rounds == 0 || config.max_rounds > MAX_CONTROLLER_ROUNDS {
            return Err(BlackboardError::InvalidField("max_rounds"));
        }
        if !config.min_confidence.is_finite() || !(0.0..=1.0).contains(&config.min_confidence) {
            return Err(BlackboardError::InvalidConfidence);
        }
        Ok(Self {
            config,
            current_round: 1,
            entries: Vec::new(),
        })
    }

    pub fn submit(&mut self, h: Hypothesis, diff_lines: usize) -> Result<(), BlackboardError> {
        if self.entries.len() >= MAX_HYPOTHESES {
            return Err(BlackboardError::CapacityExceeded);
        }
        if h.id.trim().is_empty() || h.id.len() > 64 {
            return Err(BlackboardError::InvalidField("id"));
        }
        if h.specialist.trim().is_empty()
            || h.claim.trim().is_empty()
            || h.evidence_ref.trim().is_empty()
        {
            return Err(BlackboardError::InvalidField(
                "specialist/claim/evidence_ref",
            ));
        }
        if !h.confidence.is_finite() || !(0.0..=1.0).contains(&h.confidence) {
            return Err(BlackboardError::InvalidConfidence);
        }
        if self.entries.iter().any(|e| e.hypothesis.id == h.id) {
            return Err(BlackboardError::DuplicateId(h.id));
        }
        self.entries.push(TrackedHypothesis {
            hypothesis: h,
            round: self.current_round,
            status: HypothesisStatus::Pending,
            diff_lines,
            test_ref: None,
        });
        Ok(())
    }

    /// Attaches a real test outcome (`TestPassed` requires a non-empty `test_ref`).
    pub fn record_test_outcome(
        &mut self,
        hypothesis_id: &str,
        passed: bool,
        test_ref: &str,
    ) -> Result<(), BlackboardError> {
        if test_ref.trim().is_empty() || test_ref.len() > 128 {
            return Err(BlackboardError::InvalidField("test_ref"));
        }
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| e.hypothesis.id == hypothesis_id)
        else {
            return Err(BlackboardError::InvalidField("hypothesis_id"));
        };
        entry.status = if passed {
            HypothesisStatus::TestPassed
        } else {
            HypothesisStatus::TestFailed
        };
        entry.test_ref = Some(test_ref.trim().to_string());
        Ok(())
    }

    pub fn unique_specialists(&self) -> usize {
        self.entries
            .iter()
            .map(|e| e.hypothesis.specialist.as_str())
            .collect::<BTreeSet<_>>()
            .len()
    }

    /// Evaluates the current round; verified `TestPassed` hypotheses always beat unverified claims.
    pub fn decide(&mut self) -> ControllerDecision {
        // Minimal diff wins ties among passing hypotheses (*Wu wei* anti-bloat).
        if let Some(winner) = self
            .entries
            .iter()
            .filter(|e| e.status == HypothesisStatus::TestPassed)
            .min_by(|a, b| {
                a.diff_lines
                    .cmp(&b.diff_lines)
                    .then_with(|| b.hypothesis.confidence.total_cmp(&a.hypothesis.confidence))
                    .then_with(|| a.hypothesis.id.cmp(&b.hypothesis.id))
            })
        {
            return ControllerDecision::AcceptWinner {
                hypothesis_id: winner.hypothesis.id.clone(),
                specialist: winner.hypothesis.specialist.clone(),
                verified_by_test: true,
                round: winner.round,
            };
        }

        if self.config.allow_unverified_confidence {
            if let Some(winner) = self
                .entries
                .iter()
                .filter(|e| {
                    e.status == HypothesisStatus::Pending
                        && e.hypothesis.confidence >= self.config.min_confidence
                })
                .max_by(|a, b| {
                    a.hypothesis
                        .confidence
                        .total_cmp(&b.hypothesis.confidence)
                        .then_with(|| b.hypothesis.id.cmp(&a.hypothesis.id))
                })
            {
                return ControllerDecision::AcceptWinner {
                    hypothesis_id: winner.hypothesis.id.clone(),
                    specialist: winner.hypothesis.specialist.clone(),
                    verified_by_test: false,
                    round: winner.round,
                };
            }
        }

        if self.current_round < self.config.max_rounds {
            let pending_count = self
                .entries
                .iter()
                .filter(|e| e.status == HypothesisStatus::Pending)
                .count();
            self.current_round += 1;
            return ControllerDecision::ContinueNextRound {
                next_round: self.current_round,
                pending_count,
            };
        }

        let failed_count = self
            .entries
            .iter()
            .filter(|e| e.status == HypothesisStatus::TestFailed)
            .count();
        ControllerDecision::ExhaustedNoPassing {
            total_hypotheses: self.entries.len(),
            failed_count,
        }
    }
}

/// Square Gate Corner 2 honest verification environment label (`EMB-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationEnv {
    SandboxVerifiedOnly,
    VerifiedNative,
}

/// Passing test receipt bound by SHA-256 to a cliché's code + test snippet (`EMB-12`, `CWE-345`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachedTestReceipt {
    pub test_name: String,
    pub passed: bool,
    /// Lowercase hex SHA-256 of `"{pattern}\n---\n{test_snippet}"`.
    pub evidence_sha256: String,
    pub duration_ms: u64,
    pub executed_at_epoch_s: u64,
    pub env: VerificationEnv,
}

/// Verified cliché pattern entry stored in [`VerifiedClicheLibrary`] (`EMB-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedClicheEntry {
    pub cliche: CodeCliche,
    pub receipt: AttachedTestReceipt,
    pub trigger_keywords: BTreeSet<String>,
}

/// Outcome of matching a task against [`VerifiedClicheLibrary`] (`EMB-12`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ClicheMatchDecision {
    UseCliche {
        id: String,
        overlap: f64,
        env: VerificationEnv,
    },
    /// Mirrors `emb9-emb12-studies.md`: fall back cleanly to free editing rather than forcing a pattern.
    FallbackFreeEdit {
        reason: &'static str,
        best_overlap: f64,
    },
}

/// Errors emitted by [`VerifiedClicheLibrary`] (`EMB-12`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ClicheLibraryError {
    #[error(transparent)]
    Base(#[from] BlackboardError),
    #[error("cliché requires an attached passing test receipt")]
    TestDidNotPass,
    #[error("cliché test receipt SHA-256 does not match pattern + test_snippet")]
    ReceiptDigestMismatch,
    #[error("cliché must provide a non-empty test_name and at least one trigger keyword")]
    InvalidReceiptMetadata,
    #[error("unknown cliché id `{0}`")]
    UnknownClicheId(String),
    #[error("target file digest does not match expected SHA-256")]
    StaleTargetDigest,
    #[error("target span must appear exactly once for safe code_replace")]
    AmbiguousOrMissingTarget,
}

/// Safe `code_replace` application plan produced from a verified cliché (`EMB-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedClicheReplacement {
    pub cliche_id: String,
    pub before_sha256: String,
    pub after_sha256: String,
    pub updated_content: String,
    pub attached_test_name: String,
    pub env: VerificationEnv,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Computes the canonical binding SHA-256 for a cliché pattern and its test snippet (`CWE-345`).
pub fn compute_cliche_evidence_sha256(pattern: &str, test_snippet: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"NEXUS_CLICHE_V1:");
    hasher.update(pattern.as_bytes());
    hasher.update(b"\n---\n");
    hasher.update(test_snippet.as_bytes());
    hex::encode(hasher.finalize())
}

/// Bounded cliché pattern library requiring an attached passing test receipt (`EMB-12`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedClicheLibrary {
    entries: Vec<VerifiedClicheEntry>,
}

impl VerifiedClicheLibrary {
    pub fn register(
        &mut self,
        cliche: CodeCliche,
        receipt: AttachedTestReceipt,
        trigger_keywords: &[&str],
    ) -> Result<(), ClicheLibraryError> {
        if self.entries.len() >= MAX_CLICHES {
            return Err(BlackboardError::CapacityExceeded.into());
        }
        if cliche.id.trim().is_empty()
            || cliche.language.trim().is_empty()
            || cliche.pattern.trim().is_empty()
        {
            return Err(BlackboardError::InvalidField("id/language/pattern").into());
        }
        let lic = cliche.license.to_ascii_uppercase();
        let permissive = matches!(
            lic.as_str(),
            "MIT"
                | "APACHE-2.0"
                | "BSD-3-CLAUSE"
                | "ISC"
                | "MIT OR APACHE-2.0"
                | "ZLIB"
                | "CC0-1.0"
        );
        if cliche.test_snippet.trim().is_empty() || !permissive {
            return Err(BlackboardError::MissingTestOrLicense.into());
        }
        if !receipt.passed {
            return Err(ClicheLibraryError::TestDidNotPass);
        }
        let keywords: BTreeSet<String> = trigger_keywords
            .iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect();
        if receipt.test_name.trim().is_empty()
            || receipt.test_name.len() > 128
            || keywords.is_empty()
        {
            return Err(ClicheLibraryError::InvalidReceiptMetadata);
        }
        let expected_sha = compute_cliche_evidence_sha256(&cliche.pattern, &cliche.test_snippet);
        if receipt.evidence_sha256.to_ascii_lowercase() != expected_sha {
            return Err(ClicheLibraryError::ReceiptDigestMismatch);
        }
        if self.entries.iter().any(|e| e.cliche.id == cliche.id) {
            return Err(BlackboardError::DuplicateId(cliche.id).into());
        }
        self.entries.push(VerifiedClicheEntry {
            cliche,
            receipt,
            trigger_keywords: keywords,
        });
        Ok(())
    }

    /// Selects a verified cliché only when keyword overlap meets `min_overlap`; else falls back.
    pub fn match_cliche(
        &self,
        language: &str,
        task_text: &str,
        min_overlap: f64,
    ) -> ClicheMatchDecision {
        let floor = if min_overlap.is_finite() {
            min_overlap.clamp(0.25, 1.0)
        } else {
            0.5
        };
        let lang = language.trim().to_ascii_lowercase();
        let task_tokens: BTreeSet<String> = task_text
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .map(|w| w.to_ascii_lowercase())
            .filter(|w| w.len() >= 2)
            .collect();
        let mut best: Option<(&VerifiedClicheEntry, f64)> = None;
        for entry in &self.entries {
            if entry.cliche.language.to_ascii_lowercase() != lang {
                continue;
            }
            let hits = entry
                .trigger_keywords
                .iter()
                .filter(|k| task_tokens.contains(*k))
                .count();
            let overlap = (hits as f64) / (entry.trigger_keywords.len() as f64);
            let replace = match best {
                None => true,
                Some((prev_entry, prev_overlap)) => {
                    overlap > prev_overlap
                        || ((overlap - prev_overlap).abs() < 1e-12
                            && entry.cliche.id < prev_entry.cliche.id)
                }
            };
            if replace {
                best = Some((entry, overlap));
            }
        }
        match best {
            Some((entry, overlap)) if overlap >= floor => ClicheMatchDecision::UseCliche {
                id: entry.cliche.id.clone(),
                overlap,
                env: entry.receipt.env,
            },
            Some((_, overlap)) => ClicheMatchDecision::FallbackFreeEdit {
                reason: "below_overlap_threshold",
                best_overlap: overlap,
            },
            None => ClicheMatchDecision::FallbackFreeEdit {
                reason: "no_language_match",
                best_overlap: 0.0,
            },
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Plans a hash-checked, unique-span `code_replace` edit using a verified cliché (`EMB-12`).
    ///
    /// Security: refuses stale digests (`CWE-367`), missing or ambiguous target spans,
    /// and unverified/unknown cliché IDs before producing replacement text.
    pub fn plan_code_replace(
        &self,
        cliche_id: &str,
        file_content: &str,
        expected_sha256: &str,
        target_span: &str,
    ) -> Result<VerifiedClicheReplacement, ClicheLibraryError> {
        let Some(entry) = self.entries.iter().find(|e| e.cliche.id == cliche_id) else {
            return Err(ClicheLibraryError::UnknownClicheId(cliche_id.to_string()));
        };
        if target_span.is_empty() {
            return Err(ClicheLibraryError::AmbiguousOrMissingTarget);
        }
        let actual_sha = sha256_hex(file_content.as_bytes());
        if actual_sha != expected_sha256.trim().to_ascii_lowercase() {
            return Err(ClicheLibraryError::StaleTargetDigest);
        }
        if file_content.matches(target_span).count() != 1 {
            return Err(ClicheLibraryError::AmbiguousOrMissingTarget);
        }
        let updated_content = file_content.replacen(target_span, &entry.cliche.pattern, 1);
        let after_sha256 = sha256_hex(updated_content.as_bytes());
        Ok(VerifiedClicheReplacement {
            cliche_id: entry.cliche.id.clone(),
            before_sha256: actual_sha,
            after_sha256,
            updated_content,
            attached_test_name: entry.receipt.test_name.clone(),
            env: entry.receipt.env,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_preserves_symbols_and_basenames_and_gives_hints_only() {
        let e1 =
            "panic at /home/alice/repo/src/lib.rs:42 test_alpha 0xdeadbeef timeout reading socket";
        let e2 =
            "panic at /tmp/bob/repo/src/lib.rs:99 test_alpha 0x12345678 timeout reading socket";
        let e3 =
            "panic at /tmp/bob/repo/src/other.rs:99 test_alpha 0x12345678 timeout reading socket";
        let e4 =
            "panic at /tmp/bob/repo/src/lib.rs:99 test_alpha 0x12345678 timeout writing socket";

        let mut store = FingerprintBucketStore::default();
        let id1 = store.record(e1).unwrap();
        let id2 = store.record(e2).unwrap();
        let id3 = store.record(e3).unwrap();
        assert_eq!(id1, id2);
        assert_ne!(id1, id3);

        let fp = compute_error_fingerprint(e1);
        assert!(!fp.scrubbed_preview.contains("alice"));
        assert!(!fp.scrubbed_preview.contains("deadbeef"));
        assert!(fp.scrubbed_preview.contains("lib.rs"));
        assert!(fp.scrubbed_preview.contains("test_alpha"));

        let hints = store.find_similar_hints(e4, 5);
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].match_kind, "one_slot_ordinary");
        assert!(hints[0].hints_only);
        assert!(!hints[0].auto_merge_allowed);
    }

    #[test]
    fn blackboard_controller_prefers_passing_test_over_unverified_confidence() {
        let mut ctrl = BlackboardController::new(ControllerConfig::default()).unwrap();
        ctrl.submit(
            Hypothesis {
                id: "h_unverified".into(),
                specialist: "planner".into(),
                claim: "guess".into(),
                evidence_ref: "src/a.rs:1".into(),
                confidence: 0.99,
            },
            2,
        )
        .unwrap();
        ctrl.submit(
            Hypothesis {
                id: "h_verified_big".into(),
                specialist: "coder".into(),
                claim: "fix big".into(),
                evidence_ref: "src/a.rs:10".into(),
                confidence: 0.65,
            },
            15,
        )
        .unwrap();
        ctrl.submit(
            Hypothesis {
                id: "h_verified_small".into(),
                specialist: "reviewer".into(),
                claim: "fix minimal".into(),
                evidence_ref: "src/a.rs:10".into(),
                confidence: 0.55,
            },
            3,
        )
        .unwrap();
        // Before any test passes, controller advances to round 2 instead of trusting 0.99!
        assert_eq!(
            ctrl.decide(),
            ControllerDecision::ContinueNextRound {
                next_round: 2,
                pending_count: 3
            }
        );
        ctrl.record_test_outcome("h_verified_big", true, "cargo test t1")
            .unwrap();
        ctrl.record_test_outcome("h_verified_small", true, "cargo test t2")
            .unwrap();
        assert_eq!(
            ctrl.decide(),
            ControllerDecision::AcceptWinner {
                hypothesis_id: "h_verified_small".into(),
                specialist: "reviewer".into(),
                verified_by_test: true,
                round: 1
            }
        );
        assert_eq!(ctrl.unique_specialists(), 3);
    }

    #[test]
    fn cliche_library_requires_bound_passing_receipt_and_falls_back() {
        let cliche = CodeCliche {
            id: "clamp_u64".into(),
            language: "rust".into(),
            license: "MIT".into(),
            pattern: "fn clamp_u64(v: u64, lo: u64, hi: u64) -> u64 { v.clamp(lo, hi) }".into(),
            test_snippet: "assert_eq!(clamp_u64(9, 1, 5), 5);".into(),
        };
        let sha = compute_cliche_evidence_sha256(&cliche.pattern, &cliche.test_snippet);
        let mut lib = VerifiedClicheLibrary::default();

        // Failing test rejected.
        assert_eq!(
            lib.register(
                cliche.clone(),
                AttachedTestReceipt {
                    test_name: "test_clamp".into(),
                    passed: false,
                    evidence_sha256: sha.clone(),
                    duration_ms: 4,
                    executed_at_epoch_s: 1700000000,
                    env: VerificationEnv::SandboxVerifiedOnly,
                },
                &["clamp", "range", "bounds"],
            ),
            Err(ClicheLibraryError::TestDidNotPass)
        );

        // Wrong digest rejected.
        assert_eq!(
            lib.register(
                cliche.clone(),
                AttachedTestReceipt {
                    test_name: "test_clamp".into(),
                    passed: true,
                    evidence_sha256: "0".repeat(64),
                    duration_ms: 4,
                    executed_at_epoch_s: 1700000000,
                    env: VerificationEnv::SandboxVerifiedOnly,
                },
                &["clamp", "range", "bounds"],
            ),
            Err(ClicheLibraryError::ReceiptDigestMismatch)
        );

        // Valid passing receipt accepted.
        lib.register(
            cliche,
            AttachedTestReceipt {
                test_name: "test_clamp".into(),
                passed: true,
                evidence_sha256: sha,
                duration_ms: 4,
                executed_at_epoch_s: 1700000000,
                env: VerificationEnv::VerifiedNative,
            },
            &["clamp", "range", "bounds"],
        )
        .unwrap();

        assert_eq!(
            lib.match_cliche("rust", "clamp input value to range bounds", 0.5),
            ClicheMatchDecision::UseCliche {
                id: "clamp_u64".into(),
                overlap: 1.0,
                env: VerificationEnv::VerifiedNative,
            }
        );
        // Unrelated task falls back cleanly to free editing.
        assert!(matches!(
            lib.match_cliche("rust", "parse recursive grammar ast", 0.5),
            ClicheMatchDecision::FallbackFreeEdit {
                reason: "below_overlap_threshold",
                ..
            }
        ));

        // Safe code_replace requires matching digest and unique target span.
        let src = "fn placeholder() {}\nfn other() {}\n";
        let digest = sha256_hex(src.as_bytes());
        assert_eq!(
            lib.plan_code_replace("clamp_u64", src, &"f".repeat(64), "fn placeholder() {}"),
            Err(ClicheLibraryError::StaleTargetDigest)
        );
        assert_eq!(
            lib.plan_code_replace("clamp_u64", src, &digest, "fn "),
            Err(ClicheLibraryError::AmbiguousOrMissingTarget)
        );
        let plan = lib
            .plan_code_replace("clamp_u64", src, &digest, "fn placeholder() {}")
            .expect("plan ok");
        assert!(plan.updated_content.contains("fn clamp_u64"));
        assert_eq!(plan.before_sha256, digest);
        assert_ne!(plan.after_sha256, digest);
        assert_eq!(plan.env, VerificationEnv::VerifiedNative);
    }
}
