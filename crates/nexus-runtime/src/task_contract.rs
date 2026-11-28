// =============================================================================
// File: crates/nexus-runtime/src/task_contract.rs
// Purpose: P2P-AI flow task-contract & intent-to-outcome evidence verifier
//          (`NX-P7`, `ADR-033`, `ADR-035`) for `nexus-runtime` Fourth Model Mode
//          (`nexus-evidence`). Evaluates model completion claims against the
//          flow's `targets.required` list and authoritative P2P-AI gateway test
//          receipts, reporting any unverified model "done" claim as `unproven`.
// Inputs/Outputs:
//   - Inputs: `TaskCompletionClaim` containing `model_claims_done`,
//     `claimed_summary`, `FlowTargetsContract` (`targets.required` /
//     `targets.optional`), and `Vec<GatewayTargetTestReceipt>`.
//   - Outputs: `Result<TaskContractVerdict>` with `OutcomeStatus`
//     (`ProvenDone`, `Unproven`, `Failed`, `InProgress`) and grounded
//     `EpistemicEstimate`.
// Trust Boundaries:
//   - Untrusted model output claiming task completion (`claimed_summary` /
//     `model_claims_done`) vs. authoritative P2P-AI gateway test receipts.
// Security Controls:
//   - CWE-345 (Insufficient Verification of Data Authenticity): Model prose
//     claims never count as passing evidence; only gateway test receipts with
//     `status == Passed`, zero exit code (when present), and a valid 64-hex
//     SHA-256 `receipt_digest_sha256` satisfy `targets.required`.
//   - CWE-20 / NIST SP 800-53 SI-10 (Improper Input Validation): Strictly
//     allow-lists target copy names (`universal`, `linux`, `windows`, `macos`),
//     stage IDs, summary lengths, and receipt count bounds (`<= 64`).
//   - CWE-294 (Capture-Replay / Stale Pass): Evaluates receipts in chronological
//     sequence per target so a later failing test run overrides an earlier pass.
// Dependencies: `serde`, `crate::error::{Result, RuntimeError}`,
//               `crate::fourth_mode::EpistemicEstimate`.
// =============================================================================

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{Result, RuntimeError};
use crate::fourth_mode::EpistemicEstimate;

/// Canonical P2P-AI flow copy targets allowed in `targets.required` / `targets.optional` (`ADR-035`).
pub const ALLOWED_FLOW_TARGETS: &[&str] = &["universal", "linux", "windows", "macos"];

/// Maximum number of gateway receipts evaluated per task contract (`CWE-400`).
pub const MAX_GATEWAY_RECEIPTS: usize = 64;

/// Maximum UTF-8 byte length of a claim or receipt summary (`CWE-400`).
pub const MAX_SUMMARY_BYTES: usize = 1024;

/// Required and optional OS copy targets declared by a `P2P-AI.md` flow (`NX-P7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowTargetsContract {
    /// Targets whose gateway test suites must pass before the task can be proven done.
    pub required: Vec<String>,
    /// Additional targets tracked for observability that do not block completion.
    #[serde(default)]
    pub optional: Vec<String>,
}

/// Execution outcome reported by the authoritative P2P-AI gateway for a target copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayTargetTestStatus {
    Passed,
    Failed,
    Skipped,
    TimedOut,
    Error,
}

/// Authoritative test execution receipt produced by the P2P-AI gateway (`NX-P7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayTargetTestReceipt {
    /// Copy target where the test stage ran (`"universal"`, `"linux"`, `"windows"`, `"macos"`).
    pub target: String,
    /// Flow stage identifier (for example `"test"` or `"verify"`).
    pub stage_id: String,
    /// Authoritative test outcome recorded by the gateway.
    pub status: GatewayTargetTestStatus,
    /// Optional process exit code (`Some(0)` required when `status == Passed` and `exit_code` is set).
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// Lowercase 64-character SHA-256 hex digest of the gateway's signed test receipt.
    pub receipt_digest_sha256: String,
    /// Bounded human-readable receipt summary.
    #[serde(default)]
    pub summary: String,
}

/// Input bundle combining a model's completion claim with the flow contract and
/// authoritative gateway test receipts (`NX-P7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskCompletionClaim {
    /// Whether the model claims the task/fix is complete ("done").
    pub model_claims_done: bool,
    /// Free-form summary emitted by the model (treated strictly as untrusted self-report).
    #[serde(default)]
    pub claimed_summary: String,
    /// Required and optional target copies from the `P2P-AI.md` flow header.
    pub targets: FlowTargetsContract,
    /// Ordered sequence of authoritative gateway test receipts (oldest to newest).
    #[serde(default)]
    pub gateway_results: Vec<GatewayTargetTestReceipt>,
}

/// Intent-to-outcome verification verdict (`NX-P7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeStatus {
    /// Every target in `targets.required` has a valid, latest `Passed` gateway receipt.
    ProvenDone,
    /// The model claimed completion without passing gateway results for all required targets.
    Unproven,
    /// The model did not claim completion and at least one required target failed on the gateway.
    Failed,
    /// The model did not claim completion and required targets are still pending without failure.
    InProgress,
}

impl OutcomeStatus {
    /// Canonical snake_case status identifier (`"proven_done"`, `"unproven"`, `"failed"`, `"in_progress"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProvenDone => "proven_done",
            Self::Unproven => "unproven",
            Self::Failed => "failed",
            Self::InProgress => "in_progress",
        }
    }
}

/// Structured evidence report produced by [`evaluate_task_contract`] (`NX-P7`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskContractVerdict {
    /// Authoritative outcome classification.
    pub status: OutcomeStatus,
    /// Evidence authority (`"p2p_ai_gateway"`).
    pub authority: String,
    /// Echoes whether the model claimed `"done"`.
    pub model_claims_done: bool,
    /// Validated list of required targets in canonical order.
    pub required_targets: Vec<String>,
    /// Required targets whose latest gateway receipt passed.
    pub passing_targets: Vec<String>,
    /// Required targets with no gateway receipt (or only `Skipped`).
    pub missing_targets: Vec<String>,
    /// Required targets whose latest gateway receipt failed, timed out, or errored.
    pub failing_targets: Vec<String>,
    /// Fourth Model Mode (`nexus-evidence`) epistemic estimate grounded on gateway receipts.
    pub epistemic_estimate: EpistemicEstimate,
    /// Human-readable audit reasons explaining the verdict.
    pub reasons: Vec<String>,
}

fn validate_target_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    // SECURITY (CWE-20): Allow-list canonical P2P-AI OS copy targets only.
    if ALLOWED_FLOW_TARGETS.contains(&trimmed) {
        Ok(trimmed.to_string())
    } else {
        Err(RuntimeError::InvalidInput(format!(
            "unsupported P2P-AI flow target {trimmed:?}; expected one of universal, linux, windows, macos"
        )))
    }
}

fn validate_stage_id(raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(RuntimeError::InvalidInput(
            "gateway receipt stage_id must be 1..=64 ASCII [A-Za-z0-9._-] bytes".to_string(),
        ));
    }
    Ok(())
}

fn validate_sha256_hex(digest: &str) -> Result<()> {
    // SECURITY (CWE-345): Require 64 lowercase/uppercase ASCII hex characters for SHA-256 receipt digests.
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RuntimeError::InvalidInput(
            "gateway receipt_digest_sha256 must be a 64-character hex SHA-256 digest".to_string(),
        ));
    }
    Ok(())
}

/// Evaluates a [`TaskCompletionClaim`] against the P2P-AI flow's `targets.required`
/// contract using the gateway's test receipts as the sole authority (`NX-P7`).
///
/// # Security
/// - Fails closed (`Err(RuntimeError::InvalidInput)`) if `targets.required` is
///   empty, contains unknown targets, exceeds receipt/summary bounds, or carries
///   inconsistent receipt metadata (`status == Passed` with non-zero `exit_code`
///   or malformed `receipt_digest_sha256`).
/// - Reports [`OutcomeStatus::Unproven`] whenever `model_claims_done == true`
///   without a latest `Passed` gateway receipt for **every** required target,
///   regardless of what `claimed_summary` asserts (`CWE-345`, `OWASP LLM01`).
pub fn evaluate_task_contract(claim: &TaskCompletionClaim) -> Result<TaskContractVerdict> {
    if claim.claimed_summary.len() > MAX_SUMMARY_BYTES {
        return Err(RuntimeError::InvalidInput(format!(
            "claimed_summary exceeds {MAX_SUMMARY_BYTES} bytes"
        )));
    }
    if claim.targets.required.is_empty() {
        return Err(RuntimeError::InvalidInput(
            "flow targets.required must declare at least one required target".to_string(),
        ));
    }
    if claim.gateway_results.len() > MAX_GATEWAY_RECEIPTS {
        return Err(RuntimeError::InvalidInput(format!(
            "gateway_results count {} exceeds cap {MAX_GATEWAY_RECEIPTS}",
            claim.gateway_results.len()
        )));
    }

    let mut required_targets = Vec::new();
    let mut seen_req = BTreeSet::new();
    for raw_target in &claim.targets.required {
        let t = validate_target_name(raw_target)?;
        if seen_req.insert(t.clone()) {
            required_targets.push(t);
        }
    }
    for raw_opt in &claim.targets.optional {
        let _ = validate_target_name(raw_opt)?;
    }

    // Fold receipts chronologically so the latest receipt per target wins (CWE-294).
    let mut latest_by_target: BTreeMap<String, &GatewayTargetTestReceipt> = BTreeMap::new();
    for receipt in &claim.gateway_results {
        let target = validate_target_name(&receipt.target)?;
        validate_stage_id(&receipt.stage_id)?;
        validate_sha256_hex(&receipt.receipt_digest_sha256)?;
        if receipt.summary.len() > MAX_SUMMARY_BYTES {
            return Err(RuntimeError::InvalidInput(format!(
                "gateway receipt summary exceeds {MAX_SUMMARY_BYTES} bytes"
            )));
        }
        if receipt.status == GatewayTargetTestStatus::Passed {
            if let Some(code) = receipt.exit_code {
                if code != 0 {
                    return Err(RuntimeError::InvalidInput(format!(
                        "contradictory gateway receipt for target '{target}': status is 'passed' but exit_code is {code}"
                    )));
                }
            }
        }
        latest_by_target.insert(target, receipt);
    }

    let mut passing_targets = Vec::new();
    let mut missing_targets = Vec::new();
    let mut failing_targets = Vec::new();
    let mut reasons = Vec::new();

    for req in &required_targets {
        match latest_by_target.get(req) {
            Some(r) if r.status == GatewayTargetTestStatus::Passed => {
                passing_targets.push(req.clone());
            }
            Some(r) if r.status == GatewayTargetTestStatus::Skipped => {
                missing_targets.push(req.clone());
                reasons.push(format!(
                    "required target '{req}' was skipped in stage '{}'; passing gateway receipt required",
                    r.stage_id
                ));
            }
            Some(r) => {
                failing_targets.push(req.clone());
                reasons.push(format!(
                    "required target '{req}' reported {:?} in stage '{}'",
                    r.status, r.stage_id
                ));
            }
            None => {
                missing_targets.push(req.clone());
                reasons.push(format!(
                    "required target '{req}' has no authoritative gateway test receipt"
                ));
            }
        }
    }

    let all_required_passed = passing_targets.len() == required_targets.len()
        && missing_targets.is_empty()
        && failing_targets.is_empty();

    let status = if all_required_passed {
        reasons.push(format!(
            "all {} required target(s) verified by P2P-AI gateway test receipts",
            required_targets.len()
        ));
        OutcomeStatus::ProvenDone
    } else if claim.model_claims_done {
        // SECURITY (CWE-345): Model "done" claim without gateway proof for every required target is unproven.
        reasons.insert(
            0,
            "model claimed completion without passing P2P-AI gateway results for all required targets"
                .to_string(),
        );
        OutcomeStatus::Unproven
    } else if !failing_targets.is_empty() {
        OutcomeStatus::Failed
    } else {
        OutcomeStatus::InProgress
    };

    let ratio = passing_targets.len() as f32 / (required_targets.len().max(1) as f32);
    let epistemic_estimate = if all_required_passed {
        EpistemicEstimate {
            sigma_aleatoric: 0.02,
            sigma_epistemic: 0.01,
            p_supported: 1.0,
            p_contradicted: 0.0,
            should_abstain_and_ask: false,
        }
    } else {
        let p_contradicted = if !failing_targets.is_empty() {
            (failing_targets.len() as f32 / required_targets.len() as f32).clamp(0.25, 1.0)
        } else if claim.model_claims_done {
            0.5
        } else {
            0.0
        };
        EpistemicEstimate {
            sigma_aleatoric: 0.10,
            sigma_epistemic: (1.0 - ratio).clamp(0.35, 1.0),
            p_supported: (ratio * 0.49).clamp(0.0, 0.49),
            p_contradicted,
            should_abstain_and_ask: status == OutcomeStatus::Unproven,
        }
    };

    Ok(TaskContractVerdict {
        status,
        authority: "p2p_ai_gateway".to_string(),
        model_claims_done: claim.model_claims_done,
        required_targets,
        passing_targets,
        missing_targets,
        failing_targets,
        epistemic_estimate,
        reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(byte_hex: char) -> String {
        std::iter::repeat_n(byte_hex, 64).collect()
    }

    #[test]
    fn nx_p7_model_claim_without_passing_gateway_result_is_reported_unproven() {
        let claim = TaskCompletionClaim {
            model_claims_done: true,
            claimed_summary: "All Windows and Linux tests passed cleanly! Ready to merge."
                .to_string(),
            targets: FlowTargetsContract {
                required: vec![
                    "universal".to_string(),
                    "linux".to_string(),
                    "windows".to_string(),
                ],
                optional: vec!["macos".to_string()],
            },
            gateway_results: vec![
                GatewayTargetTestReceipt {
                    target: "universal".to_string(),
                    stage_id: "lint".to_string(),
                    status: GatewayTargetTestStatus::Passed,
                    exit_code: Some(0),
                    receipt_digest_sha256: sample_digest('a'),
                    summary: "cargo check ok".to_string(),
                },
                GatewayTargetTestReceipt {
                    target: "linux".to_string(),
                    stage_id: "test".to_string(),
                    status: GatewayTargetTestStatus::Passed,
                    exit_code: Some(0),
                    receipt_digest_sha256: sample_digest('b'),
                    summary: "cargo test ok".to_string(),
                },
                // Notice: `windows` receipt is missing despite model claiming Windows passed!
            ],
        };

        let verdict = evaluate_task_contract(&claim).expect("evaluate contract");
        assert_eq!(verdict.status, OutcomeStatus::Unproven);
        assert_eq!(verdict.status.as_str(), "unproven");
        assert_eq!(verdict.authority, "p2p_ai_gateway");
        assert_eq!(verdict.missing_targets, vec!["windows".to_string()]);
        assert!(verdict.epistemic_estimate.should_abstain_and_ask);
        assert!(verdict.epistemic_estimate.p_supported < 0.5);
    }

    #[test]
    fn nx_p7_proven_done_requires_all_required_targets_passing_and_latest_receipt_wins() {
        let targets = FlowTargetsContract {
            required: vec!["linux".to_string(), "windows".to_string()],
            optional: vec![],
        };

        // 1. Earlier pass on windows followed by a later failure must report Unproven when model claims done.
        let regressed = TaskCompletionClaim {
            model_claims_done: true,
            claimed_summary: "Done".to_string(),
            targets: targets.clone(),
            gateway_results: vec![
                GatewayTargetTestReceipt {
                    target: "linux".to_string(),
                    stage_id: "test".to_string(),
                    status: GatewayTargetTestStatus::Passed,
                    exit_code: Some(0),
                    receipt_digest_sha256: sample_digest('1'),
                    summary: "ok".to_string(),
                },
                GatewayTargetTestReceipt {
                    target: "windows".to_string(),
                    stage_id: "test".to_string(),
                    status: GatewayTargetTestStatus::Passed,
                    exit_code: Some(0),
                    receipt_digest_sha256: sample_digest('2'),
                    summary: "initial pass".to_string(),
                },
                GatewayTargetTestReceipt {
                    target: "windows".to_string(),
                    stage_id: "test_rerun".to_string(),
                    status: GatewayTargetTestStatus::Failed,
                    exit_code: Some(101),
                    receipt_digest_sha256: sample_digest('3'),
                    summary: "failed after draft sync".to_string(),
                },
            ],
        };
        let v_regressed = evaluate_task_contract(&regressed).expect("regressed contract");
        assert_eq!(v_regressed.status, OutcomeStatus::Unproven);
        assert_eq!(v_regressed.failing_targets, vec!["windows".to_string()]);

        // 2. Subsequent fix with new passing gateway receipt on windows proves completion.
        let mut fixed = regressed;
        fixed.gateway_results.push(GatewayTargetTestReceipt {
            target: "windows".to_string(),
            stage_id: "test_after_fix".to_string(),
            status: GatewayTargetTestStatus::Passed,
            exit_code: Some(0),
            receipt_digest_sha256: sample_digest('4'),
            summary: "all 42 tests passed on Windows 11".to_string(),
        });
        let v_fixed = evaluate_task_contract(&fixed).expect("fixed contract");
        assert_eq!(v_fixed.status, OutcomeStatus::ProvenDone);
        assert_eq!(v_fixed.status.as_str(), "proven_done");
        assert!(v_fixed.missing_targets.is_empty());
        assert!(v_fixed.failing_targets.is_empty());
        assert_eq!(v_fixed.epistemic_estimate.p_supported, 1.0);
        assert!(!v_fixed.epistemic_estimate.should_abstain_and_ask);
    }

    #[test]
    fn nx_p7_rejects_forged_digest_unknown_target_and_contradictory_exit_code() {
        let bad_target = TaskCompletionClaim {
            model_claims_done: true,
            claimed_summary: String::new(),
            targets: FlowTargetsContract {
                required: vec!["freebsd".to_string()],
                optional: vec![],
            },
            gateway_results: vec![],
        };
        assert!(evaluate_task_contract(&bad_target).is_err());

        let contradictory = TaskCompletionClaim {
            model_claims_done: true,
            claimed_summary: String::new(),
            targets: FlowTargetsContract {
                required: vec!["linux".to_string()],
                optional: vec![],
            },
            gateway_results: vec![GatewayTargetTestReceipt {
                target: "linux".to_string(),
                stage_id: "test".to_string(),
                status: GatewayTargetTestStatus::Passed,
                exit_code: Some(1),
                receipt_digest_sha256: sample_digest('f'),
                summary: "bad exit code".to_string(),
            }],
        };
        assert!(evaluate_task_contract(&contradictory).is_err());

        let bad_digest = TaskCompletionClaim {
            model_claims_done: true,
            claimed_summary: String::new(),
            targets: FlowTargetsContract {
                required: vec!["linux".to_string()],
                optional: vec![],
            },
            gateway_results: vec![GatewayTargetTestReceipt {
                target: "linux".to_string(),
                stage_id: "test".to_string(),
                status: GatewayTargetTestStatus::Passed,
                exit_code: Some(0),
                receipt_digest_sha256: "not-a-sha256".to_string(),
                summary: "forged".to_string(),
            }],
        };
        assert!(evaluate_task_contract(&bad_digest).is_err());
    }
}
