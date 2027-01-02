//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/mcp_benchmark.rs
// Purpose: NMCP-03 (U37) — cross-runtime empirical benchmark contract, exact
//          nearest-rank percentile math, `CCR-1`/`CCR-5` budget gates, and
//          deterministic runtime ranking (`RustNative` vs `TypeScriptStdio` vs
//          `PythonStdio` vs `GoStdio` vs `ArmsLengthCli`).
//          Implements Abrash's rule ("assume nothing; measure cold and warm
//          separately") with zero heavy subprocess spawning in unit tests.
// Inputs/Outputs: Untrusted JSON/struct benchmark samples -> validated reports
//                 and deterministic rankings.
// Trust Boundaries: Imported benchmark JSON payloads from local or peer runs.
// Security Controls:
//   - NIST SP 800-53 SI-10 / OWASP ASVS V5.1 (reject NaN, Inf, negative times,
//     oversized sample vectors, and empty identifiers).
//   - CWE-400 (capped sample counts and label sizes).
//   - CCR-1 / CCR-5 (enforces idle RSS, idle CPU, crash-recovery, and turn-0
//     prompt-token budgets).
// Dependencies: `serde`, `thiserror`, `crate::native_mcp_registry::McpRuntimeKind`
//               (zero new crates).
// =============================================================================

//! Empirical cross-runtime MCP benchmark analyzer (`NMCP-03`, `U37`).

use crate::native_mcp_registry::{McpRuntimeKind, TURN0_TOKEN_BUDGET};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use thiserror::Error;

/// Hard cap on warm latency samples per runtime report (`CWE-400`).
pub const MAX_WARM_SAMPLES: usize = 10_000;
/// Maximum allowed idle background CPU percentage (`CCR-5`).
pub const DEFAULT_MAX_IDLE_CPU_PCT: f64 = 0.5;
/// Maximum allowed crash recovery latency in milliseconds (`CCR-1`).
pub const DEFAULT_MAX_CRASH_RECOVER_MS: f64 = 500.0;
/// Maximum allowed core warm p50 latency in milliseconds.
pub const DEFAULT_MAX_WARM_P50_MS: f64 = 2.0;

/// Recorded benchmark sample for one MCP tool pack on one candidate runtime.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpBenchSample {
    pub pack_id: String,
    pub runtime: McpRuntimeKind,
    pub os_label: String,
    pub cold_spawn_ms: f64,
    pub first_call_cold_ms: f64,
    pub warm_call_latencies_ms: Vec<f64>,
    pub idle_rss_mib: f64,
    pub idle_cpu_pct: f64,
    pub crash_recover_ms: f64,
    pub turn0_prompt_tokens: usize,
    pub eager_prompt_tokens: usize,
}

/// Evaluated summary metrics and `CCR-1`/`CCR-5` budget verdicts for one sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpBenchReport {
    pub pack_id: String,
    pub runtime: McpRuntimeKind,
    pub os_label: String,
    pub sample_count: usize,
    pub cold_spawn_ms: f64,
    pub first_call_cold_ms: f64,
    pub warm_p50_ms: f64,
    pub warm_p95_ms: f64,
    pub warm_p99_ms: f64,
    pub idle_rss_mib: f64,
    pub idle_cpu_pct: f64,
    pub crash_recover_ms: f64,
    pub turn0_prompt_tokens: usize,
    pub token_savings_pct: f64,
    pub meets_budgets: bool,
    pub violations: Vec<String>,
}

/// Fail-closed validation errors for imported benchmark samples.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum McpBenchError {
    #[error("pack_id or os_label must be non-empty (<= 128 chars, no control chars)")]
    InvalidLabel,
    #[error("warm_call_latencies_ms must contain 1..={MAX_WARM_SAMPLES} samples")]
    InvalidSampleCount,
    #[error("metric `{0}` must be finite and non-negative")]
    InvalidMetric(&'static str),
    #[error("idle_cpu_pct must be between 0.0 and 100.0")]
    InvalidCpuPercent,
}

fn check_label(raw: &str) -> Result<(), McpBenchError> {
    if raw.trim().is_empty() || raw.chars().count() > 128 || raw.chars().any(|c| c.is_control()) {
        return Err(McpBenchError::InvalidLabel);
    }
    Ok(())
}

fn check_non_neg_finite(name: &'static str, v: f64) -> Result<(), McpBenchError> {
    if !v.is_finite() || v < 0.0 {
        return Err(McpBenchError::InvalidMetric(name));
    }
    Ok(())
}

fn cold_spawn_budget_ms(runtime: McpRuntimeKind) -> f64 {
    match runtime {
        McpRuntimeKind::RustNative => 25.0,
        McpRuntimeKind::GoStdio => 60.0,
        McpRuntimeKind::TypeScriptStdio => 250.0,
        McpRuntimeKind::PythonStdio | McpRuntimeKind::ArmsLengthCli => 400.0,
    }
}

fn idle_rss_budget_mib(runtime: McpRuntimeKind) -> f64 {
    match runtime {
        McpRuntimeKind::RustNative => 15.0,
        McpRuntimeKind::GoStdio => 30.0,
        McpRuntimeKind::TypeScriptStdio => 60.0,
        McpRuntimeKind::PythonStdio | McpRuntimeKind::ArmsLengthCli => 80.0,
    }
}

/// Nearest-rank percentile over a non-empty ascending sorted slice.
fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    let idx = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[idx.clamp(1, sorted.len()) - 1]
}

/// Validates and evaluates one cold+warm MCP benchmark sample against `CCR-1`/`CCR-5` budgets.
pub fn evaluate_mcp_benchmark(sample: &McpBenchSample) -> Result<McpBenchReport, McpBenchError> {
    check_label(&sample.pack_id)?;
    check_label(&sample.os_label)?;
    // SECURITY: reject empty or unbounded sample vectors before sorting (`CWE-400`).
    if sample.warm_call_latencies_ms.is_empty()
        || sample.warm_call_latencies_ms.len() > MAX_WARM_SAMPLES
    {
        return Err(McpBenchError::InvalidSampleCount);
    }
    check_non_neg_finite("cold_spawn_ms", sample.cold_spawn_ms)?;
    check_non_neg_finite("first_call_cold_ms", sample.first_call_cold_ms)?;
    check_non_neg_finite("idle_rss_mib", sample.idle_rss_mib)?;
    check_non_neg_finite("crash_recover_ms", sample.crash_recover_ms)?;
    if !sample.idle_cpu_pct.is_finite() || sample.idle_cpu_pct < 0.0 || sample.idle_cpu_pct > 100.0
    {
        return Err(McpBenchError::InvalidCpuPercent);
    }
    let mut sorted = Vec::with_capacity(sample.warm_call_latencies_ms.len());
    for &lat in &sample.warm_call_latencies_ms {
        check_non_neg_finite("warm_call_latencies_ms", lat)?;
        sorted.push(lat);
    }
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));

    let warm_p50_ms = percentile_sorted(&sorted, 50.0);
    let warm_p95_ms = percentile_sorted(&sorted, 95.0);
    let warm_p99_ms = percentile_sorted(&sorted, 99.0);

    let mut violations = Vec::new();
    let cold_budget = cold_spawn_budget_ms(sample.runtime);
    if sample.cold_spawn_ms > cold_budget {
        violations.push(format!(
            "cold_spawn_ms {:.2} > budget {:.2}",
            sample.cold_spawn_ms, cold_budget
        ));
    }
    let rss_budget = idle_rss_budget_mib(sample.runtime);
    if sample.idle_rss_mib > rss_budget {
        violations.push(format!(
            "idle_rss_mib {:.2} > budget {:.2}",
            sample.idle_rss_mib, rss_budget
        ));
    }
    if sample.idle_cpu_pct > DEFAULT_MAX_IDLE_CPU_PCT {
        violations.push(format!(
            "idle_cpu_pct {:.2} > budget {:.2}",
            sample.idle_cpu_pct, DEFAULT_MAX_IDLE_CPU_PCT
        ));
    }
    if sample.crash_recover_ms > DEFAULT_MAX_CRASH_RECOVER_MS {
        violations.push(format!(
            "crash_recover_ms {:.2} > budget {:.2}",
            sample.crash_recover_ms, DEFAULT_MAX_CRASH_RECOVER_MS
        ));
    }
    if warm_p50_ms > DEFAULT_MAX_WARM_P50_MS {
        violations.push(format!(
            "warm_p50_ms {:.2} > budget {:.2}",
            warm_p50_ms, DEFAULT_MAX_WARM_P50_MS
        ));
    }
    if sample.turn0_prompt_tokens > TURN0_TOKEN_BUDGET {
        violations.push(format!(
            "turn0_prompt_tokens {} > budget {}",
            sample.turn0_prompt_tokens, TURN0_TOKEN_BUDGET
        ));
    }

    let token_savings_pct = if sample.eager_prompt_tokens == 0 {
        0.0
    } else {
        let saved = sample
            .eager_prompt_tokens
            .saturating_sub(sample.turn0_prompt_tokens);
        (saved as f64 / sample.eager_prompt_tokens as f64) * 100.0
    };

    Ok(McpBenchReport {
        pack_id: sample.pack_id.clone(),
        runtime: sample.runtime,
        os_label: sample.os_label.clone(),
        sample_count: sorted.len(),
        cold_spawn_ms: sample.cold_spawn_ms,
        first_call_cold_ms: sample.first_call_cold_ms,
        warm_p50_ms,
        warm_p95_ms,
        warm_p99_ms,
        idle_rss_mib: sample.idle_rss_mib,
        idle_cpu_pct: sample.idle_cpu_pct,
        crash_recover_ms: sample.crash_recover_ms,
        turn0_prompt_tokens: sample.turn0_prompt_tokens,
        token_savings_pct,
        meets_budgets: violations.is_empty(),
        violations,
    })
}

/// Deterministically ranks runtime reports: budget-passing first, then `warm_p50_ms`,
/// then `cold_spawn_ms`, then `idle_rss_mib`, then `pack_id`.
pub fn rank_runtime_candidates(reports: &[McpBenchReport]) -> Vec<McpBenchReport> {
    let mut ranked = reports.to_vec();
    ranked.sort_by(|a, b| {
        b.meets_budgets
            .cmp(&a.meets_budgets)
            .then_with(|| a.warm_p50_ms.total_cmp(&b.warm_p50_ms))
            .then_with(|| a.cold_spawn_ms.total_cmp(&b.cold_spawn_ms))
            .then_with(|| a.idle_rss_mib.total_cmp(&b.idle_rss_mib))
            .then_with(|| a.pack_id.cmp(&b.pack_id))
    });
    ranked
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(runtime: McpRuntimeKind, cold: f64, rss: f64, warm: Vec<f64>) -> McpBenchSample {
        McpBenchSample {
            pack_id: "core-fs".to_string(),
            runtime,
            os_label: "windows-11".to_string(),
            cold_spawn_ms: cold,
            first_call_cold_ms: cold + 1.0,
            warm_call_latencies_ms: warm,
            idle_rss_mib: rss,
            idle_cpu_pct: 0.0,
            crash_recover_ms: 120.0,
            turn0_prompt_tokens: 308,
            eager_prompt_tokens: 16_000,
        }
    }

    #[test]
    fn evaluates_percentiles_budgets_and_ranking_empirically() {
        let rust = evaluate_mcp_benchmark(&sample(
            McpRuntimeKind::RustNative,
            12.0,
            8.5,
            vec![0.4, 0.8, 1.1, 0.5, 0.7, 1.8, 0.6, 0.9, 1.0, 2.5],
        ))
        .unwrap();
        assert!(rust.meets_budgets);
        assert!((rust.warm_p50_ms - 0.8).abs() < 1e-9);
        assert!((rust.warm_p99_ms - 2.5).abs() < 1e-9);
        assert!(rust.token_savings_pct > 98.0);

        let ts_slow = evaluate_mcp_benchmark(&sample(
            McpRuntimeKind::TypeScriptStdio,
            290.0,
            72.0,
            vec![1.5, 3.2, 4.0],
        ))
        .unwrap();
        assert!(!ts_slow.meets_budgets);
        assert_eq!(ts_slow.violations.len(), 3);

        let ranked = rank_runtime_candidates(&[ts_slow, rust]);
        assert_eq!(ranked[0].runtime, McpRuntimeKind::RustNative);
    }

    #[test]
    fn rejects_nan_negative_cpu_and_empty_samples() {
        let mut bad = sample(McpRuntimeKind::RustNative, f64::NAN, 5.0, vec![0.5]);
        assert_eq!(
            evaluate_mcp_benchmark(&bad),
            Err(McpBenchError::InvalidMetric("cold_spawn_ms"))
        );
        bad.cold_spawn_ms = 5.0;
        bad.first_call_cold_ms = 6.0;
        bad.warm_call_latencies_ms.clear();
        assert_eq!(
            evaluate_mcp_benchmark(&bad),
            Err(McpBenchError::InvalidSampleCount)
        );
        bad.warm_call_latencies_ms = vec![0.5];
        bad.idle_cpu_pct = 101.0;
        assert_eq!(
            evaluate_mcp_benchmark(&bad),
            Err(McpBenchError::InvalidCpuPercent)
        );
    }
}
