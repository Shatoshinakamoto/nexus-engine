// =============================================================================
// File: crates/nexus-runtime/src/quantize_native.rs
// Purpose: The real quantise backend for production jobs: runs the bundled
//          `nexus-ollama` compiler (f16, q8_0, q4_0, ternary-hybrid,
//          ternary-all; block layouts follow llama.cpp's ggml Q8_0 / Q4_0),
//          reads the measured per-tensor fidelity it records, applies the
//          `UNX-QA-12` fidelity gate, and writes the lineage entry
//          (`UNX-CMP-11`). A hold below threshold removes the output and fails
//          the job; nothing is committed on a fabricated score.
// Inputs:  A validated source `.safetensors` (with its sibling `config.json`),
//          a policy name, optional caller threshold (can only tighten the
//          gate), an explicit `accept_low_fidelity` flag.
// Outputs: `<job folder>/<name>.nexus` and a `QuantReport` of measured numbers.
// Trust boundary: the checkpoint is untrusted; the compiler bounds-checks it.
//          Policy and threshold are validated here.
// Security controls:
//   - CWE-345 / UNX-QA-12: the verdict is computed from the compiler's own
//     measured mean cosine; a missing measurement is a hold, never a pass.
//   - UNX-QA-10: an accepted hold is recorded as `hold-accepted` in the
//     lineage entry, so a below-threshold output cannot pass as clean.
//   - CWE-400: the output is bounded by the disk cap after compile (a larger
//     output is removed and the job fails).
//   - CWE-200: errors are fixed and path-free; the lineage entry stores
//     basenames and digests only.
// Dependencies: `nexus-ollama` (compiler, bundled and pinned), `fidelity_gate`,
//          `conversion_lineage`.
// =============================================================================

use std::path::Path;
use std::str::FromStr;

use nexus_ollama::{compile_auto_format, CompileOptions, OutputContainerFormat, QuantPolicy};

use crate::native_io::{sha256_file, NResult};

/// What the quantisation measured and decided.
#[derive(Debug, Clone)]
pub struct QuantReport {
    pub policy: String,
    pub mean_cosine: Option<f64>,
    pub mean_mse: Option<f64>,
    pub compression_ratio: Option<f64>,
    pub source_bytes: u64,
    pub output_bytes: u64,
    /// `pass` | `hold-accepted` | `not-applicable` | `not-configured` |
    /// `hold` (the output was removed; `reason` says why).
    pub verdict: String,
    /// The gate's fixed reason when `verdict` is `hold`.
    pub reason: Option<String>,
    pub threshold: Option<f64>,
    pub output_sha256: String,
}

/// The policies the native job accepts.
pub fn parse_policy(s: &str) -> Option<QuantPolicy> {
    QuantPolicy::from_str(s).ok()
}

#[allow(clippy::too_many_arguments)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Runs a quantisation, gates it and records its lineage.
///
/// On a hold without `accept_low`, the output is removed and the report comes
/// back with `verdict == "hold"` and the gate's fixed reason (measured value
/// and threshold, no path); the measured numbers are kept for the result.
pub fn run_quantize(
    source: &Path,
    out: &Path,
    policy_name: &str,
    group_size: usize,
    requested_min: Option<f64>,
    accept_low: bool,
    models_dir: &Path,
    job_id: &str,
    max_out_bytes: u64,
) -> NResult<QuantReport> {
    let policy =
        parse_policy(policy_name).ok_or_else(|| "unknown quantisation policy".to_string())?;
    if !(1..=4096).contains(&group_size) {
        return Err("group size must be within 1..=4096".into());
    }
    let opts = CompileOptions {
        policy,
        group_size,
        verify_digest: false,
    };
    let source_str = source.to_string_lossy().into_owned();
    // The compiler needs the sibling config.json (finding F7: it would guess
    // an architecture otherwise); refuse early with a clear reason.
    if !source.with_file_name("config.json").is_file() {
        return Err("a config.json next to the source is required".into());
    }
    let manifest = compile_auto_format(
        &source_str,
        None,
        out,
        &opts,
        OutputContainerFormat::NexusV1,
    )
    .map_err(|_| "the compiler refused the source".to_string())?;

    let result = (|| -> NResult<QuantReport> {
        let output_bytes = std::fs::metadata(out)
            .map_err(|_| "output missing".to_string())?
            .len();
        if output_bytes > max_out_bytes {
            return Err("output exceeds the disk cap".into());
        }
        let mut entry = crate::conversion_lineage::build_entry(
            source,
            out,
            &manifest,
            OutputContainerFormat::NexusV1,
            &opts,
            Some(job_id.to_string()),
        )?;
        let gate = crate::fidelity_gate::evaluate(
            &manifest.source.quant_policy,
            entry.fidelity.mean_cosine_similarity,
            requested_min,
        )?;
        let record = match gate.verdict.as_str() {
            "hold" if accept_low => crate::fidelity_gate::FidelityGateRecord {
                verdict: "hold-accepted".to_string(),
                basis: gate.basis.clone(),
                threshold: gate.threshold,
                measured: gate.measured,
                accepted_by_user: true,
            },
            // SECURITY: a hold without explicit acceptance commits nothing:
            // the output is removed, no lineage entry is written, and the
            // measured numbers are returned so the caller can report them.
            "hold" => {
                let _ = std::fs::remove_file(out);
                return Ok(QuantReport {
                    policy: manifest.source.quant_policy.clone(),
                    mean_cosine: entry.fidelity.mean_cosine_similarity,
                    mean_mse: entry.fidelity.mean_mse,
                    compression_ratio: entry.fidelity.compression_ratio,
                    source_bytes: std::fs::metadata(source).map(|m| m.len()).unwrap_or(0),
                    output_bytes: 0,
                    verdict: "hold".to_string(),
                    reason: gate.reason.clone(),
                    threshold: gate.threshold,
                    output_sha256: String::new(),
                });
            }
            other => crate::fidelity_gate::FidelityGateRecord {
                verdict: other.to_string(),
                basis: gate.basis.clone(),
                threshold: gate.threshold,
                measured: gate.measured,
                accepted_by_user: false,
            },
        };
        let verdict = record.verdict.clone();
        let threshold = record.threshold;
        entry.fidelity_gate = Some(record);
        crate::conversion_lineage::append_lineage(models_dir, &entry)?;
        Ok(QuantReport {
            policy: manifest.source.quant_policy.clone(),
            mean_cosine: entry.fidelity.mean_cosine_similarity,
            mean_mse: entry.fidelity.mean_mse,
            compression_ratio: entry.fidelity.compression_ratio,
            source_bytes: std::fs::metadata(source).map(|m| m.len()).unwrap_or(0),
            output_bytes,
            verdict,
            reason: None,
            threshold,
            output_sha256: sha256_file(out)?,
        })
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(out);
    }
    result
}
