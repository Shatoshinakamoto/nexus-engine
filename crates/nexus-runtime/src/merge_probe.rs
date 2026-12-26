// =============================================================================
// File: crates/nexus-runtime/src/merge_probe.rs
// Status: library with unit tests. No NEXUS program uses it yet; there is no flag, setting or route for it.
// Purpose: NXDB-96 — Merge Sanity Probe: computes held-out cross-entropy loss
//          and a deterministic "does it stop" EOS generation check on an NXDB
//          composed (merged or grown) model and its sources, then writes hashed
//          (not signed) `EvidenceRec` records onto `lineage.nxdbp` (NXDB-73), so a
//          caller can see a bad merge before it runs a full benchmark suite.
// Inputs:  composed NXDB folder, source NXDB folders, bounded held-out token
//          sequences, stop-probe prompt, max generation steps.
// Outputs: `MergeSanityReport` + `EvidenceRec` entries persisted to
//          `<composed_dir>/lineage.nxdbp`.
// Security controls:
//   - NIST SI-7 / CWE-345: All models open with `verify_digest: true` through
//     `direct_load::open_nxdb_composed` / `open_nxdb_model`; probe records
//     carry deterministic SHA-256 hashes verified by `nxdb::lineage`.
//   - CWE-400: Sequence count (`<= 64`), sequence length (`<= 256`), and stop
//     decode steps (`<= 128`) are strictly capped.
//   - CWE-754: Non-finite logits or losses fail closed rather than recording
//     misleading scores.
// =============================================================================

use crate::direct_load::{open_nxdb_composed, open_nxdb_model};
use crate::error::{Result, RuntimeError};
use crate::NexusEngine;
use nexus_nxdb::lineage::{attach_evidence, read_lineage, EvidenceComparison, EvidenceRec};
use nexus_ollama::DirectLoadOptions;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

pub const MAX_PROBE_SEQS: usize = 64;
pub const MAX_PROBE_SEQ_LEN: usize = 256;
pub const MAX_STOP_GEN_TOKENS: usize = 128;

pub const BENCHMARK_HELDOUT_SANITY: &str = "nxdb96-sanity-heldout-nll";
pub const BENCHMARK_STOP_CHECK: &str = "nxdb96-sanity-stop-check";

/// Sanity measurements for one model (`NXDB-96`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SanityMetrics {
    /// Mean held-out next-token cross-entropy loss in nats/token (lower is better).
    pub mean_heldout_loss: f64,
    /// Number of predicted token positions included in `mean_heldout_loss`.
    pub heldout_tokens: usize,
    /// Bounded monotonic integer health score `round(1000 * exp(-mean_heldout_loss))` in `0..=1000`
    /// so `nxdb::lineage::Lineage::evaluate_evidence` compares output vs best source honestly.
    pub loss_health_score: u32,
    /// Whether greedy decoding from `stop_prompt` terminated cleanly within `max_stop_tokens`.
    pub stopped_cleanly: bool,
    /// Whether greedy decoding fell into an immediate short repeat loop before stopping.
    pub repeated_loop: bool,
    /// Number of generated tokens in the stop check before halting.
    pub stop_generated_tokens: usize,
}

/// Complete merge sanity report comparing composed output against source models (`NXDB-96`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MergeSanityReport {
    pub output: SanityMetrics,
    pub sources: Vec<SanityMetrics>,
    pub comparison: EvidenceComparison,
    /// `true` when output stops cleanly and did not regress below its best source on held-out loss.
    pub passed: bool,
}

fn direct_opts_verified() -> DirectLoadOptions {
    DirectLoadOptions {
        verify_digest: true,
        ..DirectLoadOptions::default()
    }
}

fn argmax_token(logits: &[f32]) -> Result<u32> {
    let mut best_i = 0usize;
    let mut best_v = f32::NEG_INFINITY;
    for (i, &v) in logits.iter().enumerate() {
        if !v.is_finite() {
            return Err(RuntimeError::Format(
                "merge sanity probe encountered non-finite logit".into(),
            ));
        }
        if v > best_v {
            best_v = v;
            best_i = i;
        }
    }
    Ok(best_i as u32)
}

fn token_nll(logits: &[f32], target: u32) -> Result<f64> {
    let t = target as usize;
    if t >= logits.len() {
        return Err(RuntimeError::InvalidInput(
            "merge sanity target token outside model vocabulary".into(),
        ));
    }
    let max_l = logits.iter().try_fold(f32::NEG_INFINITY, |acc, &v| {
        if v.is_finite() {
            Ok(acc.max(v))
        } else {
            Err(RuntimeError::Format(
                "merge sanity probe encountered non-finite logit".into(),
            ))
        }
    })? as f64;
    let sum_exp: f64 = logits.iter().map(|&v| ((v as f64) - max_l).exp()).sum();
    let log_z = max_l + sum_exp.ln();
    let nll = log_z - (logits[t] as f64);
    if !nll.is_finite() || nll < 0.0 {
        return Err(RuntimeError::Format(
            "merge sanity probe produced non-finite loss".into(),
        ));
    }
    Ok(nll)
}

fn trailing_loop_detected(gen: &[u32]) -> bool {
    // Flag simple period-1 (4 repeats) or period-2 (3 pairs) stuck loops at the tail.
    if gen.len() >= 4 && gen[gen.len() - 4..].windows(2).all(|w| w[0] == w[1]) {
        return true;
    }
    if gen.len() >= 6 {
        let n = gen.len();
        if gen[n - 6..n - 4] == gen[n - 4..n - 2] && gen[n - 4..n - 2] == gen[n - 2..n] {
            return true;
        }
    }
    false
}

/// Evaluates held-out cross-entropy loss and a greedy stop-condition probe on one loaded [`NexusEngine`].
pub fn evaluate_engine_sanity(
    engine: &NexusEngine,
    held_out_seqs: &[Vec<u32>],
    stop_prompt: &[u32],
    max_stop_tokens: usize,
) -> Result<SanityMetrics> {
    if held_out_seqs.is_empty() || held_out_seqs.len() > MAX_PROBE_SEQS {
        return Err(RuntimeError::InvalidInput(format!(
            "held-out sequences count must be in 1..={MAX_PROBE_SEQS}"
        )));
    }
    if stop_prompt.is_empty()
        || stop_prompt.len() > MAX_PROBE_SEQ_LEN
        || max_stop_tokens == 0
        || max_stop_tokens > MAX_STOP_GEN_TOKENS
    {
        return Err(RuntimeError::InvalidInput(
            "stop_prompt or max_stop_tokens outside sanity probe bounds".into(),
        ));
    }

    let vocab = engine.tokenizer().vocab_size().max(1) as u32;
    let mut nll_sum = 0.0f64;
    let mut count = 0usize;

    for seq in held_out_seqs {
        if seq.len() < 2 || seq.len() > MAX_PROBE_SEQ_LEN {
            return Err(RuntimeError::InvalidInput(format!(
                "held-out sequence length must be in 2..={MAX_PROBE_SEQ_LEN}"
            )));
        }
        let mut st = engine.new_state()?;
        for pos in 0..seq.len() - 1 {
            let cur = seq[pos] % vocab;
            let next = seq[pos + 1] % vocab;
            let logits = engine.forward_token(cur, pos, &mut st)?;
            nll_sum += token_nll(&logits, next)?;
            count += 1;
        }
    }

    let mean_heldout_loss = nll_sum / (count as f64);
    let health = (1000.0 * (-mean_heldout_loss).exp())
        .round()
        .clamp(0.0, 1000.0) as u32;

    // "Does it stop" check: prefill `stop_prompt`, then generate greedily until stop/EOS or cap.
    let mut st = engine.new_state()?;
    let mut last_logits = Vec::new();
    for (pos, &raw_tok) in stop_prompt.iter().enumerate() {
        last_logits = engine.forward_token(raw_tok % vocab, pos, &mut st)?;
    }

    let mut generated = Vec::with_capacity(max_stop_tokens);
    let mut stopped_cleanly = false;
    for pos in stop_prompt.len()..(stop_prompt.len() + max_stop_tokens) {
        let next_tok = argmax_token(&last_logits)?;
        generated.push(next_tok);
        if engine.tokenizer().is_stop_token(next_tok)
            || engine.tokenizer().eos_token_id() == Some(next_tok)
        {
            stopped_cleanly = true;
            break;
        }
        if pos + 1 >= MAX_PROBE_SEQ_LEN + MAX_STOP_GEN_TOKENS {
            break;
        }
        last_logits = engine.forward_token(next_tok, pos, &mut st)?;
    }

    let repeated_loop = !stopped_cleanly && trailing_loop_detected(&generated);

    Ok(SanityMetrics {
        mean_heldout_loss,
        heldout_tokens: count,
        loss_health_score: health,
        stopped_cleanly,
        repeated_loop,
        stop_generated_tokens: generated.len(),
    })
}

/// Builds the two evidence records of one subject.
///
/// `distillation_id` is the content id of the distillation record (`nexus-distil` `Entry::cid`) whose training made
/// this model, when the caller knows it: NXDB-78 asks that a built model's evidence name the distillation it came
/// from, so an auditor can walk from the model to the signed record of the data and the gate that kept it. `None`
/// where the merge had no distillation behind it.
fn sanity_to_evidence(
    subject: &str,
    m: &SanityMetrics,
    distillation_id: Option<&str>,
) -> Result<Vec<EvidenceRec>> {
    let payload = serde_json::to_vec(&(subject, m))
        .map_err(|_| RuntimeError::Format("failed to serialize merge sanity evidence".into()))?;
    let digest = hex::encode(Sha256::digest(&payload));
    Ok(vec![
        EvidenceRec {
            kind: "merge-sanity-probe".into(),
            subject: subject.into(),
            record_sha256: digest.clone(),
            signer: "nexus-runtime:nxdb96".into(),
            benchmark: BENCHMARK_HELDOUT_SANITY.into(),
            score: m.loss_health_score,
            items: 1000,
            distillation_id: distillation_id.map(str::to_string),
        },
        EvidenceRec {
            kind: "merge-sanity-probe".into(),
            subject: subject.into(),
            record_sha256: digest,
            signer: "nexus-runtime:nxdb96".into(),
            benchmark: BENCHMARK_STOP_CHECK.into(),
            score: u32::from(m.stopped_cleanly && !m.repeated_loop),
            items: 1,
            distillation_id: distillation_id.map(str::to_string),
        },
    ])
}

/// Runs the `NXDB-96` sanity probe across each source folder and the composed output folder,
/// attaches evidence records to `<composed_dir>/lineage.nxdbp`, and returns the comparison report.
pub fn probe_and_record_composed_merge(
    composed_dir: &Path,
    source_dirs: &[&Path],
    held_out_seqs: &[Vec<u32>],
    stop_prompt: &[u32],
    max_stop_tokens: usize,
) -> Result<MergeSanityReport> {
    probe_and_record_composed_merge_from(
        composed_dir,
        source_dirs,
        held_out_seqs,
        stop_prompt,
        max_stop_tokens,
        None,
    )
}

/// [`probe_and_record_composed_merge`] with the distillation record the training came from (NXDB-78).
///
/// `distillation_id` is written into every evidence record this run attaches, so the lineage of a model built after
/// a distillation names that signed record. The id must be one word of at most 128 characters (the lineage reader
/// refuses anything else, CWE-20); it is the caller's to supply, and nothing here checks that the record exists.
#[allow(clippy::too_many_arguments)]
pub fn probe_and_record_composed_merge_from(
    composed_dir: &Path,
    source_dirs: &[&Path],
    held_out_seqs: &[Vec<u32>],
    stop_prompt: &[u32],
    max_stop_tokens: usize,
    distillation_id: Option<&str>,
) -> Result<MergeSanityReport> {
    let opts = direct_opts_verified();
    let out_file = open_nxdb_composed(composed_dir, source_dirs, &opts)?;
    let out_engine = NexusEngine::from_direct_file(out_file, None)?;
    let output_metrics =
        evaluate_engine_sanity(&out_engine, held_out_seqs, stop_prompt, max_stop_tokens)?;

    let mut source_metrics = Vec::with_capacity(source_dirs.len());
    let mut records = sanity_to_evidence("output", &output_metrics, distillation_id)?;
    for (idx, src) in source_dirs.iter().enumerate() {
        let src_file = open_nxdb_model(src, &opts)?;
        let src_engine = NexusEngine::from_direct_file(src_file, None)?;
        let m = evaluate_engine_sanity(&src_engine, held_out_seqs, stop_prompt, max_stop_tokens)?;
        records.extend(sanity_to_evidence(
            &format!("source:{idx}"),
            &m,
            distillation_id,
        )?);
        source_metrics.push(m);
    }

    attach_evidence(composed_dir, &records)
        .map_err(|e| RuntimeError::Format(format!("attach_evidence failed: {e}")))?;
    let lineage = read_lineage(composed_dir)
        .map_err(|e| RuntimeError::Format(format!("read_lineage failed: {e}")))?;
    let comparison = lineage.evaluate_evidence();
    let passed = !comparison.regressed_below_best_source && !output_metrics.repeated_loop;

    Ok(MergeSanityReport {
        output: output_metrics,
        sources: source_metrics,
        comparison,
        passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_nxdb::growth_caps::GrowthCaps;
    use nexus_nxdb::lineage::{grow_depth, DepthSeg, Limits};
    use nexus_nxdb::model::import_gguf;
    use nexus_ollama::build_synthetic_transformer_gguf;
    use std::fs;

    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn nxdb96_probe_attaches_evidence_and_flags_bad_merge() {
        let root = std::env::temp_dir().join(format!("nxdb96-probe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let _scratch = Scratch(root.clone());

        let g_a = root.join("a.gguf");
        build_synthetic_transformer_gguf(&g_a).expect("synth gguf a");

        let dir_a = root.join("src_a");
        import_gguf(&g_a, &dir_a).expect("import a");

        let composed = root.join("composed");
        let caps = GrowthCaps {
            min_free_disk_bytes: 0,
            ..GrowthCaps::default()
        };
        let lim = Limits {
            caps: &caps,
            existing_bytes: 0,
            free_override: Some(1 << 40),
        };
        grow_depth(
            &[&dir_a],
            &[DepthSeg {
                source: 0,
                from: 0,
                to: 2,
            }],
            &composed,
            &lim,
        )
        .expect("grow_depth");

        let held_out = vec![vec![1, 2, 3, 4], vec![2, 3, 4, 5]];
        let stop_prompt = vec![1, 2, 3];
        let rep = probe_and_record_composed_merge(&composed, &[&dir_a], &held_out, &stop_prompt, 8)
            .expect("probe_and_record_composed_merge");

        assert!(rep.output.mean_heldout_loss.is_finite());
        assert_eq!(rep.sources.len(), 1);
        assert!(
            (rep.output.mean_heldout_loss - rep.sources[0].mean_heldout_loss).abs() < 1e-4,
            "identical source layers compose cleanly"
        );
        assert!(!rep.comparison.regressed_below_best_source);

        // Verify lineage.nxdbp persisted all 4 EvidenceRec rows (output + source:0, x2 checks each).
        let stored = read_lineage(&composed).unwrap();
        assert_eq!(stored.evidence.len(), 4);

        // Now verify evidence flags regression if output health drops below source.
        let degraded = SanityMetrics {
            mean_heldout_loss: rep.sources[0].mean_heldout_loss + 5.0,
            heldout_tokens: 6,
            loss_health_score: 0,
            stopped_cleanly: false,
            repeated_loop: true,
            stop_generated_tokens: 8,
        };
        // NXDB-78: the id the caller gave is written into every record, so the lineage of a model built after a
        // distillation names that signed record.
        let mut recs = sanity_to_evidence("output", &degraded, Some("dst-20261226-01")).unwrap();
        recs.extend(
            sanity_to_evidence("source:0", &rep.sources[0], Some("dst-20261226-01")).unwrap(),
        );
        assert!(recs
            .iter()
            .all(|r| r.distillation_id.as_deref() == Some("dst-20261226-01")));
        assert!(sanity_to_evidence("output", &degraded, None)
            .unwrap()
            .iter()
            .all(|r| r.distillation_id.is_none()));
        attach_evidence(&composed, &recs).unwrap();
        let cmp = read_lineage(&composed).unwrap().evaluate_evidence();
        assert!(cmp.regressed_below_best_source);
    }
}
