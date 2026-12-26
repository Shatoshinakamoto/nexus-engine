// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_assimilation.rs
// @security NIST SP 800-53 SI-7 / SI-10 / SC-13 / AU-10 / SR-4 (provenance), NIST SSDF PW.4 / PW.8,
//           OWASP ASVS L2 V5.1 / V6.2 / V12.3, CWE-20 / CWE-22 / CWE-345 / CWE-347 / CWE-359 /
//           CWE-400 / CWE-532
// Purpose: Fourth Model Mode Domain V (cross-model knowledge assimilation and the universal converter),
//          built 2026-12-07 by the thread "Build fourth-mode new backbones and model growth". Opt-in
//          only: nothing in the default runtime calls this module. It adds the converter, harvesting,
//          grafting, pruning, fidelity, archival, export and provenance pieces of CAP-161..CAP-200 that
//          were not yet built. It reuses the existing, independently tested loaders in nexus-ollama
//          (Ollama store, GGUF dequantisers, sharded safetensors reader) instead of re-implementing them.
// Scope:   unit scale, CPU, in-process plus files under caller-chosen directories. Real 70B..600B
//          conversions, network pulls (CAP-196) and FUSE mounts (CAP-200) are NOT covered.
// Inputs:  tensors, byte streams, tokenizer vocabularies, text from teachers (untrusted).
// Outputs: converted tensors/cells, safetensors files, reports, signed provenance statements.
// Security controls:
//   - SECURITY: path joins reject separators and `..` (CWE-22); files are written via temp + rename.
//   - SECURITY: streaming transcoder holds at most `ceiling_bytes` of input (CWE-400).
//   - SECURITY: teacher answers are never archived unless an oracle verified them (SI-10).
//   - SECURITY: PII/secret scrubbing before archival; DP noise from the OS CSPRNG (CWE-359, CWE-532).
//   - SECURITY: Ed25519 provenance statements bind source digest -> recipe -> output digest (SR-4, CWE-347).
// Dependencies: nexus-ollama (quant, safetensors, ollama), ring, sha2, hex, serde, regex. No new crates.
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_backbones::{dot, matvec, softmax, TernaryMatrix};
use crate::fourth_mode_growth::sha_hex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}
fn sec(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::Security(msg.into())
}

/// SECURITY: a single path component (no separators, no `..`, no NUL), CWE-22.
pub fn safe_component(name: &str) -> Result<&str> {
    if name.is_empty()
        || name.len() > 200
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', '\0', ':'])
    {
        return Err(sec(format!("unsafe file name {name:?}")));
    }
    Ok(name)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("partial");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

// =============================================================================
// CAP-161 Ollama store discovery with blob digest verification
// =============================================================================

/// One discovered model whose GGUF blob content matched its `sha256-<hex>` name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifiedOllamaModel {
    pub full_ref: String,
    pub digest: String,
    pub bytes: u64,
}

/// Lists every model in an Ollama models directory (via nexus-ollama's manifest parser, which already
/// rejects unsafe digests) and re-hashes each model blob, streaming 1 MiB at a time. Models whose blob
/// does not hash to its digest are returned in the second list (tampered or truncated).
pub fn discover_and_verify_ollama(
    models_dir: &Path,
) -> Result<(Vec<VerifiedOllamaModel>, Vec<String>)> {
    use sha2::{Digest, Sha256};
    let mut ok = Vec::new();
    let mut badl = Vec::new();
    for m in nexus_ollama::ollama::list_ollama_models(models_dir)? {
        let mut f = std::fs::File::open(&m.model_blob_path)?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut n = 0u64;
        loop {
            let k = f.read(&mut buf)?;
            if k == 0 {
                break;
            }
            n += k as u64;
            h.update(&buf[..k]);
        }
        let got = format!("sha256:{}", hex::encode(h.finalize()));
        if got == m.model_digest {
            ok.push(VerifiedOllamaModel {
                full_ref: m.full_ref,
                digest: got,
                bytes: n,
            });
        } else {
            badl.push(m.full_ref);
        }
    }
    Ok((ok, badl))
}

// =============================================================================
// CAP-162 streaming f32 -> ternary cell transcoder under a RAM ceiling
// =============================================================================

/// Report of a streaming transcode.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TranscodeReport {
    pub cells: usize,
    pub peak_buffer_bytes: usize,
    pub output_sha256: String,
}

/// Reads little-endian f32 values from `input` in cells of `cell_values` values, quantises each cell to
/// ternary (absmean) and writes `[scale f32][2-bit packed codes]` records to `out`. Never holds more
/// than one cell (`cell_values * 4` bytes) of input; refuses a cell size above `ceiling_bytes`.
pub fn stream_transcode_ternary(
    mut input: impl Read,
    mut out: impl Write,
    cell_values: usize,
    ceiling_bytes: usize,
) -> Result<TranscodeReport> {
    use sha2::{Digest, Sha256};
    if cell_values == 0 || !cell_values.is_multiple_of(4) || cell_values * 4 > ceiling_bytes {
        return Err(sec(
            "transcode: cell must be a multiple of 4 values and fit the RAM ceiling",
        ));
    }
    let mut buf = vec![0u8; cell_values * 4];
    let mut h = Sha256::new();
    let mut cells = 0;
    loop {
        let mut filled = 0;
        while filled < buf.len() {
            let k = input.read(&mut buf[filled..])?;
            if k == 0 {
                break;
            }
            filled += k;
        }
        if filled == 0 {
            break;
        }
        if filled % 4 != 0 {
            return Err(bad("transcode: truncated f32"));
        }
        let vals: Vec<f32> = buf[..filled]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        let rec = encode_ternary_record(&vals)?;
        h.update(&rec);
        out.write_all(&rec)?;
        cells += 1;
        if filled < buf.len() {
            break;
        }
    }
    Ok(TranscodeReport {
        cells,
        peak_buffer_bytes: buf.len(),
        output_sha256: hex::encode(h.finalize()),
    })
}

/// One ternary record: absmean scale then codes packed 4 per byte (00 = 0, 01 = +1, 10 = -1).
pub fn encode_ternary_record(vals: &[f32]) -> Result<Vec<u8>> {
    let t = TernaryMatrix::quantize(vals, 1, vals.len())?;
    let mut rec = t.scale.to_le_bytes().to_vec();
    for ch in t.codes.chunks(4) {
        let mut b = 0u8;
        for (i, c) in ch.iter().enumerate() {
            b |= match c {
                1 => 1,
                -1 => 2,
                _ => 0,
            } << (2 * i);
        }
        rec.push(b);
    }
    Ok(rec)
}

// =============================================================================
// CAP-165 dense attention -> linear-time recurrent (SSM-form) attention
// =============================================================================

/// Second-order-free Taylor feature map `phi(x) = [1, x / d^(1/4)]`, so that
/// `phi(q) . phi(k) = 1 + q.k / sqrt(d)`: the first-order Taylor expansion of the softmax kernel
/// `exp(q.k / sqrt(d))`. Attention with this kernel has an O(1) recurrent state.
pub fn taylor_feature(x: &[f32]) -> Vec<f32> {
    let s = (x.len() as f32).powf(0.25);
    std::iter::once(1.0)
        .chain(x.iter().map(|v| v / s))
        .collect()
}

/// Recurrent (SSM) form: state `S += phi(k) v^T`, `z += phi(k)`; output `S^T phi(q) / (z . phi(q))`.
/// Memory is `O(d_phi * d_v)` regardless of sequence length.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinearizedAttentionState {
    pub dphi: usize,
    pub dv: usize,
    pub s: Vec<f32>,
    pub z: Vec<f32>,
}

impl LinearizedAttentionState {
    pub fn new(dk: usize, dv: usize) -> Self {
        Self {
            dphi: dk + 1,
            dv,
            s: vec![0.0; (dk + 1) * dv],
            z: vec![0.0; dk + 1],
        }
    }
    /// Feeds one (k, v) and answers query q at that position (causal).
    pub fn step(&mut self, q: &[f32], k: &[f32], v: &[f32]) -> Result<Vec<f32>> {
        if k.len() + 1 != self.dphi || q.len() + 1 != self.dphi || v.len() != self.dv {
            return Err(bad("linearized: widths"));
        }
        let pk = taylor_feature(k);
        for i in 0..self.dphi {
            self.z[i] += pk[i];
            for j in 0..self.dv {
                self.s[i * self.dv + j] += pk[i] * v[j];
            }
        }
        let pq = taylor_feature(q);
        let den = dot(&self.z, &pq);
        if den.abs() < 1e-9 {
            return Err(bad(
                "linearized: degenerate normaliser (scores too negative for the Taylor kernel)",
            ));
        }
        Ok((0..self.dv)
            .map(|j| {
                (0..self.dphi)
                    .map(|i| self.s[i * self.dv + j] * pq[i])
                    .sum::<f32>()
                    / den
            })
            .collect())
    }
}

/// Parallel (quadratic) form of the same kernel, the reference for the recurrent form.
pub fn linearized_attention_parallel(
    q: &[f32],
    keys: &[Vec<f32>],
    values: &[Vec<f32>],
) -> Vec<f32> {
    let pq = taylor_feature(q);
    let w: Vec<f32> = keys.iter().map(|k| dot(&pq, &taylor_feature(k))).collect();
    let s: f32 = w.iter().sum();
    let dv = values[0].len();
    (0..dv)
        .map(|j| w.iter().zip(values).map(|(a, v)| a * v[j]).sum::<f32>() / s)
        .collect()
}

// =============================================================================
// CAP-167 GGUF block dequant (all nexus-ollama types) -> ternary re-compile
// =============================================================================

/// Dequantises `n` values of GGUF type `type_name` (e.g. "Q8_0", "Q4_K", "IQ4_XS") with nexus-ollama's
/// dequantiser and re-compiles them to one ternary row.
pub fn requantize_gguf_to_ternary(type_name: &str, data: &[u8], n: usize) -> Result<TernaryMatrix> {
    let ty = nexus_ollama::quant::GgmlType::from_name(type_name)
        .ok_or_else(|| bad(format!("unknown GGUF type {type_name}")))?;
    if n == 0 || n > 1 << 26 {
        return Err(bad("requantize: n"));
    }
    let f = nexus_ollama::quant::dequantize(ty, data, n)?;
    if f.iter().any(|v| !v.is_finite()) {
        return Err(bad("requantize: non-finite dequantised value"));
    }
    if f.iter().all(|v| *v == 0.0) {
        return Ok(TernaryMatrix {
            rows: 1,
            cols: n,
            codes: vec![0; n],
            scale: 1.0,
        });
    }
    TernaryMatrix::quantize(&f, 1, n)
}

// =============================================================================
// CAP-168 failure-driven teacher harvesting  /  CAP-169 multi-teacher consensus
// =============================================================================

/// Harvest outcome for one prompt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum HarvestOutcome {
    /// Student was confident; no teacher call.
    StudentConfident,
    /// Teacher answered and the oracle verified it: archive this.
    Harvested(String),
    /// Teacher answered but verification failed: nothing archived.
    Rejected,
    /// Teacher budget exhausted.
    BudgetExhausted,
}

/// Queries the teacher ONLY when the student's next-token entropy exceeds `entropy_gap`, and archives
/// the teacher's answer only if `oracle` accepts it.
pub fn harvest_on_gap(
    student_logits: &[f32],
    entropy_gap: f32,
    budget: &mut u32,
    teacher: impl FnOnce() -> String,
    oracle: impl FnOnce(&str) -> bool,
) -> HarvestOutcome {
    let p = softmax(student_logits);
    let h: f32 = -p
        .iter()
        .filter(|v| **v > 0.0)
        .map(|v| v * v.ln())
        .sum::<f32>();
    if h <= entropy_gap {
        return HarvestOutcome::StudentConfident;
    }
    if *budget == 0 {
        return HarvestOutcome::BudgetExhausted;
    }
    *budget -= 1;
    let a = teacher();
    if oracle(&a) {
        HarvestOutcome::Harvested(a)
    } else {
        HarvestOutcome::Rejected
    }
}

/// Multi-teacher consensus: keep verified answers only, then take the strict majority among them.
/// Returns `None` on no verified answer or a tie.
pub fn teacher_consensus(
    answers: &[(String, String)],
    oracle: impl Fn(&str) -> bool,
) -> Option<(String, Vec<String>)> {
    let mut votes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (teacher, a) in answers {
        if oracle(a) {
            votes
                .entry(a.trim().to_string())
                .or_default()
                .push(teacher.clone());
        }
    }
    let mut v: Vec<(String, Vec<String>)> = votes.into_iter().collect();
    v.sort_by_key(|a| std::cmp::Reverse(a.1.len()));
    match v.as_slice() {
        [] => None,
        [one] => Some(one.clone()),
        [a, b, ..] if a.1.len() > b.1.len() => Some(a.clone()),
        _ => None,
    }
}

// =============================================================================
// CAP-171 cross-architecture chimera grafting
// =============================================================================

/// A checkpoint as name -> (shape, values) plus its hidden size.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub id: String,
    pub hidden: usize,
    pub tensors: BTreeMap<String, (Vec<usize>, Vec<f32>)>,
}

/// Grafted model: tensors and, per tensor, which checkpoint it came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Chimera {
    pub tensors: BTreeMap<String, (Vec<usize>, Vec<f32>)>,
    pub provenance: BTreeMap<String, String>,
}

/// Assembles a chimera from `plan` = (target tensor name, source checkpoint id, source tensor name).
/// Every source must exist, all checkpoints must share `hidden`, and shapes must match the target
/// template (the first checkpoint's tensor of the same name, if any).
pub fn graft_chimera(checkpoints: &[Checkpoint], plan: &[(&str, &str, &str)]) -> Result<Chimera> {
    let hidden = checkpoints
        .first()
        .map(|c| c.hidden)
        .ok_or_else(|| bad("no checkpoints"))?;
    if checkpoints.iter().any(|c| c.hidden != hidden) {
        return Err(bad(
            "graft: hidden sizes differ; a projection bridge is required first",
        ));
    }
    let mut out = Chimera {
        tensors: BTreeMap::new(),
        provenance: BTreeMap::new(),
    };
    for (target, src, name) in plan {
        let ck = checkpoints
            .iter()
            .find(|c| c.id == *src)
            .ok_or_else(|| bad(format!("graft: unknown checkpoint {src}")))?;
        let t = ck
            .tensors
            .get(*name)
            .ok_or_else(|| bad(format!("graft: {src} has no tensor {name}")))?;
        if let Some(tmpl) = checkpoints[0].tensors.get(*target) {
            if tmpl.0 != t.0 {
                return Err(bad(format!(
                    "graft: shape {:?} of {src}:{name} != template {:?}",
                    t.0, tmpl.0
                )));
            }
        }
        if out.tensors.insert(target.to_string(), t.clone()).is_some() {
            return Err(bad(format!("graft: {target} assigned twice")));
        }
        out.provenance
            .insert(target.to_string(), format!("{src}:{name}"));
    }
    Ok(out)
}

// =============================================================================
// CAP-172 ShortGPT block-influence layer pruning
// =============================================================================

/// Runs calibration hidden states through `layers` (each maps h -> h), scores each layer by its mean
/// Block Influence `1 - cos(h_in, h_out)` and returns the indices of the `k` lowest-influence layers
/// (the most redundant) in ascending order.
pub fn shortgpt_prune(
    layers: &[&dyn Fn(&[f32]) -> Vec<f32>],
    calib: &[Vec<f32>],
    k: usize,
) -> Result<(Vec<usize>, Vec<f32>)> {
    if layers.is_empty() || calib.is_empty() || k >= layers.len() {
        return Err(bad("prune: need layers, calibration data and k < layers"));
    }
    let mut bi = vec![0.0f32; layers.len()];
    for x in calib {
        let mut h = x.clone();
        for (i, l) in layers.iter().enumerate() {
            let o = l(&h);
            bi[i] +=
                crate::fourth_mode_domains::compute_block_influence(&h, &o) / calib.len() as f32;
            h = o;
        }
    }
    let mut idx: Vec<usize> = (0..layers.len()).collect();
    idx.sort_by(|a, b| {
        bi[*a]
            .partial_cmp(&bi[*b])
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.cmp(b))
    });
    let mut drop: Vec<usize> = idx.into_iter().take(k).collect();
    drop.sort_unstable();
    Ok((drop, bi))
}

// =============================================================================
// CAP-173 targeted capability extraction (contrastive cell selection)
// =============================================================================

/// Picks the `k` cells whose mean activation on domain probes most exceeds their mean activation on
/// general probes. `acts(probe) -> per-cell activation magnitudes`.
pub fn extract_capability_cells(
    domain: &[Vec<f32>],
    general: &[Vec<f32>],
    k: usize,
) -> Result<Vec<usize>> {
    let n = domain
        .first()
        .map(|v| v.len())
        .ok_or_else(|| bad("no domain probes"))?;
    if general.is_empty() || domain.iter().chain(general).any(|v| v.len() != n) || k == 0 || k > n {
        return Err(bad("extract: shapes"));
    }
    let mean =
        |s: &[Vec<f32>], i: usize| s.iter().map(|v| v[i].abs()).sum::<f32>() / s.len() as f32;
    let mut score: Vec<(f32, usize)> = (0..n)
        .map(|i| (mean(domain, i) - mean(general, i), i))
        .collect();
    score.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.1.cmp(&b.1))
    });
    let mut out: Vec<usize> = score.into_iter().take(k).map(|x| x.1).collect();
    out.sort_unstable();
    Ok(out)
}

// =============================================================================
// CAP-174 zero-data synthetic calibration corpus from tokenizer priors
// =============================================================================

/// Deterministic corpus: sequences of token ids sampled with probability proportional to
/// `1 / (1 + merge_rank)` (lower rank = more frequent merge), skipping `special` ids, and guaranteeing
/// every non-special id appears at least once (a sweep is appended first).
pub fn synthetic_calibration_corpus(
    merge_ranks: &[u32],
    special: &BTreeSet<u32>,
    seqs: usize,
    len: usize,
    seed: u64,
) -> Result<Vec<Vec<u32>>> {
    if merge_ranks.is_empty()
        || merge_ranks.len() > 1 << 20
        || seqs == 0
        || len == 0
        || seqs * len > 1 << 24
    {
        return Err(bad("corpus: sizes"));
    }
    let ids: Vec<u32> = (0..merge_ranks.len() as u32)
        .filter(|i| !special.contains(i))
        .collect();
    if ids.is_empty() {
        return Err(bad("corpus: every token is special"));
    }
    let w: Vec<f64> = ids
        .iter()
        .map(|i| 1.0 / (1.0 + merge_ranks[*i as usize] as f64))
        .collect();
    let total: f64 = w.iter().sum();
    let mut cdf = Vec::with_capacity(w.len());
    let mut acc = 0.0;
    for x in &w {
        acc += x / total;
        cdf.push(acc);
    }
    let mut s = seed | 1;
    let mut rnd = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        (s >> 11) as f64 / (1u64 << 53) as f64
    };
    let mut flat: Vec<u32> = ids.clone();
    while flat.len() < seqs * len {
        let u = rnd();
        let j = cdf.partition_point(|c| *c < u).min(ids.len() - 1);
        flat.push(ids[j]);
    }
    Ok(flat
        .chunks(len)
        .take(seqs.max(ids.len().div_ceil(len)))
        .map(|c| c.to_vec())
        .collect())
}

// =============================================================================
// CAP-175 differential conversion fidelity gate
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FidelityReport {
    pub mean_cosine: f32,
    pub topk_agreement: f32,
    pub smoke_pass_rate: f32,
    pub passed: bool,
}

/// Compares original vs converted logits per probe (cosine and top-`k` set overlap) and runs smoke
/// questions. Passes only if all three meet their thresholds.
pub fn fidelity_gate(
    orig: &[Vec<f32>],
    conv: &[Vec<f32>],
    k: usize,
    smoke: &[(String, String)],
    converted_answer: impl Fn(&str) -> String,
    thresholds: (f32, f32, f32),
) -> Result<FidelityReport> {
    if orig.is_empty()
        || orig.len() != conv.len()
        || orig
            .iter()
            .zip(conv)
            .any(|(a, b)| a.len() != b.len() || a.len() < k)
        || k == 0
    {
        return Err(bad("fidelity: shapes"));
    }
    let topk = |v: &[f32]| -> BTreeSet<usize> {
        let mut i: Vec<usize> = (0..v.len()).collect();
        i.sort_by(|a, b| {
            v[*b]
                .partial_cmp(&v[*a])
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.cmp(b))
        });
        i.into_iter().take(k).collect()
    };
    let mut cos = 0.0;
    let mut agree = 0.0;
    for (a, b) in orig.iter().zip(conv) {
        cos += dot(a, b) / (dot(a, a) * dot(b, b)).sqrt().max(1e-12);
        agree += topk(a).intersection(&topk(b)).count() as f32 / k as f32;
    }
    let n = orig.len() as f32;
    let smoke_rate = if smoke.is_empty() {
        1.0
    } else {
        smoke
            .iter()
            .filter(|(q, a)| converted_answer(q).trim() == a.trim())
            .count() as f32
            / smoke.len() as f32
    };
    let (c_t, a_t, s_t) = thresholds;
    let r = FidelityReport {
        mean_cosine: cos / n,
        topk_agreement: agree / n,
        smoke_pass_rate: smoke_rate,
        passed: false,
    };
    Ok(FidelityReport {
        passed: r.mean_cosine >= c_t && r.topk_agreement >= a_t && r.smoke_pass_rate >= s_t,
        ..r
    })
}

// =============================================================================
// CAP-176 lossless source-delta archive (ternary + residual -> exact FP32 bits)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResidualArchive {
    pub ternary: TernaryMatrix,
    /// zlib-compressed XOR of original f32 bits with the ternary dequantised f32 bits.
    pub residual_z: Vec<u8>,
    pub original_sha256: String,
}

fn bits_sha(v: &[f32]) -> String {
    sha_hex(
        "NX-F32",
        &[&v.iter()
            .flat_map(|x| x.to_bits().to_le_bytes())
            .collect::<Vec<u8>>()],
    )
}

pub fn archive_lossless(w: &[f32], rows: usize, cols: usize) -> Result<ResidualArchive> {
    let t = TernaryMatrix::quantize(w, rows, cols)?;
    let dq = t.dequantize();
    let x: Vec<u8> = w
        .iter()
        .zip(&dq)
        .flat_map(|(a, b)| (a.to_bits() ^ b.to_bits()).to_le_bytes())
        .collect();
    Ok(ResidualArchive {
        ternary: t,
        residual_z: miniz_oxide::deflate::compress_to_vec_zlib(&x, 6),
        original_sha256: bits_sha(w),
    })
}

/// Bit-exact reconstruction; refuses if the result does not hash to the recorded digest.
pub fn restore_lossless(a: &ResidualArchive) -> Result<Vec<f32>> {
    let n = a.ternary.codes.len();
    let x = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&a.residual_z, n * 4)
        .map_err(|_| bad("residual archive corrupt or oversized"))?;
    if x.len() != n * 4 {
        return Err(bad("residual length mismatch"));
    }
    let dq = a.ternary.dequantize();
    let out: Vec<f32> = dq
        .iter()
        .zip(x.as_chunks::<4>().0)
        .map(|(d, c)| f32::from_bits(d.to_bits() ^ u32::from_le_bytes([c[0], c[1], c[2], c[3]])))
        .collect();
    if bits_sha(&out) != a.original_sha256 {
        return Err(sec("restored weights do not match the archived digest"));
    }
    Ok(out)
}

// =============================================================================
// CAP-179 LoRA / DoRA ingestion into ternary cells
// =============================================================================

/// Merges a LoRA (`B` is `dout x r`, `A` is `r x din`) into `W` (`dout x din`):
/// `W' = W + (alpha / r) B A`; with `dora_magnitude` (per output row) it applies DoRA:
/// `W' = m * (W + s B A) / ||W + s B A||_row`. The result is compiled to a ternary cell.
pub fn ingest_lora(
    w: &[f32],
    dout: usize,
    din: usize,
    b: &[f32],
    a: &[f32],
    r: usize,
    alpha: f32,
    dora_magnitude: Option<&[f32]>,
) -> Result<(Vec<f32>, TernaryMatrix)> {
    if w.len() != dout * din
        || b.len() != dout * r
        || a.len() != r * din
        || r == 0
        || !alpha.is_finite()
    {
        return Err(bad("lora: shapes"));
    }
    let s = alpha / r as f32;
    let mut m = w.to_vec();
    for o in 0..dout {
        for i in 0..din {
            m[o * din + i] += s * (0..r).map(|k| b[o * r + k] * a[k * din + i]).sum::<f32>();
        }
    }
    if let Some(mag) = dora_magnitude {
        if mag.len() != dout {
            return Err(bad("dora: magnitude per output row"));
        }
        for o in 0..dout {
            let row = &mut m[o * din..(o + 1) * din];
            let n = row.iter().map(|v| v * v).sum::<f32>().sqrt().max(1e-12);
            row.iter_mut().for_each(|v| *v *= mag[o] / n);
        }
    }
    let t = TernaryMatrix::quantize(&m, dout, din)?;
    Ok((m, t))
}

// =============================================================================
// CAP-180 speculative self-drafter extracted from the first k layers
// =============================================================================

/// Draft model = first `k` layers + the shared output head. Returns the draft's logits.
pub fn self_draft_logits(
    layers: &[&dyn Fn(&[f32]) -> Vec<f32>],
    head: &dyn Fn(&[f32]) -> Vec<f32>,
    k: usize,
    x: &[f32],
) -> Result<Vec<f32>> {
    if k == 0 || k > layers.len() {
        return Err(bad("draft: 1 <= k <= layers"));
    }
    let h = layers[..k].iter().fold(x.to_vec(), |h, l| l(&h));
    Ok(head(&h))
}

// =============================================================================
// CAP-182 resumable chunked conversion
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConversionCheckpoint {
    pub source_sha256: String,
    pub chunk_values: usize,
    pub next_chunk: usize,
    pub chunk_digests: Vec<String>,
}

/// Converts `source` (f32 values) chunk by chunk into `out_dir/<name>.cells` (appending one ternary
/// record per chunk) with a checkpoint `out_dir/<name>.ckpt.json` written atomically after each chunk.
/// `stop_after` simulates a crash after that many chunks. A rerun resumes from the checkpoint, verifies
/// the bytes already written against the recorded digests and refuses a different source.
pub fn resumable_convert(
    source: &[f32],
    out_dir: &Path,
    name: &str,
    chunk_values: usize,
    stop_after: Option<usize>,
) -> Result<Option<String>> {
    let name = safe_component(name)?;
    if chunk_values == 0 || !chunk_values.is_multiple_of(4) || source.is_empty() {
        return Err(bad("convert: chunk must be a multiple of 4"));
    }
    std::fs::create_dir_all(out_dir)?;
    let ck_path = out_dir.join(format!("{name}.ckpt.json"));
    let cells_path = out_dir.join(format!("{name}.cells"));
    let src_sha = bits_sha(source);
    let mut ck: ConversionCheckpoint = match std::fs::read(&ck_path) {
        Ok(b) => serde_json::from_slice(&b)?,
        Err(_) => ConversionCheckpoint {
            source_sha256: src_sha.clone(),
            chunk_values,
            next_chunk: 0,
            chunk_digests: Vec::new(),
        },
    };
    if ck.source_sha256 != src_sha || ck.chunk_values != chunk_values {
        return Err(sec("checkpoint belongs to a different source or chunking"));
    }
    // verify what was written so far; truncate any torn tail after the last checkpointed chunk
    let mut written = std::fs::read(&cells_path).unwrap_or_default();
    let rec_len = |n: usize| 4 + n.div_ceil(4);
    let mut off = 0;
    for (i, d) in ck.chunk_digests.iter().enumerate() {
        let n = chunk_values.min(source.len() - i * chunk_values);
        let end = off + rec_len(n);
        if written.len() < end || &sha_hex("NX-CHUNK", &[&written[off..end]]) != d {
            return Err(sec(format!(
                "converted chunk {i} does not match its checkpoint digest"
            )));
        }
        off = end;
    }
    written.truncate(off);
    write_atomic(&cells_path, &written)?;
    let chunks: Vec<&[f32]> = source.chunks(chunk_values).collect();
    let mut done_now = 0;
    while ck.next_chunk < chunks.len() {
        if stop_after.is_some_and(|s| done_now >= s) {
            return Ok(None); // simulated crash / pause
        }
        let rec = encode_ternary_record(chunks[ck.next_chunk])?;
        let mut f = std::fs::OpenOptions::new().append(true).open(&cells_path)?;
        f.write_all(&rec)?;
        f.sync_all()?;
        ck.chunk_digests.push(sha_hex("NX-CHUNK", &[&rec]));
        ck.next_chunk += 1;
        write_atomic(&ck_path, &serde_json::to_vec(&ck)?)?;
        done_now += 1;
    }
    let all = std::fs::read(&cells_path)?;
    Ok(Some(sha_hex("NX-CELLS", &[&all])))
}

// =============================================================================
// CAP-186 teacher-guided router distillation
// =============================================================================

/// Trains a linear router (experts x d) so its top-`k` matches the teacher's top-`k` experts, by
/// softmax cross-entropy against the teacher's normalised gate distribution. Returns recall@k on the
/// training features.
pub fn distill_router(
    features: &[Vec<f32>],
    teacher_gates: &[Vec<f32>],
    k: usize,
    epochs: usize,
    lr: f32,
) -> Result<(Vec<f32>, f32)> {
    let d = features
        .first()
        .map(|f| f.len())
        .ok_or_else(|| bad("no features"))?;
    let e = teacher_gates
        .first()
        .map(|g| g.len())
        .ok_or_else(|| bad("no gates"))?;
    if features.len() != teacher_gates.len()
        || k == 0
        || k > e
        || features.iter().any(|f| f.len() != d)
        || teacher_gates.iter().any(|g| g.len() != e)
    {
        return Err(bad("router distill: shapes"));
    }
    let mut w = vec![0.0f32; e * d];
    for _ in 0..epochs.min(100_000) {
        for (f, g) in features.iter().zip(teacher_gates) {
            let target = softmax(g);
            let p = softmax(&matvec(&w, e, d, f)?);
            for x in 0..e {
                for i in 0..d {
                    w[x * d + i] -= lr * (p[x] - target[x]) * f[i];
                }
            }
        }
    }
    let topk = |v: &[f32]| -> BTreeSet<usize> {
        let mut i: Vec<usize> = (0..v.len()).collect();
        i.sort_by(|a, b| {
            v[*b]
                .partial_cmp(&v[*a])
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        i.into_iter().take(k).collect()
    };
    let mut hit = 0;
    for (f, g) in features.iter().zip(teacher_gates) {
        hit += topk(&matvec(&w, e, d, f)?).intersection(&topk(g)).count();
    }
    Ok((w, hit as f32 / (k * features.len()) as f32))
}

// =============================================================================
// CAP-187 background conversion while the foreground keeps serving
// =============================================================================

/// Runs `convert` on a worker thread and returns a handle; `progress` is shared so the foreground can
/// keep answering (Mode 1) and poll progress without blocking.
pub struct BackgroundConversion {
    pub progress: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    handle: Option<std::thread::JoinHandle<Result<String>>>,
}

impl BackgroundConversion {
    pub fn start(
        convert: impl FnOnce(&std::sync::atomic::AtomicUsize) -> Result<String> + Send + 'static,
    ) -> Self {
        let progress = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let p = progress.clone();
        Self {
            progress,
            handle: Some(std::thread::spawn(move || convert(&p))),
        }
    }
    pub fn is_finished(&self) -> bool {
        self.handle.as_ref().is_none_or(|h| h.is_finished())
    }
    pub fn join(mut self) -> Result<String> {
        self.handle
            .take()
            .ok_or_else(|| bad("already joined"))?
            .join()
            .map_err(|_| bad("conversion thread panicked"))?
    }
}

// =============================================================================
// CAP-188 reverse export to a standard .safetensors file
// =============================================================================

/// Writes F32 tensors as a standard safetensors file (8-byte LE header length, JSON header with dtype,
/// shape and data_offsets, then the raw little-endian data), names sorted. Written atomically.
pub fn export_safetensors(
    path: &Path,
    tensors: &BTreeMap<String, (Vec<usize>, Vec<f32>)>,
    metadata: &BTreeMap<String, String>,
) -> Result<String> {
    let mut header = serde_json::Map::new();
    if !metadata.is_empty() {
        header.insert("__metadata__".into(), serde_json::to_value(metadata)?);
    }
    let mut data = Vec::new();
    for (name, (shape, vals)) in tensors {
        if name.is_empty()
            || name.len() > 512
            || name == "__metadata__"
            || shape.iter().product::<usize>() != vals.len()
        {
            return Err(bad(format!("export: bad tensor {name:?}")));
        }
        let start = data.len();
        data.extend(vals.iter().flat_map(|v| v.to_le_bytes()));
        header.insert(name.clone(), serde_json::json!({"dtype": "F32", "shape": shape, "data_offsets": [start, data.len()]}));
    }
    let mut h = serde_json::to_vec(&serde_json::Value::Object(header))?;
    while h.len() % 8 != 0 {
        h.push(b' ');
    }
    let mut bytes = (h.len() as u64).to_le_bytes().to_vec();
    bytes.extend_from_slice(&h);
    bytes.extend_from_slice(&data);
    write_atomic(path, &bytes)?;
    Ok(sha_hex("NX-EXPORT", &[&bytes]))
}

// =============================================================================
// CAP-189 cross-precision self-distillation (FP anchor teaches ternary cells)
// =============================================================================

/// Keeps the ternary codes and refits ONE scale per output row by least squares so the ternary cell
/// matches the FP anchor's outputs on calibration inputs: `s_r = sum(y_r * z_r) / sum(z_r^2)` where
/// `z_r = codes_r . x`. Returns the distilled cell.
pub fn self_distill_row_scales(
    anchor: &[f32],
    rows: usize,
    cols: usize,
    calib: &[Vec<f32>],
) -> Result<(TernaryMatrix, Vec<f32>)> {
    let t = TernaryMatrix::quantize(anchor, rows, cols)?;
    if calib.is_empty() || calib.iter().any(|x| x.len() != cols) {
        return Err(bad("distill: calibration widths"));
    }
    let mut scales = vec![t.scale; rows];
    for (r, sc) in scales.iter_mut().enumerate() {
        let (mut num, mut den) = (0.0f64, 0.0f64);
        for x in calib {
            let y = dot(&anchor[r * cols..(r + 1) * cols], x) as f64;
            let z: f64 = (0..cols)
                .map(|c| t.codes[r * cols + c] as f64 * x[c] as f64)
                .sum();
            num += y * z;
            den += z * z;
        }
        if den > 0.0 {
            *sc = (num / den) as f32;
        }
    }
    Ok((t, scales))
}

/// Mean squared output error of a ternary cell with per-row scales against the anchor.
pub fn row_scaled_error(
    anchor: &[f32],
    t: &TernaryMatrix,
    scales: &[f32],
    calib: &[Vec<f32>],
) -> f32 {
    let mut e = 0.0;
    for x in calib {
        for r in 0..t.rows {
            let y = dot(&anchor[r * t.cols..(r + 1) * t.cols], x);
            let z: f32 = (0..t.cols)
                .map(|c| t.codes[r * t.cols + c] as f32 * x[c])
                .sum::<f32>()
                * scales[r];
            e += (y - z) * (y - z);
        }
    }
    e / (calib.len() * t.rows) as f32
}

// =============================================================================
// CAP-192 prefix-anchor KV precomputed at packaging time
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrefixAnchor {
    pub prompt_sha256: String,
    pub weights_sha256: String,
    pub kv: Vec<Vec<f32>>,
}

/// Computes the anchor KV for `prompt` with `kv_fn` and binds it to the prompt and weights digests.
pub fn package_prefix_anchor(
    prompt: &str,
    weights_sha256: &str,
    kv_fn: impl Fn(&str) -> Vec<Vec<f32>>,
) -> PrefixAnchor {
    PrefixAnchor {
        prompt_sha256: sha_hex("NX-PROMPT", &[prompt.as_bytes()]),
        weights_sha256: weights_sha256.into(),
        kv: kv_fn(prompt),
    }
}

/// Reuses the packaged KV only if both digests match; otherwise recomputes (never trusts a stale KV).
pub fn load_prefix_kv(
    anchor: &PrefixAnchor,
    prompt: &str,
    weights_sha256: &str,
    kv_fn: impl Fn(&str) -> Vec<Vec<f32>>,
) -> (Vec<Vec<f32>>, bool) {
    if anchor.prompt_sha256 == sha_hex("NX-PROMPT", &[prompt.as_bytes()])
        && anchor.weights_sha256 == weights_sha256
    {
        (anchor.kv.clone(), true)
    } else {
        (kv_fn(prompt), false)
    }
}

// =============================================================================
// CAP-194 selective domain un-quantisation
// =============================================================================

/// Precision chosen for a cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CellPrecision {
    Ternary,
    Int8,
}

/// Cells whose domain tag is in `protected` (e.g. "code", "math") get INT8 while the byte budget lasts;
/// everything else stays ternary. Returns per-cell precision and the bytes used.
pub fn selective_unquant(
    cells: &[(String, usize)],
    protected: &[&str],
    budget_bytes: usize,
) -> (Vec<CellPrecision>, usize) {
    let ternary_bytes = |n: usize| n.div_ceil(4) + 4;
    let mut used: usize = cells.iter().map(|(_, n)| ternary_bytes(*n)).sum();
    let mut out = vec![CellPrecision::Ternary; cells.len()];
    for (i, (tag, n)) in cells.iter().enumerate() {
        if protected.contains(&tag.as_str()) {
            let extra = (n + 4).saturating_sub(ternary_bytes(*n));
            if used + extra <= budget_bytes {
                used += extra;
                out[i] = CellPrecision::Int8;
            }
        }
    }
    (out, used)
}

// =============================================================================
// CAP-195 signed provenance chain: source digest -> recipe -> compiled digest
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvenanceStatement {
    pub source_sha256: String,
    pub recipe: String,
    pub output_sha256: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

fn statement_msg(s: &ProvenanceStatement) -> String {
    format!(
        "NEXUS-CONVERT-PROVENANCE-V1\n{}\n{}\n{}",
        s.source_sha256, s.recipe, s.output_sha256
    )
}

pub fn sign_conversion(
    source: &[u8],
    recipe: &str,
    output: &[u8],
    pkcs8: &[u8],
) -> Result<ProvenanceStatement> {
    use sha2::{Digest, Sha256};
    sign_conversion_digests(
        &hex::encode(Sha256::digest(source)),
        recipe,
        &hex::encode(Sha256::digest(output)),
        pkcs8,
    )
}

/// Same statement as [`sign_conversion`] for files too large to hold in memory: the caller hashes them while
/// streaming (the converter already does) and passes the hex SHA-256 values.
///
/// Security: both digests must be 64 hex characters and the recipe at most 1 KiB, so nothing unbounded or
/// malformed is signed (CWE-20); the key is an Ed25519 PKCS#8 key (NIST SP 800-186, FIPS 186-5).
pub fn sign_conversion_digests(
    source_sha256: &str,
    recipe: &str,
    output_sha256: &str,
    pkcs8: &[u8],
) -> Result<ProvenanceStatement> {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let hex64 = |h: &str| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit());
    if !hex64(source_sha256)
        || !hex64(output_sha256)
        || recipe.len() > 1024
        || recipe.contains('\n')
    {
        return Err(bad("provenance: digests must be 64 hex characters and the recipe one line of at most 1 KiB"));
    }
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| sec("bad Ed25519 key"))?;
    let mut s = ProvenanceStatement {
        source_sha256: source_sha256.to_lowercase(),
        recipe: recipe.into(),
        output_sha256: output_sha256.to_lowercase(),
        public_key_hex: hex::encode(kp.public_key().as_ref()),
        signature_hex: String::new(),
    };
    s.signature_hex = hex::encode(kp.sign(statement_msg(&s).as_bytes()).as_ref());
    Ok(s)
}

/// Verifies a chain of statements: each statement's source must be the previous output, the first
/// source must hash to `source`, the last output to `output`, every signer must be trusted.
pub fn verify_conversion_chain(
    chain: &[ProvenanceStatement],
    source: &[u8],
    output: &[u8],
    trusted: &[&str],
) -> Result<()> {
    use sha2::{Digest, Sha256};
    verify_conversion_chain_digests(
        chain,
        &hex::encode(Sha256::digest(source)),
        &hex::encode(Sha256::digest(output)),
        trusted,
    )
}

/// Digest form of [`verify_conversion_chain`]: the caller supplies the SHA-256 of the first source and the last
/// output. `source_sha256` may be `None` when only the output file is at hand: the chain is then checked for
/// signatures, trusted signers, linked steps and the final output only.
pub fn verify_conversion_chain_digests(
    chain: &[ProvenanceStatement],
    source_sha256: &str,
    output_sha256: &str,
    trusted: &[&str],
) -> Result<()> {
    use ring::signature::{UnparsedPublicKey, ED25519};
    let mut expect = source_sha256.to_lowercase();
    if chain.is_empty() {
        return Err(sec("empty provenance chain"));
    }
    for (i, s) in chain.iter().enumerate() {
        if s.source_sha256 != expect || !trusted.contains(&s.public_key_hex.as_str()) {
            return Err(sec(format!(
                "provenance step {i}: broken link or untrusted signer"
            )));
        }
        let pk = hex::decode(&s.public_key_hex).map_err(|_| bad("hex"))?;
        let sig = hex::decode(&s.signature_hex).map_err(|_| bad("hex"))?;
        UnparsedPublicKey::new(&ED25519, pk)
            .verify(statement_msg(s).as_bytes(), &sig)
            .map_err(|_| sec(format!("provenance step {i}: bad signature")))?;
        expect = s.output_sha256.clone();
    }
    if expect != output_sha256.to_lowercase() {
        return Err(sec("final output does not match the provenance chain"));
    }
    Ok(())
}

// =============================================================================
// CAP-197 glitch-token sanitisation
// =============================================================================

/// Why a token was quarantined.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum GlitchReason {
    InvalidUtf8,
    ControlOrInvisible,
    EmbeddingNormOutlier,
    NeverSeenInCorpus,
}

/// Flags tokens that are invalid UTF-8 (unless declared byte tokens), contain control or invisible
/// bidi characters, have an embedding norm more than `z` standard deviations from the mean, or never
/// occur in a reference corpus (likely under-trained).
pub fn find_glitch_tokens(
    vocab: &[Vec<u8>],
    byte_tokens: &BTreeSet<usize>,
    emb_norms: &[f32],
    corpus_counts: &[u64],
    z: f32,
) -> Result<BTreeMap<usize, BTreeSet<GlitchReason>>> {
    if vocab.len() != emb_norms.len() || vocab.len() != corpus_counts.len() || vocab.is_empty() {
        return Err(bad("glitch: lengths"));
    }
    let n = emb_norms.len() as f32;
    let mean = emb_norms.iter().sum::<f32>() / n;
    let sd = (emb_norms
        .iter()
        .map(|x| (x - mean) * (x - mean))
        .sum::<f32>()
        / n)
        .sqrt()
        .max(1e-12);
    let mut out: BTreeMap<usize, BTreeSet<GlitchReason>> = BTreeMap::new();
    for (i, t) in vocab.iter().enumerate() {
        let mut r = BTreeSet::new();
        match std::str::from_utf8(t) {
            Err(_) if !byte_tokens.contains(&i) => {
                r.insert(GlitchReason::InvalidUtf8);
            }
            Ok(s)
                if s.chars().any(|c| {
                    (c.is_control() && c != '\n' && c != '\t')
                        || ('\u{202A}'..='\u{202E}').contains(&c)
                        || ('\u{2066}'..='\u{2069}').contains(&c)
                        || c == '\u{200B}'
                }) =>
            {
                r.insert(GlitchReason::ControlOrInvisible);
            }
            _ => {}
        }
        if ((emb_norms[i] - mean) / sd).abs() > z {
            r.insert(GlitchReason::EmbeddingNormOutlier);
        }
        if corpus_counts[i] == 0 && !byte_tokens.contains(&i) {
            r.insert(GlitchReason::NeverSeenInCorpus);
        }
        if !r.is_empty() {
            out.insert(i, r);
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-198 PII scrubbing + differential privacy during teacher harvesting
// =============================================================================

/// Removes e-mail addresses, phone numbers, IPv4 addresses and US-SSN-shaped numbers, then the
/// secrets the mesh scrubber already knows (API keys, bearer tokens, PEM blocks).
pub fn scrub_pii(text: &str) -> String {
    use std::sync::OnceLock;
    static RES: OnceLock<Vec<regex::Regex>> = OnceLock::new();
    // SECURITY: fixed, linear-time patterns (regex crate has no backtracking, no ReDoS, CWE-1333).
    let res = RES.get_or_init(|| {
        [
            r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}",
            r"\b\d{3}-\d{2}-\d{4}\b",
            r"\+?\d{1,3}[ .-]?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}\b",
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        ]
        .iter()
        .filter_map(|p| regex::Regex::new(p).ok())
        .collect()
    });
    let mut out = text.to_string();
    for r in res {
        out = r.replace_all(&out, "[PII]").into_owned();
    }
    crate::fourth_mode::scrub_secrets_for_mesh(&out)
}

/// Gaussian noise from the OS CSPRNG (ring SystemRandom) via Box-Muller.
pub fn gaussian_noise(n: usize, sigma: f32) -> Result<Vec<f32>> {
    use ring::rand::SecureRandom;
    let rng = ring::rand::SystemRandom::new();
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        let mut b = [0u8; 16];
        rng.fill(&mut b).map_err(|_| sec("CSPRNG failure"))?;
        let u1 = (u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8])) >> 11) as f64
            / (1u64 << 53) as f64;
        let u2 = (u64::from_le_bytes(b[8..].try_into().unwrap_or([0; 8])) >> 11) as f64
            / (1u64 << 53) as f64;
        let r = (-2.0 * (u1.max(1e-300)).ln()).sqrt();
        out.push((r * (2.0 * std::f64::consts::PI * u2).cos()) as f32 * sigma);
        if out.len() < n {
            out.push((r * (2.0 * std::f64::consts::PI * u2).sin()) as f32 * sigma);
        }
    }
    Ok(out)
}

/// DP-SGD aggregation: clips each per-example gradient to L2 norm `clip`, sums, adds N(0, (sigma*clip)^2)
/// noise per coordinate and averages.
pub fn dp_aggregate(per_example: &[Vec<f32>], clip: f32, sigma: f32) -> Result<Vec<f32>> {
    let d = per_example
        .first()
        .map(|g| g.len())
        .ok_or_else(|| bad("no gradients"))?;
    if !(clip > 0.0) || !(sigma >= 0.0) || per_example.iter().any(|g| g.len() != d) {
        return Err(bad("dp: clip > 0, sigma >= 0, equal widths"));
    }
    let mut sum = vec![0.0f32; d];
    for g in per_example {
        let n = dot(g, g).sqrt();
        let f = if n > clip { clip / n } else { 1.0 };
        for (s, v) in sum.iter_mut().zip(g) {
            *s += v * f;
        }
    }
    let noise = gaussian_noise(d, sigma * clip)?;
    Ok(sum
        .iter()
        .zip(noise)
        .map(|(s, z)| (s + z) / per_example.len() as f32)
        .collect())
}

// =============================================================================
// CAP-199 hardware-adaptive multi-variant packaging
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MultiVariantTensor {
    pub rows: usize,
    pub cols: usize,
    /// CPU variant: ternary codes for LUT kernels.
    pub cpu_ternary: TernaryMatrix,
    /// GPU variant: blockwise symmetric 4-bit (codes -7..=7, one scale per 32 values).
    pub gpu_q4_codes: Vec<i8>,
    pub gpu_q4_scales: Vec<f32>,
    pub variant_sha256: BTreeMap<String, String>,
}

/// Hardware descriptor used to pick a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HardwareKind {
    CpuOnly,
    GpuTensorCores,
}

impl MultiVariantTensor {
    pub fn package(w: &[f32], rows: usize, cols: usize) -> Result<Self> {
        let t = TernaryMatrix::quantize(w, rows, cols)?;
        let mut codes = Vec::with_capacity(w.len());
        let mut scales = Vec::new();
        for ch in w.chunks(32) {
            let m = ch.iter().fold(0.0f32, |a, x| a.max(x.abs()));
            let s = if m > 0.0 { m / 7.0 } else { 1.0 };
            scales.push(s);
            codes.extend(ch.iter().map(|x| (x / s).round().clamp(-7.0, 7.0) as i8));
        }
        let mut v = Self {
            rows,
            cols,
            cpu_ternary: t,
            gpu_q4_codes: codes,
            gpu_q4_scales: scales,
            variant_sha256: BTreeMap::new(),
        };
        v.variant_sha256.insert(
            "cpu_ternary".into(),
            sha_hex("NX-VAR", &[&serde_json::to_vec(&v.cpu_ternary)?]),
        );
        v.variant_sha256.insert(
            "gpu_q4".into(),
            sha_hex(
                "NX-VAR",
                &[&serde_json::to_vec(&(&v.gpu_q4_codes, &v.gpu_q4_scales))?],
            ),
        );
        Ok(v)
    }
    /// Verifies the chosen variant's digest and returns its dense weights.
    pub fn select(&self, hw: HardwareKind) -> Result<(String, Vec<f32>)> {
        let (name, digest, dense) = match hw {
            HardwareKind::CpuOnly => (
                "cpu_ternary",
                sha_hex("NX-VAR", &[&serde_json::to_vec(&self.cpu_ternary)?]),
                self.cpu_ternary.dequantize(),
            ),
            HardwareKind::GpuTensorCores => (
                "gpu_q4",
                sha_hex(
                    "NX-VAR",
                    &[&serde_json::to_vec(&(
                        &self.gpu_q4_codes,
                        &self.gpu_q4_scales,
                    ))?],
                ),
                self.gpu_q4_codes
                    .iter()
                    .enumerate()
                    .map(|(i, c)| *c as f32 * self.gpu_q4_scales[i / 32])
                    .collect(),
            ),
        };
        if self.variant_sha256.get(name) != Some(&digest) {
            return Err(sec(format!("variant {name} failed its integrity check")));
        }
        Ok((name.into(), dense))
    }
}

/// Helper for tests: a fresh scratch directory under the OS temp dir (unique per call).
pub fn scratch(label: &str) -> Result<PathBuf> {
    let label = safe_component(label)?;
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    // A per-process counter makes the name unique even when two threads read the same clock tick: pid + nanos
    // alone collided on the CI runner, and one call's cleanup removed the other's files mid-run (CWE-377 class:
    // shared temp path between concurrent users).
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("nx-fm-v-{label}-{}-{n}-{seq}", std::process::id()));
    std::fs::create_dir_all(&p)?;
    Ok(p)
}
