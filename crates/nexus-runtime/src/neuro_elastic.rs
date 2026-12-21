// =============================================================================
// File: crates/nexus-runtime/src/neuro_elastic.rs
// Purpose: Neuro-Synaptic plan task NNS-9 (elastic precision, docs/roadmap/NEURO-SYNAPTIC-PLAN.md): when the routed
//          experts of an MoE model do not fit a memory budget, the most used ("hot") experts keep running from the
//          model file at full precision, and the others ("cold") run from a 4-bit copy built in RAM on first use.
//          After a copy is built, the expert's full-precision pages are handed back to the OS (`madvise
//          MADV_DONTNEED` on Unix), so the resident size follows the budget instead of the model size.
//          Today: experts stored as `Q8_0` get `Q4_0` copies (llama.cpp layout and rounding), half the bytes.
//          Off by default (NNS-SR-1); it changes the numbers of cold experts, so its quality is measured, not assumed.
// Inputs/Outputs: the setting `NEXUS_NNS_ELASTIC` (`off` | `budget=<GiB>`); expert weight bytes from the
//          already-validated model mapping; outputs are `Q4_0` byte copies and counters.
// Trust Boundaries: the setting comes from the person running the server (allow-listed grammar). Weight bytes come
//          from a model file the loader already bounds-checked; the requantiser re-checks block sizes.
// Security Controls:
//   - CWE-20: strict setting grammar and range (0.001 to 4096 GiB); anything else refused with a fixed message.
//   - CWE-400 / NIST SC-5: the budget is split in half: hot experts at full precision, and the 4-bit copies (at
//     most 64 GiB) with LRU
//     eviction; hot-set bookkeeping is bounded by the model's expert count.
//   - CWE-125 / CWE-190: requantisation checks the input is whole `Q8_0` blocks with checked arithmetic.
//   - CWE-119: `madvise` is only called on page-aligned ranges strictly inside the mapped slice, read-only advice
//     on a file-backed private mapping (`DONTNEED` drops clean pages; the next read faults them back from the file).
// Dependencies: std; `nexus_ternary_kernels::ops` f16 helpers (same conversions the kernels use); `libc` on Unix (already a dependency).
// =============================================================================

//! Elastic precision for cold MoE experts (NNS-9).

use std::collections::HashMap;
use std::sync::Arc;

use nexus_ternary_kernels::ops::{f16_to_f32, f32_to_f16};

/// Environment variable: `off` (default) or `budget=<GiB>`.
pub const ENV_ELASTIC: &str = "NEXUS_NNS_ELASTIC";
/// Opt-in switch (`1|on|true`; anything else is off) for starting sidecar experts cold until the first rebalance.
pub const ENV_COLD_START: &str = "NEXUS_NNS_ELASTIC_COLD_START";
/// Smallest accepted budget, in GiB (1 MiB; tiny budgets are for tests and "all experts at 4 bits").
pub const MIN_BUDGET_GIB: f64 = 1.0 / 1024.0;
/// Smallest budget the engine API accepts, in bytes (64 KiB, for synthetic test models).
pub const MIN_BUDGET_BYTES: u64 = 64 << 10;
/// Largest accepted budget, in GiB.
pub const MAX_BUDGET_GIB: f64 = 4096.0;
/// Largest byte cap for the low-precision copies (64 GiB).
pub const MAX_COPY_BYTES: u64 = 64 << 30;
/// Expert uses between two hot-set updates (rare, so the set does not churn).
pub const REBALANCE_EVERY: u64 = 4096;

const Q8_BLOCK: usize = 34;
const Q4_BLOCK: usize = 18;

/// Parses an elastic setting: `off` / empty -> `None`; `budget=<GiB>` -> the budget in bytes.
///
/// # Errors
/// Any other text, or a budget outside 0.001..=4096 GiB (`CWE-20`).
pub fn parse_elastic(s: &str) -> Result<Option<u64>, String> {
    Ok(parse_elastic_setting(s)?.map(|(b, _)| b))
}

/// Parses the full setting: `off`, or `budget=<GiB>` optionally followed by `,bits=4` (default), `,bits=2` or
/// `,bits=3`. `bits` is the precision of copies of `Q8_0` experts. Copies of `Q4_0` and K-quant experts are `CQ3`
/// at the default `bits=4` (since 2026-12-21, measured on the PC; a 4-bit copy of a 4-bit expert would save
/// nothing) and 2-bit `Q2A` at `bits=2` (K-quant experts get no copy at `bits=2`). `bits=3` gives every expert (either source)
/// a `CQ3` copy (MRG-R1: Hadamard-128 groups, 3.125 bits per weight; on Qwen2.5 0.5B with every MLP matrix copied
/// from Q4_0, perplexity 45.9 versus 341 for `Q2A` at 3.0 bits per weight).
///
/// # Errors
/// Unknown keys, a repeated key, a missing budget, a budget outside 0.001..=4096 GiB or bits other than 2, 3 or 4
/// (`CWE-20`: strict allow-list parsing of an operator setting).
pub fn parse_elastic_setting(s: &str) -> Result<Option<(u64, u8)>, String> {
    let t = s.trim().to_ascii_lowercase();
    if t.is_empty() || t == "off" || t == "0" {
        return Ok(None);
    }
    let (mut budget, mut bits) = (None, None);
    for part in t.split(',') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("budget=") {
            if budget.is_some() {
                return Err("elastic: budget given twice".into());
            }
            let gib: f64 = v
                .parse()
                .map_err(|_| "elastic: budget must be a number of GiB".to_string())?;
            if !gib.is_finite() || !(MIN_BUDGET_GIB..=MAX_BUDGET_GIB).contains(&gib) {
                return Err("elastic: budget must be 0.001 to 4096 GiB".into());
            }
            budget = Some((gib * (1u64 << 30) as f64) as u64);
        } else if let Some(v) = part.strip_prefix("bits=") {
            if bits.is_some() {
                return Err("elastic: bits given twice".into());
            }
            bits = Some(match v {
                "2" => 2u8,
                "3" => 3u8,
                "4" => 4u8,
                _ => return Err("elastic: bits must be 2, 3 or 4".into()),
            });
        } else {
            return Err("elastic: expected off or budget=<GiB>[,bits=2|3|4]".into());
        }
    }
    let budget = budget.ok_or("elastic: expected off or budget=<GiB>[,bits=2|3|4]")?;
    Ok(Some((budget, bits.unwrap_or(4))))
}

/// The setting from `NEXUS_NNS_ELASTIC`, read when an engine loads. A bad value keeps elastic precision off with one
/// warning (fail safe: off changes nothing).
pub fn budget_from_env() -> Option<u64> {
    setting_from_env().map(|(b, _)| b)
}

/// `NEXUS_NNS_ELASTIC_COLD_START`: on only for `1`, `on` or `true` (fail safe: anything else, or unset, is off).
pub fn cold_start_from_env() -> bool {
    std::env::var(ENV_COLD_START)
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "on" | "true"))
}

/// The full setting (budget, bits) from `NEXUS_NNS_ELASTIC`; see [`budget_from_env`].
pub fn setting_from_env() -> Option<(u64, u8)> {
    match std::env::var(ENV_ELASTIC) {
        Err(_) => None,
        Ok(v) => parse_elastic_setting(&v).unwrap_or_else(|e| {
            eprintln!("[nexus-runtime] {ENV_ELASTIC}: {e}; elastic precision stays off");
            None
        }),
    }
}

/// Dequantises whole `Q8_0` blocks (f16 `d`, 32 signed bytes).
///
/// # Errors
/// Input that is not whole 34-byte blocks (`CWE-125`).
pub fn dequant_q8_0(src: &[u8]) -> Result<Vec<f32>, String> {
    if !src.len().is_multiple_of(Q8_BLOCK) {
        return Err("elastic: Q8_0 data is not whole blocks".into());
    }
    let mut out = Vec::with_capacity(src.len() / Q8_BLOCK * 32);
    for b in src.as_chunks::<Q8_BLOCK>().0 {
        let d = f16_to_f32(u16::from_le_bytes([b[0], b[1]]));
        out.extend(b[2..].iter().map(|&q| f32::from(q as i8) * d));
    }
    Ok(out)
}

/// Builds the low-precision copy of one expert from its three projections (gate, up, down), all `Q8_0`
/// (`source_q8 = true`) or all `Q4_0`. `Q8_0` experts get `Q4_0` copies at `bits = 4` and `Q2A` copies at
/// `bits = 2`; `Q4_0` experts always get `Q2A` copies.
///
/// # Errors
/// Data that is not whole blocks of the source type, or a non-finite weight.
pub fn build_copy(source_q8: bool, bits: u8, slices: [&[u8]; 3]) -> Result<ExpertCopy, String> {
    type Convert = fn(&[u8]) -> Result<Vec<u8>, String>;
    let (kind, f): (CopyKind, Convert) = match (source_q8, bits) {
        (true, 4) => (CopyKind::Q4_0, requant_q8_0_to_q4_0),
        (true, _) => (CopyKind::Q2A, q8_0_to_q2a),
        (false, _) => (CopyKind::Q2A, q4_0_to_q2a),
    };
    Ok(ExpertCopy::owned(
        kind,
        f(slices[0])?,
        f(slices[1])?,
        f(slices[2])?,
    ))
}

/// Like [`build_copy`], with the column count (input width) of each projection (gate, up, down), so that `bits = 3`
/// (every expert) and the default `bits = 4` (`Q4_0` experts only, since 2026-12-21) can build `CQ3` copies. `CQ3` groups 128 weights of one row, so it needs every column count to be a multiple of
/// 128; otherwise the expert falls back to the `bits = 2` encoding (`Q2A` / `Q4_0` rules of [`build_copy`]).
///
/// # Errors
/// Data that is not whole blocks of the source type, a size that does not match `cols`, or a non-finite weight.
pub fn build_copy_shaped(
    source_q8: bool,
    bits: u8,
    slices: [&[u8]; 3],
    cols: [usize; 3],
) -> Result<ExpertCopy, String> {
    // MRG-R1 PC result (2026-12-21, Granite 4.0 H Tiny Q4_0, 2 GiB budget, WikiText 1024 tokens): CQ3 copies of
    // Q4_0 experts beat Q2A on both quality (ppl 7.046 vs 7.332, no copies 7.004) and speed (351 vs 811 ms/token),
    // so the default (`bits = 4`) now gives Q4_0 experts CQ3 copies too; `bits = 2` keeps Q2A as an explicit choice.
    // Q8_0 experts keep their Q4_0 copies at `bits = 4` (not measured against CQ3 yet).
    let cq3 = bits == 3 || (bits == 4 && !source_q8);
    if !cq3 {
        return build_copy(source_q8, bits, slices);
    }
    if cols.iter().any(|&c| c == 0 || !c.is_multiple_of(CQ3_GROUP)) {
        return build_copy(source_q8, 2, slices);
    }
    let mut parts: [Vec<u8>; 3] = Default::default();
    for i in 0..3 {
        let w = if source_q8 {
            dequant_q8_0(slices[i])?
        } else {
            dequant_q4_0(slices[i])?
        };
        if !w.len().is_multiple_of(cols[i]) {
            return Err("elastic: expert size does not match its columns".into());
        }
        parts[i] = quantize_cq3(&w)?;
    }
    let [g, u, d] = parts;
    Ok(ExpertCopy::owned(CopyKind::Cq3, g, u, d))
}

/// Dequantises one expert projection stored as `Q8_0`, `Q4_0`, `Q4_K`, `Q5_K` or `Q6_K` (whole blocks only).
///
/// # Errors
/// Another type, or bytes that are not whole blocks (`CWE-125`); non-finite values are caught by the quantiser.
pub fn dequant_source(
    dtype: nexus_ollama::NexusTensorDtype,
    src: &[u8],
) -> Result<Vec<f32>, String> {
    use nexus_ollama::NexusTensorDtype as T;
    use nexus_ternary_kernels::kquant as k;
    fn blocks<const B: usize>(
        src: &[u8],
        f: fn(&[u8; B], &mut [f32; k::QK_K]),
    ) -> Result<Vec<f32>, String> {
        if !src.len().is_multiple_of(B) {
            return Err("elastic: K-quant data is not whole blocks".into());
        }
        let mut out = Vec::with_capacity(src.len() / B * k::QK_K);
        let mut y = [0f32; k::QK_K];
        for b in src.as_chunks::<B>().0 {
            f(b, &mut y);
            out.extend_from_slice(&y);
        }
        Ok(out)
    }
    match dtype {
        T::Q8_0 => dequant_q8_0(src),
        T::Q4_0 => dequant_q4_0(src),
        T::Q4_K => blocks::<{ k::Q4_K_BLOCK_BYTES }>(src, k::dequant_block_q4_k),
        T::Q5_K => blocks::<{ k::Q5_K_BLOCK_BYTES }>(src, k::dequant_block_q5_k),
        T::Q6_K => blocks::<{ k::Q6_K_BLOCK_BYTES }>(src, k::dequant_block_q6_k),
        _ => Err("elastic: unsupported expert type for a CQ3 copy".into()),
    }
}

/// A `CQ3` copy of an expert whose projections may each use a different source type (as in llama.cpp `Q4_K_M`
/// files, where `down` is often `Q6_K`). Used for `bits = 3` only.
///
/// # Errors
/// A column count that is not a multiple of 128, an unsupported type, a size that does not match `cols`, or a
/// non-finite weight.
pub fn build_copy_cq3_mixed(
    dtypes: [nexus_ollama::NexusTensorDtype; 3],
    slices: [&[u8]; 3],
    cols: [usize; 3],
) -> Result<ExpertCopy, String> {
    let mut parts: [Vec<u8>; 3] = Default::default();
    for i in 0..3 {
        if cols[i] == 0 || !cols[i].is_multiple_of(CQ3_GROUP) {
            return Err("elastic: CQ3 needs input widths that are multiples of 128".into());
        }
        let w = dequant_source(dtypes[i], slices[i])?;
        if !w.len().is_multiple_of(cols[i]) {
            return Err("elastic: expert size does not match its columns".into());
        }
        parts[i] = quantize_cq3(&w)?;
    }
    let [g, u, d] = parts;
    Ok(ExpertCopy::owned(CopyKind::Cq3, g, u, d))
}

/// Weights per `CQ3` group (one Hadamard rotation).
pub const CQ3_GROUP: usize = 128;
/// Bytes of one `CQ3` group: f16 L2 norm, then 128 three-bit codes (48 bytes, little-endian bit stream).
pub const CQ3_GROUP_BYTES: usize = 50;
/// The 8 Lloyd-Max levels of a unit Gaussian (J. Max, "Quantizing for minimum distortion", 1960). A rotated
/// coordinate of a unit-norm 128-vector is about N(0, 1/128), so code `j` stands for `CQ3_LEVELS[j] / sqrt(128)`.
pub const CQ3_LEVELS: [f32; 8] = [-2.152, -1.344, -0.756, -0.2451, 0.2451, 0.756, 1.344, 2.152];

/// Quantises `w` (a whole number of 128-weight groups, row-major with row length a multiple of 128) to `CQ3`:
/// per group, rotate by the normalised Hadamard matrix, keep the L2 norm (f16) and the nearest level per coordinate.
/// The scheme follows Cactus Compute's published CQ description (Apache-2.0 Mirage release); code is NEXUS's own.
///
/// # Errors
/// A length that is not whole groups, or a non-finite weight (`CWE-20`).
pub fn quantize_cq3(w: &[f32]) -> Result<Vec<u8>, String> {
    if w.is_empty() || !w.len().is_multiple_of(CQ3_GROUP) {
        return Err("elastic: CQ3 needs whole 128-weight groups".into());
    }
    if w.iter().any(|v| !v.is_finite()) {
        return Err("elastic: non-finite weight".into());
    }
    let s = (CQ3_GROUP as f32).sqrt();
    // Decision thresholds between neighbouring levels (midpoints), in rotated-unit-vector units.
    let mid: [f32; 7] = std::array::from_fn(|j| (CQ3_LEVELS[j] + CQ3_LEVELS[j + 1]) / 2.0 / s);
    let mut out = Vec::with_capacity(w.len() / CQ3_GROUP * CQ3_GROUP_BYTES);
    let mut g = [0f32; CQ3_GROUP];
    for grp in w.as_chunks::<CQ3_GROUP>().0 {
        g.copy_from_slice(grp);
        crate::vision_mirage_cq::fwht_natural(&mut g);
        let norm = g.iter().map(|x| x * x).sum::<f32>().sqrt();
        let n16 = f32_to_f16(norm);
        out.extend_from_slice(&n16.to_le_bytes());
        let inv = if norm > 0.0 { 1.0 / norm } else { 0.0 };
        let mut acc = 0u32;
        let mut nb = 0u32;
        for &v in &g {
            let u = v * inv;
            let code = mid.iter().filter(|&&m| u > m).count() as u32;
            acc |= code << nb;
            nb += 3;
            while nb >= 8 {
                out.push(acc as u8);
                acc >>= 8;
                nb -= 8;
            }
        }
    }
    Ok(out)
}

/// `out = W x` for a `CQ3` matrix of `rows` x `cols`. The Hadamard matrix is its own inverse, so each 128-chunk of
/// `x` is rotated once and every row's dot product runs in the rotated space: `sum_g norm_g * sum_k level * xr_k`.
///
/// # Errors
/// Shapes that do not match the data (`CWE-125`).
pub fn matvec_cq3(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), String> {
    if cols == 0 || !cols.is_multiple_of(CQ3_GROUP) || x.len() != cols || out.len() != rows {
        return Err("elastic: CQ3 matvec shape mismatch".into());
    }
    let gpr = cols / CQ3_GROUP;
    let row_bytes = gpr * CQ3_GROUP_BYTES;
    if rows.checked_mul(row_bytes).is_none_or(|n| data.len() < n) {
        return Err("elastic: CQ3 data too short".into());
    }
    let s = 1.0 / (CQ3_GROUP as f32).sqrt();
    let mut xr = x.to_vec();
    for c in xr.as_chunks_mut::<CQ3_GROUP>().0 {
        crate::vision_mirage_cq::fwht_natural(c);
        c.iter_mut().for_each(|v| *v *= s); // fold the level scale 1/sqrt(128) into x once
    }
    let row = |r: usize| -> f32 {
        let rb = &data[r * row_bytes..(r + 1) * row_bytes];
        let mut total = 0f32;
        for (gb, xg) in rb
            .as_chunks::<CQ3_GROUP_BYTES>()
            .0
            .iter()
            .zip(xr.as_chunks::<CQ3_GROUP>().0)
        {
            let norm = f16_to_f32(u16::from_le_bytes([gb[0], gb[1]]));
            let mut dot = 0f32;
            // 8 codes per 3 bytes.
            for (b3, x8) in gb[2..].as_chunks::<3>().0.iter().zip(xg.as_chunks::<8>().0) {
                let mut v = u32::from(b3[0]) | u32::from(b3[1]) << 8 | u32::from(b3[2]) << 16;
                for &xv in x8 {
                    dot += CQ3_LEVELS[(v & 7) as usize] * xv;
                    v >>= 3;
                }
            }
            total += norm * dot;
        }
        total
    };
    use rayon::prelude::*;
    if rows >= 256 {
        out.par_iter_mut()
            .enumerate()
            .for_each(|(r, o)| *o = row(r));
    } else {
        out.iter_mut().enumerate().for_each(|(r, o)| *o = row(r));
    }
    Ok(())
}

/// `out = W x` for one projection of a copy, dispatching on its encoding.
///
/// # Errors
/// Sizes that do not match the encoding (`CWE-125`).
pub fn copy_matvec(
    kind: CopyKind,
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), String> {
    match kind {
        CopyKind::Q4_0 => {
            nexus_ternary_kernels::matvec_q4_0(rows, cols, data, x, out).map_err(|e| e.to_string())
        }
        CopyKind::Q2A => matvec_q2a(rows, cols, data, x, out),
        CopyKind::Cq3 => matvec_cq3(rows, cols, data, x, out),
    }
}

/// Rewrites `Q8_0` blocks as `Q4_0` blocks (llama.cpp `quantize_row_q4_0` rounding: the scale is the signed value of
/// largest magnitude divided by -8, codes are `round(x / d) + 8` clamped to 0..=15, low nibbles hold elements 0..16).
///
/// # Errors
/// Input that is not a whole number of 34-byte blocks (`CWE-125`).
pub fn requant_q8_0_to_q4_0(src: &[u8]) -> Result<Vec<u8>, String> {
    if !src.len().is_multiple_of(Q8_BLOCK) {
        return Err("elastic: Q8_0 data is not whole blocks".into());
    }
    let blocks = src.len() / Q8_BLOCK;
    let mut out = Vec::with_capacity(
        blocks
            .checked_mul(Q4_BLOCK)
            .ok_or("elastic: size overflow")?,
    );
    let mut x = [0f32; 32];
    for b in src.as_chunks::<Q8_BLOCK>().0 {
        let d8 = f16_to_f32(u16::from_le_bytes([b[0], b[1]]));
        let mut amax = 0f32;
        let mut max = 0f32;
        for (i, q) in b[2..].iter().enumerate() {
            x[i] = f32::from(*q as i8) * d8;
            if x[i].abs() > amax {
                amax = x[i].abs();
                max = x[i];
            }
        }
        let d = max / -8.0;
        let id = if d != 0.0 { 1.0 / d } else { 0.0 };
        out.extend_from_slice(&f32_to_f16(d).to_le_bytes());
        for j in 0..16 {
            let lo = ((x[j] * id + 8.5) as i32).clamp(0, 15) as u8;
            let hi = ((x[j + 16] * id + 8.5) as i32).clamp(0, 15) as u8;
            out.push(lo | (hi << 4));
        }
    }
    Ok(out)
}

/// Per expert: decayed use count, full-precision bytes, and its three `(address, length)` ranges.
type Seen = (f64, u64, [(usize, usize); 3]);

/// Bytes of one [`Q2A_BLOCK_WEIGHTS`]-weight `Q2A` block: f16 scale, f16 minimum, 8 bytes of 2-bit codes.
pub const Q2A_BLOCK_BYTES: usize = 12;
/// Weights per `Q2A` block.
pub const Q2A_BLOCK_WEIGHTS: usize = 32;

/// Encoding of an expert copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum CopyKind {
    /// GGML `Q4_0` (4.5 bits per weight), copies of `Q8_0` experts.
    Q4_0,
    /// NEXUS `Q2A` (3 bits per weight: per 32 weights an f16 scale `d`, an f16 minimum `m` and 2-bit codes `q`,
    /// weight = `m + d * q`), copies of `Q4_0` experts. RAM / sidecar only, never written into a model file.
    Q2A,
    /// `CQ3` (3.125 bits per weight: per 128 weights an f16 norm and 3-bit Lloyd-Max codes in the Hadamard-rotated
    /// space), opt-in with `bits=3`. RAM only.
    Cq3,
}

/// The low-precision copy of one expert: built in RAM, or a view of a `Q2A` sidecar file (NNS-9 part 2).
pub struct ExpertCopy {
    /// How the three projections are encoded.
    pub kind: CopyKind,
    data: CopyData,
}

/// Where a copy's bytes live.
enum CopyData {
    /// Gate, up and down projections built in RAM (counted against the copy cap).
    Owned([Vec<u8>; 3]),
    /// Ranges of a read-only sidecar mapping, validated when the sidecar was opened (not counted: the OS page cache
    /// holds them and drops them under pressure).
    Mapped(Arc<memmap2::Mmap>, [(usize, usize); 3]),
}

impl ExpertCopy {
    /// A copy held in RAM.
    pub fn owned(kind: CopyKind, gate: Vec<u8>, up: Vec<u8>, down: Vec<u8>) -> Self {
        Self {
            kind,
            data: CopyData::Owned([gate, up, down]),
        }
    }

    /// A `Q2A` copy viewing `ranges` (gate, up, down) of a sidecar mapping.
    ///
    /// # Errors
    /// A range outside the mapping (`CWE-125`); callers validate ranges once at open, this re-check is cheap.
    pub fn mapped(map: Arc<memmap2::Mmap>, ranges: [(usize, usize); 3]) -> Result<Self, String> {
        for &(o, l) in &ranges {
            if o.checked_add(l).is_none_or(|e| e > map.len()) {
                return Err("elastic: sidecar range outside the file".into());
            }
        }
        Ok(Self {
            kind: CopyKind::Q2A,
            data: CopyData::Mapped(map, ranges),
        })
    }

    fn part(&self, i: usize) -> &[u8] {
        match &self.data {
            CopyData::Owned(v) => &v[i],
            CopyData::Mapped(m, r) => &m[r[i].0..r[i].0 + r[i].1],
        }
    }

    /// Gate projection bytes.
    pub fn gate(&self) -> &[u8] {
        self.part(0)
    }

    /// Up projection bytes.
    pub fn up(&self) -> &[u8] {
        self.part(1)
    }

    /// Down projection bytes.
    pub fn down(&self) -> &[u8] {
        self.part(2)
    }

    /// RAM bytes this copy holds (0 for a sidecar view).
    fn bytes(&self) -> u64 {
        match &self.data {
            CopyData::Owned(v) => v.iter().map(|b| b.len() as u64).sum(),
            CopyData::Mapped(..) => 0,
        }
    }
}

/// Dequantises whole `Q4_0` blocks (GGML layout: f16 `d`, 16 bytes; low nibbles are weights 0..16).
///
/// # Errors
/// Input that is not whole 18-byte blocks (`CWE-125`).
pub fn dequant_q4_0(src: &[u8]) -> Result<Vec<f32>, String> {
    if !src.len().is_multiple_of(Q4_BLOCK) {
        return Err("elastic: Q4_0 data is not whole blocks".into());
    }
    let mut out = Vec::with_capacity(src.len() / Q4_BLOCK * 32);
    for b in src.as_chunks::<Q4_BLOCK>().0 {
        let d = f16_to_f32(u16::from_le_bytes([b[0], b[1]]));
        let mut blk = [0f32; 32];
        for j in 0..16 {
            blk[j] = (f32::from(b[2 + j] & 15) - 8.0) * d;
            blk[j + 16] = (f32::from(b[2 + j] >> 4) - 8.0) * d;
        }
        out.extend_from_slice(&blk);
    }
    Ok(out)
}

/// Quantises `x` (a whole number of 32-weight blocks) to `Q2A`. Per block the scale and minimum start from the
/// block's range and are refined twice by least squares over the chosen codes (the `make_qkx` idea of llama.cpp).
///
/// # Errors
/// A length that is not a multiple of 32, or a non-finite weight (`CWE-20`).
pub fn quantize_q2a(x: &[f32]) -> Result<Vec<u8>, String> {
    if !x.len().is_multiple_of(Q2A_BLOCK_WEIGHTS) {
        return Err("elastic: Q2A needs whole 32-weight blocks".into());
    }
    if x.iter().any(|v| !v.is_finite()) {
        return Err("elastic: non-finite weight".into());
    }
    let mut out = Vec::with_capacity(x.len() / Q2A_BLOCK_WEIGHTS * Q2A_BLOCK_BYTES);
    for blk in x.as_chunks::<Q2A_BLOCK_WEIGHTS>().0 {
        let mut b = [0f32; 32];
        b.copy_from_slice(blk);
        quantize_q2a_block(&b, &mut out);
    }
    Ok(out)
}

/// Appends one `Q2A` block for 32 finite weights. Scale and minimum start from the block's range and are refined
/// twice by least squares over the chosen codes; the final codes use the f16-rounded scale and minimum, so decoding
/// sees exactly what the codes were chosen for.
fn quantize_q2a_block(blk: &[f32; 32], out: &mut Vec<u8>) {
    let lo = blk.iter().copied().fold(f32::INFINITY, f32::min);
    let hi = blk.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let (mut m, mut d) = (lo, (hi - lo) / 3.0);
    let mut q = [0u8; 32];
    let codes = |q: &mut [u8; 32], m: f32, d: f32| {
        let id = if d > 0.0 { 1.0 / d } else { 0.0 };
        for (qi, &v) in q.iter_mut().zip(blk) {
            *qi = ((v - m) * id).round().clamp(0.0, 3.0) as u8;
        }
    };
    for _ in 0..3 {
        codes(&mut q, m, d);
        // Least squares for w = m + d q over the fixed codes.
        let n = 32.0f32;
        let (sq, sqq, sx, sqx) =
            q.iter()
                .zip(blk)
                .fold((0f32, 0f32, 0f32, 0f32), |a, (&qi, &v)| {
                    let qf = f32::from(qi);
                    (a.0 + qf, a.1 + qf * qf, a.2 + v, a.3 + qf * v)
                });
        let det = n * sqq - sq * sq;
        if det.abs() < 1e-12 {
            break;
        }
        d = (n * sqx - sq * sx) / det;
        m = (sx - d * sq) / n;
        if d < 0.0 {
            // Codes collapsed onto one value; keep the range fit.
            m = lo;
            d = (hi - lo) / 3.0;
        }
    }
    let (d16, m16) = (f32_to_f16(d), f32_to_f16(m));
    codes(&mut q, f16_to_f32(m16), f16_to_f32(d16));
    out.extend_from_slice(&d16.to_le_bytes());
    out.extend_from_slice(&m16.to_le_bytes());
    for c in q.as_chunks::<4>().0 {
        out.push(c[0] | (c[1] << 2) | (c[2] << 4) | (c[3] << 6));
    }
}

/// Converts whole `Q4_0` blocks straight to `Q2A` (no full float copy of the tensor: one 32-weight block at a time).
///
/// # Errors
/// Input that is not whole 18-byte blocks (`CWE-125`), or a non-finite scale (`CWE-20`).
pub fn q4_0_to_q2a(src: &[u8]) -> Result<Vec<u8>, String> {
    if !src.len().is_multiple_of(Q4_BLOCK) {
        return Err("elastic: Q4_0 data is not whole blocks".into());
    }
    let mut out = Vec::with_capacity(src.len() / Q4_BLOCK * Q2A_BLOCK_BYTES);
    let mut blk = [0f32; 32];
    for b in src.as_chunks::<Q4_BLOCK>().0 {
        let d = f16_to_f32(u16::from_le_bytes([b[0], b[1]]));
        if !d.is_finite() {
            return Err("elastic: non-finite weight".into());
        }
        for j in 0..16 {
            blk[j] = (f32::from(b[2 + j] & 15) - 8.0) * d;
            blk[j + 16] = (f32::from(b[2 + j] >> 4) - 8.0) * d;
        }
        quantize_q2a_block(&blk, &mut out);
    }
    Ok(out)
}

/// Converts whole `Q8_0` blocks straight to `Q2A`, one block at a time.
///
/// # Errors
/// Input that is not whole 34-byte blocks (`CWE-125`), or a non-finite scale (`CWE-20`).
pub fn q8_0_to_q2a(src: &[u8]) -> Result<Vec<u8>, String> {
    if !src.len().is_multiple_of(Q8_BLOCK) {
        return Err("elastic: Q8_0 data is not whole blocks".into());
    }
    let mut out = Vec::with_capacity(src.len() / Q8_BLOCK * Q2A_BLOCK_BYTES);
    let mut blk = [0f32; 32];
    for b in src.as_chunks::<Q8_BLOCK>().0 {
        let d = f16_to_f32(u16::from_le_bytes([b[0], b[1]]));
        if !d.is_finite() {
            return Err("elastic: non-finite weight".into());
        }
        for (o, &q) in blk.iter_mut().zip(&b[2..]) {
            *o = f32::from(q as i8) * d;
        }
        quantize_q2a_block(&blk, &mut out);
    }
    Ok(out)
}

/// The four 2-bit codes of every byte value, as floats (code `j` at bits `2j`).
fn q2a_lut() -> &'static [[f32; 4]; 256] {
    static LUT: std::sync::OnceLock<[[f32; 4]; 256]> = std::sync::OnceLock::new();
    LUT.get_or_init(|| {
        let mut t = [[0f32; 4]; 256];
        for (b, e) in t.iter_mut().enumerate() {
            for (j, v) in e.iter_mut().enumerate() {
                *v = ((b >> (2 * j)) & 3) as f32;
            }
        }
        t
    })
}

/// `out = W x` for a `Q2A` matrix of `rows` x `cols` (cols a multiple of 32). Uses
/// `sum(w x) = d * sum(q x) + m * sum(x)` per block, with `sum(x)` per block computed once.
///
/// # Errors
/// Sizes that do not match (`CWE-125`).
pub fn matvec_q2a(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<(), String> {
    if cols == 0 || !cols.is_multiple_of(Q2A_BLOCK_WEIGHTS) || x.len() != cols || out.len() != rows
    {
        return Err("elastic: Q2A matvec shape mismatch".into());
    }
    let bpr = cols / Q2A_BLOCK_WEIGHTS;
    let row_bytes = bpr * Q2A_BLOCK_BYTES;
    if rows.checked_mul(row_bytes).is_none_or(|n| data.len() < n) {
        return Err("elastic: Q2A data too short".into());
    }
    let xsum: Vec<f32> = x
        .as_chunks::<Q2A_BLOCK_WEIGHTS>()
        .0
        .iter()
        .map(|c| c.iter().sum())
        .collect();
    let lut = q2a_lut();
    let row = |r: usize| -> f32 {
        let row = &data[r * row_bytes..(r + 1) * row_bytes];
        let mut acc = 0f32;
        for (b, blk) in row.as_chunks::<Q2A_BLOCK_BYTES>().0.iter().enumerate() {
            let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]]));
            let m = f16_to_f32(u16::from_le_bytes([blk[2], blk[3]]));
            let xs = &x[b * 32..b * 32 + 32];
            // Each code byte expands to four weights through a 256-entry table; four independent sums let the
            // compiler vectorise.
            let mut qx = [0f32; 4];
            for (k, &byte) in blk[4..].iter().enumerate() {
                let w = &lut[byte as usize];
                let xb = &xs[k * 4..k * 4 + 4];
                for t in 0..4 {
                    qx[t] += w[t] * xb[t];
                }
            }
            acc += d * (qx[0] + qx[1] + qx[2] + qx[3]) + m * xsum[b];
        }
        acc
    };
    // NNS-9 part 3: rows in parallel on the shared rayon pool once the matrix is large enough to pay for it
    // (expert projections are millions of weights); small matrices stay on the calling thread.
    if rows * cols >= 1 << 16 {
        use rayon::prelude::*;
        out.par_chunks_mut(64).enumerate().for_each(|(c, o)| {
            for (i, v) in o.iter_mut().enumerate() {
                *v = row(c * 64 + i);
            }
        });
    } else {
        for (r, o) in out.iter_mut().enumerate() {
            *o = row(r);
        }
    }
    Ok(())
}

/// Counters, for the routes and the archived runs.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ElasticStats {
    /// Total expert-memory budget, in bytes (half hot, half copies).
    pub budget_bytes: u64,
    /// Expert runs from the model file (hot).
    pub hot_runs: u64,
    /// Expert runs from a 4-bit copy (cold).
    pub cold_runs: u64,
    /// Copies built.
    pub copies_built: u64,
    /// Copies dropped by the LRU cap.
    pub copies_evicted: u64,
    /// Bytes held in copies now.
    pub copy_bytes: u64,
    /// Experts in the hot set now.
    pub hot_experts: usize,
    /// Full-precision bytes handed back to the OS after building copies.
    pub released_bytes: u64,
    /// Precision setting for copies of `Q8_0` experts (copies of `Q4_0` experts are always 2-bit).
    pub bits: u8,
    /// Cold runs served from the on-disk 2-bit sidecar (part of `cold_runs`).
    pub sidecar_runs: u64,
}

/// Which experts run at full precision, and the 4-bit copies of the others. One per engine, behind a mutex.
pub struct ElasticExperts {
    budget: u64,
    copy_cap: u64,
    /// Decayed use count, full-precision size and the address ranges of its three projections in the model
    /// mapping, per (layer, expert).
    seen: HashMap<(usize, usize), Seen>,
    /// Ranges of experts that left the hot set at the last rebalance, for the caller to release.
    demoted: Vec<(usize, usize)>,
    hot: std::collections::HashSet<(usize, usize)>,
    hot_bytes: u64,
    copies: HashMap<(usize, usize), (Arc<ExpertCopy>, u64)>,
    tick: u64,
    stats: ElasticStats,
    /// True once the caller released every routed expert's pages after turning elastic precision on.
    pub primed: bool,
    /// Precision of copies of `Q8_0` experts: 4 (`Q4_0`, default) or 2 (`Q2A`). See [`build_copy`].
    pub bits: u8,
}

impl ElasticExperts {
    /// A tracker for a total expert-memory budget of `budget` bytes: half for hot experts at full precision, half
    /// (at most [`MAX_COPY_BYTES`]) for the 4-bit copies of cold ones.
    pub fn new(budget: u64) -> Self {
        Self {
            budget: budget / 2,
            copy_cap: (budget / 2).min(MAX_COPY_BYTES),
            seen: HashMap::new(),
            demoted: Vec::new(),
            hot: std::collections::HashSet::new(),
            hot_bytes: 0,
            copies: HashMap::new(),
            tick: 0,
            stats: ElasticStats {
                budget_bytes: budget,
                bits: 4,
                ..ElasticStats::default()
            },
            primed: false,
            bits: 4,
        }
    }

    /// Sets the precision of copies of `Q8_0` experts (2 or 4; anything else keeps 4).
    #[must_use]
    pub fn with_bits(mut self, bits: u8) -> Self {
        self.bits = if bits == 2 || bits == 3 { bits } else { 4 };
        self.stats.bits = self.bits;
        self
    }

    /// Records one use of `(layer, expert)` whose three projections take `bytes` at full precision (at the
    /// `ranges` of the model mapping), and says whether it runs hot. Until the budget is full, a newly seen expert
    /// joins the hot set; every [`REBALANCE_EVERY`] uses the hot set is rebuilt from the decayed counts (most used
    /// first, while they fit), and the ranges of experts that left it wait in [`Self::take_demoted`].
    pub fn note(
        &mut self,
        layer: usize,
        expert: usize,
        bytes: u64,
        ranges: [(usize, usize); 3],
    ) -> bool {
        self.note_with(layer, expert, bytes, ranges, false)
    }

    /// [`Self::note`]; with `cold_first`, until the first rebalance a newly seen expert does not join the hot set on
    /// first use, so it runs from its ready-made copy (the on-disk sidecar) and becomes hot at the rebalance once its
    /// use count earns it. This avoids reading full-precision experts during the first tokens (NNS-9 part 3).
    pub fn note_with(
        &mut self,
        layer: usize,
        expert: usize,
        bytes: u64,
        ranges: [(usize, usize); 3],
        cold_first: bool,
    ) -> bool {
        let key = (layer, expert);
        let e = self.seen.entry(key).or_insert((0.0, bytes, ranges));
        e.0 += 1.0;
        // Cold-first applies only before the first rebalance (the first tokens, when every expert is new); after
        // it, spare hot budget fills as usual so it is not left unused.
        let warm_up = cold_first && self.tick < REBALANCE_EVERY;
        if !warm_up
            && !self.hot.contains(&key)
            && self.hot_bytes.saturating_add(bytes) <= self.budget
        {
            self.hot.insert(key);
            self.hot_bytes += bytes;
        }
        self.tick += 1;
        if self.tick.is_multiple_of(REBALANCE_EVERY) {
            self.rebalance();
        }
        let hot = self.hot.contains(&key);
        if hot {
            self.stats.hot_runs += 1;
        } else {
            self.stats.cold_runs += 1;
        }
        hot
    }

    fn rebalance(&mut self) {
        let old = std::mem::take(&mut self.hot);
        let mut all: Vec<((usize, usize), f64, u64)> =
            self.seen.iter().map(|(k, v)| (*k, v.0, v.1)).collect();
        // Most used first; ties by key so the set is deterministic.
        all.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.0.cmp(&b.0))
        });
        self.hot.clear();
        self.hot_bytes = 0;
        for (k, _, b) in all {
            if self.hot_bytes.saturating_add(b) <= self.budget {
                self.hot.insert(k);
                self.hot_bytes += b;
            }
        }
        // Experts that left the hot set: their full-precision pages can go back to the OS.
        for k in old.difference(&self.hot) {
            if let Some(v) = self.seen.get(k) {
                self.demoted.extend(v.2.iter().copied());
            }
        }
        // Halve every count so the set follows the recent text, not the whole history.
        for v in self.seen.values_mut() {
            v.0 *= 0.5;
        }
    }

    /// Address ranges `(start, len)` of experts that left the hot set since the last call; the caller releases
    /// them with [`release_range`] while it still holds the model mapping.
    pub fn take_demoted(&mut self) -> Vec<(usize, usize)> {
        std::mem::take(&mut self.demoted)
    }

    /// Adds released bytes to the counters.
    pub fn count_released(&mut self, bytes: u64) {
        self.stats.released_bytes += bytes;
    }

    /// The copy of a cold expert, if built.
    pub fn copy(&mut self, layer: usize, expert: usize) -> Option<Arc<ExpertCopy>> {
        let tick = self.tick;
        self.copies.get_mut(&(layer, expert)).map(|c| {
            c.1 = tick;
            Arc::clone(&c.0)
        })
    }

    /// Stores a newly built copy, evicting the least recently used copies over the cap.
    pub fn insert(
        &mut self,
        layer: usize,
        expert: usize,
        copy: ExpertCopy,
        released: u64,
    ) -> Arc<ExpertCopy> {
        let c = Arc::new(copy);
        let bytes = c.bytes();
        self.stats.copies_built += 1;
        self.stats.released_bytes += released;
        // SECURITY: bounded copy memory with LRU eviction (CWE-400).
        while self.stats.copy_bytes.saturating_add(bytes) > self.copy_cap && !self.copies.is_empty()
        {
            let Some(oldest) = self
                .copies
                .iter()
                .min_by_key(|(k, v)| (v.1, **k))
                .map(|(k, _)| *k)
            else {
                break;
            };
            if let Some((old, _)) = self.copies.remove(&oldest) {
                self.stats.copy_bytes -= old.bytes();
                self.stats.copies_evicted += 1;
            }
        }
        self.stats.copy_bytes += bytes;
        self.copies
            .insert((layer, expert), (Arc::clone(&c), self.tick));
        c
    }

    /// Counts one cold run served from the sidecar.
    pub fn count_sidecar(&mut self) {
        self.stats.sidecar_runs += 1;
    }

    /// A snapshot of the counters.
    pub fn stats(&self) -> ElasticStats {
        ElasticStats {
            hot_experts: self.hot.len(),
            ..self.stats.clone()
        }
    }
}

/// Hands the full-precision pages of `bytes` back to the OS (Unix `madvise(MADV_DONTNEED)`, Windows `VirtualUnlock`,
/// which drops unlocked pages from the working set, on the page-aligned part strictly inside the slice); returns the
/// bytes released. A no-op elsewhere (the OS still evicts clean file pages
/// under pressure).
///
/// # Security
/// Only whole pages inside `bytes` are advised (`CWE-119`). The mapping is a read-only file mapping, so dropping
/// clean pages loses nothing: a later read faults them back from the file.
pub fn release_pages(bytes: &[u8]) -> u64 {
    release_range(bytes.as_ptr() as usize, bytes.len())
}

/// [`release_pages`] for a range recorded earlier as `(start address, length)`.
///
/// # Security
/// The caller must pass a range of a read-only file mapping that is still mapped (the engine passes ranges of its
/// own model mapping, which lives as long as the engine). Only whole pages inside the range are advised (`CWE-119`).
pub fn release_range(start: usize, len: usize) -> u64 {
    #[cfg(unix)]
    {
        // SAFETY of the call: page size from the OS; the range is rounded inward, so it lies inside the range.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page = if page > 0 { page as usize } else { 4096 };
        let end = start.saturating_add(len);
        let a = start.div_ceil(page).saturating_mul(page);
        let b = end / page * page;
        if b > a {
            // SECURITY: advisory only on a file-backed read-only range inside the caller's slice (CWE-119).
            let r = unsafe { libc::madvise(a as *mut libc::c_void, b - a, libc::MADV_DONTNEED) };
            if r == 0 {
                return (b - a) as u64;
            }
        }
        0
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_LOCKED};
        use windows_sys::Win32::System::Memory::VirtualUnlock;
        use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
        // SAFETY of the call: GetSystemInfo only fills the struct it is given.
        let page = unsafe {
            let mut si: SYSTEM_INFO = std::mem::zeroed();
            GetSystemInfo(&mut si);
            si.dwPageSize as usize
        };
        let page = if page > 0 { page } else { 4096 };
        let end = start.saturating_add(len);
        let a = start.div_ceil(page).saturating_mul(page);
        let b = end / page * page;
        if b > a {
            // SECURITY: VirtualUnlock on pages that are not locked removes them from this process's working set
            // (documented behaviour; it then reports ERROR_NOT_LOCKED). They stay in the OS standby cache, reusable
            // by other programs, and a later read faults them back from the file. Only whole pages inside the
            // caller's read-only file range are touched (CWE-119); nothing is written or freed.
            let ok = unsafe { VirtualUnlock(a as *const core::ffi::c_void, b - a) };
            if ok != 0 || unsafe { GetLastError() } == ERROR_NOT_LOCKED {
                return (b - a) as u64;
            }
        }
        0
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (start, len);
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q8_block(vals: &[i8; 32], d: f32) -> Vec<u8> {
        let mut b = f32_to_f16(d).to_le_bytes().to_vec();
        b.extend(vals.iter().map(|v| *v as u8));
        b
    }

    #[test]
    fn q2a_round_trip_and_matvec_match_a_float_reference() {
        // Two rows of 64 weights from a smooth pattern, through Q4_0 first (as the 671B experts are).
        let w: Vec<f32> = (0..128).map(|i| (i as f32 * 0.37).sin() * 0.05).collect();
        let q2 = quantize_q2a(&w).unwrap();
        assert_eq!(q2.len(), 4 * Q2A_BLOCK_BYTES);
        let x: Vec<f32> = (0..64).map(|i| ((i * 5 % 13) as f32 - 6.0) / 6.0).collect();
        let mut got = [0f32; 2];
        matvec_q2a(2, 64, &q2, &x, &mut got).unwrap();
        for r in 0..2 {
            let exact: f32 = w[r * 64..r * 64 + 64]
                .iter()
                .zip(&x)
                .map(|(a, b)| a * b)
                .sum();
            let scale: f32 = w[r * 64..r * 64 + 64]
                .iter()
                .zip(&x)
                .map(|(a, b)| (a * b).abs())
                .sum();
            assert!(
                (got[r] - exact).abs() < 0.2 * scale,
                "row {r}: {} vs {exact} (scale {scale})",
                got[r]
            );
        }
        // Per-weight error of a 2-bit affine fit: within half a step of the block range.
        let back: Vec<f32> = q2
            .as_chunks::<Q2A_BLOCK_BYTES>()
            .0
            .iter()
            .flat_map(|b| {
                let d = f16_to_f32(u16::from_le_bytes([b[0], b[1]]));
                let m = f16_to_f32(u16::from_le_bytes([b[2], b[3]]));
                (0..32).map(move |j| m + d * f32::from((b[4 + j / 4] >> (2 * (j % 4))) & 3))
            })
            .collect();
        for (blk, bb) in w.chunks(32).zip(back.chunks(32)) {
            let range = blk.iter().copied().fold(f32::MIN, f32::max)
                - blk.iter().copied().fold(f32::MAX, f32::min);
            let e = blk
                .iter()
                .zip(bb)
                .map(|(a, b)| (a - b).abs())
                .fold(0f32, f32::max);
            assert!(e <= range / 6.0 * 1.6 + 1e-4, "err {e} range {range}");
        }
        assert!(quantize_q2a(&w[..31]).is_err());
        assert!(quantize_q2a(&[f32::NAN; 32]).is_err());
        assert!(matvec_q2a(2, 64, &q2[..20], &x, &mut got).is_err());
        // Q4_0 dequantisation follows the GGML layout.
        let mut q4 = f32_to_f16(0.5).to_le_bytes().to_vec();
        q4.extend((0..16u8).map(|j| j | ((15 - j) << 4)));
        let dq = dequant_q4_0(&q4).unwrap();
        assert_eq!(dq[0], -4.0);
        assert_eq!(dq[15], 3.5);
        assert_eq!(dq[16], 3.5);
        assert!(dequant_q4_0(&q4[..17]).is_err());
    }

    #[test]
    fn cold_first_experts_wait_for_a_rebalance() {
        let mut el = ElasticExperts::new(1 << 20);
        assert!(
            !el.note_with(0, 1, 100, [(0, 0); 3], true),
            "new expert starts cold"
        );
        assert!(
            el.note(0, 2, 100, [(0, 0); 3]),
            "without cold_first it fills the hot set"
        );
        for _ in 0..REBALANCE_EVERY {
            el.note_with(0, 1, 100, [(0, 0); 3], true);
        }
        assert!(
            el.note_with(0, 1, 100, [(0, 0); 3], true),
            "promoted at the rebalance"
        );
    }

    #[test]
    fn settings_parse_strictly() {
        assert_eq!(parse_elastic("off").unwrap(), None);
        assert_eq!(parse_elastic("").unwrap(), None);
        assert_eq!(parse_elastic("budget=1").unwrap(), Some(1 << 30));
        assert_eq!(parse_elastic(" Budget=0.5 ").unwrap(), Some(1 << 29));
        for bad in [
            "budget=0.0001",
            "budget=5000",
            "budget=nan",
            "budget=",
            "on",
            "budget=1gb",
            "budget=-1",
        ] {
            assert!(parse_elastic(bad).is_err(), "{bad}");
        }
        assert_eq!(
            parse_elastic_setting("budget=1").unwrap(),
            Some((1 << 30, 4))
        );
        assert_eq!(
            parse_elastic_setting("budget=1, bits=2").unwrap(),
            Some((1 << 30, 2))
        );
        assert_eq!(
            parse_elastic_setting("bits=4,budget=1").unwrap(),
            Some((1 << 30, 4))
        );
        // SECURITY: strict allow-list; anything unexpected is refused, never guessed (CWE-20).
        assert_eq!(
            parse_elastic_setting("budget=1,bits=3").unwrap(),
            Some((1 << 30, 3))
        );
        for bad in [
            "bits=2",
            "budget=1,bits=5",
            "budget=1,bits=",
            "budget=1,budget=2",
            "budget=1,bits=2,bits=4",
            "budget=1,x=1",
            "budget=1,",
        ] {
            assert!(parse_elastic_setting(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn default_bits_give_q4_0_experts_cq3_copies() {
        // 2026-12-21 default (measured on the PC): Q4_0 experts get CQ3 at bits=4, Q2A only when bits=2 is asked;
        // Q8_0 experts keep Q4_0 copies at bits=4.
        let q8: Vec<u8> = (0..64 * 256 / 32)
            .flat_map(|b| {
                let mut v = [0i8; 32];
                for (i, o) in v.iter_mut().enumerate() {
                    *o = ((b * 7 + i * 13) % 255) as i8;
                }
                q8_block(&v, 0.01)
            })
            .collect();
        let q4 = requant_q8_0_to_q4_0(&q8).unwrap();
        let s = [q4.as_slice(), q4.as_slice(), q4.as_slice()];
        assert_eq!(
            build_copy_shaped(false, 4, s, [256; 3]).unwrap().kind,
            CopyKind::Cq3
        );
        assert_eq!(
            build_copy_shaped(false, 2, s, [256; 3]).unwrap().kind,
            CopyKind::Q2A
        );
        // Widths that are not whole CQ3 groups fall back to Q2A at the default too.
        assert_eq!(
            build_copy_shaped(false, 4, s, [64; 3]).unwrap().kind,
            CopyKind::Q2A
        );
        let s8 = [q8.as_slice(), q8.as_slice(), q8.as_slice()];
        assert_eq!(
            build_copy_shaped(true, 4, s8, [256; 3]).unwrap().kind,
            CopyKind::Q4_0
        );
    }

    #[test]
    fn cq3_copies_beat_q2a_at_about_the_same_size() {
        // 64 x 256 heavy-tailed weights (Laplace-like, a few outliers), as Q8_0 blocks.
        let (rows, cols) = (64usize, 256usize);
        let mut seed = 12345u64;
        let mut rnd = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((seed >> 33) as f32 / (1u64 << 31) as f32) - 0.5
        };
        let w: Vec<f32> = (0..rows * cols)
            .map(|i| {
                let u = rnd();
                let v = -u.signum() * (1.0 - 2.0 * u.abs()).max(1e-6).ln() * 0.02;
                if i % 97 == 0 {
                    v * 6.0
                } else {
                    v
                }
            })
            .collect();
        let q8: Vec<u8> = w
            .chunks(32)
            .flat_map(|c| {
                let amax = c.iter().fold(0f32, |m, v| m.max(v.abs()));
                let d = amax / 127.0;
                let mut v = [0i8; 32];
                for (o, x) in v.iter_mut().zip(c) {
                    *o = if d > 0.0 { (x / d).round() as i8 } else { 0 };
                }
                q8_block(&v, d)
            })
            .collect();
        let c3 = build_copy_shaped(true, 3, [&q8, &q8, &q8], [cols; 3]).unwrap();
        assert_eq!(c3.kind, CopyKind::Cq3);
        assert_eq!(c3.gate().len(), rows * cols / CQ3_GROUP * CQ3_GROUP_BYTES);
        let c2 = build_copy(true, 2, [&q8, &q8, &q8]).unwrap();
        let wq = dequant_q8_0(&q8).unwrap();
        let x: Vec<f32> = (0..cols)
            .map(|i| ((i * 37 % 19) as f32 - 9.0) / 9.0)
            .collect();
        let exact: Vec<f32> = wq
            .chunks(cols)
            .map(|r| r.iter().zip(&x).map(|(a, b)| a * b).sum())
            .collect();
        let err = |c: &ExpertCopy| {
            let mut out = vec![0f32; rows];
            copy_matvec(c.kind, rows, cols, c.gate(), &x, &mut out).unwrap();
            out.iter()
                .zip(&exact)
                .map(|(a, b)| (a - b) * (a - b))
                .sum::<f32>()
                .sqrt()
        };
        let (e3, e2) = (err(&c3), err(&c2));
        let scale = exact.iter().map(|v| v * v).sum::<f32>().sqrt();
        eprintln!("CQ3 {e3}  Q2A {e2}  |Wx| {scale}");
        assert!(e3 < 0.7 * e2, "CQ3 {e3} should clearly beat Q2A {e2}");
        // Columns that are not a multiple of 128 fall back to the 2-bit rules; bad sizes are refused.
        assert_eq!(
            build_copy_shaped(true, 3, [&q8, &q8, &q8], [96, 96, 96])
                .unwrap()
                .kind,
            CopyKind::Q2A
        );
        assert!(build_copy_shaped(true, 3, [&q8, &q8, &q8], [384, 384, 384]).is_err());
        let mut out = vec![0f32; rows];
        assert!(matvec_cq3(rows, cols, &c3.gate()[..10], &x, &mut out).is_err());
        assert!(matvec_cq3(rows, 100, c3.gate(), &x[..100], &mut out).is_err());
        assert!(quantize_cq3(&[f32::NAN; 128]).is_err());
    }

    #[test]
    fn cq3_from_k_quant_sources() {
        use nexus_ollama::NexusTensorDtype as T;
        use nexus_ternary_kernels::kquant as k;
        // One 256-weight row per projection: random-ish Q4_K and Q6_K blocks with small finite scales.
        let mut q4k = vec![0u8; k::Q4_K_BLOCK_BYTES];
        q4k[..2].copy_from_slice(&f32_to_f16(0.01).to_le_bytes());
        for (i, b) in q4k.iter_mut().enumerate().skip(4) {
            *b = (i * 37 % 251) as u8;
        }
        let mut q6k = vec![0u8; k::Q6_K_BLOCK_BYTES];
        for (i, b) in q6k.iter_mut().enumerate() {
            *b = (i * 53 % 241) as u8;
        }
        let n = q6k.len();
        q6k[n - 2..].copy_from_slice(&f32_to_f16(0.001).to_le_bytes());
        let c = build_copy_cq3_mixed([T::Q4_K, T::Q4_K, T::Q6_K], [&q4k, &q4k, &q6k], [256; 3])
            .unwrap();
        assert_eq!(c.kind, CopyKind::Cq3);
        assert_eq!(c.down().len(), 2 * CQ3_GROUP_BYTES);
        // The copy reproduces the dequantised row closely.
        let w = dequant_source(T::Q6_K, &q6k).unwrap();
        let x: Vec<f32> = (0..256)
            .map(|i| ((i * 13 % 7) as f32 - 3.0) / 3.0)
            .collect();
        let exact: f32 = w.iter().zip(&x).map(|(a, b)| a * b).sum();
        let mut out = [0f32; 1];
        copy_matvec(CopyKind::Cq3, 1, 256, c.down(), &x, &mut out).unwrap();
        let scale: f32 = w.iter().zip(&x).map(|(a, b)| (a * b).abs()).sum();
        assert!(
            (out[0] - exact).abs() < 0.2 * scale,
            "{} vs {exact}",
            out[0]
        );
        assert!(build_copy_cq3_mixed(
            [T::Q4_K, T::Q4_K, T::Q6_K],
            [&q4k[..100], &q4k, &q6k],
            [256; 3]
        )
        .is_err());
        assert!(
            build_copy_cq3_mixed([T::F32, T::Q4_K, T::Q6_K], [&q4k, &q4k, &q6k], [256; 3]).is_err()
        );
        assert!(build_copy_cq3_mixed([T::Q4_K; 3], [&q4k, &q4k, &q4k], [96; 3]).is_err());
    }

    #[test]
    fn copies_pick_their_encoding_from_the_source_and_bits() {
        // One 32x32 projection per role, as Q8_0 blocks of a smooth pattern.
        let w: Vec<i8> = (0..1024)
            .map(|i| (((i as f32) * 0.21).sin() * 100.0) as i8)
            .collect();
        let q8: Vec<u8> = w
            .chunks(32)
            .flat_map(|c| {
                let mut v: [i8; 32] = [0; 32];
                v.copy_from_slice(c);
                q8_block(&v, 0.001)
            })
            .collect();
        let c4 = build_copy(true, 4, [&q8, &q8, &q8]).unwrap();
        assert_eq!(c4.kind, CopyKind::Q4_0);
        assert_eq!(c4.gate().len(), 32 * Q4_BLOCK);
        let c2 = build_copy(true, 2, [&q8, &q8, &q8]).unwrap();
        assert_eq!(c2.kind, CopyKind::Q2A);
        assert_eq!(c2.gate().len(), 32 * Q2A_BLOCK_BYTES);
        let from_q4 = build_copy(false, 4, [c4.gate(), c4.up(), c4.down()]).unwrap();
        assert_eq!(
            from_q4.kind,
            CopyKind::Q2A,
            "Q4_0 experts always get 2-bit copies"
        );
        // All three encodings compute nearly the same product.
        let x: Vec<f32> = (0..32).map(|i| ((i * 7 % 11) as f32 - 5.0) / 5.0).collect();
        let exact: Vec<f32> = dequant_q8_0(&q8)
            .unwrap()
            .chunks(32)
            .map(|r| r.iter().zip(&x).map(|(a, b)| a * b).sum())
            .collect();
        // Scale = sum of |w x| per row, so rows whose terms cancel do not make the bound meaningless.
        let norm: f32 = dequant_q8_0(&q8)
            .unwrap()
            .chunks(32)
            .map(|r| {
                r.iter()
                    .zip(&x)
                    .map(|(a, b)| (a * b).abs())
                    .sum::<f32>()
                    .powi(2)
            })
            .sum::<f32>()
            .sqrt();
        for c in [&c4, &c2, &from_q4] {
            let mut out = vec![0f32; 32];
            copy_matvec(c.kind, 32, 32, c.gate(), &x, &mut out).unwrap();
            let err: f32 = out
                .iter()
                .zip(&exact)
                .map(|(a, b)| (a - b) * (a - b))
                .sum::<f32>()
                .sqrt();
            eprintln!("{:?}: err {err} vs scale {norm}", c.kind);
            assert!(err < 0.25 * norm, "{:?}: err {err} vs scale {norm}", c.kind);
        }
        assert!(build_copy(true, 2, [&q8[..33], &q8, &q8]).is_err());
        assert!(build_copy(false, 2, [&q8[..17], &q8, &q8]).is_err());
    }

    #[test]
    fn requant_matches_the_reference_rounding_and_stays_close() {
        let mut v = [0i8; 32];
        for (i, x) in v.iter_mut().enumerate() {
            *x = (i as i32 * 9 - 140).clamp(-127, 127) as i8;
        }
        let src = q8_block(&v, 0.01);
        let q4 = requant_q8_0_to_q4_0(&src).unwrap();
        assert_eq!(q4.len(), 18);
        let d4 = f16_to_f32(u16::from_le_bytes([q4[0], q4[1]]));
        let mut err = 0f32;
        let mut amax = 0f32;
        for j in 0..32 {
            let byte = q4[2 + (j % 16)];
            let code = if j < 16 { byte & 15 } else { byte >> 4 };
            let back = (f32::from(code) - 8.0) * d4;
            let orig = f32::from(v[j]) * f16_to_f32(f32_to_f16(0.01));
            err = err.max((back - orig).abs());
            amax = amax.max(orig.abs());
        }
        // Q4_0 codes span -8d..7d with |d| = amax / 8: values on the short side may clip by up to one step.
        assert!(err <= amax / 8.0 + 1e-3, "err {err} amax {amax}");
        // The copy runs through the engine's Q4_0 kernel and stays close to the Q8_0 product (layout check).
        let x: Vec<f32> = (0..32).map(|i| ((i * 7 % 11) as f32 - 5.0) / 5.0).collect();
        let (mut a, mut b) = ([0f32], [0f32]);
        nexus_ternary_kernels::matvec_q8_0(1, 32, &src, &x, &mut a).unwrap();
        nexus_ternary_kernels::matvec_q4_0(1, 32, &q4, &x, &mut b).unwrap();
        assert!(
            (a[0] - b[0]).abs() <= 32.0 * amax / 8.0,
            "q8 {} q4 {}",
            a[0],
            b[0]
        );
        assert!(
            (a[0] - b[0]).abs() < a[0].abs().max(1.0) * 0.5,
            "q8 {} q4 {}",
            a[0],
            b[0]
        );
        assert!(requant_q8_0_to_q4_0(&src[..33]).is_err());
        assert!(requant_q8_0_to_q4_0(&q8_block(&[0; 32], 0.0)).unwrap()[2..]
            .iter()
            .all(|&b| b == 0x88));
    }

    #[test]
    fn hot_set_follows_use_within_the_budget() {
        let mut el = ElasticExperts::new(600);
        // Each expert is 100 bytes: three fit. Expert 9 is used most.
        for i in 0..REBALANCE_EVERY {
            let e = if i % 2 == 0 { 9 } else { (i as usize / 2) % 6 };
            el.note(0, e, 100, [(0, 0); 3]);
        }
        let s = el.stats();
        assert!(s.hot_experts <= 3);
        assert!(
            el.note(0, 9, 100, [(0, 0); 3]),
            "the most used expert must be hot"
        );
        assert!(s.cold_runs > 0 && s.hot_runs > 0);
    }

    #[test]
    fn copies_are_capped_with_lru_eviction() {
        let mut el = ElasticExperts::new(4 << 20); // copy cap 2 MiB
        let big = || {
            ExpertCopy::owned(
                CopyKind::Q4_0,
                vec![0; 400 << 10],
                vec![0; 400 << 10],
                vec![0; 200 << 10],
            )
        };
        el.insert(0, 1, big(), 0);
        el.insert(0, 2, big(), 0);
        el.note(0, 1, 1, [(0, 0); 3]); // advance the clock, then touch 1 so 2 is the oldest
        let _ = el.copy(0, 1);
        el.insert(0, 3, big(), 0);
        let s = el.stats();
        assert!(s.copy_bytes <= 2 << 20, "{s:?}");
        assert_eq!(s.copies_evicted, 1);
        assert!(el.copy(0, 2).is_none() && el.copy(0, 1).is_some() && el.copy(0, 3).is_some());
    }
}

#[cfg(test)]
/// Ignored micro-benchmark: Q2A vs Q4_0 matvec at a DeepSeek expert size (`cargo test --release -- --ignored bench_q2a`).
mod bench {
    use super::*;
    #[test]
    #[ignore]
    fn bench_q2a_vs_q4_0() {
        let (rows, cols) = (2048usize, 7168usize);
        let w: Vec<f32> = (0..rows * cols)
            .map(|i| ((i as f32) * 0.000_37).sin() * 0.05)
            .collect();
        let q2 = quantize_q2a(&w).unwrap();
        let mut q4 = Vec::new();
        for c in w.chunks(32) {
            let amax = c
                .iter()
                .fold(0f32, |a, v| if v.abs() > a.abs() { *v } else { a });
            let d = amax / -8.0;
            let id = if d != 0.0 { 1.0 / d } else { 0.0 };
            q4.extend_from_slice(&f32_to_f16(d).to_le_bytes());
            for j in 0..16 {
                let lo = ((c[j] * id + 8.5) as i32).clamp(0, 15) as u8;
                let hi = ((c[j + 16] * id + 8.5) as i32).clamp(0, 15) as u8;
                q4.push(lo | (hi << 4));
            }
        }
        let x: Vec<f32> = (0..cols)
            .map(|i| ((i * 7 % 13) as f32 - 6.0) / 6.0)
            .collect();
        let mut out = vec![0f32; rows];
        let q3 = quantize_cq3(&w).unwrap();
        for (name, k) in [
            ("q4_0", CopyKind::Q4_0),
            ("q2a", CopyKind::Q2A),
            ("cq3", CopyKind::Cq3),
        ] {
            let data = match k {
                CopyKind::Q4_0 => &q4,
                CopyKind::Q2A => &q2,
                CopyKind::Cq3 => &q3,
            };
            copy_matvec(k, rows, cols, data, &x, &mut out).unwrap();
            let t = std::time::Instant::now();
            for _ in 0..20 {
                copy_matvec(k, rows, cols, data, &x, &mut out).unwrap();
            }
            eprintln!(
                "{name}: {:.2} ms per matvec ({} bytes)",
                t.elapsed().as_secs_f64() * 1000.0 / 20.0,
                data.len()
            );
        }
    }
}
