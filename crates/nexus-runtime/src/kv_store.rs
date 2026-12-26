//! Compressed KV-cache page storage (opt-in): FP16 and int8 with centered keys.
//!
//! Security references in this file: CWE-20, CWE-125, CWE-117, CWE-190, CWE-682 (cited in the comments below).
//!
//! Purpose: `KvLayerCache` (engine.rs) keeps keys and values in fixed pages of `KV_PAGE_TOKENS` tokens. By default a
//! page holds `f32` (exact, unchanged). This module adds two opt-in page formats chosen per engine with
//! `NEXUS_KV_DTYPE` or [`crate::engine::NexusEngine::set_kv_store`]:
//!
//! - `f16`: every value stored as IEEE half (round to nearest even). Halves KV memory. Measured lossless on
//!   Qwen2.5-0.5B (arena ideas lab L5a: mean KL ~0, top-1 agreement 99.8-99.9%). A page whose values do not fit the
//!   half range (|x| > 65504) is kept in `f32`, so nothing ever overflows to infinity.
//! - `int8c`: one int8 per value plus one `f32` scale per token and head (absmax / 127). **Keys are centered first**:
//!   the cache keeps page 0 (the first 16 tokens) exact, then subtracts that page's mean key `c` before
//!   quantizing and adds `c` back when reading. Centering is what makes int8 keys usable (lab L5c: top-1
//!   agreement 95-98% vs 89-95% without it). About 27% of the f32 KV memory with head_dim 64.
//!
//! - `k8v5` (BSL-16, lossy, opt-in): each head's key and value rows are first turned by a normalized Hadamard
//!   transform (an orthogonal rotation that spreads outlier channels over the whole head), then keys are stored as
//!   ggml Q8_0 blocks (32 int8 codes + one f16 scale, 8.5 bits per value) and values as ggml Q5_1 blocks (32 five-bit
//!   codes + f16 scale and minimum, 6 bits per value). Reads turn the rows back (the transform is its own inverse).
//!   Keys are centred first exactly as in `int8c` (page 0 kept exact, its mean key subtracted before the rotation):
//!   models with key biases (Qwen2.5) have one huge constant channel per head, and the rotation would spread it over
//!   every channel and coarsen every step (measured: KL 0.011 uncentred vs int8c 0.003 on Qwen2.5-0.5B).
//!   About 23% of the f32 KV memory. Needs a power-of-two head size of at least 32; other layers use `f16`.
//!   Attribution: K8V5 layout and rotated channels from Basalt (Jesus Gulfo, MIT,
//!   `include/basalt/kernels/kv_k8v5.cuh`, commit 2b9ba7f); NEXUS code written from the design, no code copied.
//!
//! Multi-head latent attention (MLA, BML-6): a DeepSeek-style cache holds one row per token (`[latent ; shared rotary
//! key]`) that serves as key and value. It uses the same `f16` and `int8c` pages, stored once, with the int8 scale
//! groups of [`mla_group`]; `k8v5` falls back to `f16` because it needs separate keys and values.
//!
//! Reads (`dequant_into`) rebuild an `f32` page for the unchanged attention kernel, so attention arithmetic and
//! order are exactly the default path's; only the stored values differ.
//!
//! Prefix files (NXDB-81, 2026-12-26): [`RowForm`] says how each format's rows are laid out when
//! [`crate::prefix_disk`] keeps a prompt prefix on disk. The stored codes, scales and halves go out and come back as
//! they are; nothing is decoded and quantized again, because a second rounding would not rebuild the same page.
//!
//! Inputs/trust: values come from the model's own projections (trusted, in-process), except in
//! [`KvPageBuf::from_rows`], whose bytes come from a prefix file: it checks every length against the page geometry and
//! refuses a scale or half that is not a finite number, which no page this module writes can hold (CWE-20). Security:
//! every slice access is bounds-checked (CWE-125/787); sizes derive from the validated `kv_stride` and head size; no
//! `unsafe`. Attribution: idea from the Arena (arena.ai) arena-nexus-engine research (NX-08, NX-18 softmax gauge);
//! measured in `scripts/real/arena_idea_lab.py`.

use crate::engine::KV_PAGE_TOKENS;
use nexus_ollama::quant::{f16_to_f32, f32_to_f16};

/// How a KV cache stores its pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KvStore {
    /// Exact `f32` (default).
    #[default]
    F32,
    /// IEEE half precision.
    F16,
    /// int8 per value + f32 scale per token and head; keys centered on page 0's mean.
    Int8Centered,
    /// BSL-16: Hadamard-rotated heads, keys Q8_0 and values Q5_1 (lossy, opt-in).
    K8V5,
}

/// Values per K8V5 block (ggml Q8_0 / Q5_1 block size).
pub const K8V5_BLOCK: usize = 32;

/// True when a layer with head size `group` and row `stride` can use K8V5: the rotation needs a power-of-two head
/// of at least one block, and whole heads per row.
pub fn k8v5_supported(stride: usize, group: usize) -> bool {
    group >= K8V5_BLOCK && group.is_power_of_two() && stride > 0 && stride.is_multiple_of(group)
}

/// BML-6: values per int8 scale for an MLA row of `rank` latent values followed by `rope_dim` shared rotary key
/// values: the largest group that divides both parts, so no scale spans the latent and the rotary key (DeepSeek-V2/V3
/// and GLM: 512 + 64, group 64, nine scales per token). Geometries whose common divisor is below 16 would spend more
/// on scales than they save, so they use one scale for the whole row.
pub fn mla_group(rank: usize, rope_dim: usize) -> usize {
    let (mut a, mut b) = (rank, rope_dim);
    while b != 0 {
        (a, b) = (b, a % b);
    }
    if a >= 16 {
        a
    } else {
        rank.saturating_add(rope_dim)
    }
}

impl KvStore {
    /// Parses `f32 | f16 | int8c | k8v5` (case-insensitive). Anything else is refused (fail closed to the caller).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "f32" | "" => Some(Self::F32),
            "f16" | "fp16" => Some(Self::F16),
            "int8c" | "int8-centered" | "int8_centered" => Some(Self::Int8Centered),
            "k8v5" => Some(Self::K8V5),
            _ => None,
        }
    }

    /// From `NEXUS_KV_DTYPE`; unset or unknown values give the exact default (a warning is logged for unknown).
    pub fn from_env() -> Self {
        match std::env::var("NEXUS_KV_DTYPE") {
            Ok(v) => Self::parse(&v).unwrap_or_else(|| {
                // Fixed message, the value itself is not echoed (CWE-117 log injection).
                eprintln!("nexus: NEXUS_KV_DTYPE not one of f32|f16|int8c|k8v5; using f32");
                Self::F32
            }),
            Err(_) => Self::F32,
        }
    }

    /// Stable name for reports.
    pub fn name(self) -> &'static str {
        match self {
            Self::F32 => "f32",
            Self::F16 => "f16",
            Self::Int8Centered => "int8c",
            Self::K8V5 => "k8v5",
        }
    }

    pub(crate) fn as_u8(self) -> u8 {
        match self {
            Self::F32 => 0,
            Self::F16 => 1,
            Self::Int8Centered => 2,
            Self::K8V5 => 3,
        }
    }

    pub(crate) fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::F16,
            2 => Self::Int8Centered,
            3 => Self::K8V5,
            _ => Self::F32,
        }
    }
}

/// NXDB-81: how a page's rows are laid out in a prefix file ([`crate::prefix_disk`]), one form per page format.
///
/// A form is a list of *columns*, and every token has the same number of bytes in each. So a file can hold any run of
/// tokens (a chained file holds only those past its parent), and two runs are joined by joining their columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowForm {
    /// `f32` values. Also how `f16` pages were written until 2026-12-26, and still are when one page was widened.
    F32,
    /// IEEE halves, as an `f16` page holds them.
    Half,
    /// `int8c`: the int8 codes, then one `f32` scale per token and scale group.
    Int8,
    /// `k8v5` keys (ggml Q8_0 on rotated heads): the int8 codes, then one half scale per 32 values.
    K8,
    /// `k8v5` values (ggml Q5_1 on rotated heads): low four bits, fifth bits (`u32`), half scales, half minimums.
    V5,
}

impl RowForm {
    /// Bytes per token of each column, for rows of `stride` values with `group` values per scale (or head).
    ///
    /// Returns `None` when this form cannot hold such rows or a size would overflow (CWE-190). `prefix_disk` calls
    /// this with numbers from a file header, so nothing is allocated before it has answered.
    pub fn widths(self, stride: usize, group: usize) -> Option<Vec<usize>> {
        let blocks = stride / K8V5_BLOCK;
        match self {
            _ if stride == 0 => None,
            Self::F32 => Some(vec![stride.checked_mul(4)?]),
            Self::Half => Some(vec![stride.checked_mul(2)?]),
            Self::Int8 if group > 0 && stride.is_multiple_of(group) => {
                Some(vec![stride, (stride / group).checked_mul(4)?])
            }
            Self::K8 if k8v5_supported(stride, group) => Some(vec![stride, blocks * 2]),
            Self::V5 if k8v5_supported(stride, group) => {
                Some(vec![stride / 2, blocks * 4, blocks * 2, blocks * 2])
            }
            Self::Int8 | Self::K8 | Self::V5 => None,
        }
    }
}

/// Appends `v` to `out` as little-endian bytes (`f` is the type's `to_le_bytes`). Sized once and filled by chunk, so
/// the compiler turns it into a copy on little-endian machines.
pub(crate) fn push_le<const N: usize, T: Copy>(
    out: &mut Vec<u8>,
    v: &[T],
    f: impl Fn(T) -> [u8; N],
) {
    let at = out.len();
    out.resize(at + v.len() * N, 0);
    for (d, &x) in out[at..].as_chunks_mut::<N>().0.iter_mut().zip(v) {
        *d = f(x);
    }
}

/// The inverse of [`push_le`]: `len` values, the first ones from `b` and the rest zero (an unfilled page tail).
fn read_le<const N: usize, T: Copy + Default>(
    b: &[u8],
    len: usize,
    f: impl Fn([u8; N]) -> T,
) -> Vec<T> {
    let mut out = Vec::with_capacity(len);
    out.extend(b.as_chunks::<N>().0.iter().take(len).map(|c| f(*c)));
    out.resize(len, T::default());
    out
}

/// True when every half is a finite number (exponent below 31).
fn finite_halves(v: &[u16]) -> bool {
    v.iter().all(|h| h & 0x7c00 != 0x7c00)
}

/// Branch-free IEEE half -> f32, exact for every input (zero, subnormal, normal, infinity, NaN payloads).
///
/// The exponent/mantissa bits are moved into f32 position and multiplied by 2^112, which rebiases the exponent and
/// normalises subnormals exactly (a power-of-two scale never rounds). Infinity/NaN (exponent 31) get exponent 255.
/// No table lookup, so loops over a row auto-vectorise (the table gather was the remaining f16 KV cost).
/// Checked bit-for-bit against `f16_to_f32` for all 65,536 inputs in the tests.
#[inline(always)]
fn half_to_f32(h: u16) -> f32 {
    let h = u32::from(h);
    let mag = (h & 0x7fff) << 13;
    let scaled = (f32::from_bits(mag) * f32::from_bits(0x7780_0000)).to_bits(); // * 2^112
    let inf_nan = if (h & 0x7c00) == 0x7c00 {
        0x7f80_0000 | mag
    } else {
        scaled
    };
    f32::from_bits(((h & 0x8000) << 16) | inf_nan)
}

/// Largest finite half-precision value.
const F16_MAX: f32 = 65504.0;

/// One page of keys or values (`KV_PAGE_TOKENS * stride` values).
#[derive(Debug, Clone)]
pub enum KvPageBuf {
    F32(Vec<f32>),
    F16(Vec<u16>),
    /// `q`: one int8 per value; `scale`: one per token and head group (`stride / group` per token).
    I8 {
        q: Vec<i8>,
        scale: Vec<f32>,
    },
    /// BSL-16 keys: rotated heads as ggml Q8_0 (`q` one int8 per value, `d` one f16 scale per 32 values).
    Q8R {
        q: Vec<i8>,
        d: Vec<u16>,
    },
    /// BSL-16 values: rotated heads as ggml Q5_1. Per 32-value block: `qs` 16 bytes (element e's low four bits in
    /// byte `e % 16`, low nibble for e < 16, high nibble otherwise), `qh` the fifth bits (bit e), f16 `d` and `m`.
    Q5R {
        qs: Vec<u8>,
        qh: Vec<u32>,
        d: Vec<u16>,
        m: Vec<u16>,
    },
}

/// In-place normalized fast Walsh-Hadamard transform (`x.len()` a power of two). Orthogonal and symmetric, so it is
/// its own inverse: applying it twice gives the input back up to rounding.
///
/// The first three butterfly stages run unrolled on each group of 8 values and the wider stages run as slice-wide
/// loops the compiler vectorises; every output is the same sequence of additions as the textbook loop
/// ([`fwht_reference`], checked bit for bit in the tests).
pub(crate) fn fwht_normalized(x: &mut [f32]) {
    let n = x.len();
    debug_assert!(n.is_power_of_two());
    let mut h = 1;
    if n >= 8 {
        for c in x.as_chunks_mut::<8>().0 {
            let (b0, b1, b2, b3) = (c[0] + c[1], c[0] - c[1], c[2] + c[3], c[2] - c[3]);
            let (b4, b5, b6, b7) = (c[4] + c[5], c[4] - c[5], c[6] + c[7], c[6] - c[7]);
            let (d0, d1, d2, d3) = (b0 + b2, b1 + b3, b0 - b2, b1 - b3);
            let (d4, d5, d6, d7) = (b4 + b6, b5 + b7, b4 - b6, b5 - b7);
            c.copy_from_slice(&[
                d0 + d4,
                d1 + d5,
                d2 + d6,
                d3 + d7,
                d0 - d4,
                d1 - d5,
                d2 - d6,
                d3 - d7,
            ]);
        }
        h = 8;
    }
    while h < n {
        for blk in x.chunks_exact_mut(2 * h) {
            let (a, b) = blk.split_at_mut(h);
            for (u, v) in a.iter_mut().zip(b.iter_mut()) {
                let (p, q) = (*u, *v);
                *u = p + q;
                *v = p - q;
            }
        }
        h *= 2;
    }
    let s = 1.0 / (n as f32).sqrt();
    for v in x.iter_mut() {
        *v *= s;
    }
}

/// Textbook loop form of [`fwht_normalized`] (tests only).
#[cfg(test)]
fn fwht_reference(x: &mut [f32]) {
    let n = x.len();
    let mut h = 1;
    while h < n {
        for i in (0..n).step_by(2 * h) {
            for j in i..i + h {
                let (p, q) = (x[j], x[j + h]);
                x[j] = p + q;
                x[j + h] = p - q;
            }
        }
        h *= 2;
    }
    let s = 1.0 / (n as f32).sqrt();
    for v in x.iter_mut() {
        *v *= s;
    }
}

/// ggml Q8_0 of one 32-value block: `d = f16(amax / 127)`, `q = round(x / d)` clamped to [-127, 127].
/// Returns `false` (nothing written) when the block cannot be held (non-finite input or a scale beyond f16).
fn q8_block(src: &[f32], q: &mut [i8], d: &mut u16) -> bool {
    let amax = src.iter().fold(0f32, |m, x| m.max(x.abs()));
    if !amax.is_finite() || amax / 127.0 > F16_MAX {
        return false;
    }
    let bits = f32_to_f16(amax / 127.0);
    let df = half_to_f32(bits);
    for (o, &x) in q.iter_mut().zip(src) {
        *o = if df > 0.0 {
            (x / df).round().clamp(-127.0, 127.0) as i8
        } else {
            0
        };
    }
    *d = bits;
    true
}

/// ggml Q5_1 of one 32-value block: `m = f16(min)`, `d = f16((max - min) / 31)`, `q = round((x - m) / d)` in [0, 31].
/// Returns `false` (nothing written) when the block cannot be held (non-finite input or values beyond f16).
fn q5_block(src: &[f32], qs: &mut [u8], qh: &mut u32, d: &mut u16, m: &mut u16) -> bool {
    let (mut mn, mut mx) = (f32::INFINITY, f32::NEG_INFINITY);
    for &x in src {
        mn = mn.min(x);
        mx = mx.max(x);
    }
    if !mn.is_finite() || !mx.is_finite() || mn.abs() > F16_MAX || (mx - mn) / 31.0 > F16_MAX {
        return false;
    }
    let (db, mb) = (f32_to_f16((mx - mn) / 31.0), f32_to_f16(mn));
    let (df, mf) = (half_to_f32(db), half_to_f32(mb));
    let mut hi = 0u32;
    qs.fill(0);
    for (e, &x) in src.iter().enumerate() {
        let c = if df > 0.0 {
            ((x - mf) / df).round().clamp(0.0, 31.0) as u32
        } else {
            0
        };
        hi |= ((c >> 4) & 1) << e;
        let nib = (c & 15) as u8;
        qs[e % 16] |= if e < 16 { nib } else { nib << 4 };
    }
    *qh = hi;
    *d = db;
    *m = mb;
    true
}

impl KvPageBuf {
    /// A zeroed key page of the given format (for K8V5: Q8_0 on rotated heads).
    ///
    /// K8V5 on a layer that [`k8v5_supported`] refuses gives an `f16` page (fail safe: still exact enough, never a
    /// wrong layout).
    pub fn new(store: KvStore, stride: usize, group: usize) -> Self {
        let n = KV_PAGE_TOKENS * stride;
        match store {
            KvStore::F32 => Self::F32(vec![0.0; n]),
            KvStore::F16 => Self::F16(vec![0; n]),
            KvStore::Int8Centered => Self::I8 {
                q: vec![0; n],
                scale: vec![0.0; KV_PAGE_TOKENS * (stride / group.max(1))],
            },
            KvStore::K8V5 if k8v5_supported(stride, group) => Self::Q8R {
                q: vec![0; n],
                d: vec![0; n / K8V5_BLOCK],
            },
            KvStore::K8V5 => Self::F16(vec![0; n]),
        }
    }

    /// A zeroed value page: the same as [`Self::new`] except K8V5, whose values are Q5_1 on rotated heads.
    pub fn new_value(store: KvStore, stride: usize, group: usize) -> Self {
        let n = KV_PAGE_TOKENS * stride;
        match store {
            KvStore::K8V5 if k8v5_supported(stride, group) => Self::Q5R {
                qs: vec![0; n / 2],
                qh: vec![0; n / K8V5_BLOCK],
                d: vec![0; n / K8V5_BLOCK],
                m: vec![0; n / K8V5_BLOCK],
            },
            _ => Self::new(store, stride, group),
        }
    }

    /// Decodes rotated head `h` (values `h * group .. (h + 1) * group`) of token `slot` and turns it back into `out`
    /// (`out.len() == group`). K8V5 pages only; other formats leave `out` untouched. `centre` (keys only, see int8c)
    /// is added back after the rotation is undone.
    fn decode_rotated_head(
        &self,
        slot: usize,
        stride: usize,
        group: usize,
        h: usize,
        centre: Option<&[f32]>,
        out: &mut [f32],
    ) {
        if !self.decode_rotated_codes(slot * stride + h * group, out) {
            return;
        }
        fwht_normalized(out);
        if let Some(c) = centre {
            for (o, &cv) in out.iter_mut().zip(&c[h * group..(h + 1) * group]) {
                *o += cv;
            }
        }
    }

    /// Dequantizes the K8V5 blocks starting at value `base` into `out` (still rotated, centre not added). Returns
    /// `false` for other formats (nothing written).
    fn decode_rotated_codes(&self, base: usize, out: &mut [f32]) -> bool {
        match self {
            Self::Q8R { q, d } => {
                for (b, chunk) in out.as_chunks_mut::<K8V5_BLOCK>().0.iter_mut().enumerate() {
                    let a = base + b * K8V5_BLOCK;
                    let s = half_to_f32(d[a / K8V5_BLOCK]);
                    for (o, &c) in chunk.iter_mut().zip(&q[a..a + K8V5_BLOCK]) {
                        *o = f32::from(c) * s;
                    }
                }
                true
            }
            Self::Q5R { qs, qh, d, m } => {
                for (b, chunk) in out.as_chunks_mut::<K8V5_BLOCK>().0.iter_mut().enumerate() {
                    let blk = (base + b * K8V5_BLOCK) / K8V5_BLOCK;
                    let (s, mn, hi) = (half_to_f32(d[blk]), half_to_f32(m[blk]), qh[blk]);
                    let bytes = &qs[blk * 16..blk * 16 + 16];
                    // Two straight 16-wide loops (low nibbles, then high nibbles) so the compiler vectorises them.
                    let (lo, up) = chunk.split_at_mut(16);
                    for (e, (o, &byte)) in lo.iter_mut().zip(bytes).enumerate() {
                        let c = u32::from(byte & 15) | (((hi >> e) & 1) << 4);
                        *o = c as f32 * s + mn;
                    }
                    for (e, (o, &byte)) in up.iter_mut().zip(bytes).enumerate() {
                        let c = u32::from(byte >> 4) | (((hi >> (e + 16)) & 1) << 4);
                        *o = c as f32 * s + mn;
                    }
                }
                true
            }
            _ => false,
        }
    }

    /// True for K8V5 pages (rotated heads).
    pub fn is_rotated(&self) -> bool {
        matches!(self, Self::Q8R { .. } | Self::Q5R { .. })
    }

    /// BSL-16 fast read: one whole head (`out.len() == group`, `start` a multiple of `group`) of token `slot` in the
    /// **rotated, centred** space, `H (x - centre)`. K8V5 pages give their codes as stored (no transform at all);
    /// any other page (page 0 kept `f32`, or a page widened to `f32`) is decoded, centred and rotated here, so every
    /// row of a layer ends up in the same space. Attention can then rotate the query once and the output once
    /// instead of every cached row ([`crate::kv_attention`]).
    ///
    /// # Security
    /// Callers pass whole heads (checked: anything else panics through the slice bounds, never reads out of range,
    /// CWE-125).
    pub fn decode_head_rotated_into(
        &self,
        slot: usize,
        stride: usize,
        group: usize,
        start: usize,
        centre: Option<&[f32]>,
        out: &mut [f32],
    ) {
        assert!(
            out.len() == group && start.is_multiple_of(group),
            "rotated read needs one whole head"
        );
        if self.decode_rotated_codes(slot * stride + start, out) {
            return;
        }
        self.decode_head_into(slot, stride, group, start, None, out);
        if let Some(c) = centre {
            for (o, &cv) in out.iter_mut().zip(&c[start..start + group]) {
                *o -= cv;
            }
        }
        fwht_normalized(out);
    }

    /// True when the page holds [`KV_PAGE_TOKENS`] whole rows of `stride` values with one int8 scale per `group`
    /// values. Kernels check this once, so a mismatched page is refused instead of panicking mid-read (CWE-125).
    pub(crate) fn fits(&self, stride: usize, group: usize) -> bool {
        let n = KV_PAGE_TOKENS * stride;
        match self {
            Self::F32(v) => v.len() == n,
            Self::F16(v) => v.len() == n,
            Self::I8 { q, scale } => {
                q.len() == n
                    && group > 0
                    && stride.is_multiple_of(group)
                    && scale.len() == n / group
            }
            // Rotated pages have separate key and value layouts; no latent cache uses them.
            Self::Q8R { .. } | Self::Q5R { .. } => false,
        }
    }

    /// Stored bytes of this page (for memory reports).
    pub fn bytes(&self) -> usize {
        match self {
            Self::F32(v) => v.len() * 4,
            Self::F16(v) => v.len() * 2,
            Self::I8 { q, scale } => q.len() + scale.len() * 4,
            Self::Q8R { q, d } => q.len() + d.len() * 2,
            Self::Q5R { qs, qh, d, m } => qs.len() + qh.len() * 4 + (d.len() + m.len()) * 2,
        }
    }

    /// Exact `f32` view when the page is stored as `f32`.
    pub fn as_f32(&self) -> Option<&[f32]> {
        match self {
            Self::F32(v) => Some(v),
            _ => None,
        }
    }

    /// NXDB-81: the form in which this page's rows leave for a prefix file and come back unchanged.
    pub(crate) fn form(&self) -> RowForm {
        match self {
            Self::F32(_) => RowForm::F32,
            Self::F16(_) => RowForm::Half,
            Self::I8 { .. } => RowForm::Int8,
            Self::Q8R { .. } => RowForm::K8,
            Self::Q5R { .. } => RowForm::V5,
        }
    }

    /// NXDB-81: appends the first `tokens` rows to `cols`, the columns of `form` for `stride` and `group`.
    ///
    /// Returns `false` (the columns are then useless) when `form` could not give this page back: the page's own form
    /// is the only choice, except that an `f16` page may also go out as `f32` rows, because halves decode exactly.
    ///
    /// # Security
    /// The page's buffers are checked against the geometry once, so every slice below is in bounds (CWE-125).
    pub(crate) fn push_rows(
        &self,
        form: RowForm,
        tokens: usize,
        stride: usize,
        group: usize,
        cols: &mut [Vec<u8>],
    ) -> bool {
        if tokens > KV_PAGE_TOKENS || !self.holds(stride, group) {
            return false;
        }
        let n = tokens * stride;
        let blocks = n / K8V5_BLOCK;
        match (self, form, cols) {
            (Self::F32(v), RowForm::F32, [c]) => push_le(c, &v[..n], f32::to_le_bytes),
            (Self::F16(h), RowForm::F32, [c]) => {
                push_le(c, &h[..n], |x| half_to_f32(x).to_le_bytes());
            }
            (Self::F16(h), RowForm::Half, [c]) => push_le(c, &h[..n], u16::to_le_bytes),
            (Self::I8 { q, scale }, RowForm::Int8, [codes, scales]) => {
                push_le(codes, &q[..n], i8::to_le_bytes);
                push_le(scales, &scale[..n / group], f32::to_le_bytes);
            }
            (Self::Q8R { q, d }, RowForm::K8, [codes, scales]) => {
                push_le(codes, &q[..n], i8::to_le_bytes);
                push_le(scales, &d[..blocks], u16::to_le_bytes);
            }
            (Self::Q5R { qs, qh, d, m }, RowForm::V5, [low, fifth, scales, mins]) => {
                low.extend_from_slice(&qs[..n / 2]);
                push_le(fifth, &qh[..blocks], u32::to_le_bytes);
                push_le(scales, &d[..blocks], u16::to_le_bytes);
                push_le(mins, &m[..blocks], u16::to_le_bytes);
            }
            _ => return false,
        }
        true
    }

    /// NXDB-81: the inverse of [`Self::push_rows`]: a page whose first `tokens` rows are `cols` and whose other rows
    /// are zero, as in a page that is still being filled.
    ///
    /// Returns `None` for more tokens than a page has, a column count or length that does not match `form`, or a
    /// scale, minimum or half that is not a finite number.
    ///
    /// # Security
    /// The bytes come from a file. Lengths are checked before anything is allocated (CWE-20, CWE-131), and a value
    /// this module can never have written is refused instead of spreading NaN into the attention scores (CWE-754).
    pub(crate) fn from_rows(
        form: RowForm,
        tokens: usize,
        stride: usize,
        group: usize,
        cols: &[&[u8]],
    ) -> Option<Self> {
        let widths = form.widths(stride, group)?;
        if tokens > KV_PAGE_TOKENS
            || cols.len() != widths.len()
            || cols
                .iter()
                .zip(&widths)
                .any(|(c, w)| Some(c.len()) != w.checked_mul(tokens))
        {
            return None;
        }
        let n = KV_PAGE_TOKENS.checked_mul(stride)?;
        let blocks = n / K8V5_BLOCK;
        let page = match (form, cols) {
            (RowForm::F32, [c]) => Self::F32(read_le(c, n, f32::from_le_bytes)),
            (RowForm::Half, [c]) => Self::F16(read_le(c, n, u16::from_le_bytes)),
            (RowForm::Int8, [codes, scales]) => Self::I8 {
                q: read_le(codes, n, i8::from_le_bytes),
                scale: read_le(scales, n / group, f32::from_le_bytes),
            },
            (RowForm::K8, [codes, scales]) => Self::Q8R {
                q: read_le(codes, n, i8::from_le_bytes),
                d: read_le(scales, blocks, u16::from_le_bytes),
            },
            (RowForm::V5, [low, fifth, scales, mins]) => Self::Q5R {
                qs: read_le(low, n / 2, u8::from_le_bytes),
                qh: read_le(fifth, blocks, u32::from_le_bytes),
                d: read_le(scales, blocks, u16::from_le_bytes),
                m: read_le(mins, blocks, u16::from_le_bytes),
            },
            _ => return None,
        };
        let sound = match &page {
            Self::F32(_) => true,
            Self::F16(h) => finite_halves(h),
            // A scale is the row's largest magnitude over 127, so it is never negative either.
            Self::I8 { scale, .. } => scale.iter().all(|s| s.is_finite() && *s >= 0.0),
            Self::Q8R { d, .. } => finite_halves(d),
            Self::Q5R { d, m, .. } => finite_halves(d) && finite_halves(m),
        };
        sound.then_some(page)
    }

    /// NXDB-81: an `f32` page as an `f16` page when every value is exactly a finite half; any other page as it is.
    ///
    /// For `f32` rows read back into an `f16` cache: prefix files from before 2026-12-26 hold decoded halves, and a
    /// page that was widened (see [`Self::write_row`]) holds values a half cannot. No value changes either way.
    pub(crate) fn narrowed(self) -> Self {
        let Self::F32(v) = &self else {
            return self;
        };
        let mut halves = Vec::with_capacity(v.len());
        for x in v {
            let h = f32_to_f16(*x);
            if !finite_halves(&[h]) || half_to_f32(h).to_bits() != x.to_bits() {
                return self;
            }
            halves.push(h);
        }
        Self::F16(halves)
    }

    /// True when every buffer of this page has the length its format needs for `stride` and `group`.
    fn holds(&self, stride: usize, group: usize) -> bool {
        let n = KV_PAGE_TOKENS * stride;
        let blocks = n / K8V5_BLOCK;
        match self {
            Self::Q8R { q, d } => {
                k8v5_supported(stride, group) && q.len() == n && d.len() == blocks
            }
            Self::Q5R { qs, qh, d, m } => {
                k8v5_supported(stride, group)
                    && qs.len() == n / 2
                    && [qh.len(), d.len(), m.len()] == [blocks; 3]
            }
            Self::F32(_) | Self::F16(_) | Self::I8 { .. } => self.fits(stride, group),
        }
    }

    /// Writes token `slot`'s row. `centre` (int8 keys only) is subtracted before quantizing.
    /// A half page that cannot hold the row (|x| > 65504 or non-finite) is first widened to `f32` in place.
    pub fn write_row(
        &mut self,
        slot: usize,
        stride: usize,
        group: usize,
        row: &[f32],
        centre: Option<&[f32]>,
    ) {
        let off = slot * stride;
        if let Self::F16(h) = self {
            if row.iter().any(|x| !x.is_finite() || x.abs() > F16_MAX) {
                let widened: Vec<f32> = h.iter().map(|&b| f16_to_f32(b)).collect();
                *self = Self::F32(widened);
            }
        }
        if self.is_rotated() && !self.write_rotated(slot, stride, group, row, centre) {
            // SECURITY: a row the f16-scaled blocks cannot hold (non-finite or huge values) widens the page to f32
            // (earlier rows decoded once) instead of storing infinities or garbage codes (fail safe, CWE-682).
            let mut widened = Vec::new();
            self.dequant_into(KV_PAGE_TOKENS, stride, group, centre, &mut widened);
            *self = Self::F32(widened);
        }
        match self {
            Self::Q8R { .. } | Self::Q5R { .. } => {}
            Self::F32(v) => v[off..off + stride].copy_from_slice(row),
            Self::F16(h) => {
                for (d, &x) in h[off..off + stride].iter_mut().zip(row) {
                    *d = f32_to_f16(x);
                }
            }
            Self::I8 { q, scale } => {
                let g = group.max(1);
                let per_tok = stride / g;
                for gi in 0..per_tok {
                    let a = gi * g;
                    let src = &row[a..a + g];
                    let c = centre.map(|c| &c[a..a + g]);
                    let mut amax = 0f32;
                    for (j, &x) in src.iter().enumerate() {
                        let y = x - c.map_or(0.0, |c| c[j]);
                        amax = amax.max(y.abs());
                    }
                    // SECURITY: a non-finite input gives a zero scale and zero codes, never a panic or UB.
                    let s = if amax.is_finite() && amax > 0.0 {
                        amax / 127.0
                    } else {
                        0.0
                    };
                    scale[slot * per_tok + gi] = s;
                    let dst = &mut q[off + a..off + a + g];
                    for (j, d) in dst.iter_mut().enumerate() {
                        let y = src[j] - c.map_or(0.0, |c| c[j]);
                        *d = if s > 0.0 {
                            (y / s).round().clamp(-127.0, 127.0) as i8
                        } else {
                            0
                        };
                    }
                }
            }
        }
    }

    /// K8V5: rotates each head of `row` (minus `centre`, keys only) and stores token `slot`'s blocks. Returns `false`
    /// and leaves the page as it was when a block cannot be held, so the caller can widen the page.
    fn write_rotated(
        &mut self,
        slot: usize,
        stride: usize,
        group: usize,
        row: &[f32],
        centre: Option<&[f32]>,
    ) -> bool {
        let mut head = vec![0f32; group];
        // Encode into scratch first so a refused block never leaves a half-written row.
        let blocks = stride / K8V5_BLOCK;
        match self {
            Self::Q8R { q, d } => {
                let (mut nq, mut nd) = (vec![0i8; stride], vec![0u16; blocks]);
                for h in 0..stride / group {
                    head.copy_from_slice(&row[h * group..(h + 1) * group]);
                    if let Some(c) = centre {
                        for (x, &cv) in head.iter_mut().zip(&c[h * group..(h + 1) * group]) {
                            *x -= cv;
                        }
                    }
                    fwht_normalized(&mut head);
                    for (b, src) in head.as_chunks::<K8V5_BLOCK>().0.iter().enumerate() {
                        let k = h * group / K8V5_BLOCK + b;
                        if !q8_block(
                            src,
                            &mut nq[k * K8V5_BLOCK..(k + 1) * K8V5_BLOCK],
                            &mut nd[k],
                        ) {
                            return false;
                        }
                    }
                }
                q[slot * stride..(slot + 1) * stride].copy_from_slice(&nq);
                d[slot * blocks..(slot + 1) * blocks].copy_from_slice(&nd);
                true
            }
            Self::Q5R { qs, qh, d, m } => {
                let mut nqs = vec![0u8; stride / 2];
                let (mut nqh, mut nd, mut nm) =
                    (vec![0u32; blocks], vec![0u16; blocks], vec![0u16; blocks]);
                for h in 0..stride / group {
                    head.copy_from_slice(&row[h * group..(h + 1) * group]);
                    if let Some(c) = centre {
                        for (x, &cv) in head.iter_mut().zip(&c[h * group..(h + 1) * group]) {
                            *x -= cv;
                        }
                    }
                    fwht_normalized(&mut head);
                    for (b, src) in head.as_chunks::<K8V5_BLOCK>().0.iter().enumerate() {
                        let k = h * group / K8V5_BLOCK + b;
                        let bytes = &mut nqs[k * 16..(k + 1) * 16];
                        if !q5_block(src, bytes, &mut nqh[k], &mut nd[k], &mut nm[k]) {
                            return false;
                        }
                    }
                }
                qs[slot * stride / 2..(slot + 1) * stride / 2].copy_from_slice(&nqs);
                qh[slot * blocks..(slot + 1) * blocks].copy_from_slice(&nqh);
                d[slot * blocks..(slot + 1) * blocks].copy_from_slice(&nd);
                m[slot * blocks..(slot + 1) * blocks].copy_from_slice(&nm);
                true
            }
            _ => true,
        }
    }

    /// Decodes one head's slice of token `slot` (`out.len()` values starting at `start` within the row) into `out`.
    /// Gives exactly the values [`Self::dequant_into`] gives for the same positions, without building the page.
    ///
    /// # Security
    /// Callers pass `slot < KV_PAGE_TOKENS` and `start + out.len() <= stride`; slices are indexed with checked
    /// ranges, so a bad argument panics instead of reading out of bounds (CWE-125).
    pub fn decode_head_into(
        &self,
        slot: usize,
        stride: usize,
        group: usize,
        start: usize,
        centre: Option<&[f32]>,
        out: &mut [f32],
    ) {
        let a = slot * stride + start;
        let n = out.len();
        match self {
            Self::F32(v) => out.copy_from_slice(&v[a..a + n]),
            Self::F16(h) => {
                // F16C when the CPU has it (exact, so same bits); otherwise the branch-free scalar decode.
                if !nexus_ternary_kernels::fast_kernels::try_halves_to_f32(&h[a..a + n], out) {
                    for (d, &b) in out.iter_mut().zip(&h[a..a + n]) {
                        *d = half_to_f32(b);
                    }
                }
            }
            Self::I8 { q, scale } => {
                let g = group.max(1);
                let per_tok = stride / g;
                // Walk the row in scale groups so the inner loops have one scale and vectorise.
                let mut j = 0;
                while j < n {
                    let pos = start + j;
                    let len = (g - pos % g).min(n - j);
                    let s = scale[slot * per_tok + pos / g];
                    let src = &q[a + j..a + j + len];
                    let dst = &mut out[j..j + len];
                    match centre {
                        Some(c) => {
                            for ((d, &x), &cv) in dst.iter_mut().zip(src).zip(&c[pos..pos + len]) {
                                *d = f32::from(x) * s + cv;
                            }
                        }
                        None => {
                            for (d, &x) in dst.iter_mut().zip(src) {
                                *d = f32::from(x) * s + 0.0;
                            }
                        }
                    }
                    j += len;
                }
            }
            Self::Q8R { .. } | Self::Q5R { .. } => {
                let g = group;
                if start.is_multiple_of(g) && n.is_multiple_of(g) {
                    // Whole heads (the attention decode loop): decode straight into `out`.
                    for (i, chunk) in out.chunks_exact_mut(g).enumerate() {
                        self.decode_rotated_head(slot, stride, g, start / g + i, centre, chunk);
                    }
                } else {
                    // Any other slice: decode each covering head, copy the wanted part.
                    let mut head = vec![0f32; g];
                    let mut j = 0;
                    while j < n {
                        let pos = start + j;
                        let (h, off) = (pos / g, pos % g);
                        let len = (g - off).min(n - j);
                        self.decode_rotated_head(slot, stride, g, h, centre, &mut head);
                        out[j..j + len].copy_from_slice(&head[off..off + len]);
                        j += len;
                    }
                }
            }
        }
    }

    /// Rebuilds the first `tokens` rows as `f32` into `out` (resized to the page length; unused rows zero).
    pub fn dequant_into(
        &self,
        tokens: usize,
        stride: usize,
        group: usize,
        centre: Option<&[f32]>,
        out: &mut Vec<f32>,
    ) {
        let n = KV_PAGE_TOKENS * stride;
        out.clear();
        out.resize(n, 0.0);
        let used = tokens.min(KV_PAGE_TOKENS) * stride;
        match self {
            Self::F32(v) => out[..used].copy_from_slice(&v[..used]),
            Self::F16(h) => {
                for (d, &b) in out[..used].iter_mut().zip(&h[..used]) {
                    *d = half_to_f32(b);
                }
            }
            Self::I8 { q, scale } => {
                let g = group.max(1);
                let per_tok = stride / g;
                for t in 0..tokens.min(KV_PAGE_TOKENS) {
                    for gi in 0..per_tok {
                        let s = scale[t * per_tok + gi];
                        let a = t * stride + gi * g;
                        for j in 0..g {
                            let c = centre.map_or(0.0, |c| c[gi * g + j]);
                            out[a + j] = f32::from(q[a + j]) * s + c;
                        }
                    }
                }
            }
            Self::Q8R { .. } | Self::Q5R { .. } => {
                for t in 0..tokens.min(KV_PAGE_TOKENS) {
                    for (h, chunk) in out[t * stride..(t + 1) * stride]
                        .chunks_exact_mut(group)
                        .enumerate()
                    {
                        self.decode_rotated_head(t, stride, group, h, centre, chunk);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_decode_matches_reference_for_every_bit_pattern() {
        for h in 0..=u16::MAX {
            assert_eq!(
                half_to_f32(h).to_bits(),
                f16_to_f32(h).to_bits(),
                "{h:#06x}"
            );
        }
        // Hardware path (when present): same bits for every non-NaN pattern, NaN stays NaN (quieted).
        let all: Vec<u16> = (0..=u16::MAX).collect();
        let mut hw = vec![0.0f32; all.len()];
        if nexus_ternary_kernels::fast_kernels::try_halves_to_f32(&all, &mut hw) {
            for (&h, &f) in all.iter().zip(&hw) {
                let want = f16_to_f32(h);
                if want.is_nan() {
                    assert!(f.is_nan(), "{h:#06x}");
                } else {
                    assert_eq!(f.to_bits(), want.to_bits(), "{h:#06x}");
                }
            }
        }
        // Odd lengths (tail loop) and length mismatch.
        let mut odd = vec![0.0f32; 13];
        if nexus_ternary_kernels::fast_kernels::try_halves_to_f32(&all[1000..1013], &mut odd) {
            assert!(odd
                .iter()
                .zip(&all[1000..1013])
                .all(|(a, &h)| a.to_bits() == f16_to_f32(h).to_bits()));
        }
        assert!(!nexus_ternary_kernels::fast_kernels::try_halves_to_f32(
            &all[..3],
            &mut odd
        ));
    }

    #[test]
    fn parse_names() {
        assert_eq!(KvStore::parse("F16"), Some(KvStore::F16));
        assert_eq!(KvStore::parse("int8c"), Some(KvStore::Int8Centered));
        assert_eq!(KvStore::parse(""), Some(KvStore::F32));
        assert_eq!(KvStore::parse("int4"), None);
        for s in [KvStore::F32, KvStore::F16, KvStore::Int8Centered] {
            assert_eq!(KvStore::from_u8(s.as_u8()), s);
        }
    }

    #[test]
    fn f16_page_roundtrip_and_overflow_widening() {
        let stride = 8;
        let mut p = KvPageBuf::new(KvStore::F16, stride, 4);
        let row: Vec<f32> = (0..stride).map(|i| i as f32 * 0.37 - 1.0).collect();
        p.write_row(0, stride, 4, &row, None);
        let mut out = Vec::new();
        p.dequant_into(1, stride, 4, None, &mut out);
        for (a, b) in row.iter().zip(&out) {
            assert!((a - b).abs() <= a.abs() * 1e-3 + 1e-4);
        }
        // A value beyond the half range widens the page to f32 and keeps earlier rows.
        let big = vec![1.0e6f32; stride];
        p.write_row(1, stride, 4, &big, None);
        assert!(p.as_f32().is_some());
        p.dequant_into(2, stride, 4, None, &mut out);
        assert_eq!(&out[stride..2 * stride], big.as_slice());
        assert!((out[1] - row[1]).abs() < 1e-3);
    }

    #[test]
    fn int8_centered_page_roundtrip_error_bound() {
        let (stride, group) = (16, 8);
        let centre: Vec<f32> = (0..stride).map(|i| 50.0 + i as f32).collect();
        let mut p = KvPageBuf::new(KvStore::Int8Centered, stride, group);
        let mut rows = Vec::new();
        for t in 0..KV_PAGE_TOKENS {
            let row: Vec<f32> = (0..stride)
                .map(|i| centre[i] + ((t * 7 + i * 3) % 11) as f32 * 0.1 - 0.5)
                .collect();
            p.write_row(t, stride, group, &row, Some(&centre));
            rows.push(row);
        }
        let mut out = Vec::new();
        p.dequant_into(KV_PAGE_TOKENS, stride, group, Some(&centre), &mut out);
        for (t, row) in rows.iter().enumerate() {
            for i in 0..stride {
                // Error at most half a step of the centred absmax (0.5 here) / 127.
                assert!((out[t * stride + i] - row[i]).abs() <= 0.5 / 127.0 * 0.51 + 1e-5);
            }
        }
        assert_eq!(p.bytes(), KV_PAGE_TOKENS * stride + KV_PAGE_TOKENS * 2 * 4);
        // Non-finite input never panics; it stores zeros.
        let bad = vec![f32::NAN; stride];
        p.write_row(0, stride, group, &bad, Some(&centre));
    }

    #[test]
    fn fast_hadamard_matches_reference_bits() {
        for n in [1usize, 2, 4, 8, 16, 32, 64, 128, 256] {
            let x: Vec<f32> = (0..n)
                .map(|i| ((i * 2654435761usize) % 1000) as f32 * 0.0137 - 6.1)
                .collect();
            let (mut a, mut b) = (x.clone(), x);
            fwht_normalized(&mut a);
            fwht_reference(&mut b);
            assert!(
                a.iter().zip(&b).all(|(p, q)| p.to_bits() == q.to_bits()),
                "n={n}"
            );
        }
    }

    #[test]
    fn hadamard_is_its_own_inverse() {
        let x: Vec<f32> = (0..128)
            .map(|i| ((i * 37) % 19) as f32 * 0.3 - 2.0)
            .collect();
        let mut y = x.clone();
        fwht_normalized(&mut y);
        // Orthogonal: the norm is kept.
        let n = |v: &[f32]| v.iter().map(|a| a * a).sum::<f32>();
        assert!((n(&x) - n(&y)).abs() < 1e-3 * n(&x));
        fwht_normalized(&mut y);
        assert!(x.iter().zip(&y).all(|(a, b)| (a - b).abs() < 1e-5));
    }

    /// Keys and values with an outlier channel per head (what real K/V look like), written and read back.
    fn k8v5_roundtrip(stride: usize, group: usize) -> (Vec<Vec<f32>>, KvPageBuf, KvPageBuf) {
        let mut k = KvPageBuf::new(KvStore::K8V5, stride, group);
        let mut v = KvPageBuf::new_value(KvStore::K8V5, stride, group);
        let mut rows = Vec::new();
        for t in 0..KV_PAGE_TOKENS {
            let row: Vec<f32> = (0..stride)
                .map(|i| {
                    if i % group == 3 {
                        40.0
                    } else {
                        ((t * 13 + i * 7) % 29) as f32 * 0.11 - 1.5
                    }
                })
                .collect();
            k.write_row(t, stride, group, &row, None);
            v.write_row(t, stride, group, &row, None);
            rows.push(row);
        }
        (rows, k, v)
    }

    #[test]
    fn k8v5_layout_sizes_and_error_bound() {
        let (stride, group) = (128, 64);
        let (rows, k, v) = k8v5_roundtrip(stride, group);
        assert!(matches!(k, KvPageBuf::Q8R { .. }) && matches!(v, KvPageBuf::Q5R { .. }));
        let n = KV_PAGE_TOKENS * stride;
        // 34 bytes per 32 keys (Q8_0) and 24 bytes per 32 values (Q5_1), as in ggml and Basalt.
        assert_eq!(k.bytes(), n / 32 * 34);
        assert_eq!(v.bytes(), n / 32 * 24);
        let (mut ko, mut vo) = (Vec::new(), Vec::new());
        k.dequant_into(KV_PAGE_TOKENS, stride, group, None, &mut ko);
        v.dequant_into(KV_PAGE_TOKENS, stride, group, None, &mut vo);
        let rel = |o: &[f32]| {
            let (mut e, mut s) = (0f64, 0f64);
            for (t, row) in rows.iter().enumerate() {
                for i in 0..stride {
                    e += f64::from(o[t * stride + i] - row[i]).powi(2);
                    s += f64::from(row[i]).powi(2);
                }
            }
            (e / s).sqrt()
        };
        assert!(rel(&ko) < 0.01, "keys {}", rel(&ko));
        assert!(rel(&vo) < 0.05, "values {}", rel(&vo));
        // decode_head_into gives the same bits as dequant_into, aligned and unaligned slices.
        for (page, full) in [(&k, &ko), (&v, &vo)] {
            for (start, len) in [(0, 64), (64, 64), (0, 128), (5, 70), (100, 28)] {
                let mut out = vec![0f32; len];
                page.decode_head_into(7, stride, group, start, None, &mut out);
                let want = &full[7 * stride + start..7 * stride + start + len];
                assert!(
                    out.iter()
                        .zip(want)
                        .all(|(a, b)| a.to_bits() == b.to_bits()),
                    "{start} {len}"
                );
            }
        }
    }

    #[test]
    fn k8v5_unsupported_heads_fall_back_and_bad_rows_widen() {
        // Head size 48 (not a power of two) and 16 (below one block): f16 pages instead.
        for (stride, group) in [(96, 48), (32, 16)] {
            assert!(!k8v5_supported(stride, group));
            assert!(matches!(
                KvPageBuf::new(KvStore::K8V5, stride, group),
                KvPageBuf::F16(_)
            ));
            assert!(matches!(
                KvPageBuf::new_value(KvStore::K8V5, stride, group),
                KvPageBuf::F16(_)
            ));
        }
        let (stride, group) = (64, 32);
        let (rows, mut k, mut v) = k8v5_roundtrip(stride, group);
        // A non-finite or out-of-range row widens the page to f32 and keeps the earlier rows (decoded).
        let mut big = vec![1.0f32; stride];
        big[1] = 1.0e9;
        k.write_row(2, stride, group, &big, None);
        v.write_row(2, stride, group, &[f32::NAN; 64], None);
        assert!(k.as_f32().is_some() && v.as_f32().is_some());
        assert_eq!(&k.as_f32().unwrap()[2 * stride..3 * stride], big.as_slice());
        assert!((k.as_f32().unwrap()[5] - rows[0][5]).abs() < 0.2);
        assert_eq!(KvStore::parse("K8V5"), Some(KvStore::K8V5));
        // Centred keys: a big constant per channel is removed before rotating and added back on read.
        let centre: Vec<f32> = (0..stride)
            .map(|i| if i % group == 3 { 80.0 } else { 0.5 })
            .collect();
        let mut kc = KvPageBuf::new(KvStore::K8V5, stride, group);
        let row: Vec<f32> = (0..stride)
            .map(|i| centre[i] + (i % 7) as f32 * 0.1)
            .collect();
        kc.write_row(0, stride, group, &row, Some(&centre));
        let mut out = vec![0f32; stride];
        kc.decode_head_into(0, stride, group, 0, Some(&centre), &mut out);
        assert!(
            row.iter().zip(&out).all(|(a, b)| (a - b).abs() < 0.01),
            "{out:?}"
        );
        assert_eq!(KvStore::from_u8(KvStore::K8V5.as_u8()), KvStore::K8V5);
    }
}
