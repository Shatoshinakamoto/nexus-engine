//! Compressed KV-cache page storage (opt-in): FP16 and int8 with centered keys.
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
//! Reads (`dequant_into`) rebuild an `f32` page for the unchanged attention kernel, so attention arithmetic and
//! order are exactly the default path's; only the stored values differ.
//!
//! Inputs/trust: values come from the model's own projections (trusted, in-process). Security: every slice access
//! is bounds-checked (CWE-125/787); sizes derive from the validated `kv_stride` and head size; no `unsafe`; the
//! format never leaves the process (no parsing of untrusted bytes). Attribution: idea from the Arena (arena.ai)
//! arena-nexus-engine research (NX-08, NX-18 softmax gauge); measured in `scripts/real/arena_idea_lab.py`.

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
}

impl KvStore {
    /// Parses `f32 | f16 | int8c` (case-insensitive). Anything else is refused (fail closed to the caller).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "f32" | "" => Some(Self::F32),
            "f16" | "fp16" => Some(Self::F16),
            "int8c" | "int8-centered" | "int8_centered" => Some(Self::Int8Centered),
            _ => None,
        }
    }

    /// From `NEXUS_KV_DTYPE`; unset or unknown values give the exact default (a warning is logged for unknown).
    pub fn from_env() -> Self {
        match std::env::var("NEXUS_KV_DTYPE") {
            Ok(v) => Self::parse(&v).unwrap_or_else(|| {
                // Fixed message, the value itself is not echoed (CWE-117 log injection).
                eprintln!("nexus: NEXUS_KV_DTYPE not one of f32|f16|int8c; using f32");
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
        }
    }

    pub(crate) fn as_u8(self) -> u8 {
        match self {
            Self::F32 => 0,
            Self::F16 => 1,
            Self::Int8Centered => 2,
        }
    }

    pub(crate) fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::F16,
            2 => Self::Int8Centered,
            _ => Self::F32,
        }
    }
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
    let inf_nan = if (h & 0x7c00) == 0x7c00 { 0x7f80_0000 | mag } else { scaled };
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
}

impl KvPageBuf {
    /// A zeroed page of the given format.
    pub fn new(store: KvStore, stride: usize, group: usize) -> Self {
        let n = KV_PAGE_TOKENS * stride;
        match store {
            KvStore::F32 => Self::F32(vec![0.0; n]),
            KvStore::F16 => Self::F16(vec![0; n]),
            KvStore::Int8Centered => Self::I8 {
                q: vec![0; n],
                scale: vec![0.0; KV_PAGE_TOKENS * (stride / group.max(1))],
            },
        }
    }

    /// Stored bytes of this page (for memory reports).
    pub fn bytes(&self) -> usize {
        match self {
            Self::F32(v) => v.len() * 4,
            Self::F16(v) => v.len() * 2,
            Self::I8 { q, scale } => q.len() + scale.len() * 4,
        }
    }

    /// Exact `f32` view when the page is stored as `f32`.
    pub fn as_f32(&self) -> Option<&[f32]> {
        match self {
            Self::F32(v) => Some(v),
            _ => None,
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
        match self {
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
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_decode_matches_reference_for_every_bit_pattern() {
        for h in 0..=u16::MAX {
            assert_eq!(half_to_f32(h).to_bits(), f16_to_f32(h).to_bits(), "{h:#06x}");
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
            assert!(odd.iter().zip(&all[1000..1013]).all(|(a, &h)| a.to_bits() == f16_to_f32(h).to_bits()));
        }
        assert!(!nexus_ternary_kernels::fast_kernels::try_halves_to_f32(&all[..3], &mut odd));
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
}
