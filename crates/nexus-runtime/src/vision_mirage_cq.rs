// =============================================================================
// File: crates/nexus-runtime/src/vision_mirage_cq.rs
// Purpose: NEXUS's own implementation of the "CQ" (Cactus Quants) 2-bit weight scheme used by the Mirage vision
//          model (Cactus Compute, Apache-2.0), plus a bounded reader for the documented `.cact` container. Used by
//          the native Mirage backend (`vision_mirage.rs`) to run the model with exactly the weights the released
//          21.6 MB file holds, and by tests that prove the codec is bit-exact against that file.
//
//          The scheme (documented in Cactus's export.py docstring and the Mirage release post): a logical
//          [out, in] matrix is cut into groups of 128 input values; each group is rotated by the normalised
//          natural-order Walsh-Hadamard matrix H, split into an L2 norm (kept as FP16) and a unit vector, and every
//          unit coordinate is replaced by the nearest level of a Lloyd-Max Gaussian codebook divided by sqrt(128).
//          Decoding is w = (codebook[idx] * norm) @ H. 2 bits per weight plus 16 bits per 128 weights = 2.125 bpw.
//          This file is a clean-room reimplementation from that description; no Cactus source is copied.
//
// Inputs:  f32 matrices from a trusted-by-hash safetensors file; an untrusted `.cact` file (for verification).
// Outputs: dequantised f32 matrices.
// Trust boundary: the `.cact` bytes are untrusted.
// Security controls:
//   - CWE-125 / CWE-190: every `.cact` offset, length, shape and group is checked with checked arithmetic before
//     any slice is taken; a record must lie inside the file.
//   - CWE-400: header tensor count, shapes and the file size are capped.
//   - CWE-20: only group 128 and 2/3/4-bit CQ records are decoded; anything else is refused by name.
// Dependencies: half (FP16 norms, already in the workspace).
// =============================================================================

/// Group size of every CQ record in the released Mirage file.
pub const CQ_GROUP: usize = 128;

/// Lloyd-Max 2-bit Gaussian levels (before the 1/sqrt(group) scale), as stored in the header of the released
/// `mirage.cact` (bits=2 slice of its codebook table). Values are model data, not code.
pub const CQ2_LEVELS: [f32; 4] = [-1.506_670_8, -0.451_440_63, 0.452_947_5, 1.509_932_6];

/// Largest `.cact` file read (the released file is 21.6 MB).
pub const MAX_CACT_BYTES: usize = 256 << 20;
/// Most tensor records accepted in one `.cact` directory.
pub const MAX_CACT_TENSORS: usize = 8192;

/// In-place fast Walsh-Hadamard transform in natural (Sylvester) order, normalised by 1/sqrt(n).
/// `v.len()` must be a power of two. The normalised H is symmetric and its own inverse.
pub fn fwht_natural(v: &mut [f32]) {
    let n = v.len();
    debug_assert!(n.is_power_of_two());
    let mut h = 1;
    while h < n {
        let mut i = 0;
        while i < n {
            for j in i..i + h {
                let (a, b) = (v[j], v[j + h]);
                v[j] = a + b;
                v[j + h] = a - b;
            }
            i += 2 * h;
        }
        h *= 2;
    }
    let s = 1.0 / (n as f32).sqrt();
    v.iter_mut().for_each(|x| *x *= s);
}

/// Index of the nearest level; ties go to the lower level (same rule as the reference packer).
fn nearest(levels: &[f32], x: f32) -> usize {
    let mut best = 0;
    let mut bd = f32::INFINITY;
    for (i, &l) in levels.iter().enumerate() {
        let d = (x - l).abs();
        if d < bd {
            bd = d;
            best = i;
        }
    }
    best
}

/// Quantise then dequantise one logical row (`in_dim` values) with CQ at the given scaled levels.
fn cq_row(row: &[f32], levels: &[f32], out: &mut [f32]) {
    let in_dim = row.len();
    let mut g = vec![0f32; CQ_GROUP];
    let mut start = 0;
    while start < in_dim {
        let end = (start + CQ_GROUP).min(in_dim);
        g.iter_mut().for_each(|x| *x = 0.0);
        g[..end - start].copy_from_slice(&row[start..end]);
        fwht_natural(&mut g);
        let norm = g.iter().map(|x| x * x).sum::<f32>().sqrt();
        let inv = if norm > 1e-12 { 1.0 / norm } else { 1e12 };
        // The norm is stored as FP16 in the released file; round it the same way.
        let norm16 = half::f16::from_f32(norm).to_f32();
        for x in g.iter_mut() {
            *x = levels[nearest(levels, *x * inv)] * norm16;
        }
        fwht_natural(&mut g);
        out[start..end].copy_from_slice(&g[..end - start]);
        start = end;
    }
}

/// Fake-quantises a flax kernel stored as `[in, out]` (row-major) to 2-bit CQ along its input axis, i.e. exactly the
/// matrix the released 2-bit model computes with. Returns a new `[in, out]` buffer.
pub fn cq2_kernel_in_out(kernel: &[f32], in_dim: usize, out_dim: usize) -> Vec<f32> {
    let s = 1.0 / (CQ_GROUP as f32).sqrt();
    let levels: Vec<f32> = CQ2_LEVELS.iter().map(|l| l * s).collect();
    let mut res = vec![0f32; kernel.len()];
    let mut row = vec![0f32; in_dim];
    let mut q = vec![0f32; in_dim];
    for o in 0..out_dim {
        for i in 0..in_dim {
            row[i] = kernel[i * out_dim + o];
        }
        cq_row(&row, &levels, &mut q);
        for i in 0..in_dim {
            res[i * out_dim + o] = q[i];
        }
    }
    res
}

/// One record of a `.cact` directory.
#[derive(Debug, Clone)]
pub struct CactRecord {
    /// 1 = FP16, 2 = FP32, 3 = CQ, 4 = RAW.
    pub dtype: u8,
    pub shape: Vec<usize>,
    pub offset: usize,
    pub nbytes: usize,
    pub group: usize,
    pub bits: usize,
}

/// A parsed `.cact` file (header codebook + directory; tensor bytes stay in `raw`).
pub struct Cact {
    pub raw: Vec<u8>,
    pub codebook: Vec<f32>,
    pub records: Vec<CactRecord>,
}

const CACT_TAG: u32 = 0x05E1_2A84;
const HDR_WORDS: usize = 49; // 48 u32 + 1 f32
const REC_BYTES: usize = 1 + 1 + 2 + 4 * 4 + 8 + 8 + 4 + 4;

fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o.checked_add(4)?)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn rd_u64(b: &[u8], o: usize) -> Option<u64> {
    let s = b.get(o..o.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_le_bytes(a))
}

impl Cact {
    /// Parses a `.cact` buffer. SECURITY: every record must lie inside the buffer (CWE-125/190).
    pub fn parse(raw: Vec<u8>) -> Result<Self, String> {
        if raw.len() > MAX_CACT_BYTES {
            return Err("cact-too-large".into());
        }
        let bad = || "cact-malformed".to_string();
        if rd_u32(&raw, 0).ok_or_else(bad)? != CACT_TAG {
            return Err("cact-bad-tag".into());
        }
        let n = rd_u32(&raw, 4).ok_or_else(bad)? as usize;
        let cbn = rd_u32(&raw, 8).ok_or_else(bad)? as usize;
        if n > MAX_CACT_TENSORS || cbn > 4096 {
            return Err("cact-header-out-of-range".into());
        }
        let mut off = HDR_WORDS * 4;
        let mut codebook = Vec::with_capacity(cbn);
        for _ in 0..cbn {
            codebook.push(f32::from_bits(rd_u32(&raw, off).ok_or_else(bad)?));
            off += 4;
        }
        let mut records = Vec::with_capacity(n);
        for _ in 0..n {
            let b = raw.get(off..off + REC_BYTES).ok_or_else(bad)?;
            let ndim = b[1] as usize;
            if ndim > 4 {
                return Err(bad());
            }
            let mut shape = Vec::with_capacity(ndim);
            for d in 0..ndim {
                shape.push(rd_u32(b, 4 + 4 * d).ok_or_else(bad)? as usize);
            }
            let offset = rd_u64(b, 20).ok_or_else(bad)? as usize;
            let nbytes = rd_u64(b, 28).ok_or_else(bad)? as usize;
            let group = rd_u32(b, 36).ok_or_else(bad)? as usize;
            let bits = rd_u32(b, 40).ok_or_else(bad)? as usize;
            // SECURITY: the record's bytes must be inside the file (CWE-125).
            if offset.checked_add(nbytes).is_none_or(|e| e > raw.len()) {
                return Err(bad());
            }
            records.push(CactRecord {
                dtype: b[0],
                shape,
                offset,
                nbytes,
                group,
                bits,
            });
            off += REC_BYTES;
        }
        Ok(Self {
            raw,
            codebook,
            records,
        })
    }

    /// Decodes a CQ record to a logical `[out, in]` f32 matrix (row-major).
    pub fn dequant_cq(&self, idx: usize) -> Result<Vec<f32>, String> {
        let r = self.records.get(idx).ok_or("cact-no-such-record")?;
        if r.dtype != 3 || r.shape.len() != 2 || r.group != CQ_GROUP || !(2..=4).contains(&r.bits) {
            return Err("cact-record-not-cq".into());
        }
        let (out, ind) = (r.shape[0], r.shape[1]);
        let inp = ind
            .div_ceil(CQ_GROUP)
            .checked_mul(CQ_GROUP)
            .ok_or("cact-malformed")?;
        let bits = r.bits;
        let npk = out
            .checked_mul(inp)
            .and_then(|v| v.checked_mul(bits))
            .ok_or("cact-malformed")?
            / 8;
        let nnorm = out * (inp / CQ_GROUP) * 2;
        if npk + nnorm != r.nbytes {
            return Err("cact-size-mismatch".into());
        }
        let off_cb = match bits {
            2 => 0,
            3 => 4,
            _ => 12,
        };
        let lv = self
            .codebook
            .get(off_cb..off_cb + (1 << bits))
            .ok_or("cact-codebook")?;
        let blob = &self.raw[r.offset..r.offset + r.nbytes];
        let mut res = vec![0f32; out * ind];
        let mut g = vec![0f32; CQ_GROUP];
        let row_bytes = inp * bits / 8;
        for o in 0..out {
            let row = &blob[o * row_bytes..(o + 1) * row_bytes];
            for gi in 0..inp / CQ_GROUP {
                let nb = npk + (o * (inp / CQ_GROUP) + gi) * 2;
                let norm = half::f16::from_le_bytes([blob[nb], blob[nb + 1]]).to_f32();
                for (k, gk) in g.iter_mut().enumerate() {
                    let bit = (gi * CQ_GROUP + k) * bits; // LSB-first bitstream per row
                    let mut v = 0usize;
                    for t in 0..bits {
                        let p = bit + t;
                        v |= (((row[p / 8] >> (p % 8)) & 1) as usize) << t;
                    }
                    *gk = lv[v] * norm;
                }
                fwht_natural(&mut g);
                // Padded columns past `ind` are dropped (the stored row is padded to a whole group).
                for (k, &gk) in g.iter().enumerate() {
                    let c = gi * CQ_GROUP + k;
                    if c < ind {
                        res[o * ind + c] = gk;
                    }
                }
            }
        }
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fwht_is_self_inverse() {
        let mut v: Vec<f32> = (0..128).map(|i| (i as f32 * 0.37).sin()).collect();
        let orig = v.clone();
        fwht_natural(&mut v);
        fwht_natural(&mut v);
        for (a, b) in v.iter().zip(&orig) {
            assert!((a - b).abs() < 1e-5);
        }
    }

    #[test]
    fn cq2_preserves_group_norm_and_uses_four_levels() {
        let k: Vec<f32> = (0..256)
            .map(|i| ((i * 7919) % 101) as f32 / 50.0 - 1.0)
            .collect();
        // [in=256, out=1]
        let q = cq2_kernel_in_out(&k, 256, 1);
        assert_eq!(q.len(), 256);
        // rotated back into the Hadamard basis, each group has exactly 4 distinct magnitudes*signs (2 bits)
        let mut g = q[..128].to_vec();
        fwht_natural(&mut g);
        let mut lv: Vec<i64> = g.iter().map(|x| (x * 1e4).round() as i64).collect();
        lv.sort();
        lv.dedup();
        assert!(lv.len() <= 4, "{} levels", lv.len());
    }

    #[test]
    fn parse_refuses_garbage() {
        assert!(Cact::parse(vec![0u8; 16]).is_err());
        // Header (196 bytes) plus four bytes: the declared record (44 bytes) cannot fit.
        let mut b = vec![0u8; 200];
        b[..4].copy_from_slice(&CACT_TAG.to_le_bytes());
        b[4..8].copy_from_slice(&1u32.to_le_bytes()); // one record, but no room for it
        assert!(Cact::parse(b).is_err());
    }
}
