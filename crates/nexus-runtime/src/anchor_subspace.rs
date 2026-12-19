// =============================================================================
// File: crates/nexus-runtime/src/anchor_subspace.rs
// Purpose: Calibrated universal anchor subspace for cross-model latent exchange (fourth mode
//          CAP-405, Domain XI, 2026-12-08). Every model gets an orthonormal projection
//          W (d_model x d_anchor, default d_anchor = 512) fitted by ORTHOGONAL PROCRUSTES on paired
//          calibration activations: W = polar(X^T A), the closest column-orthonormal matrix, which
//          minimises ||X W - A||_F over W^T W = I. Two models fitted to the same anchor targets can
//          then exchange hidden states without text: h_b ~= (h_a W_a) W_b^T. The fitted map is
//          serialised as a tagged, SHA-256-checked segment (`AnchorMap::to_segment`), the form it
//          takes inside a SafeTensors-NX package's SEG 3.
//
// Inputs:  calibration activations X (n x d_model) and anchor targets A (n x d_anchor), both
//          numeric (untrusted shapes and values), segment bytes from disk (untrusted).
// Outputs: `AnchorMap`, projected / translated vectors, segment bytes.
// Security controls:
//   - CWE-20: every shape is checked (n >= d_anchor, d_model >= d_anchor, finite values only);
//     segments are length-checked and their SHA-256 must match before any value is used (SI-7).
//   - CWE-400: d_model <= 16,384, d_anchor <= 4,096, n <= 65,536, iteration cap 100.
//   - CWE-682: the polar factor is checked (||W^T W - I||_max < 1e-6) before it is returned; a
//     rank-deficient calibration set is refused instead of producing a silent bad map.
// Dependencies: sha2, hex (workspace). No linear-algebra crate: Newton-Schulz uses only matmul.
// =============================================================================

use sha2::{Digest, Sha256};

use crate::error::{Result, RuntimeError};

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(format!("anchor subspace: {m}"))
}

/// Default anchor width (CAP-405 title).
pub const D_ANCHOR: usize = 512;
const MAX_D_MODEL: usize = 16_384;
const MAX_D_ANCHOR: usize = 4_096;
const MAX_ROWS: usize = 65_536;
const SEG_MAGIC: &[u8; 8] = b"NXANCH01";

/// Row-major dense matrix (f64 for a stable polar iteration).
#[derive(Debug, Clone, PartialEq)]
pub struct Mat {
    pub rows: usize,
    pub cols: usize,
    pub data: Vec<f64>,
}

impl Mat {
    pub fn new(rows: usize, cols: usize, data: Vec<f64>) -> Result<Self> {
        if rows == 0 || cols == 0 || rows.checked_mul(cols) != Some(data.len()) {
            return Err(bad("matrix shape does not match its data"));
        }
        // SECURITY: NaN/inf would poison the fit silently (CWE-20).
        if data.iter().any(|v| !v.is_finite()) {
            return Err(bad("matrix holds a non-finite value"));
        }
        Ok(Self { rows, cols, data })
    }
    fn zeros(rows: usize, cols: usize) -> Self {
        Self {
            rows,
            cols,
            data: vec![0.0; rows * cols],
        }
    }
    fn at(&self, r: usize, c: usize) -> f64 {
        self.data[r * self.cols + c]
    }
    /// self^T * other  (self: n x a, other: n x b) -> a x b.
    fn t_mul(&self, other: &Mat) -> Mat {
        let mut out = Mat::zeros(self.cols, other.cols);
        for r in 0..self.rows {
            let a = &self.data[r * self.cols..(r + 1) * self.cols];
            let b = &other.data[r * other.cols..(r + 1) * other.cols];
            for (i, &ai) in a.iter().enumerate() {
                if ai == 0.0 {
                    continue;
                }
                let o = &mut out.data[i * other.cols..(i + 1) * other.cols];
                for (oj, &bj) in o.iter_mut().zip(b) {
                    *oj += ai * bj;
                }
            }
        }
        out
    }
    /// self * other (a x b) * (b x c).
    fn mul(&self, other: &Mat) -> Mat {
        let mut out = Mat::zeros(self.rows, other.cols);
        for r in 0..self.rows {
            let o = &mut out.data[r * other.cols..(r + 1) * other.cols];
            for k in 0..self.cols {
                let a = self.data[r * self.cols + k];
                if a == 0.0 {
                    continue;
                }
                let b = &other.data[k * other.cols..(k + 1) * other.cols];
                for (oj, &bj) in o.iter_mut().zip(b) {
                    *oj += a * bj;
                }
            }
        }
        out
    }
    fn frob(&self) -> f64 {
        self.data.iter().map(|v| v * v).sum::<f64>().sqrt()
    }
}

/// max |W^T W - I|.
pub fn orthonormality_error(w: &Mat) -> f64 {
    let g = w.t_mul(w);
    let mut e: f64 = 0.0;
    for i in 0..g.rows {
        for j in 0..g.cols {
            let want = if i == j { 1.0 } else { 0.0 };
            e = e.max((g.at(i, j) - want).abs());
        }
    }
    e
}

/// Polar factor of `m` (d x k, d >= k) by scaled Newton-Schulz: W <- W (1.5 I - 0.5 W^T W).
pub fn polar(m: &Mat) -> Result<Mat> {
    if m.rows < m.cols {
        return Err(bad("polar factor needs rows >= cols"));
    }
    if m.frob() == 0.0 {
        return Err(bad("calibration cross-covariance is zero"));
    }
    // Scale so every singular value lies in (0, 1]: sigma_max^2 <= max column abs-sum of M^T M
    // (an induced-norm bound), cheaper and much tighter than the Frobenius norm.
    let g0 = m.t_mul(m);
    let bound = (0..g0.cols)
        .map(|j| (0..g0.rows).map(|i| g0.at(i, j).abs()).sum::<f64>())
        .fold(0.0f64, f64::max)
        .sqrt();
    let s = bound * 1.000_001;
    let mut w = Mat {
        rows: m.rows,
        cols: m.cols,
        data: m.data.iter().map(|v| v / s).collect(),
    };
    let mut g = Mat {
        rows: g0.rows,
        cols: g0.cols,
        data: g0.data.iter().map(|v| v / (s * s)).collect(),
    };
    for _ in 0..100 {
        // g = W^T W of the current iterate: stop as soon as W is orthonormal.
        let mut err: f64 = 0.0;
        let mut step = Mat::zeros(g.rows, g.cols);
        for i in 0..g.rows {
            for j in 0..g.cols {
                let id = if i == j { 1.0 } else { 0.0 };
                err = err.max((g.at(i, j) - id).abs());
                step.data[i * g.cols + j] = 1.5 * id - 0.5 * g.at(i, j);
            }
        }
        if err < 1e-10 {
            break;
        }
        w = w.mul(&step);
        g = w.t_mul(&w);
    }
    // SECURITY: refuse a map that did not converge (rank-deficient calibration), CWE-682.
    if orthonormality_error(&w) >= 1e-6 || w.data.iter().any(|v| !v.is_finite()) {
        return Err(bad(
            "calibration set is rank-deficient: the projection did not converge",
        ));
    }
    Ok(w)
}

/// One model's fitted projection into the shared anchor space.
#[derive(Debug, Clone, PartialEq)]
pub struct AnchorMap {
    pub model_id: String,
    /// d_model x d_anchor, column-orthonormal.
    pub w: Mat,
}

impl AnchorMap {
    /// Orthogonal Procrustes fit: W = polar(X^T A).
    pub fn fit(model_id: &str, x: &Mat, anchors: &Mat) -> Result<Self> {
        if model_id.is_empty() || model_id.len() > 128 || model_id.chars().any(|c| c.is_control()) {
            return Err(bad("model id must be 1..=128 printable characters"));
        }
        if x.rows != anchors.rows {
            return Err(bad("activations and anchors need the same number of rows"));
        }
        let (n, d, k) = (x.rows, x.cols, anchors.cols);
        if d > MAX_D_MODEL || k > MAX_D_ANCHOR || n > MAX_ROWS {
            return Err(bad("calibration too large"));
        }
        if k > d || n < k {
            return Err(bad(
                "need d_model >= d_anchor and at least d_anchor calibration rows",
            ));
        }
        let w = polar(&x.t_mul(anchors))?;
        Ok(Self {
            model_id: model_id.to_string(),
            w,
        })
    }
    pub fn d_model(&self) -> usize {
        self.w.rows
    }
    pub fn d_anchor(&self) -> usize {
        self.w.cols
    }
    /// h (d_model) -> anchor coordinates (d_anchor).
    pub fn to_anchor(&self, h: &[f32]) -> Result<Vec<f32>> {
        if h.len() != self.d_model() || h.iter().any(|v| !v.is_finite()) {
            return Err(bad(
                "hidden state has the wrong width or a non-finite value",
            ));
        }
        let mut z = vec![0.0f64; self.d_anchor()];
        for (r, &hv) in h.iter().enumerate() {
            let row = &self.w.data[r * self.w.cols..(r + 1) * self.w.cols];
            for (zj, &wj) in z.iter_mut().zip(row) {
                *zj += hv as f64 * wj;
            }
        }
        Ok(z.into_iter().map(|v| v as f32).collect())
    }
    /// anchor coordinates -> this model's hidden space (W z).
    pub fn from_anchor(&self, z: &[f32]) -> Result<Vec<f32>> {
        if z.len() != self.d_anchor() || z.iter().any(|v| !v.is_finite()) {
            return Err(bad(
                "anchor vector has the wrong width or a non-finite value",
            ));
        }
        Ok((0..self.d_model())
            .map(|r| {
                let row = &self.w.data[r * self.w.cols..(r + 1) * self.w.cols];
                row.iter().zip(z).map(|(w, &v)| w * v as f64).sum::<f64>() as f32
            })
            .collect())
    }
    /// Segment bytes: magic | u32 id len | id | u32 d_model | u32 d_anchor | f32 LE data | sha256(all before).
    pub fn to_segment(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(48 + self.model_id.len() + self.w.data.len() * 4);
        out.extend_from_slice(SEG_MAGIC);
        out.extend_from_slice(&(self.model_id.len() as u32).to_le_bytes());
        out.extend_from_slice(self.model_id.as_bytes());
        out.extend_from_slice(&(self.d_model() as u32).to_le_bytes());
        out.extend_from_slice(&(self.d_anchor() as u32).to_le_bytes());
        for v in &self.w.data {
            out.extend_from_slice(&(*v as f32).to_le_bytes());
        }
        let tag = Sha256::digest(&out);
        out.extend_from_slice(&tag);
        out
    }
    /// Parses and integrity-checks a segment.
    pub fn from_segment(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8 + 4 + 8 + 32 || &bytes[..8] != SEG_MAGIC {
            return Err(bad("not an anchor segment"));
        }
        let (body, tag) = bytes.split_at(bytes.len() - 32);
        // SECURITY: integrity before parsing values (NIST SI-7, CWE-345).
        if Sha256::digest(body).as_slice() != tag {
            return Err(bad("anchor segment checksum mismatch"));
        }
        let u32_at = |o: usize| -> Result<usize> {
            body.get(o..o + 4)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
                .ok_or_else(|| bad("truncated segment"))
        };
        let id_len = u32_at(8)?;
        if id_len == 0 || id_len > 128 {
            return Err(bad("bad model id length"));
        }
        let id = std::str::from_utf8(
            body.get(12..12 + id_len)
                .ok_or_else(|| bad("truncated segment"))?,
        )
        .map_err(|_| bad("model id is not UTF-8"))?;
        let d = u32_at(12 + id_len)?;
        let k = u32_at(16 + id_len)?;
        if d == 0 || k == 0 || d > MAX_D_MODEL || k > MAX_D_ANCHOR || k > d {
            return Err(bad("bad segment dimensions"));
        }
        let start = 20 + id_len;
        if body.len() != start + d * k * 4 {
            return Err(bad("segment length does not match its dimensions"));
        }
        let data: Vec<f64> = body[start..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]) as f64)
            .collect();
        let w = Mat::new(d, k, data)?;
        if orthonormality_error(&w) > 1e-3 {
            return Err(bad("segment projection is not orthonormal"));
        }
        Ok(Self {
            model_id: id.to_string(),
            w,
        })
    }
}

/// Cross-model latent hand-off: model A hidden state -> anchor -> model B hidden state.
pub fn translate(from: &AnchorMap, to: &AnchorMap, h: &[f32]) -> Result<Vec<f32>> {
    if from.d_anchor() != to.d_anchor() {
        return Err(bad("models were calibrated to different anchor widths"));
    }
    to.from_anchor(&from.to_anchor(h)?)
}
