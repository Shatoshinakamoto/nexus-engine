// =============================================================================
// File: crates/nexus-mesh/src/anchor.rs
// Purpose: Cross-model skill translation over the mesh (encyclopedia CAP-229). Knowledge is
//          shared in two architecture-independent forms: (1) verified dataset rows and engram
//          claims (already model-free, store.rs), and (2) micro-cells expressed in a Universal
//          Anchor Subspace of d_anchor = 512 dimensions. Each node fits, once per local model,
//          two ridge-regularised linear maps from a shared set of anchor prompts: hidden -> anchor
//          (export) and anchor -> hidden (import). A skill direction learned on a large server
//          model is exported to anchor space, sent as an anchor cell (512 f32 = 2 KiB, inside a
//          4 KiB cell), and imported into a small laptop model of a different width.
// Inputs:  paired hidden states of the local model on the shared anchor prompts; anchor cells
//          from peers (untrusted bytes, validated: length, finite values).
// Outputs: [`AnchorMap`] per model; translated direction vectors; anchor cell bytes.
// Security controls: CWE-20 validation of every decoded float (finite) and size; CWE-400 caps on
//          dimensions (hidden <= 16 384, anchors <= 8 192); deterministic maths, no unsafe code.
// Dependencies: none (dense Cholesky solve written out below; numerical, not cryptographic).
// =============================================================================

use crate::{MeshError, Result};

/// Anchor subspace width.
pub const D_ANCHOR: usize = 512;
/// Largest hidden width accepted.
pub const MAX_HIDDEN: usize = 16_384;
/// Most anchor prompts used in a fit.
pub const MAX_ANCHORS: usize = 8_192;

/// Row-major dense matrix.
#[derive(Debug, Clone, PartialEq)]
pub struct Mat {
    /// Rows.
    pub r: usize,
    /// Columns.
    pub c: usize,
    /// Data.
    pub d: Vec<f64>,
}

impl Mat {
    /// Zero matrix.
    pub fn zeros(r: usize, c: usize) -> Self {
        Self {
            r,
            c,
            d: vec![0.0; r * c],
        }
    }
    fn at(&self, i: usize, j: usize) -> f64 {
        self.d[i * self.c + j]
    }
    /// self^T * other.
    fn tmul(&self, o: &Mat) -> Mat {
        let mut m = Mat::zeros(self.c, o.c);
        for k in 0..self.r {
            for i in 0..self.c {
                let a = self.at(k, i);
                if a == 0.0 {
                    continue;
                }
                let row = &o.d[k * o.c..(k + 1) * o.c];
                let out = &mut m.d[i * o.c..(i + 1) * o.c];
                for (x, y) in out.iter_mut().zip(row) {
                    *x += a * y;
                }
            }
        }
        m
    }
}

/// Solves (X^T X + lambda I) W = X^T Y for W (X: n x p, Y: n x q) by Cholesky.
/// Errors: `anchor_shape`, `anchor_singular`.
pub fn ridge(x: &Mat, y: &Mat, lambda: f64) -> Result<Mat> {
    if x.r != y.r || x.r == 0 {
        return Err(MeshError("anchor_shape"));
    }
    let mut a = x.tmul(x);
    for i in 0..a.r {
        a.d[i * a.c + i] += lambda;
    }
    let b = x.tmul(y);
    let p = a.r;
    // Cholesky A = L L^T (in place, lower).
    let mut l = vec![0.0f64; p * p];
    for i in 0..p {
        for j in 0..=i {
            let mut s = a.d[i * p + j];
            for k in 0..j {
                s -= l[i * p + k] * l[j * p + k];
            }
            if i == j {
                if s <= 0.0 {
                    return Err(MeshError("anchor_singular"));
                }
                l[i * p + i] = s.sqrt();
            } else {
                l[i * p + j] = s / l[j * p + j];
            }
        }
    }
    let q = b.c;
    let mut w = Mat::zeros(p, q);
    for col in 0..q {
        // forward L z = b
        let mut z = vec![0.0; p];
        for i in 0..p {
            let mut s = b.d[i * q + col];
            for k in 0..i {
                s -= l[i * p + k] * z[k];
            }
            z[i] = s / l[i * p + i];
        }
        // back L^T w = z
        for i in (0..p).rev() {
            let mut s = z[i];
            for k in i + 1..p {
                s -= l[k * p + i] * w.d[k * q + col];
            }
            w.d[i * q + col] = s / l[i * p + i];
        }
    }
    Ok(w)
}

/// Per-model maps between hidden space and the anchor subspace.
#[derive(Debug, Clone)]
pub struct AnchorMap {
    /// Hidden width.
    pub hidden: usize,
    /// hidden -> anchor (hidden x 512).
    pub to_anchor: Mat,
    /// anchor -> hidden (512 x hidden).
    pub from_anchor: Mat,
}

impl AnchorMap {
    /// Fits both maps from the model's hidden states `h` (n x hidden) on the shared anchor
    /// prompts and the shared anchor coordinates `e` (n x 512).
    /// Errors: `anchor_shape`, `anchor_singular`, `anchor_too_large`.
    pub fn fit(h: &Mat, e: &Mat, lambda: f64) -> Result<Self> {
        if e.c != D_ANCHOR || h.r != e.r {
            return Err(MeshError("anchor_shape"));
        }
        if h.c > MAX_HIDDEN || h.r > MAX_ANCHORS {
            return Err(MeshError("anchor_too_large"));
        }
        Ok(Self {
            hidden: h.c,
            to_anchor: ridge(h, e, lambda)?,
            from_anchor: ridge(e, h, lambda)?,
        })
    }

    /// Projects a hidden-space direction into the anchor subspace.
    pub fn export(&self, v: &[f64]) -> Result<Vec<f64>> {
        if v.len() != self.hidden {
            return Err(MeshError("anchor_shape"));
        }
        Ok((0..D_ANCHOR)
            .map(|j| {
                v.iter()
                    .enumerate()
                    .map(|(i, x)| x * self.to_anchor.at(i, j))
                    .sum()
            })
            .collect())
    }

    /// Lifts an anchor-space direction into this model's hidden space.
    pub fn import(&self, u: &[f64]) -> Result<Vec<f64>> {
        if u.len() != D_ANCHOR {
            return Err(MeshError("anchor_shape"));
        }
        Ok((0..self.hidden)
            .map(|j| {
                u.iter()
                    .enumerate()
                    .map(|(i, x)| x * self.from_anchor.at(i, j))
                    .sum()
            })
            .collect())
    }
}

/// Encodes an anchor vector as a 4 KiB cell (512 f32 little-endian + zero padding).
pub fn to_cell(u: &[f64]) -> Result<Vec<u8>> {
    if u.len() != D_ANCHOR || u.iter().any(|x| !x.is_finite()) {
        return Err(MeshError("anchor_cell"));
    }
    let mut b: Vec<u8> = u.iter().flat_map(|x| (*x as f32).to_le_bytes()).collect();
    b.resize(crate::skill::CELL_BYTES, 0);
    Ok(b)
}

/// Decodes an anchor cell. Errors: `anchor_cell` (wrong size, non-zero padding, non-finite).
pub fn from_cell(b: &[u8]) -> Result<Vec<f64>> {
    if b.len() != crate::skill::CELL_BYTES || b[D_ANCHOR * 4..].iter().any(|x| *x != 0) {
        return Err(MeshError("anchor_cell"));
    }
    let v: Vec<f64> = b[..D_ANCHOR * 4]
        .chunks(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]) as f64)
        .collect();
    if v.iter().any(|x| !x.is_finite()) {
        return Err(MeshError("anchor_cell"));
    }
    Ok(v)
}

/// Cosine similarity.
pub fn cosine(a: &[f64], b: &[f64]) -> f64 {
    let d: f64 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    let na: f64 = a.iter().map(|x| x * x).sum::<f64>().sqrt();
    let nb: f64 = b.iter().map(|x| x * x).sum::<f64>().sqrt();
    if na == 0.0 || nb == 0.0 {
        0.0
    } else {
        d / (na * nb)
    }
}
