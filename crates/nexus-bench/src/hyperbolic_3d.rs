// =============================================================================
// File: crates/nexus-bench/src/hyperbolic_3d.rs
// Purpose: Section A-4 / MATH-3D-01 — 3D fractal, Riemann-sphere stereographic
//          projection, Poincaré-ball hyperbolic distance, and 3D Morton Z-order
//          indexing primitives for low-compute hierarchical retrieval and 3D
//          telemetry visualization (no transfinite pseudoscience; finite checked
//          IEEE-754 approximations only).
// Security controls:
//   - CWE-20 / CWE-369 / CWE-754: rejects non-finite coordinates, clamps/checks
//     Poincaré ball radius < 1.0 to avoid division by zero, caps iteration counts.
// Dependencies: Rust standard library only.
// =============================================================================

//! Hyperbolic 3D geometry, Riemann-sphere projection, bounded Mandelbulb distance
//! estimator, and Morton Z-order spatial indexing (`MATH-3D-01`).

use std::fmt;

/// Maximum Euclidean norm allowed inside the open Poincaré ball (`||x|| < 1`).
pub const POINCARE_MAX_NORM: f64 = 1.0 - 1e-6;
/// Hard cap on Mandelbulb escape iterations (`CWE-400`).
pub const MANDELBULB_MAX_ITER_CAP: u32 = 128;

/// Error returned for invalid hyperbolic or 3D fractal parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeometryError {
    NonFinite,
    OutsideUnitBall,
    InvalidParameter(&'static str),
}

impl fmt::Display for GeometryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonFinite => write!(f, "non-finite coordinate"),
            Self::OutsideUnitBall => write!(f, "point must lie strictly inside the unit ball"),
            Self::InvalidParameter(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for GeometryError {}

fn norm_sq_3(p: [f64; 3]) -> Result<f64, GeometryError> {
    if !p.iter().all(|v| v.is_finite()) {
        return Err(GeometryError::NonFinite);
    }
    Ok(p[0] * p[0] + p[1] * p[1] + p[2] * p[2])
}

/// Hyperbolic distance in the 3D Poincaré ball model `B^3`:
/// `arcosh(1 + 2 * ||u - v||^2 / ((1 - ||u||^2) * (1 - ||v||^2)))`.
///
/// Well-suited for embedding trees, taxonomies, and hierarchical knowledge graphs
/// with exponentially lower distortion than Euclidean space at low dimension.
pub fn poincare_distance_3d(u: [f64; 3], v: [f64; 3]) -> Result<f64, GeometryError> {
    let nu = norm_sq_3(u)?;
    let nv = norm_sq_3(v)?;
    if nu > POINCARE_MAX_NORM * POINCARE_MAX_NORM || nv > POINCARE_MAX_NORM * POINCARE_MAX_NORM {
        return Err(GeometryError::OutsideUnitBall);
    }
    let dx = u[0] - v[0];
    let dy = u[1] - v[1];
    let dz = u[2] - v[2];
    let diff_sq = dx * dx + dy * dy + dz * dz;
    let denom = (1.0 - nu) * (1.0 - nv);
    let arg = (1.0 + 2.0 * diff_sq / denom).max(1.0);
    let d = arg.acosh();
    if !d.is_finite() {
        return Err(GeometryError::NonFinite);
    }
    Ok(d)
}

/// Maps the extended complex plane `(x, y)` onto the unit Riemann sphere `S^2`
/// via stereographic projection from the north pole `(0, 0, 1)`.
pub fn stereographic_to_sphere(x: f64, y: f64) -> Result<[f64; 3], GeometryError> {
    if !x.is_finite() || !y.is_finite() {
        return Err(GeometryError::NonFinite);
    }
    let r2 = x * x + y * y;
    let denom = r2 + 1.0;
    Ok([(2.0 * x) / denom, (2.0 * y) / denom, (r2 - 1.0) / denom])
}

/// Inverse stereographic projection from `S^2 \ {(0, 0, 1)}` back to `(x, y)`.
pub fn sphere_to_stereographic(p: [f64; 3]) -> Result<[f64; 2], GeometryError> {
    let n2 = norm_sq_3(p)?;
    if (n2 - 1.0).abs() > 1e-4 {
        return Err(GeometryError::InvalidParameter(
            "point must lie on unit sphere",
        ));
    }
    let denom = 1.0 - p[2];
    if denom.abs() < 1e-9 {
        return Err(GeometryError::InvalidParameter(
            "north pole maps to infinity",
        ));
    }
    Ok([p[0] / denom, p[1] / denom])
}

/// Bounded Mandelbulb distance estimator for 3D fractal visualization / raymarching.
///
/// Uses triplex spherical power iteration with capped steps (`<= MANDELBULB_MAX_ITER_CAP`).
pub fn mandelbulb_de(p: [f64; 3], power: f64, max_iter: u32) -> Result<f64, GeometryError> {
    let _ = norm_sq_3(p)?;
    if !power.is_finite() || power < 2.0 || power > 16.0 {
        return Err(GeometryError::InvalidParameter("power must be in [2, 16]"));
    }
    let iters = max_iter.clamp(1, MANDELBULB_MAX_ITER_CAP);
    let mut z = p;
    let mut dr = 1.0f64;
    let mut r = 0.0f64;
    for _ in 0..iters {
        r = (z[0] * z[0] + z[1] * z[1] + z[2] * z[2]).sqrt();
        if !r.is_finite() {
            return Err(GeometryError::NonFinite);
        }
        if r > 2.0 {
            break;
        }
        if r < 1e-12 {
            // Origin stays fixed; derivative grows to 0 -> strictly inside set.
            return Ok(0.0);
        }
        let theta = (z[2] / r).clamp(-1.0, 1.0).acos();
        let phi = z[1].atan2(z[0]);
        dr = r.powf(power - 1.0) * power * dr + 1.0;
        let zr = r.powf(power);
        let nt = theta * power;
        let np = phi * power;
        z = [
            zr * nt.sin() * np.cos() + p[0],
            zr * nt.sin() * np.sin() + p[1],
            zr * nt.cos() + p[2],
        ];
    }
    if r <= 1e-12 || dr <= 0.0 {
        return Ok(0.0);
    }
    let de = 0.5 * r.ln() * r / dr;
    Ok(if de.is_finite() { de.max(0.0) } else { 0.0 })
}

fn split_by_3(x: u32) -> u64 {
    // Keep lower 21 bits so 3 * 21 = 63 bits fit cleanly in u64.
    let mut v = (x & 0x1f_ffff) as u64;
    v = (v | (v << 32)) & 0x001f_0000_0000_ffff;
    v = (v | (v << 16)) & 0x001f_0000_ff00_00ff;
    v = (v | (v << 8)) & 0x100f_00f0_0f00_f00f;
    v = (v | (v << 4)) & 0x10c3_0c30_c30c_30c3;
    (v | (v << 2)) & 0x1249_2492_4924_9249
}

fn compact_by_3(mut v: u64) -> u32 {
    v &= 0x1249_2492_4924_9249;
    v = (v ^ (v >> 2)) & 0x10c3_0c30_c30c_30c3;
    v = (v ^ (v >> 4)) & 0x100f_00f0_0f00_f00f;
    v = (v ^ (v >> 8)) & 0x001f_0000_ff00_00ff;
    v = (v ^ (v >> 16)) & 0x001f_0000_0000_ffff;
    ((v ^ (v >> 32)) & 0x1f_ffff) as u32
}

/// Encodes 21-bit `(x, y, z)` coordinates into a 63-bit 3D Morton (Z-order) index
/// for cache-coherent spatial tile storage (`fourth-mode-gpu-texture-tensor.md`).
pub fn morton_encode_3d(x: u32, y: u32, z: u32) -> u64 {
    split_by_3(x) | (split_by_3(y) << 1) | (split_by_3(z) << 2)
}

/// Decodes a 63-bit 3D Morton index back into 21-bit `(x, y, z)` coordinates.
pub fn morton_decode_3d(code: u64) -> (u32, u32, u32) {
    (
        compact_by_3(code),
        compact_by_3(code >> 1),
        compact_by_3(code >> 2),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poincare_metric_and_guards() {
        let o = [0.0, 0.0, 0.0];
        let a = [0.2, 0.1, -0.1];
        let b = [0.5, -0.2, 0.1];
        assert!(poincare_distance_3d(a, a).unwrap().abs() < 1e-12);
        let d_ab = poincare_distance_3d(a, b).unwrap();
        let d_ba = poincare_distance_3d(b, a).unwrap();
        assert!((d_ab - d_ba).abs() < 1e-12);
        assert!(
            d_ab <= poincare_distance_3d(a, o).unwrap()
                + poincare_distance_3d(o, b).unwrap()
                + 1e-12
        );
        // Hyperbolic boundary expansion: equal Euclidean step near boundary is much farther than near origin.
        let near = poincare_distance_3d([0.0, 0.0, 0.0], [0.1, 0.0, 0.0]).unwrap();
        let far = poincare_distance_3d([0.85, 0.0, 0.0], [0.95, 0.0, 0.0]).unwrap();
        assert!(
            far > near * 5.0,
            "expected hyperbolic expansion: far={far} near={near}"
        );
        assert_eq!(
            poincare_distance_3d([1.0, 0.0, 0.0], o),
            Err(GeometryError::OutsideUnitBall)
        );
        assert_eq!(
            poincare_distance_3d([f64::NAN, 0.0, 0.0], o),
            Err(GeometryError::NonFinite)
        );
    }

    #[test]
    fn riemann_stereographic_round_trip() {
        for (x, y) in [(0.0, 0.0), (1.0, 0.0), (-2.5, 3.25), (10.0, -4.0)] {
            let s = stereographic_to_sphere(x, y).unwrap();
            let norm = (s[0] * s[0] + s[1] * s[1] + s[2] * s[2]).sqrt();
            assert!((norm - 1.0).abs() < 1e-12, "not on S^2: norm={norm}");
            let back = sphere_to_stereographic(s).unwrap();
            assert!((back[0] - x).abs() < 1e-9 && (back[1] - y).abs() < 1e-9);
        }
        assert!(sphere_to_stereographic([0.0, 0.0, 1.0]).is_err());
        assert_eq!(
            stereographic_to_sphere(f64::INFINITY, 0.0),
            Err(GeometryError::NonFinite)
        );
    }

    #[test]
    fn mandelbulb_interior_exterior_and_morton_round_trip() {
        assert_eq!(mandelbulb_de([0.0, 0.0, 0.0], 8.0, 16).unwrap(), 0.0);
        assert!(mandelbulb_de([3.0, 0.0, 0.0], 8.0, 16).unwrap() > 0.5);
        assert!(mandelbulb_de([0.0, 0.0, 0.0], 1.0, 16).is_err());
        for (x, y, z) in [
            (0, 0, 0),
            (1, 2, 3),
            (1023, 2047, 511),
            (0x1f_ffff, 0x0a_5555, 0x15_aaaa),
        ] {
            assert_eq!(morton_decode_3d(morton_encode_3d(x, y, z)), (x, y, z));
        }
    }
}
