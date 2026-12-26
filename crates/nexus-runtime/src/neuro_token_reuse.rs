// =============================================================================
// File: crates/nexus-runtime/src/neuro_token_reuse.rs
// Purpose: Neuro-Synaptic plan task NNS-11 (docs/roadmap/NEURO-SYNAPTIC-PLAN.md), patch-level reuse INSIDE the
//          SigLIP vision encoder (Gemma 3, SmolVLM / Idefics3). Whole-frame reuse (`neuro_frame_reuse.rs`) only helps
//          when a frame is almost identical everywhere; in a video with a static camera most patches stay the same
//          while a few change. This keeps, per encoder layer, the last frame's per-patch input, keys, values and
//          output. In the next frame of the same size, each layer recomputes Q/K/V only for patches whose block
//          input moved by more than a relative tolerance, runs attention and the output projection for every patch
//          (so a change anywhere still reaches every patch), then recomputes the MLP only for patches whose MLP input
//          moved (an "eventful transformer" style pair of gates). Approximate: small moves below the tolerance are
//          ignored.
// Inputs/Outputs: per-layer row blocks from `vision_gemma3.rs`; outputs which rows to recompute and the stored rows.
// Trust boundaries: pictures are client input, but only the encoder's own activations are stored (CWE-345). The
//          setting comes from the operator's environment or an engine call, never from a request.
// Security controls:
//   - NNS-SR-1: off by default; `NEXUS_NNS_TOKEN_REUSE` accepts only a number in 0.001..=1 (CWE-20); anything else
//     leaves it off with one warning (NNS-SR-2).
//   - CWE-400: the state is capped at `MAX_STATE_BYTES`; an encoder whose state would exceed it runs without reuse.
//     One frame of state per encoder only.
//   - CWE-200 / CWE-208: activations of the last picture stay in RAM until the next picture or until reuse is turned
//     off; never written anywhere. A reused frame answers faster, which reveals that a similar picture came just
//     before, so keep it off on a server shared between users (same as NNS-4 and frame reuse).
// Dependencies: std only.
// =============================================================================

/// Environment variable read when the vision encoder is built.
pub const ENV_TOKEN_REUSE: &str = "NEXUS_NNS_TOKEN_REUSE";
/// Smallest accepted relative tolerance.
pub const MIN_TOLERANCE: f32 = 0.001;
/// Largest accepted relative tolerance.
pub const MAX_TOLERANCE: f32 = 1.0;
/// Largest per-encoder state (bytes): six row blocks per layer.
pub const MAX_STATE_BYTES: usize = 4 << 30;

/// Parses a tolerance: `off`/empty is `None`, else a finite number in `MIN_TOLERANCE..=MAX_TOLERANCE` (the
/// relative L2 change of a patch's input that makes a layer recompute it).
///
/// # Errors
/// Any other text or a value out of range (CWE-20).
pub fn parse_tolerance(text: &str) -> Result<Option<f32>, String> {
    let t = text.trim();
    if t.len() > 16 {
        return Err("token reuse setting is too long".into());
    }
    if t.is_empty() || t.eq_ignore_ascii_case("off") {
        return Ok(None);
    }
    match t.parse::<f32>() {
        Ok(x) if x.is_finite() && (MIN_TOLERANCE..=MAX_TOLERANCE).contains(&x) => Ok(Some(x)),
        _ => Err(format!(
            "token reuse tolerance must be off or {MIN_TOLERANCE} to {MAX_TOLERANCE}"
        )),
    }
}

/// Reads [`ENV_TOKEN_REUSE`]; an invalid value leaves reuse off with one warning (fail safe, NNS-SR-2). Always off in
/// ephemeral mode, which keeps no picture data between requests (CWE-524).
pub fn tolerance_from_env() -> Option<f32> {
    if crate::fourth_mode_assurance::ephemeral_mode_enabled() {
        return None;
    }
    match std::env::var(ENV_TOKEN_REUSE) {
        Ok(v) => parse_tolerance(&v).unwrap_or_else(|e| {
            eprintln!("[nexus-runtime] {ENV_TOKEN_REUSE} ignored, token reuse stays off: {e}");
            None
        }),
        Err(_) => None,
    }
}

/// State bytes for `layers` layers of `n` patches of width `h` (None on overflow).
pub fn state_bytes(layers: usize, n: usize, h: usize) -> Option<usize> {
    layers
        .checked_mul(6)?
        .checked_mul(n)?
        .checked_mul(h)?
        .checked_mul(4)
}

/// One layer's stored rows, each `n * h` floats, row-major.
#[derive(Clone)]
pub struct LayerState {
    /// The block input each patch had when its Q/K/V were last recomputed (reference for gate 1).
    pub input: Vec<f32>,
    /// Queries, keys and values (after the projections, before the head split).
    pub q: Vec<f32>,
    pub k: Vec<f32>,
    pub v: Vec<f32>,
    /// The MLP input each patch had when its MLP was last recomputed (reference for gate 2), and that MLP output.
    pub mlp_in: Vec<f32>,
    pub mlp_out: Vec<f32>,
}

/// The last frame's state of one encoder.
pub struct TokenState {
    pub n: usize,
    pub h: usize,
    pub layers: Vec<LayerState>,
}

/// Counters (numbers only).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct TokenReuseStats {
    /// Frames encoded with a stored state available.
    pub reuse_frames: u64,
    /// Frames encoded in full (first frame, size change, or reuse off).
    pub full_frames: u64,
    /// Gated rows (Q/K/V and MLP, per patch and layer) recomputed and kept, over all reuse frames.
    pub rows_recomputed: u64,
    pub rows_kept: u64,
}

/// Indices of rows whose input moved by more than `tol` relative L2 from the reference. A zero reference row
/// counts as changed when the new row is non-zero.
pub fn changed_rows(x: &[f32], reference: &[f32], h: usize, tol: f32) -> Vec<usize> {
    debug_assert_eq!(x.len(), reference.len());
    let t2 = tol * tol;
    x.chunks_exact(h)
        .zip(reference.chunks_exact(h))
        .enumerate()
        .filter_map(|(i, (a, r))| {
            let (mut d, mut m) = (0.0f32, 0.0f32);
            for (p, q) in a.iter().zip(r) {
                d += (p - q) * (p - q);
                m += q * q;
            }
            // Not-finite differences count as changed so they are recomputed, never silently kept (CWE-754).
            let within = matches!(
                d.partial_cmp(&(t2 * m)),
                Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
            );
            (!within || (m == 0.0 && d > 0.0)).then_some(i)
        })
        .collect()
}

/// Copies rows `idx` of `src` (`h` wide) into a new dense block.
pub fn gather(src: &[f32], idx: &[usize], h: usize) -> Vec<f32> {
    let mut out = Vec::with_capacity(idx.len() * h);
    for &i in idx {
        out.extend_from_slice(&src[i * h..(i + 1) * h]);
    }
    out
}

/// Writes the dense block `rows` back into rows `idx` of `dst`.
pub fn scatter(dst: &mut [f32], idx: &[usize], rows: &[f32], h: usize) {
    for (j, &i) in idx.iter().enumerate() {
        dst[i * h..(i + 1) * h].copy_from_slice(&rows[j * h..(j + 1) * h]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tolerance_grammar_is_strict() {
        assert_eq!(parse_tolerance("off").unwrap(), None);
        assert_eq!(parse_tolerance("").unwrap(), None);
        assert_eq!(parse_tolerance("0.05").unwrap(), Some(0.05));
        for bad in [
            "0",
            "2",
            "nan",
            "inf",
            "-0.1",
            "0.05x",
            "0.0000000000000001",
        ] {
            assert!(parse_tolerance(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn changed_rows_use_relative_distance_and_catch_nan() {
        let r = vec![1.0, 0.0, 10.0, 0.0, 0.0, 0.0];
        let x = vec![1.05, 0.0, 10.5, 0.0, 0.0, 1.0];
        assert_eq!(changed_rows(&x, &r, 2, 0.1), vec![2]);
        assert_eq!(changed_rows(&x, &r, 2, 0.01), vec![0, 1, 2]);
        let x = vec![f32::NAN, 0.0, 10.0, 0.0, 0.0, 0.0];
        assert_eq!(changed_rows(&x, &r, 2, 0.5), vec![0]);
    }

    #[test]
    fn gather_and_scatter_round_trip() {
        let src: Vec<f32> = (0..12).map(|v| v as f32).collect();
        let g = gather(&src, &[2, 0], 3);
        assert_eq!(g, vec![6.0, 7.0, 8.0, 0.0, 1.0, 2.0]);
        let mut d = vec![0.0; 12];
        scatter(&mut d, &[2, 0], &g, 3);
        assert_eq!(&d[6..9], &[6.0, 7.0, 8.0]);
        assert_eq!(&d[0..3], &[0.0, 1.0, 2.0]);
        assert_eq!(state_bytes(2, 3, 4), Some(576));
        assert_eq!(state_bytes(usize::MAX, 2, 2), None);
    }
}
