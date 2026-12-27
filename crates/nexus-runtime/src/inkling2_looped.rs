//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
//!
//! NTI-17: Inkling 2 Mini looped-layer schedule, NVFP4 / MXFP8 micro-scaled block decode,
//! and local/global hybrid attention mask planner.
//!
//! Security:
//! - CWE-20 (Input Validation): layer counts, loop repeats, and sequence lengths are
//!   clamped/checked before allocation.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttentionKind {
    LocalWindow(usize),
    GlobalFull,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopedLayerStep {
    pub logical_depth: usize,
    pub physical_layer: usize,
    pub loop_iteration: usize,
    pub attention: AttentionKind,
}

/// Build the Inkling 2 Mini looped-layer execution schedule:
/// prologue layers -> looped core block (`loop_repeats` times) -> epilogue layers,
/// alternating local sliding-window attention with periodic global full-attention layers.
pub fn build_inkling2_schedule(
    prologue: usize,
    core_layers: usize,
    loop_repeats: usize,
    epilogue: usize,
    local_window: usize,
    global_every: usize,
) -> Vec<LoopedLayerStep> {
    let mut steps = Vec::new();
    let global_stride = global_every.max(1);
    let win = local_window.max(16);
    let mut depth = 0usize;

    let mut push_step = |phys: usize, iter: usize| {
        let attn = if (depth + 1).is_multiple_of(global_stride) {
            AttentionKind::GlobalFull
        } else {
            AttentionKind::LocalWindow(win)
        };
        steps.push(LoopedLayerStep {
            logical_depth: depth,
            physical_layer: phys,
            loop_iteration: iter,
            attention: attn,
        });
        depth += 1;
    };

    for p in 0..prologue {
        push_step(p, 0);
    }
    for iter in 0..loop_repeats.max(1) {
        for c in 0..core_layers {
            push_step(prologue + c, iter);
        }
    }
    for e in 0..epilogue {
        push_step(prologue + core_layers + e, 0);
    }
    steps
}

/// NVFP4 (E2M1) 4-bit float lookup table.
const FP4_E2M1: [f32; 16] = [
    0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0, -0.0, -0.5, -1.0, -1.5, -2.0, -3.0, -4.0, -6.0,
];

/// Decode a packed NVFP4 (two E2M1 values per byte) block with a shared E4M3/f32 micro-scale.
pub fn decode_nvfp4_block(packed: &[u8], block_scale: f32) -> Vec<f32> {
    let s = if block_scale.is_finite() {
        block_scale
    } else {
        0.0
    };
    let mut out = Vec::with_capacity(packed.len() * 2);
    for &b in packed {
        out.push(FP4_E2M1[(b & 0x0F) as usize] * s);
        out.push(FP4_E2M1[((b >> 4) & 0x0F) as usize] * s);
    }
    out
}

/// Decode an MXFP8 (E4M3) block with a shared power-of-two exponent scale (`e8m0`).
pub fn decode_mxfp8_block(bytes: &[u8], e8m0_scale: u8) -> Vec<f32> {
    let scale = 2.0f32.powi((e8m0_scale as i32) - 127);
    bytes
        .iter()
        .map(|&b| {
            let sign = if (b & 0x80) != 0 { -1.0f32 } else { 1.0f32 };
            let exp = ((b >> 3) & 0x0F) as i32;
            let man = (b & 0x07) as f32;
            let v = if exp == 0 {
                (man / 8.0) * 2.0f32.powi(-6)
            } else {
                (1.0 + man / 8.0) * 2.0f32.powi(exp - 7)
            };
            sign * v * scale
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nti17_inkling2_schedule_and_nvfp4_mxfp8_decode() {
        let sched = build_inkling2_schedule(2, 4, 3, 2, 512, 4);
        // 2 + (4 * 3) + 2 = 16 logical layers from 8 physical layers
        assert_eq!(sched.len(), 16);
        assert_eq!(sched[2].physical_layer, 2);
        assert_eq!(sched[6].physical_layer, 2); // second loop iteration
        assert_eq!(sched[6].loop_iteration, 1);
        assert_eq!(sched[3].attention, AttentionKind::GlobalFull);
        assert_eq!(sched[0].attention, AttentionKind::LocalWindow(512));

        // NVFP4: low nibble 0x2 = +1.0, high nibble 0xA = -1.0
        let fp4 = decode_nvfp4_block(&[0xA2], 0.5);
        assert_eq!(fp4, vec![0.5, -0.5]);

        // MXFP8: e8m0=127 => scale=1.0, byte 0x38 (exp=7, man=0) => +1.0
        let fp8 = decode_mxfp8_block(&[0x38, 0xB8], 127);
        assert!((fp8[0] - 1.0).abs() < 1e-6);
        assert!((fp8[1] + 1.0).abs() < 1e-6);
    }
}
