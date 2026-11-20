// =============================================================================
// File: crates/nexus-runtime/src/structured_ffn.rs
// Purpose: Experimental selected-neuron F32 SwiGLU block on borrowed tensors.
// Security: Validates shape, arithmetic, selection and offsets before mutation
//           (CWE-20, CWE-125, CWE-190, CWE-400).
// =============================================================================

//! Research-only structured sparse FFN primitive. This is not model inference,
//! training, a memory residency guarantee, or a quality-preserving conversion.

use crate::sharding::{plan_row_shards, select_top_k_shards, RowEncoding, MAX_TENSOR_SHARDS};

/// Borrowed F32 row-major projection matrices, with no biases or residuals.
#[derive(Debug)]
pub struct F32SwiGlu<'a> {
    /// Input dimension.
    pub input_width: usize,
    /// Intermediate neuron count (gate/up rows and down columns).
    pub intermediate_width: usize,
    /// Output dimension.
    pub output_width: usize,
    /// Gate matrix `[intermediate_width, input_width]`.
    pub gate: &'a [f32],
    /// Up matrix `[intermediate_width, input_width]`.
    pub up: &'a [f32],
    /// Down matrix `[output_width, intermediate_width]`.
    pub down: &'a [f32],
}

/// Logical work for this FFN only, excluding router, attention and other layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedFfnWork {
    /// Number of selected neuron shards.
    pub selected_shards: usize,
    /// Number of unselected neuron shards.
    pub skipped_shards: usize,
    /// Count of selected intermediate neurons.
    pub active_neurons: usize,
    /// Matrix elements evaluated in all three projections.
    pub evaluated_weight_elements: usize,
    /// Matrix elements in all three projections without skipping.
    pub total_weight_elements: usize,
}

/// F32 linear per-input router with one score per FFN shard.
/// Its weights must be trained or otherwise supplied by the caller; this type
/// does not train, validate quality, or define how a model stores the router.
#[derive(Debug, Clone, Copy)]
pub struct F32ShardRouter<'a> {
    /// Input feature count, matching the FFN input width.
    pub input_width: usize,
    /// Number of FFN neuron shards, at most `MAX_TENSOR_SHARDS`.
    pub shard_count: usize,
    /// Row-major scoring weights `[shard_count, input_width]`.
    pub weights: &'a [f32],
    /// Optional one bias per shard.
    pub biases: Option<&'a [f32]>,
}

/// Accounting for a single routed FFN operation, not a whole-model metric.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedFfnWork {
    /// Shards selected in descending score order with deterministic ties.
    pub selected_shards: Vec<usize>,
    /// Router matrix multiplications and accumulations (one per weight).
    pub router_multiply_accumulates: usize,
    /// Number of router bias values read, zero when no biases are provided.
    pub router_bias_values: usize,
    /// Logical selected FFN work, excluding other model components.
    pub ffn: SelectedFfnWork,
}

/// Score shards from this input, choose deterministic top-k and execute the
/// selected matching gate/up rows and down columns. The router weights are
/// provided by the caller; there is no router training or quality guarantee.
///
/// This experimental F32 path reads borrowed whole matrix slices and does not
/// enforce an RSS budget, load one physical shard, or invoke `NexusEngine`.
/// Router overhead is reported separately and all routing weights are read.
/// Rejects invalid or non-finite router inputs/scores before modifying output;
/// the selected FFN validates its own tensor layout before modifying output.
///
/// # Security
/// Bounds score allocation and validates dimensions and float inputs/scores
/// (CWE-20/125/190/400).
pub fn routed_swiglu_ffn(
    ffn: &F32SwiGlu<'_>,
    router: &F32ShardRouter<'_>,
    x: &[f32],
    output: &mut [f32],
    top_k: usize,
) -> Result<RoutedFfnWork, &'static str> {
    if router.input_width == 0
        || router.input_width != ffn.input_width
        || x.len() != router.input_width
        || router.shard_count == 0
        || router.shard_count > MAX_TENSOR_SHARDS
        || router.shard_count > ffn.intermediate_width
        || top_k == 0
        || top_k > router.shard_count
    {
        return Err("invalid router dimensions or selection budget");
    }
    let count = router
        .shard_count
        .checked_mul(router.input_width)
        .ok_or("router dimension overflow")?;
    if router.weights.len() != count || router.biases.is_some_and(|b| b.len() != router.shard_count)
    {
        return Err("router weight or bias shape mismatch");
    }
    if x.iter().any(|x| !x.is_finite()) {
        return Err("router input must be finite");
    }
    let mut scores = Vec::with_capacity(router.shard_count);
    for (index, row) in router.weights.chunks_exact(router.input_width).enumerate() {
        let mut score = router.biases.map_or(0.0, |bias| bias[index]);
        for (&weight, &value) in row.iter().zip(x) {
            score += weight * value;
        }
        scores.push(score);
    }
    let selected = select_top_k_shards(&scores, top_k)?;
    let work = selected_swiglu_ffn(ffn, x, output, router.shard_count, &selected)?;
    Ok(RoutedFfnWork {
        selected_shards: selected,
        router_multiply_accumulates: count,
        router_bias_values: router.biases.map_or(0, |b| b.len()),
        ffn: work,
    })
}

/// Evaluate a selected-neuron SwiGLU FFN, keeping corresponding gate/up rows
/// and down columns together. Selection is supplied by the caller, not learned.
///
/// Computes only selected weights, accumulating the down projection as neurons
/// are processed. The output matches a dense SwiGLU with the *unselected
/// intermediate activations set to zero*, up to floating-point order. Selecting
/// all neurons approximates the corresponding dense block. It does NOT imply
/// equality to an unmasked dense model or retain its quality when skipping.
///
/// Borrowing slices does not enforce resident-memory or physical I/O limits;
/// down columns are strided in row-major storage. Inputs, output, routing,
/// floating-point math, mapping pages and allocator/OS cache are not budgeted.
/// This prototype is not connected to `NexusEngine` or any safetensors reader.
///
/// # Security
/// Rejects malformed shapes, duplicate/out-of-range shard IDs and arithmetic
/// overflows before modifying `output` (CWE-20/125/190/400).
pub fn selected_swiglu_ffn(
    weights: &F32SwiGlu<'_>,
    x: &[f32],
    output: &mut [f32],
    shards: usize,
    selected: &[usize],
) -> Result<SelectedFfnWork, &'static str> {
    let (i, h, o) = (
        weights.input_width,
        weights.intermediate_width,
        weights.output_width,
    );
    if i == 0 || h == 0 || o == 0 || x.len() != i || output.len() != o {
        return Err("invalid FFN dimensions or activation length");
    }
    let gate_len = h.checked_mul(i).ok_or("FFN dimension overflow")?;
    let down_len = o.checked_mul(h).ok_or("FFN dimension overflow")?;
    let tensor_bytes = gate_len.checked_mul(4).ok_or("FFN byte length overflow")?;
    if weights.gate.len() != gate_len
        || weights.up.len() != gate_len
        || weights.down.len() != down_len
    {
        return Err("FFN projection shape mismatch");
    }
    let plan = plan_row_shards(h, i, RowEncoding::F32, tensor_bytes, shards, 1)?;
    if selected.is_empty() || selected.len() > shards {
        return Err("invalid shard selection count");
    }
    let mut active = vec![false; shards];
    for &shard in selected {
        if shard >= shards || active[shard] {
            return Err("duplicate or out-of-range shard ID");
        }
        active[shard] = true;
    }
    let active_neurons: usize = plan
        .iter()
        .filter(|s| active[s.index])
        .map(|s| s.row_end - s.row_start)
        .sum();
    let weights_per_neuron = i
        .checked_mul(2)
        .and_then(|n| n.checked_add(o))
        .ok_or("FFN work overflow")?;
    let evaluated_weight_elements = active_neurons
        .checked_mul(weights_per_neuron)
        .ok_or("FFN work overflow")?;
    let total_weight_elements = h
        .checked_mul(weights_per_neuron)
        .ok_or("FFN work overflow")?;

    output.fill(0.0);
    for shard in plan.iter().filter(|s| active[s.index]) {
        for neuron in shard.row_start..shard.row_end {
            let offset = neuron * i;
            let mut gate = 0.0f32;
            let mut up = 0.0f32;
            for (col, &value) in x.iter().enumerate() {
                gate += weights.gate[offset + col] * value;
                up += weights.up[offset + col] * value;
            }
            // Stable SiLU: avoid exp(-gate) overflowing for large negative gate.
            let silu = if gate >= 0.0 {
                gate / (1.0 + (-gate).exp())
            } else {
                let e = gate.exp();
                gate * e / (1.0 + e)
            };
            let activation = silu * up;
            for (row, dest) in output.iter_mut().enumerate() {
                *dest += weights.down[row * h + neuron] * activation;
            }
        }
    }
    Ok(SelectedFfnWork {
        selected_shards: selected.len(),
        skipped_shards: shards - selected.len(),
        active_neurons,
        evaluated_weight_elements,
        total_weight_elements,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dense_reference(
        gate: &[f32],
        up: &[f32],
        down: &[f32],
        x: &[f32],
        neurons: usize,
        mask: &[bool],
    ) -> Vec<f32> {
        let mut activations = vec![0.0; neurons];
        for n in 0..neurons {
            if mask[n] {
                let g: f32 = gate[n * x.len()..(n + 1) * x.len()]
                    .iter()
                    .zip(x)
                    .map(|(a, b)| a * b)
                    .sum();
                let u: f32 = up[n * x.len()..(n + 1) * x.len()]
                    .iter()
                    .zip(x)
                    .map(|(a, b)| a * b)
                    .sum();
                activations[n] = g / (1.0 + (-g).exp()) * u;
            }
        }
        down.chunks_exact(neurons)
            .map(|row| row.iter().zip(&activations).map(|(w, a)| w * a).sum())
            .collect()
    }

    #[test]
    fn learned_weight_interface_selects_different_shards_per_input() {
        let gate = [1.0; 8];
        let up = [1.0; 8];
        let down = [1.0, 2.0, 3.0, 4.0];
        let weights = F32SwiGlu {
            input_width: 2,
            intermediate_width: 4,
            output_width: 1,
            gate: &gate,
            up: &up,
            down: &down,
        };
        let router = F32ShardRouter {
            input_width: 2,
            shard_count: 2,
            weights: &[1.0, 0.0, -1.0, 0.0],
            biases: Some(&[0.0, 0.0]),
        };
        for (x, chosen) in [([2.0, 1.0], 0), ([-2.0, 1.0], 1)] {
            let mut actual = [0.0];
            let route = routed_swiglu_ffn(&weights, &router, &x, &mut actual, 1).unwrap();
            assert_eq!(route.selected_shards, vec![chosen]);
            assert_eq!(route.router_multiply_accumulates, 4);
            assert_eq!(route.router_bias_values, 2);
            assert_eq!(route.ffn.evaluated_weight_elements, 10);
            assert_eq!(route.ffn.total_weight_elements, 20);
            let mut expected = [0.0];
            selected_swiglu_ffn(&weights, &x, &mut expected, 2, &[chosen]).unwrap();
            assert_eq!(actual, expected);
        }
        let mut actual = [0.0];
        let work = routed_swiglu_ffn(&weights, &router, &[2.0, 1.0], &mut actual, 2).unwrap();
        assert_eq!(
            work.ffn.evaluated_weight_elements,
            work.ffn.total_weight_elements
        );
        let mut expected = [0.0];
        selected_swiglu_ffn(&weights, &[2.0, 1.0], &mut expected, 2, &[0, 1]).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn invalid_router_rejects_without_modifying_output() {
        let gate = [1.0; 8];
        let up = [1.0; 8];
        let down = [1.0; 4];
        let ffn = F32SwiGlu {
            input_width: 2,
            intermediate_width: 4,
            output_width: 1,
            gate: &gate,
            up: &up,
            down: &down,
        };
        let valid = F32ShardRouter {
            input_width: 2,
            shard_count: 2,
            weights: &[1.0; 4],
            biases: None,
        };
        let mut output = [99.0];
        assert!(routed_swiglu_ffn(&ffn, &valid, &[1.0, 1.0], &mut output, 0).is_err());
        assert!(routed_swiglu_ffn(&ffn, &valid, &[1.0, 1.0], &mut output, 3).is_err());
        assert!(routed_swiglu_ffn(&ffn, &valid, &[f32::NAN, 1.0], &mut output, 1).is_err());
        let invalid_weights = F32ShardRouter {
            weights: &[1.0; 3],
            ..valid
        };
        assert!(routed_swiglu_ffn(&ffn, &invalid_weights, &[1.0, 1.0], &mut output, 1).is_err());
        let invalid_bias = F32ShardRouter {
            weights: &[1.0; 4],
            biases: Some(&[1.0]),
            ..valid
        };
        assert!(routed_swiglu_ffn(&ffn, &invalid_bias, &[1.0, 1.0], &mut output, 1).is_err());
        let overflow = F32ShardRouter {
            weights: &[f32::MAX; 4],
            biases: None,
            ..valid
        };
        assert!(routed_swiglu_ffn(&ffn, &overflow, &[2.0, 2.0], &mut output, 1).is_err());
        assert_eq!(output, [99.0]);
    }

    #[test]
    fn selected_channels_pair_gate_up_and_down() {
        let gate: Vec<f32> = (0..12).map(|v| (v as f32 - 3.0) / 8.0).collect();
        let up: Vec<f32> = (0..12).map(|v| (v as f32 + 1.0) / 16.0).collect();
        let down: Vec<f32> = (0..12).map(|v| (v as f32 - 2.0) / 11.0).collect();
        let weights = F32SwiGlu {
            input_width: 2,
            intermediate_width: 6,
            output_width: 2,
            gate: &gate,
            up: &up,
            down: &down,
        };
        let x = [0.5, -1.0];
        for selected in [&[1][..], &[2, 0][..], &[0, 1, 2][..]] {
            let mut mask = vec![false; 6];
            for &s in selected {
                mask[s * 2] = true;
                mask[s * 2 + 1] = true;
            }
            let reference = dense_reference(&gate, &up, &down, &x, 6, &mask);
            let mut output = [55.0; 2];
            let work = selected_swiglu_ffn(&weights, &x, &mut output, 3, selected).unwrap();
            for (a, b) in output.iter().zip(reference) {
                assert!((a - b).abs() < 1e-6);
            }
            assert_eq!(work.active_neurons, selected.len() * 2);
            assert_eq!(
                work.evaluated_weight_elements,
                selected.len() * 2 * (2 * 2 + 2)
            );
            assert_eq!(work.total_weight_elements, 36);
        }
    }

    #[test]
    fn unselected_nan_weights_do_not_enter_computation() {
        let mut gate = vec![f32::NAN; 12];
        let mut up = gate.clone();
        let mut down = gate.clone();
        for n in 2..4 {
            for c in 0..2 {
                gate[n * 2 + c] = 1.0;
                up[n * 2 + c] = 2.0;
                down[c * 6 + n] = 3.0;
            }
        }
        let weights = F32SwiGlu {
            input_width: 2,
            intermediate_width: 6,
            output_width: 2,
            gate: &gate,
            up: &up,
            down: &down,
        };
        let mut output = [0.0; 2];
        let work = selected_swiglu_ffn(&weights, &[1.0, 1.0], &mut output, 3, &[1]).unwrap();
        assert_eq!(work.evaluated_weight_elements, 12);
        assert!(output.iter().all(|x| x.is_finite() && *x > 0.0));
    }

    #[test]
    fn invalid_inputs_leave_output_unchanged() {
        let gate = [1.0; 12];
        let up = gate;
        let down = gate;
        let weights = F32SwiGlu {
            input_width: 2,
            intermediate_width: 6,
            output_width: 2,
            gate: &gate,
            up: &up,
            down: &down,
        };
        for selected in [&[][..], &[1, 1][..], &[3][..]] {
            let mut output = [9.0; 2];
            assert!(selected_swiglu_ffn(&weights, &[1.0; 2], &mut output, 3, selected).is_err());
            assert_eq!(output, [9.0; 2]);
        }
        let bad = F32SwiGlu {
            gate: &gate[..11],
            ..weights
        };
        let mut output = [9.0; 2];
        assert!(selected_swiglu_ffn(&bad, &[1.0; 2], &mut output, 3, &[1]).is_err());
        assert_eq!(output, [9.0; 2]);
    }
}
