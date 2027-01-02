// =============================================================================
// File: crates/nexus-ollama/src/par_encode.rs
// @security CWE-400 (bounded threads and pieces), CWE-125 / CWE-787 (safe slices only), CWE-190 (checked sizes)
// Purpose: LTX-E31: reads the weights of one large tensor on all cores (GGUF and safetensors readers).
// How:     a tensor is cut into pieces of 65,536 weights, whole blocks of every GGML type. Each thread takes one run
//          of neighbouring pieces and writes only its own part of the result. The weights are the ones the one-core
//          function in `quant.rs` gives, because that function does the work on every piece. Writing weights in another
//          format on all cores is `repack.rs` (BML-10).
// Inputs:  the raw bytes of one tensor (untrusted file content; sizes were checked by the readers).
// Outputs: f32 weights.
// Trust boundary: the caller's model file. No file, network or environment access here.
// Security controls:
//   - CWE-400: at most MAX_THREADS threads, joined before the call returns; each needs two buffers of one piece.
//   - CWE-125 / CWE-787: no `unsafe`; threads get disjoint slices from `chunks` / `chunks_mut`.
//   - CWE-754: an error in any piece is an error of the call; a thread that panics is one too.
// Dependencies: std only.
// =============================================================================

use crate::error::fmt_err;
use crate::quant::{dequantize, GgmlType};
use crate::Result;

/// Weights of one piece: whole blocks of every GGML type (32 or 256 weights), and small enough for a core's cache.
const PIECE: usize = 1 << 16;
/// Smallest tensor that is worth starting threads for.
const PARALLEL_FROM: usize = 1 << 18;
/// Most threads for one tensor (CWE-400); more gain nothing once memory is the limit.
const MAX_THREADS: usize = 16;

/// How many weights each thread takes for a tensor of `n`: whole pieces, all of them for a small tensor.
fn share(n: usize) -> usize {
    let threads = if n < PARALLEL_FROM {
        1
    } else {
        // SECURITY: bounded (CWE-400).
        std::thread::available_parallelism().map_or(1, |c| c.get().min(MAX_THREADS))
    };
    n.div_ceil(PIECE).div_ceil(threads).max(1) * PIECE
}

/// Runs the jobs, each on a thread of its own when there are several, and returns their results in order.
fn run<T: Send, J: FnOnce() -> Result<T> + Send>(jobs: Vec<J>) -> Result<Vec<T>> {
    if jobs.len() < 2 {
        return jobs.into_iter().map(|job| job()).collect();
    }
    std::thread::scope(|scope| {
        let threads: Vec<_> = jobs.into_iter().map(|job| scope.spawn(job)).collect();
        threads
            .into_iter()
            .map(|t| match t.join() {
                Ok(result) => result,
                // SECURITY: fail closed, not with half a tensor (CWE-754).
                Err(_) => fmt_err("a thread that reads weights stopped"),
            })
            .collect()
    })
}

/// `dequantize(ty, data, n)` on all cores: the same values, or the same error.
pub(crate) fn unpack(ty: GgmlType, data: &[u8], n: usize) -> Result<Vec<f32>> {
    let whole_blocks = ty.block().0 > 0 && PIECE.is_multiple_of(ty.block().0);
    if n < PARALLEL_FROM || !whole_blocks || !ty.can_dequantize() {
        return dequantize(ty, data, n);
    }
    // SECURITY: the length is checked once for the whole tensor (CWE-125), so every piece below is complete.
    let Some(data) = data.get(..ty.byte_size(n)?) else {
        return dequantize(ty, data, n); // the plain function names the missing bytes
    };
    let mut weights = vec![0f32; n];
    let share = share(n);
    let jobs: Vec<_> = weights
        .chunks_mut(share)
        .zip(data.chunks(ty.byte_size(share)?))
        .map(|(weights, data)| {
            move || {
                for (out, piece) in weights
                    .chunks_mut(PIECE)
                    .zip(data.chunks(ty.byte_size(PIECE)?))
                {
                    out.copy_from_slice(&dequantize(ty, piece, out.len())?);
                }
                Ok(())
            }
        })
        .collect();
    run(jobs)?;
    Ok(weights)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quant::quantize_q8_0;

    /// Weights of several shares with a length that leaves a short last piece.
    fn weights() -> Vec<f32> {
        (0..PARALLEL_FROM + PIECE + 32)
            .map(|i| ((i * 7919) % 10_007) as f32 * 1e-4 - 0.5)
            .collect()
    }

    #[test]
    fn unpacking_on_all_cores_gives_the_same_weights() {
        let w = weights();
        let bf16: Vec<u8> = w
            .iter()
            .flat_map(|v| ((v.to_bits() >> 16) as u16).to_le_bytes())
            .collect();
        for (ty, data) in [
            (GgmlType::Q8_0, quantize_q8_0(&w).unwrap()),
            (GgmlType::BF16, bf16),
        ] {
            let plain = dequantize(ty, &data, w.len()).unwrap();
            assert!(unpack(ty, &data, w.len()).unwrap() == plain);
            // More bytes than the tensor needs are left alone, as in the plain function.
            let longer = [data.as_slice(), &[1, 2, 3]].concat();
            assert!(unpack(ty, &longer, w.len()).unwrap() == plain);
            // SECURITY: one missing byte is an error, not a short tensor (CWE-125).
            assert!(unpack(ty, &data[..data.len() - 1], w.len()).is_err());
        }
    }
}
