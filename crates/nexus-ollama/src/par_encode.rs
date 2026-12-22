// =============================================================================
// File: crates/nexus-ollama/src/par_encode.rs
// @security CWE-400 (bounded threads and pieces), CWE-125 / CWE-787 (safe slices only), CWE-190 (checked sizes)
// Purpose: LTX-E31: reads and packs the weights of one large tensor on all cores. A model that is copied to Q8_0
//          when it is loaded (Hugging Face folders, BF16 and many K-quant files), and a conversion with that
//          target, spent its whole time here on one core.
// How:     a tensor is cut into pieces of 65,536 weights, whole blocks of every GGML type. Each thread takes one run
//          of neighbouring pieces and writes only its own part of the result. The bytes are the ones the one-core
//          functions in `quant.rs` write, because those functions do the work on every piece.
// Inputs:  weights or the raw bytes of one tensor (untrusted file content; sizes were checked by the readers).
// Outputs: packed bytes with their fidelity, or f32 weights.
// Trust boundary: the caller's model file. No file, network or environment access here.
// Security controls:
//   - CWE-400: at most MAX_THREADS threads, joined before the call returns; each needs two buffers of one piece.
//   - CWE-125 / CWE-787: no `unsafe`; threads get disjoint slices from `chunks` / `chunks_mut`.
//   - CWE-754: an error in any piece is an error of the call; a thread that panics is one too.
// Dependencies: std only.
// =============================================================================

use crate::error::fmt_err;
use crate::quant::{dequantize, quantize_q4_0, quantize_q8_0, GgmlType};
use crate::Result;

/// Weights of one piece: whole blocks of every GGML type (32 or 256 weights), and small enough for a core's cache.
const PIECE: usize = 1 << 16;
/// Smallest tensor that is worth starting threads for.
const PARALLEL_FROM: usize = 1 << 18;
/// Most threads for one tensor (CWE-400); more gain nothing once memory is the limit.
const MAX_THREADS: usize = 16;

/// The sums behind cosine similarity and mean squared error.
#[derive(Clone, Copy, Default)]
pub(crate) struct Sums {
    dot: f64,
    original: f64,
    packed: f64,
    squared_error: f64,
}

impl Sums {
    /// Adds a run of weights and what is left of them after packing.
    pub(crate) fn add(&mut self, original: &[f32], packed: &[f32]) {
        for (&a, &b) in original.iter().zip(packed) {
            let (a, b) = (f64::from(a), f64::from(b));
            self.dot += a * b;
            self.original += a * a;
            self.packed += b * b;
            self.squared_error += (a - b) * (a - b);
        }
    }

    /// Adds the sums of the next piece.
    fn join(&mut self, next: &Self) {
        self.dot += next.dot;
        self.original += next.original;
        self.packed += next.packed;
        self.squared_error += next.squared_error;
    }

    /// Cosine similarity and mean squared error of `n` weights.
    ///
    /// SECURITY: no division by zero (CWE-369): two all-zero tensors have similarity 1 and error 0.
    pub(crate) fn finish(&self, n: usize) -> (f64, f64) {
        if n == 0 {
            return (1.0, 0.0);
        }
        let lengths = self.original.sqrt() * self.packed.sqrt();
        let cosine = if lengths > 0.0 {
            (self.dot / lengths).clamp(-1.0, 1.0)
        } else if self.original == 0.0 && self.packed == 0.0 {
            1.0
        } else {
            0.0
        };
        (cosine, self.squared_error / n as f64)
    }
}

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
                Err(_) => fmt_err("a thread that packs weights stopped"),
            })
            .collect()
    })
}

/// Packs `weights` (a multiple of 32) as `Q8_0` or `Q4_0`; returns the bytes, cosine similarity and mean squared
/// error.
///
/// The bytes equal `quantize_q8_0(weights)` / `quantize_q4_0(weights)`. The two numbers are summed piece by piece, so
/// they do not depend on the number of threads.
///
/// # Errors
/// Another type, or a length that is not a multiple of 32.
pub(crate) fn pack(ty: GgmlType, weights: &[f32]) -> Result<(Vec<u8>, f64, f64)> {
    let quantize = match ty {
        GgmlType::Q8_0 => quantize_q8_0,
        GgmlType::Q4_0 => quantize_q4_0,
        _ => return fmt_err("only Q8_0 and Q4_0 are packed here"),
    };
    if !weights.len().is_multiple_of(32) {
        return fmt_err("a packed tensor needs a multiple of 32 elements");
    }
    let mut bytes = vec![0u8; ty.byte_size(weights.len())?];
    let share = share(weights.len());
    let jobs: Vec<_> = weights
        .chunks(share)
        .zip(bytes.chunks_mut(ty.byte_size(share)?))
        .map(|(weights, bytes)| {
            move || {
                let mut sums = Vec::with_capacity(weights.len().div_ceil(PIECE));
                for (piece, out) in weights
                    .chunks(PIECE)
                    .zip(bytes.chunks_mut(ty.byte_size(PIECE)?))
                {
                    let packed = quantize(piece)?;
                    let mut sum = Sums::default();
                    sum.add(piece, &dequantize(ty, &packed, piece.len())?);
                    sums.push(sum);
                    out.copy_from_slice(&packed);
                }
                Ok(sums)
            }
        })
        .collect();
    let mut all = Sums::default();
    run(jobs)?.iter().flatten().for_each(|sum| all.join(sum));
    let (cosine, mse) = all.finish(weights.len());
    Ok((bytes, cosine, mse))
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

    /// Weights of several shares with a length that leaves a short last piece.
    fn weights() -> Vec<f32> {
        (0..PARALLEL_FROM + PIECE + 32)
            .map(|i| ((i * 7919) % 10_007) as f32 * 1e-4 - 0.5)
            .collect()
    }

    #[test]
    fn packing_on_all_cores_writes_the_same_bytes() {
        let w = weights();
        for (ty, plain) in [
            (GgmlType::Q8_0, quantize_q8_0(&w).unwrap()),
            (GgmlType::Q4_0, quantize_q4_0(&w).unwrap()),
        ] {
            let (bytes, cosine, mse) = pack(ty, &w).unwrap();
            assert!(bytes == plain);
            let mut sums = Sums::default();
            sums.add(&w, &dequantize(ty, &plain, w.len()).unwrap());
            let (want_cosine, want_mse) = sums.finish(w.len());
            assert!((cosine - want_cosine).abs() < 1e-12);
            assert!((mse - want_mse).abs() <= want_mse * 1e-9);
        }
        // SECURITY: a broken length or another type is refused (CWE-20).
        assert!(pack(GgmlType::Q8_0, &w[..33]).is_err());
        assert!(pack(GgmlType::F16, &w[..32]).is_err());
        assert_eq!(pack(GgmlType::Q8_0, &[]).unwrap(), (vec![], 1.0, 0.0));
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

    #[test]
    fn all_zero_weights_are_perfect_and_do_not_divide_by_zero() {
        let (_, cosine, mse) = pack(GgmlType::Q8_0, &vec![0.0; PARALLEL_FROM]).unwrap();
        assert_eq!((cosine, mse), (1.0, 0.0));
    }
}
