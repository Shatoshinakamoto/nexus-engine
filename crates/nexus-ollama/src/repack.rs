// =============================================================================
// @security CWE-125, CWE-190, CWE-400.
// File: crates/nexus-ollama/src/repack.rs
// Purpose: BML-10 (docs/research/tpu-big-model-lessons.md). Writes the weights of tensors in another format, on all
//          processor cores. Loading a GGUF or safetensors model directly and compiling a `.nexus` file both come through
//          here for every tensor that is not used as it is stored. Before, one core did this for one whole tensor after
//          the other, which took minutes for a large model.
//
//          The tensors are cut into chunks of `CHUNK` numbers. A thread takes a chunk, decodes it, encodes it, and
//          decodes the result again for the error figures of the manifest. That happens in two small buffers of the
//          thread, so the numbers of a large tensor are never in memory as a whole. The bytes and the figures do not
//          depend on the number of threads.
// Inputs:  stored bytes with their type, or numbers that are decoded already.
// Outputs: the encoded bytes, cosine similarity and mean squared error of each tensor.
// Trust boundaries: the bytes and shapes come from an untrusted model file.
// Security controls:
//   - CWE-125 / CWE-190: the length of the bytes is checked against the number of weights with checked arithmetic
//     before memory is reserved; every chunk is a safe slice.
//   - CWE-400: a bounded number of threads with two buffers of fixed size each. When the system refuses a thread, the
//     others do its work.
// Dependencies: std only (scoped threads).
// =============================================================================

use crate::compiler::EncodedTensor;
use crate::error::{fmt_err, Error, Result};
use crate::nexus_format::NexusTensorDtype;
use crate::quant::{
    check_dequant, dequantize_into, f32_to_f16, quantize_q4_0_into, quantize_q8_0_into, GgmlType,
};
use std::ops::Range;
use std::sync::Mutex;

/// Numbers in a chunk: a whole number of blocks of every format (at most 256 numbers), and small enough for a chunk
/// and its two buffers to stay in the second-level cache.
const CHUNK: usize = 16 * 1024;

/// Fewest chunks for each thread. Starting a thread costs about as much time as one chunk.
const CHUNKS_PER_THREAD: usize = 4;

/// Most threads, whatever the computer or `NEXUS_LOAD_THREADS` says.
const MOST_THREADS: usize = 256;

/// The weights of a tensor.
#[derive(Clone, Copy)]
pub(crate) enum Weights<'a> {
    /// `count` weights as the model file stores them.
    Stored {
        ty: GgmlType,
        bytes: &'a [u8],
        count: usize,
    },
    /// Weights that are decoded already.
    Numbers(&'a [f32]),
}

impl<'a> Weights<'a> {
    pub(crate) fn count(&self) -> usize {
        match self {
            Self::Stored { count, .. } => *count,
            Self::Numbers(n) => n.len(),
        }
    }

    /// Refuses a type without a decoder and bytes that are too few, before anything is allocated.
    fn check(&self) -> Result<()> {
        match *self {
            Self::Stored { ty, bytes, count } => check_dequant(ty, bytes, count),
            Self::Numbers(_) => Ok(()),
        }
    }

    /// The weights in `range`, which must start and end at a block.
    pub(crate) fn part(&self, range: Range<usize>) -> Result<Self> {
        let outside = || Error::Format("weights outside their tensor".into());
        Ok(match *self {
            Self::Stored { ty, bytes, .. } => Self::Stored {
                ty,
                // SECURITY: both ends are checked against the bytes (CWE-125).
                bytes: bytes
                    .get(ty.byte_size(range.start)?..ty.byte_size(range.end)?)
                    .ok_or_else(outside)?,
                count: range.len(),
            },
            Self::Numbers(n) => Self::Numbers(n.get(range).ok_or_else(outside)?),
        })
    }

    /// The weights as numbers, in `buffer` when they have to be decoded.
    pub(crate) fn decode<'b>(&'b self, buffer: &'b mut Vec<f32>) -> Result<&'b [f32]> {
        match *self {
            Self::Stored { ty, bytes, count } => {
                buffer.resize(count, 0.0);
                dequantize_into(ty, bytes, buffer)?;
                Ok(buffer)
            }
            Self::Numbers(n) => Ok(n),
        }
    }
}

/// Writes each tensor in its format (`Q8_0`, `Q4_0`, `F16` or `F32`), with all threads working on all of them together.
/// So hand over many small tensors, such as the experts of a layer, in one call.
///
/// # Errors
/// A format that cannot be written, a type that cannot be read, a number of weights that is not a whole number of
/// blocks, or too few bytes.
pub(crate) fn write_all(tensors: &[(Weights<'_>, NexusTensorDtype)]) -> Result<Vec<EncodedTensor>> {
    write_with(tensors, threads())
}

/// [`write_all`] with a number of threads.
fn write_with(
    tensors: &[(Weights<'_>, NexusTensorDtype)],
    threads: usize,
) -> Result<Vec<EncodedTensor>> {
    let mut written = Vec::with_capacity(tensors.len());
    let mut sums = Vec::with_capacity(tensors.len());
    for (from, to) in tensors {
        from.check()?;
        written.push(EncodedTensor {
            dtype: *to,
            // Zeroed memory costs nothing until a thread writes to it.
            bytes: vec![0u8; stored_type(*to)?.byte_size(from.count())?],
            group_size: None,
            scales_byte_len: None,
            cosine_similarity: 1.0,
            mse: 0.0,
        });
        sums.push(vec![Sums::default(); from.count().div_ceil(CHUNK)]);
    }

    let mut chunks = Vec::with_capacity(sums.iter().map(Vec::len).sum());
    for (((from, to), written), sums) in tensors.iter().zip(&mut written).zip(&mut sums) {
        let to = stored_type(*to)?;
        let bytes = written.bytes.chunks_mut(to.byte_size(CHUNK)?);
        for (i, (out, sums)) in bytes.zip(sums).enumerate() {
            let end = ((i + 1) * CHUNK).min(from.count());
            chunks.push(Chunk {
                from: from.part(i * CHUNK..end)?,
                to,
                out,
                sums,
            });
        }
    }
    let threads = threads.min(chunks.len() / CHUNKS_PER_THREAD).max(1);
    on_threads(chunks, threads)?;

    for (((from, to), written), sums) in tensors.iter().zip(&mut written).zip(sums) {
        if *to != NexusTensorDtype::F32 {
            (written.cosine_similarity, written.mse) = Sums::all(sums).figures(from.count());
        }
    }
    Ok(written)
}

/// The GGML name of a format that can be written here.
fn stored_type(to: NexusTensorDtype) -> Result<GgmlType> {
    match to {
        NexusTensorDtype::Q8_0 => Ok(GgmlType::Q8_0),
        NexusTensorDtype::Q4_0 => Ok(GgmlType::Q4_0),
        NexusTensorDtype::F16 => Ok(GgmlType::F16),
        NexusTensorDtype::F32 => Ok(GgmlType::F32),
        other => Err(Error::Unsupported(format!(
            "{} is not an encode target",
            other.as_str()
        ))),
    }
}

/// Threads for a load: one for each logical processor that this process may use, or `NEXUS_LOAD_THREADS` (1..=256).
fn threads() -> usize {
    let wanted = std::env::var("NEXUS_LOAD_THREADS").ok();
    parse_threads(wanted.as_deref()).unwrap_or_else(|| {
        std::thread::available_parallelism().map_or(1, |n| n.get().min(MOST_THREADS))
    })
}

/// SECURITY: only a plain number in range counts; anything else keeps the default (CWE-20).
fn parse_threads(value: Option<&str>) -> Option<usize> {
    value?
        .trim()
        .parse()
        .ok()
        .filter(|n| (1..=MOST_THREADS).contains(n))
}

/// Up to `CHUNK` weights of a tensor, and where the result goes.
struct Chunk<'w, 'o> {
    from: Weights<'w>,
    to: GgmlType,
    out: &'o mut [u8],
    sums: &'o mut Sums,
}

/// The two buffers of a thread.
#[derive(Default)]
struct Buffers {
    weights: Vec<f32>,
    again: Vec<f32>,
}

impl Chunk<'_, '_> {
    fn write(self, buffers: &mut Buffers) -> Result<()> {
        let weights = self.from.decode(&mut buffers.weights)?;
        match self.to {
            GgmlType::Q8_0 => quantize_q8_0_into(weights, self.out)?,
            GgmlType::Q4_0 => quantize_q4_0_into(weights, self.out)?,
            GgmlType::F16 => {
                for (out, w) in self.out.as_chunks_mut().0.iter_mut().zip(weights) {
                    *out = f32_to_f16(*w).to_le_bytes();
                }
            }
            GgmlType::F32 => {
                for (out, w) in self.out.as_chunks_mut().0.iter_mut().zip(weights) {
                    *out = w.to_le_bytes();
                }
                // Nothing is lost, so there is nothing to compare.
                return Ok(());
            }
            other => return fmt_err(format!("{} is not an encode target", other.name())),
        }
        buffers.again.resize(weights.len(), 0.0);
        dequantize_into(self.to, self.out, &mut buffers.again)?;
        *self.sums = Sums::of(weights, &buffers.again);
        Ok(())
    }
}

/// Writes all chunks on `threads` threads, this one included. Stops early after an error.
fn on_threads(chunks: Vec<Chunk<'_, '_>>, threads: usize) -> Result<()> {
    let queue = Mutex::new(chunks.into_iter());
    let error = Mutex::new(None);
    let work = || {
        let mut buffers = Buffers::default();
        loop {
            let chunk = queue.lock().unwrap_or_else(|e| e.into_inner()).next();
            let Some(chunk) = chunk else { break };
            if let Err(e) = chunk.write(&mut buffers) {
                *error.lock().unwrap_or_else(|e| e.into_inner()) = Some(e);
                queue
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .by_ref()
                    .for_each(drop);
                break;
            }
        }
    };
    std::thread::scope(|scope| {
        for _ in 1..threads {
            // SECURITY: a refused thread (a container with a process limit) is no error, because the loop below works
            // until nothing is left (CWE-400).
            if std::thread::Builder::new()
                .spawn_scoped(scope, work)
                .is_err()
            {
                break;
            }
        }
        work();
    });
    error
        .into_inner()
        .unwrap_or_else(|e| e.into_inner())
        .map_or(Ok(()), Err)
}

/// Sums behind the two error figures of a tensor.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct Sums {
    product: f64,
    before: f64,
    after: f64,
    error: f64,
}

impl Sums {
    /// Compares two tensors of the same length. The numbers are added chunk by chunk, so the figures are the same to the
    /// last bit however the work was shared.
    pub(crate) fn compare(before: &[f32], after: &[f32]) -> (f64, f64) {
        if before.len() != after.len() {
            return (1.0, 0.0);
        }
        let chunks = before.chunks(CHUNK).zip(after.chunks(CHUNK));
        Self::all(chunks.map(|(b, a)| Self::of(b, a))).figures(before.len())
    }

    fn all(parts: impl IntoIterator<Item = Self>) -> Self {
        parts.into_iter().fold(Self::default(), |sum, s| Self {
            product: sum.product + s.product,
            before: sum.before + s.before,
            after: sum.after + s.after,
            error: sum.error + s.error,
        })
    }

    /// The sums of one chunk, added in order. So a tensor of up to `CHUNK` weights has the figures it always had, and the
    /// small models in `registry/unx-golden-containers.json` still compile to the same bytes.
    fn of(before: &[f32], after: &[f32]) -> Self {
        let mut sums = Self::default();
        for (&b, &a) in before.iter().zip(after) {
            let (b, a) = (f64::from(b), f64::from(a));
            sums.product += b * a;
            sums.before += b * b;
            sums.after += a * a;
            sums.error += (b - a) * (b - a);
        }
        sums
    }

    /// Cosine similarity and mean squared error of `count` weights.
    ///
    /// # Security
    /// No division by zero (CWE-369): two tensors of zeros are the same (1.0), and one of them alone has nothing in
    /// common with the other (0.0).
    fn figures(self, count: usize) -> (f64, f64) {
        if count == 0 {
            return (1.0, 0.0);
        }
        let size = self.before.sqrt() * self.after.sqrt();
        let cosine = if size > 0.0 {
            (self.product / size).clamp(-1.0, 1.0)
        } else if self.before == 0.0 && self.after == 0.0 {
            1.0
        } else {
            0.0
        };
        (cosine, self.error / count as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quant::{dequantize, quantize_q4_0, quantize_q8_0};

    /// Bytes that no format can be confused by: every pattern is a valid block, and scales stay finite.
    fn stored(ty: GgmlType, count: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let len = ty.byte_size(count).unwrap();
        match ty {
            GgmlType::F32 => (0..count)
                .flat_map(|_| ((next() % 4001) as f32 / 1000.0 - 2.0).to_le_bytes())
                .collect(),
            GgmlType::F16 | GgmlType::BF16 => (0..count)
                .flat_map(|_| {
                    let v = (next() % 4001) as f32 / 1000.0 - 2.0;
                    match ty {
                        GgmlType::F16 => f32_to_f16(v),
                        _ => (v.to_bits() >> 16) as u16,
                    }
                    .to_le_bytes()
                })
                .collect(),
            // The exponent bits of a half are cleared in every byte pair, so no scale is infinite or not a number.
            _ => (0..len).map(|_| (next() >> 32) as u8 & 0xbf).collect(),
        }
    }

    /// The loop that this module replaced: whole tensors, one after the other.
    fn before(
        ty: GgmlType,
        bytes: &[u8],
        count: usize,
        to: NexusTensorDtype,
    ) -> (Vec<u8>, f64, f64) {
        let weights = dequantize(ty, bytes, count).unwrap();
        let bytes: Vec<u8> = match to {
            NexusTensorDtype::Q8_0 => quantize_q8_0(&weights).unwrap(),
            NexusTensorDtype::Q4_0 => quantize_q4_0(&weights).unwrap(),
            NexusTensorDtype::F16 => weights
                .iter()
                .flat_map(|w| f32_to_f16(*w).to_le_bytes())
                .collect(),
            _ => {
                return (
                    weights.iter().flat_map(|w| w.to_le_bytes()).collect(),
                    1.0,
                    0.0,
                )
            }
        };
        let again = dequantize(stored_type(to).unwrap(), &bytes, count).unwrap();
        let sum = |f: &dyn Fn(f64, f64) -> f64| -> f64 {
            weights
                .iter()
                .zip(&again)
                .map(|(w, a)| f(f64::from(*w), f64::from(*a)))
                .sum()
        };
        let cosine = sum(&|w, a| w * a) / (sum(&|w, _| w * w).sqrt() * sum(&|_, a| a * a).sqrt());
        (bytes, cosine, sum(&|w, a| (w - a) * (w - a)) / count as f64)
    }

    #[test]
    fn every_format_comes_out_as_before_on_any_number_of_threads() {
        use GgmlType::*;
        let targets = [
            NexusTensorDtype::Q8_0,
            NexusTensorDtype::Q4_0,
            NexusTensorDtype::F16,
            NexusTensorDtype::F32,
        ];
        // One block, a chunk, a little more, and enough for several threads.
        let counts = [256, CHUNK, CHUNK + 256, 9 * CHUNK + 512];
        for ty in [
            F32, F16, BF16, Q4_0, Q4_1, Q5_0, Q5_1, Q8_0, Q2_K, Q3_K, Q4_K, Q5_K, Q6_K, IQ4_NL,
            IQ4_XS, TQ2_0,
        ] {
            let sources: Vec<_> = counts
                .iter()
                .map(|&n| (n, stored(ty, n, 7 + n as u64)))
                .collect();
            for to in targets {
                let tensors: Vec<_> = sources
                    .iter()
                    .map(|(count, bytes)| {
                        (
                            Weights::Stored {
                                ty,
                                bytes,
                                count: *count,
                            },
                            to,
                        )
                    })
                    .collect();
                let one = write_with(&tensors, 1).unwrap();
                for threads in [2, 5] {
                    for (a, b) in one.iter().zip(write_with(&tensors, threads).unwrap()) {
                        assert!(a.bytes == b.bytes, "{} on {threads} threads", ty.name());
                        assert_eq!(
                            (a.cosine_similarity.to_bits(), a.mse.to_bits()),
                            (b.cosine_similarity.to_bits(), b.mse.to_bits())
                        );
                    }
                }
                for ((count, bytes), got) in sources.iter().zip(&one) {
                    let (want, cosine, mse) = before(ty, bytes, *count, to);
                    assert!(
                        got.bytes == want,
                        "{} as {}, {count}",
                        ty.name(),
                        to.as_str()
                    );
                    assert_eq!(got.dtype, to);
                    // Only the order of the sums differs, so only their last digits do.
                    assert!((got.cosine_similarity - cosine).abs() < 1e-10);
                    assert!(
                        (got.mse - mse).abs() <= mse * 1e-10,
                        "{} as {}, {count}: {} against {mse}",
                        ty.name(),
                        to.as_str(),
                        got.mse
                    );
                }
            }
        }
    }

    #[test]
    fn numbers_and_stored_weights_give_the_same_tensor() {
        let count = 3 * CHUNK + 256;
        let bytes = stored(GgmlType::Q5_K, count, 3);
        let numbers = dequantize(GgmlType::Q5_K, &bytes, count).unwrap();
        let from = Weights::Stored {
            ty: GgmlType::Q5_K,
            bytes: &bytes,
            count,
        };
        let to = NexusTensorDtype::Q8_0;
        let both = write_with(&[(from, to), (Weights::Numbers(&numbers), to)], 4).unwrap();
        assert!(both[0].bytes == both[1].bytes);
        assert_eq!(both[0].mse.to_bits(), both[1].mse.to_bits());
        // A run of rows cut out of it is the same run of the whole.
        let part = from.part(512..512 + 1024).unwrap();
        assert_eq!(part.count(), 1024);
        assert_eq!(part.decode(&mut Vec::new()).unwrap(), &numbers[512..1536]);
        let part = Weights::Numbers(&numbers).part(5..9).unwrap();
        assert_eq!(part.decode(&mut Vec::new()).unwrap(), &numbers[5..9]);
    }

    #[test]
    fn bad_sizes_and_formats_are_refused() {
        let bytes = stored(GgmlType::Q4_K, 512, 1);
        let from = |ty, bytes, count| Weights::Stored { ty, bytes, count };
        let q8 = NexusTensorDtype::Q8_0;
        let good = from(GgmlType::Q4_K, &bytes[..], 512);
        for (what, tensor) in [
            (
                "too few bytes",
                (from(GgmlType::Q4_K, &bytes[1..], 512), q8),
            ),
            ("half a block", (from(GgmlType::Q4_K, &bytes[..], 300), q8)),
            (
                "a size that overflows",
                (from(GgmlType::Q4_K, &bytes[..], usize::MAX - 255), q8),
            ),
            ("no decoder", (from(GgmlType::I64, &bytes[..], 16), q8)),
            (
                "not a whole number of new blocks",
                (Weights::Numbers(&[1.0; 40]), q8),
            ),
            ("ternary", (good, NexusTensorDtype::Ternary2BitGrouped)),
            (
                "a format that is only used in place",
                (good, NexusTensorDtype::Q4_K),
            ),
        ] {
            assert!(write_all(&[(good, q8), tensor]).is_err(), "{what}");
        }
        for range in [0..1024, 256..1024, 100..200] {
            assert!(good.part(range.clone()).is_err(), "{range:?}");
        }
        // Nothing to do is no error.
        assert!(write_all(&[]).unwrap().is_empty());
        let empty = write_all(&[(Weights::Numbers(&[]), q8)]).unwrap();
        assert!(empty[0].bytes.is_empty() && empty[0].cosine_similarity == 1.0);
    }

    #[test]
    fn an_error_in_a_thread_is_reported_once_and_stops_the_others() {
        let numbers = vec![0.5f32; CHUNK];
        let mut outs = vec![vec![0u8; 34]; 64];
        let mut sums = vec![Sums::default(); 64];
        // Outputs that are too small for their chunk, which `write_with` never makes.
        let chunks = outs
            .iter_mut()
            .zip(&mut sums)
            .map(|(out, sums)| Chunk {
                from: Weights::Numbers(&numbers),
                to: GgmlType::Q8_0,
                out,
                sums,
            })
            .collect();
        let error = on_threads(chunks, 4).unwrap_err();
        assert!(error.to_string().contains("34 bytes"), "{error}");
    }

    #[test]
    fn error_figures_have_no_division_by_zero() {
        let (zeros, ones) = ([0f32; 40], [1f32; 40]);
        assert_eq!(Sums::compare(&zeros, &zeros), (1.0, 0.0));
        assert_eq!(Sums::compare(&zeros, &ones), (0.0, 1.0));
        let (cosine, mse) = Sums::compare(&ones, &ones);
        assert!((cosine - 1.0).abs() < 1e-12 && mse == 0.0);
        assert_eq!(Sums::compare(&[], &[]), (1.0, 0.0));
        assert_eq!(Sums::compare(&ones, &[]), (1.0, 0.0));
    }

    #[test]
    fn the_number_of_threads_is_a_plain_number_in_range() {
        for (value, want) in [
            (None, None),
            (Some("4"), Some(4)),
            (Some(" 12 "), Some(12)),
            (Some("256"), Some(256)),
            (Some("257"), None),
            (Some("0"), None),
            (Some("-1"), None),
            (Some("all"), None),
            (Some(""), None),
        ] {
            assert_eq!(parse_threads(value), want, "{value:?}");
        }
        assert!((1..=MOST_THREADS).contains(&threads()));
    }
}
