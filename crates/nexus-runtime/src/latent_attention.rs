// =============================================================================
// @security CWE-125, CWE-787, CWE-754, CWE-400, CWE-20.
// File: crates/nexus-runtime/src/latent_attention.rs
// Purpose: BML-14 (docs/research/tpu-big-model-lessons.md). The attention step of models with latent attention (MLA:
//          DeepSeek-V2 and later, Kimi K2) for one token or for a whole prompt block, with the bits of
//          `mla_attend_head` in `engine.rs`, which handles one head of one token with scalar loops.
//          `engine.rs` projects and rotates the inputs and appends every token to its cache; then one call of
//          `attend` runs these steps, each spread over the threads:
//            1. Queries: every head's query times its key weights, so it can meet the cached latents directly.
//            2. Scores: 16 queries side by side meet every cached row in one pass.
//            3. Mix: softmax over the scores of a head, then the weighted sum of the cached latents.
//            4. Values: the mixed latent times the head's value weights.
//          All matrix products come from `ordered_product.rs` in nexus-ternary-kernels.
// Weights: the key and value weights (`kv_b_proj`) stay packed as in the file when the processor can decode the format
//          quickly. A thread decodes a few rows, uses them for all tokens and goes on, so no decoded copy of the
//          matrix is kept (216 MiB for DeepSeek-V2-Lite, about 4 GiB for the 671B models) and only the packed bytes
//          travel from memory.
// Exact bits: every sum keeps the order it has in `mla_attend_head`, so results do not depend on the number of tokens
//          in the block, on the threads or on the pages the cache is read in (tested against that function).
// Inputs:  projected queries, latent caches, weights from a model file. Outputs: `heads * dv` floats per token.
// Trust boundaries: weight bytes and shapes come from model files.
// Security controls:
//   - CWE-125 / CWE-787: `check` compares every length with the geometry first; slices are bounds-checked, and the
//     only unsafe code is behind the checked kernels. No `unsafe` in this file.
//   - CWE-754: a score that is not a finite number ends the step with an error instead of spreading.
//   - CWE-400: work space is bounded by one cache page, a few rows of weights and one score per head and cached token
//     for each thread, plus two latents per head and token of the block.
//   - CWE-20: the switch is matched against an allow-list.
// Dependencies: `nexus_ollama` (block decoders), `nexus_ternary_kernels` (matrix products).
// Remove: delete this file and its line in lib.rs, and let `mla_attend_tokens` in `engine.rs` always take its first
//          branch.
// =============================================================================

use crate::engine::{KvLayerCache, MlaHeadGeometry, KV_PAGE_TOKENS};
use crate::error::{Result, RuntimeError};
use crate::matvec_pool::{run_claimed, run_shards};
use nexus_ollama::quant::{dequantize_into, GgmlType};
use nexus_ternary_kernels::fast_kernels::{cpu_kernel_mode, CpuKernelMode};
use nexus_ternary_kernels::ordered_product::{add_product, turn};
use std::ops::Range;
use std::sync::{Arc, OnceLock};

/// Queries that meet the cached rows side by side: two AVX2 registers, and the head count of the smallest DeepSeek
/// model.
const SIDE: usize = 16;

/// Rows of weights decoded at a time for one to three tokens: 32 KB for a latent of 512, so they stay in the
/// first-level cache.
const FEW_ROWS: usize = 16;

/// Rows of weights decoded at a time for more tokens. They are read again for every group of tokens, and longer
/// products save trips to the results.
const MANY_ROWS: usize = 64;

/// `NEXUS_MLA_BLOCK=0` (or `off`), like `NEXUS_CPU_KERNELS=classic`, goes back to one head of one token at a time and a
/// decoded copy of the weights. Same results, for comparisons. Read once per process.
///
/// Security: allow-list parse; any other value keeps the default (CWE-20).
pub(crate) fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        // On processors without AVX2 `cpu_kernel_mode` always answers `classic`, so ask the variable itself there.
        let classic = if nexus_ternary_kernels::has_avx2() {
            cpu_kernel_mode() == CpuKernelMode::Classic
        } else {
            std::env::var("NEXUS_CPU_KERNELS").is_ok_and(|v| v.trim() == "classic")
        };
        let off = matches!(
            std::env::var("NEXUS_MLA_BLOCK").as_deref().map(str::trim),
            Ok("0") | Ok("off")
        );
        !classic && !off
    })
}

/// `kv_b_proj` of one layer: for every head `dn` rows of key weights, then `dv` rows of value weights, each as wide as
/// the latent.
pub(crate) enum LatentWeights<'a> {
    /// Decoded, with an adapter's correction added where there is one.
    Floats(Arc<Vec<f32>>),
    /// As stored in the file.
    Packed {
        /// The block type of the rows.
        ty: GgmlType,
        /// Bytes of one row.
        row_bytes: usize,
        /// All rows.
        data: &'a [u8],
    },
}

impl LatentWeights<'_> {
    /// Whether there are at least `rows` rows of `width` weights.
    fn holds(&self, rows: usize, width: usize) -> bool {
        match self {
            Self::Floats(w) => Some(w.len()) == rows.checked_mul(width),
            Self::Packed {
                ty,
                row_bytes,
                data,
            } => {
                ty.byte_size(width).is_ok_and(|b| b == *row_bytes)
                    && rows
                        .checked_mul(*row_bytes)
                        .is_some_and(|b| b <= data.len())
            }
        }
    }

    /// Rows `first..first + count`, one after the other; decoded into `space` when they are packed.
    fn rows<'s>(
        &'s self,
        first: usize,
        count: usize,
        width: usize,
        space: &'s mut Vec<f32>,
    ) -> Result<&'s [f32]> {
        match self {
            Self::Floats(w) => Ok(&w[first * width..(first + count) * width]),
            Self::Packed {
                ty,
                row_bytes,
                data,
            } => {
                space.resize(count * width, 0.0);
                dequantize_into(
                    *ty,
                    &data[first * row_bytes..(first + count) * row_bytes],
                    space,
                )?;
                Ok(space)
            }
        }
    }
}

/// What all tokens of a step share.
pub(crate) struct LatentLayer<'a> {
    pub(crate) geo: MlaHeadGeometry,
    pub(crate) heads: usize,
    /// Factor on every score.
    pub(crate) scale: f32,
    pub(crate) weights: LatentWeights<'a>,
}

/// One token of a step.
pub(crate) struct LatentToken<'a> {
    /// `heads` rows of `dn + dr` floats; only the first `dn` of a row are read here.
    pub(crate) q: &'a [f32],
    /// The rotary parts of the query after the rotation: `heads` rows of `dr` floats.
    pub(crate) q_pe: &'a [f32],
    /// The cache of the token's sequence.
    pub(crate) cache: &'a KvLayerCache,
    /// How many cached rows this token may see: all up to and including its own.
    pub(crate) seen: usize,
}

/// The attention of `tokens` over their caches: one vector of `heads * dv` floats per token.
///
/// # Errors
/// Lengths that do not fit the geometry, weights that cannot be decoded, or a score that is not finite.
pub(crate) fn attend(layer: &LatentLayer<'_>, tokens: &[LatentToken<'_>]) -> Result<Vec<Vec<f32>>> {
    let g = &layer.geo;
    // One thread for small steps: waking the others would take longer than the work.
    let threads = |products: usize| {
        if products >= crate::matvec_parallel_min_elems() {
            crate::matvec_threads()
        } else {
            1
        }
    };
    let cached = tokens
        .iter()
        .fold(0usize, |sum, t| sum.saturating_add(t.seen));
    let per_row = layer.heads.saturating_mul(g.r.saturating_add(g.dr));
    let weights = layer
        .heads
        .saturating_mul(g.dn.saturating_add(g.dv))
        .saturating_mul(g.r)
        .saturating_mul(tokens.len());
    attend_on(
        layer,
        tokens,
        threads(weights),
        threads(cached.saturating_mul(per_row)),
    )
}

/// [`attend`] with the number of threads for the weights (steps 1 and 4) and for the cached rows (steps 2 and 3). The
/// numbers of threads never change a result.
fn attend_on(
    layer: &LatentLayer<'_>,
    tokens: &[LatentToken<'_>],
    weight_threads: usize,
    row_threads: usize,
) -> Result<Vec<Vec<f32>>> {
    layer.check(tokens)?;
    let n = tokens.len();
    if n == 0 {
        return Ok(Vec::new());
    }
    let (heads, r, dv) = (layer.heads, layer.geo.r, layer.geo.dv);
    // Heads per thread. Every head takes the same time, so equal shares are enough.
    let share = heads.div_ceil(weight_threads.max(1));

    // `[head][token][r]`
    let mut queries = vec![0.0f32; heads * n * r];
    in_shares(&mut queries, share * n * r, |k, out| {
        layer.queries(tokens, k * share, out)
    })?;

    // `[token][head][r]`
    let mixes: Vec<Vec<f32>> = if row_threads > 1 && n >= row_threads {
        // Enough tokens for every thread: each token stays on one thread.
        run_claimed(n, |i| layer.token_mix(&tokens[i], (i, n), &queries, 1))?
    } else {
        // One token at a time, its cached rows and then its heads spread over the threads.
        tokens
            .iter()
            .enumerate()
            .map(|(i, t)| layer.token_mix(t, (i, n), &queries, row_threads))
            .collect::<Result<_>>()?
    };

    // `[head][token][dv]`
    let mut values = vec![0.0f32; heads * n * dv];
    in_shares(&mut values, share * n * dv, |k, out| {
        layer.values(&mixes, k * share, out)
    })?;
    Ok((0..n)
        .map(|i| {
            (0..heads)
                .flat_map(|h| &values[(h * n + i) * dv..][..dv])
                .copied()
                .collect()
        })
        .collect())
}

/// Runs `work(k, part)` for the parts of `out` of `size` floats, on the pool when there is more than one.
fn in_shares<F>(out: &mut [f32], size: usize, work: F) -> Result<()>
where
    F: Fn(usize, &mut [f32]) -> Result<()> + Sync,
{
    run_shards(out.chunks_mut(size).enumerate().collect(), |(k, part)| {
        work(k, part)
    })
}

impl LatentLayer<'_> {
    /// Compares every length with the geometry. All slicing below relies on it.
    fn check(&self, tokens: &[LatentToken<'_>]) -> Result<()> {
        let MlaHeadGeometry { dn, dr, dv, r } = self.geo;
        // SECURITY: overflow-checked sizes from the model file, compared with the real lengths (CWE-125, CWE-190).
        let all_heads = |a: usize, b: usize| a.checked_add(b)?.checked_mul(self.heads);
        let fits = |t: &LatentToken<'_>| {
            all_heads(dn, dr) == Some(t.q.len())
                && all_heads(dr, 0) == Some(t.q_pe.len())
                && r.checked_add(dr) == Some(t.cache.kv_stride)
                && (1..=t.cache.seq_len).contains(&t.seen)
        };
        let weights = all_heads(dn, dv).is_some_and(|rows| self.weights.holds(rows, r));
        if weights && self.heads > 0 && dn > 0 && dv > 0 && r > 0 && tokens.iter().all(fits) {
            Ok(())
        } else {
            Err(RuntimeError::Format(
                "latent attention inputs do not match the geometry".into(),
            ))
        }
    }

    /// Rows of weights to decode at a time for `tokens` tokens.
    fn rows_at_a_time(tokens: usize) -> usize {
        if tokens < 4 {
            FEW_ROWS
        } else {
            MANY_ROWS
        }
    }

    /// Step 1 for the heads from `first` on: `out[head][token][..]` is the token's query in latent space, the sum of
    /// the head's key rows weighted by the query. `out` starts at zero.
    fn queries(&self, tokens: &[LatentToken<'_>], first: usize, out: &mut [f32]) -> Result<()> {
        let MlaHeadGeometry { dn, dr, dv, r } = self.geo;
        let rows = Self::rows_at_a_time(tokens.len());
        let mut space = Vec::new();
        for (h, out) in (first..).zip(out.chunks_exact_mut(tokens.len() * r)) {
            for from in (0..dn).step_by(rows) {
                let count = rows.min(dn - from);
                let w = self
                    .weights
                    .rows(h * (dn + dv) + from, count, r, &mut space)?;
                let q: Vec<&[f32]> = tokens
                    .iter()
                    .map(|t| &t.q[h * (dn + dr) + from..][..count])
                    .collect();
                add_product(&q, w, r, r, out, r)?;
            }
        }
        Ok(())
    }

    /// Steps 2 and 3 for one token on `threads` threads: `[head][r]`, the cached latents mixed by the attention of
    /// each head. `(i, n)` says which of the `n` tokens in `queries` this is.
    fn token_mix(
        &self,
        token: &LatentToken<'_>,
        (i, n): (usize, usize),
        queries: &[f32],
        threads: usize,
    ) -> Result<Vec<f32>> {
        let side = self.side_by_side(token, (i, n), queries)?;
        // Whole pages per thread, so no page is decoded twice when the cache is compressed.
        let share = token.seen.div_ceil(KV_PAGE_TOKENS).div_ceil(threads.max(1)) * KV_PAGE_TOKENS;
        let ranges: Vec<Range<usize>> = (0..token.seen)
            .step_by(share)
            .map(|from| from..token.seen.min(from + share))
            .collect();
        let scores = run_claimed(ranges.len(), |k| self.scores(token, &side, &ranges[k]))?;
        let parts: Vec<(Range<usize>, Vec<f32>)> = ranges.into_iter().zip(scores).collect();
        let share = self.heads.div_ceil(threads.max(1));
        let mut mixes = run_claimed(self.heads.div_ceil(share), |k| {
            self.mix(token, &parts, k * share..self.heads.min((k + 1) * share))
        })?;
        Ok(if mixes.len() == 1 {
            mixes.swap_remove(0)
        } else {
            mixes.concat()
        })
    }

    /// The queries of one token turned for step 2: `[panel][r + dr][SIDE]`, 16 heads to a panel, the latent part
    /// first. Places without a head hold zeros.
    fn side_by_side(
        &self,
        token: &LatentToken<'_>,
        (i, n): (usize, usize),
        queries: &[f32],
    ) -> Result<Vec<f32>> {
        let MlaHeadGeometry { dr, r, .. } = self.geo;
        let size = (r + dr) * SIDE;
        let mut out = vec![0.0f32; self.heads.div_ceil(SIDE) * size];
        for (panel, first) in out
            .chunks_exact_mut(size)
            .zip((0..self.heads).step_by(SIDE))
        {
            let heads = SIDE.min(self.heads - first);
            let (latent, rotary) = panel.split_at_mut(r * SIDE);
            turn(
                &queries[(first * n + i) * r..],
                n * r,
                heads,
                r,
                latent,
                SIDE,
            )?;
            turn(&token.q_pe[first * dr..], dr, heads, dr, rotary, SIDE)?;
        }
        Ok(out)
    }

    /// Step 2 for the cached rows `rows` (it starts at a page): `[panel][row][SIDE]` scores. A score is two sums, over
    /// the latent and over the rotary key, added and then scaled.
    fn scores(
        &self,
        token: &LatentToken<'_>,
        side: &[f32],
        rows: &Range<usize>,
    ) -> Result<Vec<f32>> {
        let MlaHeadGeometry { dr, r, .. } = self.geo;
        let stride = r + dr;
        let mut out = vec![0.0f32; self.heads.div_ceil(SIDE) * rows.len() * SIDE];
        let mut space = Vec::new();
        for t0 in rows.clone().step_by(KV_PAGE_TOKENS) {
            let here = KV_PAGE_TOKENS.min(rows.end - t0);
            let page = token
                .cache
                .latent_page(t0 / KV_PAGE_TOKENS, here, &mut space)?;
            let row = |slot: usize| &page[slot.min(here - 1) * stride..][..stride];
            let latents: [&[f32]; KV_PAGE_TOKENS] = std::array::from_fn(|s| &row(s)[..r]);
            let rotary: [&[f32]; KV_PAGE_TOKENS] = std::array::from_fn(|s| &row(s)[r..]);
            for (panel, out) in side
                .chunks_exact(stride * SIDE)
                .zip(out.chunks_exact_mut(rows.len() * SIDE))
            {
                let (ql, qr) = panel.split_at(r * SIDE);
                // -0.0 is where `f32` sums start (see `add_product`).
                let mut a = [-0.0f32; KV_PAGE_TOKENS * SIDE];
                let mut b = a;
                add_product(&latents[..here], ql, SIDE, SIDE, &mut a, SIDE)?;
                add_product(&rotary[..here], qr, SIDE, SIDE, &mut b, SIDE)?;
                let out = &mut out[(t0 - rows.start) * SIDE..][..here * SIDE];
                for ((o, a), b) in out.iter_mut().zip(&a).zip(&b) {
                    *o = (a + b) * self.scale;
                }
            }
        }
        Ok(out)
    }

    /// Step 3 for `heads`: softmax over the scores in `parts`, then `[head][r]`, the weighted sum of the cached latents
    /// in the order of the cache.
    fn mix(
        &self,
        token: &LatentToken<'_>,
        parts: &[(Range<usize>, Vec<f32>)],
        heads: Range<usize>,
    ) -> Result<Vec<f32>> {
        let MlaHeadGeometry { dr, r, .. } = self.geo;
        let mut weights = vec![0.0f32; heads.len() * token.seen];
        for (h, w) in heads.clone().zip(weights.chunks_exact_mut(token.seen)) {
            let mut max = f32::NEG_INFINITY;
            for (rows, scores) in parts {
                let panel = &scores[h / SIDE * rows.len() * SIDE..][..rows.len() * SIDE];
                let lines = panel.as_chunks::<SIDE>().0;
                for (w, line) in w[rows.clone()].iter_mut().zip(lines) {
                    let s = line[h % SIDE];
                    if !s.is_finite() {
                        return Err(RuntimeError::Format(
                            "non-finite MLA attention score".into(),
                        ));
                    }
                    max = max.max(s);
                    *w = s;
                }
            }
            let mut sum = 0.0f32;
            for w in w.iter_mut() {
                *w = (*w - max).exp();
                sum += *w;
            }
            for w in w.iter_mut() {
                *w /= sum;
            }
        }
        let mut out = vec![0.0f32; heads.len() * r];
        let mut space = Vec::new();
        for t0 in (0..token.seen).step_by(KV_PAGE_TOKENS) {
            let here = KV_PAGE_TOKENS.min(token.seen - t0);
            let page = token
                .cache
                .latent_page(t0 / KV_PAGE_TOKENS, here, &mut space)?;
            let w: Vec<&[f32]> = weights
                .chunks_exact(token.seen)
                .map(|w| &w[t0..t0 + here])
                .collect();
            add_product(&w, page, r + dr, r, &mut out, r)?;
        }
        Ok(out)
    }

    /// Step 4 for the heads from `first` on: `out[head][token][..]` is the token's mixed latent times the head's value
    /// rows.
    fn values(&self, mixes: &[Vec<f32>], first: usize, out: &mut [f32]) -> Result<()> {
        let MlaHeadGeometry { dn, dv, r, .. } = self.geo;
        let rows = Self::rows_at_a_time(mixes.len()).min(dv);
        let mut space = Vec::new();
        let mut turned = vec![0.0f32; r * rows];
        out.fill(-0.0);
        for (h, out) in (first..).zip(out.chunks_exact_mut(mixes.len() * dv)) {
            let latents: Vec<&[f32]> = mixes.iter().map(|m| &m[h * r..][..r]).collect();
            for from in (0..dv).step_by(rows) {
                let count = rows.min(dv - from);
                let w = self
                    .weights
                    .rows(h * (dn + dv) + dn + from, count, r, &mut space)?;
                // Turned, the weights of many results lie side by side, and every result is still one sum in order.
                turn(w, r, count, r, &mut turned, count)?;
                add_product(&latents, &turned, count, count, &mut out[from..], dv)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::mla_attend_head;
    use crate::kv_store::KvStore;

    /// Numbers that look random but are the same in every run (xorshift), so a failure can be repeated.
    struct Numbers(u64);

    impl Numbers {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        /// `len` floats between -1 and 1.
        fn floats(&mut self, len: usize) -> Vec<f32> {
            (0..len)
                .map(|_| (self.next() >> 40) as f32 / (1u64 << 23) as f32 - 1.0)
                .collect()
        }

        /// Blocks of `ty` for `len` small weights: random bytes, except for the half-precision scales of a block.
        fn blocks(&mut self, ty: GgmlType, len: usize) -> Vec<u8> {
            // (weights per block, places of the scales, the half-precision bits of 0.001)
            let (weights, scales): (usize, &[usize]) = match ty {
                GgmlType::Q4_K | GgmlType::Q5_K => (256, &[0, 2]),
                GgmlType::Q6_K => (256, &[208]),
                GgmlType::Q8_0 => (32, &[0]),
                other => panic!("no test blocks for {}", other.name()),
            };
            let mut out = vec![0u8; ty.byte_size(len).unwrap()];
            for block in out.chunks_exact_mut(ty.byte_size(weights).unwrap()) {
                block.fill_with(|| (self.next() >> 56) as u8);
                for &at in scales {
                    block[at..at + 2].copy_from_slice(&0x1419u16.to_le_bytes());
                }
            }
            out
        }
    }

    /// One token before it is lent to the step: query, rotated part, index of its cache, rows it sees.
    type Token = (Vec<f32>, Vec<f32>, usize, usize);

    /// Everything one step reads.
    struct Step {
        geo: MlaHeadGeometry,
        heads: usize,
        /// Type and bytes of the packed weights, if they are packed.
        packed: Option<(GgmlType, Vec<u8>)>,
        /// The same weights decoded.
        floats: Arc<Vec<f32>>,
        caches: Vec<KvLayerCache>,
        tokens: Vec<Token>,
    }

    impl Step {
        /// Two sequences with `rows` and `rows + 5` cached rows in `store` format and `tokens` tokens that take turns
        /// between them; the last token of a sequence sees all its rows, the one before it one row less, and so on.
        fn new(
            geo: MlaHeadGeometry,
            heads: usize,
            ty: Option<GgmlType>,
            store: KvStore,
            (rows, tokens): (usize, usize),
        ) -> Self {
            let mut numbers = Numbers(0x9E37_79B9_7F4A_7C15);
            let MlaHeadGeometry { dn, dr, dv, r } = geo;
            let len = heads * (dn + dv) * r;
            let packed = ty.map(|ty| (ty, numbers.blocks(ty, len)));
            let floats = match &packed {
                Some((ty, data)) => nexus_ollama::quant::dequantize(*ty, data, len).unwrap(),
                None => numbers.floats(len),
            };
            let caches = [rows, rows + 5].map(|n| {
                let mut cache = KvLayerCache::new_latent(r, dr, store);
                for _ in 0..n {
                    cache.append_latent(&numbers.floats(r + dr)).unwrap();
                }
                cache
            });
            let tokens = (0..tokens)
                .map(|i| {
                    let later = (tokens - 1 - i) / 2;
                    let seen = caches[i % 2].seq_len.saturating_sub(later).max(1);
                    let q = numbers.floats(heads * (dn + dr));
                    (q, numbers.floats(heads * dr), i % 2, seen)
                })
                .collect();
            Self {
                geo,
                heads,
                packed,
                floats: Arc::new(floats),
                caches: caches.into(),
                tokens,
            }
        }

        fn layer(&self) -> LatentLayer<'_> {
            LatentLayer {
                geo: self.geo,
                heads: self.heads,
                scale: 0.37,
                weights: match &self.packed {
                    Some((ty, data)) => LatentWeights::Packed {
                        ty: *ty,
                        row_bytes: ty.byte_size(self.geo.r).unwrap(),
                        data,
                    },
                    None => LatentWeights::Floats(self.floats.clone()),
                },
            }
        }

        fn tokens(&self) -> Vec<LatentToken<'_>> {
            self.tokens
                .iter()
                .map(|(q, q_pe, cache, seen)| LatentToken {
                    q,
                    q_pe,
                    cache: &self.caches[*cache],
                    seen: *seen,
                })
                .collect()
        }

        /// The same step head by head and token by token with the scalar function of `engine.rs`.
        fn one_by_one(&self) -> Vec<Vec<u32>> {
            let MlaHeadGeometry { dn, dr, dv, r } = self.geo;
            self.tokens
                .iter()
                .map(|(q, q_pe, cache, seen)| {
                    let views = self.caches[*cache].page_views().0;
                    let pages: Vec<&[f32]> = views.iter().map(|p| &p[..]).collect();
                    let mut out = vec![0.0f32; self.heads * dv];
                    for (h, out) in out.chunks_exact_mut(dv).enumerate() {
                        let size = (dn + dv) * r;
                        mla_attend_head(
                            &q[h * (dn + dr)..][..dn],
                            &q_pe[h * dr..][..dr],
                            &self.floats[h * size..][..size],
                            &pages,
                            *seen,
                            &self.geo,
                            0.37,
                            out,
                        )
                        .unwrap();
                    }
                    bits(&out)
                })
                .collect()
        }
    }

    fn bits(v: &[f32]) -> Vec<u32> {
        v.iter().map(|x| x.to_bits()).collect()
    }

    #[test]
    fn a_step_has_the_bits_of_one_head_at_a_time() {
        let geo = |dn, dr, dv, r| MlaHeadGeometry { dn, dr, dv, r };
        // Sizes on both sides of every boundary: 16 heads side by side, 16 or 64 rows of weights, 16 rows per page.
        let small = [
            (geo(8, 4, 8, 16), 4),
            (geo(5, 2, 9, 11), 3),
            (geo(18, 8, 67, 40), 17),
            (geo(1, 0, 1, 1), 1),
        ];
        let mut steps = Vec::new();
        for (g, heads) in small {
            for store in [KvStore::F32, KvStore::F16, KvStore::Int8Centered] {
                for size in [(1, 1), (17, 2), (30, 3), (35, 9)] {
                    steps.push(Step::new(g, heads, None, store, size));
                }
            }
        }
        for (ty, r) in [
            (GgmlType::Q4_K, 256),
            (GgmlType::Q5_K, 256),
            (GgmlType::Q6_K, 512),
            (GgmlType::Q8_0, 96),
        ] {
            for size in [(20, 1), (33, 5)] {
                let g = geo(20, 8, 70, r);
                steps.push(Step::new(g, 3, Some(ty), KvStore::F32, size));
            }
        }
        for step in &steps {
            let want = step.one_by_one();
            for (weights, rows) in [(1, 1), (2, 4), (4, 2), (64, 64)] {
                let got = attend_on(&step.layer(), &step.tokens(), weights, rows).unwrap();
                let got: Vec<Vec<u32>> = got.iter().map(|v| bits(v)).collect();
                assert_eq!(
                    got,
                    want,
                    "{:?}, {} heads, {:?}, {} tokens, threads {weights} and {rows}",
                    step.geo,
                    step.heads,
                    step.packed.as_ref().map(|p| p.0),
                    step.tokens.len()
                );
            }
        }
        // The number of threads that `attend` picks changes nothing either, and no tokens give no results.
        let last = steps.last().unwrap();
        let got = attend(&last.layer(), &last.tokens()).unwrap();
        assert_eq!(bits(&got[0]), last.one_by_one()[0]);
        assert!(attend(&last.layer(), &[]).unwrap().is_empty());
    }

    /// Security: lengths that do not belong together are an error before anything is read (CWE-125).
    #[test]
    fn a_step_refuses_what_does_not_fit() {
        let geo = MlaHeadGeometry {
            dn: 8,
            dr: 4,
            dv: 8,
            r: 32,
        };
        let new = |ty| Step::new(geo, 4, ty, KvStore::F32, (20, 2));
        let refuses = |step: &Step, what: &str| {
            assert!(attend(&step.layer(), &step.tokens()).is_err(), "{what}");
        };
        assert!(attend(&new(None).layer(), &new(None).tokens()).is_ok());
        type Change = fn(&mut Step);
        let changes: [(&str, Change); 12] = [
            ("a query too short", |s| {
                s.tokens[1].0.pop();
            }),
            ("a query too long", |s| s.tokens[1].0.push(0.0)),
            ("a rotated part too short", |s| {
                s.tokens[0].1.pop();
            }),
            ("no visible row", |s| s.tokens[0].3 = 0),
            ("more rows than cached", |s| s.tokens[0].3 = 21),
            ("no heads", |s| s.heads = 0),
            ("more heads than weights", |s| s.heads = 5),
            ("no key weights", |s| s.geo.dn = 0),
            ("no value weights", |s| s.geo.dv = 0),
            ("no latent", |s| s.geo.r = 0),
            ("another latent than the cache", |s| s.geo.r = 31),
            ("sizes that overflow", |s| s.geo.dn = usize::MAX),
        ];
        for (what, change) in changes {
            for ty in [None, Some(GgmlType::Q8_0)] {
                let mut step = new(ty);
                change(&mut step);
                // A width without whole blocks has no packed form.
                if ty.is_none_or(|ty| ty.byte_size(step.geo.r).is_ok()) {
                    refuses(&step, what);
                }
            }
        }
        let mut short = new(Some(GgmlType::Q8_0));
        short.packed.as_mut().unwrap().1.pop();
        refuses(&short, "packed weights too short");
        let mut short = new(None);
        Arc::make_mut(&mut short.floats).pop();
        refuses(&short, "weights too short");
        // An ordinary cache with keys and values of the right width is not a latent cache.
        let mut plain = new(None);
        plain.caches[0] = KvLayerCache::new(36);
        for _ in 0..20 {
            plain.caches[0].append(&[0.5; 36], &[0.5; 36]).unwrap();
        }
        refuses(&plain, "a cache of keys and values");
    }

    /// Security: a number that is not finite must not spread into the answer (CWE-754).
    #[test]
    fn a_score_that_is_not_finite_ends_the_step() {
        let geo = MlaHeadGeometry {
            dn: 8,
            dr: 4,
            dv: 8,
            r: 32,
        };
        for bad in [f32::NAN, f32::INFINITY, f32::MAX] {
            let mut step = Step::new(geo, 3, None, KvStore::F32, (20, 4));
            assert!(attend(&step.layer(), &step.tokens()).is_ok());
            // The first token of the longer sequence does not see its last row, the third does.
            let mut row = vec![bad; 36];
            row[1] = -bad;
            step.caches[1].truncate(24);
            step.caches[1].append_latent(&row).unwrap();
            let tokens = step.tokens();
            assert_eq!((tokens[1].seen, tokens[3].seen), (24, 25));
            assert!(attend(&step.layer(), &tokens[..3]).is_ok());
            assert!(attend(&step.layer(), &tokens).is_err());
        }
    }
}
