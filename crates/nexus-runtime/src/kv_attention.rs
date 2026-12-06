//! Attention that reads compressed KV pages directly (AR-21b, opt-in with `NEXUS_KV_DTYPE=f16|int8c`).
//!
//! Purpose: with compressed KV pages ([`crate::kv_store`]) the engine used to rebuild every page as `f32` on each
//! decode step before calling the paged attention kernel. That cost an allocation and a full write + read of the
//! cache per layer per token (decode ran at 0.5-0.9x of `f32`). This kernel decodes one head row at a time into a
//! small stack-sized buffer, once per KV head, and shares it with every query head in the GQA group.
//!
//! Arithmetic is the same as `nexus_ternary_kernels::gqa_attention_step_paged_ext` on the rebuilt pages: the
//! same decoded values, the same `dot_f32_dispatch`, the same softmax and the same accumulation order per output
//! element. Results are therefore bit-identical to the old path (checked by the unit tests below).
//!
//! Inputs: one rotated query, the layer's page list, the int8 key centre (if any). Output: the attention vector.
//! Trust boundary: none crossed; all inputs come from the engine's own cache. Validation still fails closed.
//!
//! Security: every length is checked before indexing (CWE-125, CWE-787); bad options are refused like the f32
//! kernel (CWE-20, CWE-369); no `unsafe`. Dependencies: `nexus-ternary-kernels` (already used by the engine).
//! Attribution: idea from Arena `arena-nexus-engine` (NX-08/NX-18 KV compression suggestions).

use std::sync::Arc;

use nexus_ternary_kernels::simd::dot_f32_dispatch;
use nexus_ternary_kernels::{softmax_inplace, softmax_with_sink, AttentionOptions};

use crate::engine::KV_PAGE_TOKENS;
use crate::error::{Result, RuntimeError};
use crate::kv_store::KvPageBuf;

/// Geometry of one attention call.
#[derive(Debug, Clone, Copy)]
pub struct KvGeometry {
    /// Cached tokens to attend (the current one included).
    pub seq_len: usize,
    pub n_q: usize,
    pub n_kv: usize,
    pub head_dim: usize,
    /// Values per cached token (`n_kv * head_dim`).
    pub stride: usize,
    /// Values per int8 scale (the engine uses `head_dim`).
    pub group: usize,
}

/// One decode step of GQA attention over compressed (or `f32`) pages.
///
/// * `q`: `n_q * head_dim` rotated query values. `out`: same length, overwritten.
/// * `centre`: int8 key centre (`stride` values) or `None`.
///
/// # Errors
/// `RuntimeError::Format` when shapes, pages or options are inconsistent.
///
/// # Security
/// Shapes and page counts are checked before any indexing (CWE-125/787); a zero window, a non-positive or
/// non-finite scale or soft-cap, or wrong sinks are refused (CWE-20, CWE-369).
pub fn attend_compressed(
    q: &[f32],
    k_pages: &[Arc<KvPageBuf>],
    v_pages: &[Arc<KvPageBuf>],
    centre: Option<&[f32]>,
    geo: KvGeometry,
    opts: AttentionOptions<'_>,
    out: &mut [f32],
) -> Result<()> {
    let KvGeometry {
        seq_len,
        n_q,
        n_kv,
        head_dim,
        stride,
        group,
    } = geo;
    let bad = |m: &str| {
        Err(RuntimeError::Format(format!(
            "compressed KV attention: {m}"
        )))
    };
    // SECURITY: same validation as the f32 kernel, fail closed (CWE-20, CWE-369).
    if seq_len == 0 || n_q == 0 || n_kv == 0 || head_dim == 0 || group == 0 {
        return bad("zero dimension");
    }
    if !n_q.is_multiple_of(n_kv) || stride != n_kv * head_dim || !stride.is_multiple_of(group) {
        return bad("inconsistent head geometry");
    }
    if opts.window == Some(0)
        || opts.scale.is_some_and(|v| !v.is_finite() || v <= 0.0)
        || opts.softcap.is_some_and(|v| !v.is_finite() || v <= 0.0)
        || opts
            .sinks
            .is_some_and(|s| s.len() != n_q || s.iter().any(|v| !v.is_finite()))
    {
        return bad("invalid attention options");
    }
    let q_len = n_q * head_dim;
    if q.len() != q_len || out.len() != q_len {
        return bad("query/output length");
    }
    if centre.is_some_and(|c| c.len() != stride) {
        return bad("centre length");
    }
    // SECURITY: every page holds a full page of rows in its own format (checked here once) (CWE-125).
    let pages_needed = seq_len.div_ceil(KV_PAGE_TOKENS);
    let need = KV_PAGE_TOKENS * stride;
    let page_ok = |p: &Arc<KvPageBuf>| match p.as_ref() {
        KvPageBuf::F32(v) => v.len() >= need,
        KvPageBuf::F16(h) => h.len() >= need,
        KvPageBuf::I8 { q, scale } => {
            q.len() >= need && scale.len() >= KV_PAGE_TOKENS * (stride / group)
        }
    };
    if k_pages.len() < pages_needed
        || v_pages.len() < pages_needed
        || !k_pages[..pages_needed].iter().all(page_ok)
        || !v_pages[..pages_needed].iter().all(page_ok)
    {
        return bad("missing or short page");
    }

    let g = n_q / n_kv;
    let scale = opts.scale.unwrap_or(1.0 / (head_dim as f32).sqrt());
    let first = opts.window.map_or(0, |w| seq_len.saturating_sub(w));
    let n_tok = seq_len - first;
    // scores[j * n_tok + i]: query head j of the group, token first + i.
    let mut scores = vec![0.0f32; g * n_tok];
    let mut row = vec![0.0f32; head_dim];
    for kvh in 0..n_kv {
        let start = kvh * head_dim;
        // Keys: decode each row once, dot with every query head of the group.
        for i in 0..n_tok {
            let t = first + i;
            k_pages[t / KV_PAGE_TOKENS].decode_head_into(
                t % KV_PAGE_TOKENS,
                stride,
                group,
                start,
                centre,
                &mut row,
            );
            for j in 0..g {
                let qh = kvh * g + j;
                let raw = dot_f32_dispatch(&q[qh * head_dim..(qh + 1) * head_dim], &row) * scale;
                scores[j * n_tok + i] = match opts.softcap {
                    Some(cap) => cap * (raw / cap).tanh(),
                    None => raw,
                };
            }
        }
        for j in 0..g {
            let qh = kvh * g + j;
            let s = &mut scores[j * n_tok..(j + 1) * n_tok];
            match opts.sinks {
                Some(sinks) => softmax_with_sink(s, sinks[qh]),
                None => softmax_inplace(s),
            }
            out[qh * head_dim..(qh + 1) * head_dim].fill(0.0);
        }
        // Values: decode each row once, accumulate into every query head (same order over t as the f32 kernel).
        for i in 0..n_tok {
            let t = first + i;
            v_pages[t / KV_PAGE_TOKENS].decode_head_into(
                t % KV_PAGE_TOKENS,
                stride,
                group,
                start,
                None,
                &mut row,
            );
            for j in 0..g {
                let qh = kvh * g + j;
                let w = scores[j * n_tok + i];
                let o = &mut out[qh * head_dim..(qh + 1) * head_dim];
                for d in 0..head_dim {
                    o[d] += w * row[d];
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kv_store::KvStore;
    use nexus_ternary_kernels::gqa_attention_step_paged_ext;

    /// Builds pages for `n` tokens with values in a realistic range, plus the rebuilt f32 pages.
    fn build(
        store: KvStore,
        n: usize,
        stride: usize,
        group: usize,
        centre: Option<&[f32]>,
    ) -> Vec<Arc<KvPageBuf>> {
        let mut pages = Vec::new();
        for t in 0..n {
            if t % KV_PAGE_TOKENS == 0 {
                pages.push(KvPageBuf::new(store, stride, group));
            }
            let row: Vec<f32> = (0..stride)
                .map(|d| ((t * 31 + d * 7) % 23) as f32 * 0.17 - 1.9)
                .collect();
            pages
                .last_mut()
                .unwrap()
                .write_row(t % KV_PAGE_TOKENS, stride, group, &row, centre);
        }
        pages.into_iter().map(Arc::new).collect()
    }

    fn rebuilt(
        pages: &[Arc<KvPageBuf>],
        n: usize,
        stride: usize,
        group: usize,
        c: Option<&[f32]>,
    ) -> Vec<Vec<f32>> {
        pages
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let mut o = Vec::new();
                p.dequant_into(
                    n.saturating_sub(i * KV_PAGE_TOKENS),
                    stride,
                    group,
                    c,
                    &mut o,
                );
                o
            })
            .collect()
    }

    #[test]
    fn bit_identical_to_rebuilt_pages() {
        let (n_q, n_kv, hd) = (6, 2, 8);
        let stride = n_kv * hd;
        let centre: Vec<f32> = (0..stride).map(|d| d as f32 * 0.05 - 0.3).collect();
        let q: Vec<f32> = (0..n_q * hd)
            .map(|i| ((i * 13) % 17) as f32 * 0.1 - 0.8)
            .collect();
        let sinks = vec![0.3f32; n_q];
        for store in [KvStore::F32, KvStore::F16, KvStore::Int8Centered] {
            for n in [1usize, 15, 16, 17, 40] {
                let c = (store == KvStore::Int8Centered).then_some(centre.as_slice());
                let k = build(store, n, stride, hd, c);
                let v = build(store, n, stride, hd, None);
                let kr = rebuilt(&k, n, stride, hd, c);
                let vr = rebuilt(&v, n, stride, hd, None);
                let kp: Vec<&[f32]> = kr.iter().map(|x| x.as_slice()).collect();
                let vp: Vec<&[f32]> = vr.iter().map(|x| x.as_slice()).collect();
                for opts in [
                    AttentionOptions::default(),
                    AttentionOptions {
                        window: Some(5),
                        softcap: Some(30.0),
                        ..Default::default()
                    },
                    AttentionOptions {
                        sinks: Some(&sinks),
                        scale: Some(0.2),
                        ..Default::default()
                    },
                ] {
                    let mut want = vec![0.0; n_q * hd];
                    gqa_attention_step_paged_ext(
                        &q,
                        &kp,
                        &vp,
                        KV_PAGE_TOKENS,
                        n,
                        n_q,
                        n_kv,
                        hd,
                        opts,
                        &mut want,
                    )
                    .unwrap();
                    let mut got = vec![0.0; n_q * hd];
                    let geo = KvGeometry {
                        seq_len: n,
                        n_q,
                        n_kv,
                        head_dim: hd,
                        stride,
                        group: hd,
                    };
                    attend_compressed(&q, &k, &v, c, geo, opts, &mut got).unwrap();
                    let same = want
                        .iter()
                        .zip(&got)
                        .all(|(a, b)| a.to_bits() == b.to_bits());
                    assert!(same, "{store:?} n={n} {opts:?}");
                }
            }
        }
    }

    #[test]
    fn refuses_bad_shapes() {
        let k = build(KvStore::F16, 3, 16, 8, None);
        let q = vec![0.0; 48];
        let mut out = vec![0.0; 48];
        let geo = KvGeometry {
            seq_len: 3,
            n_q: 6,
            n_kv: 2,
            head_dim: 8,
            stride: 16,
            group: 8,
        };
        // Too many tokens for the pages given.
        let long = KvGeometry { seq_len: 40, ..geo };
        assert!(attend_compressed(
            &q,
            &k,
            &k,
            None,
            long,
            AttentionOptions::default(),
            &mut out
        )
        .is_err());
        // Wrong centre length, zero window.
        assert!(attend_compressed(
            &q,
            &k,
            &k,
            Some(&[0.0; 3]),
            geo,
            AttentionOptions::default(),
            &mut out
        )
        .is_err());
        let w0 = AttentionOptions {
            window: Some(0),
            ..Default::default()
        };
        assert!(attend_compressed(&q, &k, &k, None, geo, w0, &mut out).is_err());
        assert!(
            attend_compressed(&q, &k, &k, None, geo, AttentionOptions::default(), &mut out).is_ok()
        );
    }
}
