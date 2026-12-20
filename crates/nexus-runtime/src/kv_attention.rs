//! Attention that reads compressed KV pages directly (AR-21b, opt-in with `NEXUS_KV_DTYPE=f16|int8c|k8v5`).
//!
//! Purpose: with compressed KV pages ([`crate::kv_store`]) the engine used to rebuild every page as `f32` on each
//! decode step before calling the paged attention kernel. That cost an allocation and a full write + read of the
//! cache per layer per token (decode ran at 0.5-0.9x of `f32`). This kernel decodes the rows of one KV head into
//! a contiguous per-thread block, once per KV head, and runs the `f32` kernel on that block for every query head
//! of the GQA group (so it also gets the exact AVX2 attention path, LAT-3). Long spans are split by query head
//! over the matvec pool by the engine ([`attend_compressed_heads`]), like the `f32` path (LAT-1).
//!
//! Arithmetic is the same as `nexus_ternary_kernels::gqa_attention_step_paged_ext` on the rebuilt pages: the
//! same decoded values fed to the same kernel, per output element in the same order. Results are therefore
//! bit-identical to the old path (checked by the unit tests below).
//!
//! Inputs: one rotated query, the layer's page list, the int8 key centre (if any). Output: the attention vector.
//! Trust boundary: none crossed; all inputs come from the engine's own cache. Validation still fails closed.
//!
//! Security: every length is checked before indexing (CWE-125, CWE-787); bad options are refused like the f32
//! kernel (CWE-20, CWE-369); no `unsafe`. Dependencies: `nexus-ternary-kernels` (already used by the engine).
//! Attribution: idea from Arena `arena-nexus-engine` (NX-08/NX-18 KV compression suggestions).

use std::sync::Arc;

use nexus_ternary_kernels::{gqa_attention_step_paged_ext, AttentionOptions};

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
    attend_compressed_heads(q, k_pages, v_pages, centre, geo, opts, 0..geo.n_q, out)
}

/// Like [`attend_compressed`], but only for query heads `heads`; `out` holds just those heads
/// (`heads.len() * head_dim` values). Used to split one decode step over worker threads (LAT-1 style): each head
/// runs exactly the same arithmetic as the one-call kernel, so the joined output is bit-identical. Shards that
/// share a KV head each decode its rows (a little repeated decode work in exchange for parallelism).
///
/// # Errors
/// `RuntimeError::Format` when shapes, pages, options or the head range are inconsistent.
///
/// # Security
/// Same checks as [`attend_compressed`], plus the head range must lie inside `0..n_q` and `out` must match it
/// exactly, so disjoint output slices never alias or overrun (CWE-125, CWE-787, CWE-362).
#[allow(clippy::too_many_arguments)]
pub fn attend_compressed_heads(
    q: &[f32],
    k_pages: &[Arc<KvPageBuf>],
    v_pages: &[Arc<KvPageBuf>],
    centre: Option<&[f32]>,
    geo: KvGeometry,
    opts: AttentionOptions<'_>,
    heads: std::ops::Range<usize>,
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
    // SECURITY: the head range must be non-empty and inside 0..n_q; `out` must be exactly that range (CWE-787).
    if heads.start >= heads.end || heads.end > n_q {
        return bad("head range");
    }
    if q.len() != n_q * head_dim || out.len() != heads.len() * head_dim {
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
        // BSL-16: rotated pages also need the head layout the rotation was made for.
        KvPageBuf::Q8R { q, d } => {
            crate::kv_store::k8v5_supported(stride, group)
                && q.len() >= need
                && d.len() >= need / 32
        }
        KvPageBuf::Q5R { qs, qh, d, m } => {
            crate::kv_store::k8v5_supported(stride, group)
                && qs.len() >= need / 2
                && qh.len() >= need / 32
                && d.len() >= need / 32
                && m.len() >= need / 32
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
    let first = opts.window.map_or(0, |w| seq_len.saturating_sub(w));
    let h0 = heads.start;
    // BSL-16 fast path: attend in the rotated space (see `attend_rotated`). Only when the scores may shift by a
    // per-query constant (no soft-cap, no sinks), because the key centre's `q.c` term is left out there.
    let rotated = group == head_dim
        && crate::kv_store::k8v5_supported(stride, group)
        && opts.softcap.is_none()
        && opts.sinks.is_none()
        && k_pages[..pages_needed].iter().any(|p| p.is_rotated());
    if rotated {
        return attend_rotated(q, k_pages, v_pages, centre, geo, opts, heads, first, out);
    }
    // One KV head's rows, decoded once into contiguous f32 blocks (token t at t * head_dim) and shared by every
    // query head of the slice. Rows before `first` stay zero; the kernel never reads them (window mask).
    // Buffers are kept per thread and reused: a fresh ~1 MB allocation per layer per token would cost page faults.
    DECODE_BUFS.with(|cell| -> Result<()> {
        let mut bufs = cell.borrow_mut();
        let (kbuf, vbuf) = &mut *bufs;
        // SECURITY: resized to exactly the rows the kernel may read; stale values before `first` are never read
        // (window mask), every row from `first` on is overwritten below (CWE-125, CWE-908).
        kbuf.resize(seq_len * head_dim, 0.0);
        vbuf.resize(seq_len * head_dim, 0.0);
        kbuf.truncate(seq_len * head_dim);
        vbuf.truncate(seq_len * head_dim);
        for kvh in (heads.start / g)..=((heads.end - 1) / g) {
            let start = kvh * head_dim;
            // Query heads of this KV head that fall inside the shard's range.
            let qa = heads.start.max(kvh * g);
            let qb = heads.end.min((kvh + 1) * g);
            for t in first..seq_len {
                let (page, slot) = (t / KV_PAGE_TOKENS, t % KV_PAGE_TOKENS);
                let dst = t * head_dim..(t + 1) * head_dim;
                k_pages[page].decode_head_into(
                    slot,
                    stride,
                    group,
                    start,
                    centre,
                    &mut kbuf[dst.clone()],
                );
                v_pages[page].decode_head_into(slot, stride, group, start, None, &mut vbuf[dst]);
            }
            // The f32 kernel (with its exact AVX2 path, LAT-3) on the decoded block: one KV head, one "page" holding
            // all tokens. Per element it is the same arithmetic as on the rebuilt pages, so the bits match.
            let sub_opts = AttentionOptions {
                sinks: opts.sinks.map(|s| &s[qa..qb]),
                ..opts
            };
            gqa_attention_step_paged_ext(
                &q[qa * head_dim..qb * head_dim],
                &[kbuf.as_slice()],
                &[vbuf.as_slice()],
                seq_len,
                seq_len,
                qb - qa,
                1,
                head_dim,
                sub_opts,
                &mut out[(qa - h0) * head_dim..(qb - h0) * head_dim],
            )
            .map_err(|e| RuntimeError::Format(format!("compressed KV attention: {e}")))?;
        }
        Ok(())
    })
}

/// BSL-16: one decode step over K8V5 pages without undoing the rotation per cached row.
///
/// With `H` the normalized Hadamard transform (orthogonal, `H = H^T = H^-1`) and `c` the key centre, every key row is
/// read as `k_r = H (k - c)` and every value row as `v_r = H v` ([`KvPageBuf::decode_head_rotated_into`]). Then
/// `q . k = (H q) . k_r + q . c`: the last term is the same for every key of one query, so softmax ignores it (the
/// caller only takes this path without soft-cap and sinks). And `sum_t p_t v_t = H (sum_t p_t v_r)`, so the
/// output of the unchanged `f32` kernel on `H q`, `k_r`, `v_r` is turned back once per query head. Cost per cached
/// row is a plain dequantize (no transform); the transforms run once per query head and on rows not stored as
/// K8V5 (page 0). Results equal the row-by-row path up to float rounding.
///
/// # Errors
/// Kernel errors as [`attend_compressed_heads`] (inputs already validated there).
#[allow(clippy::too_many_arguments)]
fn attend_rotated(
    q: &[f32],
    k_pages: &[Arc<KvPageBuf>],
    v_pages: &[Arc<KvPageBuf>],
    centre: Option<&[f32]>,
    geo: KvGeometry,
    opts: AttentionOptions<'_>,
    heads: std::ops::Range<usize>,
    first: usize,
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
    let g = n_q / n_kv;
    let h0 = heads.start;
    DECODE_BUFS.with(|cell| -> Result<()> {
        let mut bufs = cell.borrow_mut();
        let (kbuf, vbuf) = &mut *bufs;
        // SECURITY: exactly the rows the kernel may read; rows from `first` on are all overwritten (CWE-125, CWE-908).
        kbuf.resize(seq_len * head_dim, 0.0);
        vbuf.resize(seq_len * head_dim, 0.0);
        kbuf.truncate(seq_len * head_dim);
        vbuf.truncate(seq_len * head_dim);
        let mut qr = Vec::new();
        for kvh in (heads.start / g)..=((heads.end - 1) / g) {
            let start = kvh * head_dim;
            let qa = heads.start.max(kvh * g);
            let qb = heads.end.min((kvh + 1) * g);
            for t in first..seq_len {
                let (page, slot) = (t / KV_PAGE_TOKENS, t % KV_PAGE_TOKENS);
                let dst = t * head_dim..(t + 1) * head_dim;
                k_pages[page].decode_head_rotated_into(
                    slot,
                    stride,
                    group,
                    start,
                    centre,
                    &mut kbuf[dst.clone()],
                );
                v_pages[page].decode_head_rotated_into(
                    slot,
                    stride,
                    group,
                    start,
                    None,
                    &mut vbuf[dst],
                );
            }
            // Turn the queries of this KV head into the rotated space.
            qr.clear();
            qr.extend_from_slice(&q[qa * head_dim..qb * head_dim]);
            for hq in qr.chunks_exact_mut(head_dim) {
                crate::kv_store::fwht_normalized(hq);
            }
            let dst = &mut out[(qa - h0) * head_dim..(qb - h0) * head_dim];
            gqa_attention_step_paged_ext(
                &qr,
                &[kbuf.as_slice()],
                &[vbuf.as_slice()],
                seq_len,
                seq_len,
                qb - qa,
                1,
                head_dim,
                opts,
                dst,
            )
            .map_err(|e| RuntimeError::Format(format!("compressed KV attention: {e}")))?;
            // Turn each output head back.
            for ho in dst.chunks_exact_mut(head_dim) {
                crate::kv_store::fwht_normalized(ho);
            }
        }
        Ok(())
    })
}

thread_local! {
    /// Per-thread K and V decode blocks for [`attend_compressed_heads`] (grow to the longest span seen).
    static DECODE_BUFS: std::cell::RefCell<(Vec<f32>, Vec<f32>)> = const { std::cell::RefCell::new((Vec::new(), Vec::new())) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kv_store::KvStore;

    /// Builds pages for `n` tokens with values in a realistic range, plus the rebuilt f32 pages.
    fn build(
        store: KvStore,
        n: usize,
        stride: usize,
        group: usize,
        centre: Option<&[f32]>,
    ) -> Vec<Arc<KvPageBuf>> {
        build_role(store, n, stride, group, centre, false)
    }

    /// Like [`build`]; `value` picks the value-page layout (differs only for K8V5).
    fn build_role(
        store: KvStore,
        n: usize,
        stride: usize,
        group: usize,
        centre: Option<&[f32]>,
        value: bool,
    ) -> Vec<Arc<KvPageBuf>> {
        let mut pages = Vec::new();
        for t in 0..n {
            if t % KV_PAGE_TOKENS == 0 {
                pages.push(if value {
                    KvPageBuf::new_value(store, stride, group)
                } else {
                    KvPageBuf::new(store, stride, group)
                });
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

    /// BSL-16: attention over K8V5 pages matches attention over the rebuilt pages (rotated fast path: to rounding;
    /// row-by-row path with sinks: bit for bit).
    #[test]
    fn k8v5_bit_identical_to_rebuilt_pages() {
        let (n_q, n_kv, hd) = (4, 2, 32);
        let stride = n_kv * hd;
        let q: Vec<f32> = (0..n_q * hd)
            .map(|i| ((i * 13) % 17) as f32 * 0.1 - 0.8)
            .collect();
        for n in [1usize, 16, 33] {
            let k = build_role(KvStore::K8V5, n, stride, hd, None, false);
            let v = build_role(KvStore::K8V5, n, stride, hd, None, true);
            assert!(matches!(v[0].as_ref(), KvPageBuf::Q5R { .. }));
            let kr = rebuilt(&k, n, stride, hd, None);
            let vr = rebuilt(&v, n, stride, hd, None);
            let kp: Vec<&[f32]> = kr.iter().map(|x| x.as_slice()).collect();
            let vp: Vec<&[f32]> = vr.iter().map(|x| x.as_slice()).collect();
            let opts = AttentionOptions::default();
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
            attend_compressed(&q, &k, &v, None, geo, opts, &mut got).unwrap();
            // The rotated fast path equals attention over rebuilt pages up to float rounding.
            assert!(
                want.iter()
                    .zip(&got)
                    .all(|(a, b)| (a - b).abs() <= 1e-4 * (1.0 + a.abs())),
                "n={n}"
            );
            // With sinks it takes the row-by-row path, which is bit-identical to rebuilt pages.
            let sinks = vec![0.3f32; n_q];
            let so = AttentionOptions {
                sinks: Some(&sinks),
                ..Default::default()
            };
            gqa_attention_step_paged_ext(
                &q,
                &kp,
                &vp,
                KV_PAGE_TOKENS,
                n,
                n_q,
                n_kv,
                hd,
                so,
                &mut want,
            )
            .unwrap();
            attend_compressed(&q, &k, &v, None, geo, so, &mut got).unwrap();
            assert!(
                want.iter()
                    .zip(&got)
                    .all(|(a, b)| a.to_bits() == b.to_bits()),
                "sinks n={n}"
            );
            // A head size the rotation was not made for is refused, not misread.
            let bad = KvGeometry { group: 16, ..geo };
            assert!(attend_compressed(&q, &k, &v, None, bad, opts, &mut got).is_err());
        }
    }

    /// BSL-16 as the engine stores it: page 0 exact `f32`, later pages K8V5 with centred keys, a large key bias.
    #[test]
    fn k8v5_centred_with_f32_first_page_matches_rebuilt_pages() {
        let (n_q, n_kv, hd) = (4, 2, 64);
        let stride = n_kv * hd;
        let centre: Vec<f32> = (0..stride)
            .map(|d| if d % hd == 5 { 30.0 } else { d as f32 * 0.01 })
            .collect();
        let q: Vec<f32> = (0..n_q * hd)
            .map(|i| ((i * 13) % 17) as f32 * 0.05 - 0.4)
            .collect();
        let n = 50;
        let mut kp = Vec::new();
        let mut vp = Vec::new();
        for t in 0..n {
            if t % KV_PAGE_TOKENS == 0 {
                let st = if t == 0 { KvStore::F32 } else { KvStore::K8V5 };
                kp.push(KvPageBuf::new(st, stride, hd));
                vp.push(KvPageBuf::new_value(st, stride, hd));
            }
            let k: Vec<f32> = (0..stride)
                .map(|d| centre[d] + ((t * 31 + d * 7) % 23) as f32 * 0.07 - 0.8)
                .collect();
            let v: Vec<f32> = (0..stride)
                .map(|d| ((t * 17 + d * 5) % 19) as f32 * 0.1 - 0.9)
                .collect();
            let c = (t >= KV_PAGE_TOKENS).then_some(centre.as_slice());
            kp.last_mut()
                .unwrap()
                .write_row(t % KV_PAGE_TOKENS, stride, hd, &k, c);
            vp.last_mut()
                .unwrap()
                .write_row(t % KV_PAGE_TOKENS, stride, hd, &v, None);
        }
        let (k, v): (Vec<_>, Vec<_>) = (
            kp.into_iter().map(Arc::new).collect(),
            vp.into_iter().map(Arc::new).collect(),
        );
        let kr = rebuilt(&k, n, stride, hd, Some(&centre));
        let vr = rebuilt(&v, n, stride, hd, None);
        let kref: Vec<&[f32]> = kr.iter().map(|x| x.as_slice()).collect();
        let vref: Vec<&[f32]> = vr.iter().map(|x| x.as_slice()).collect();
        for opts in [
            AttentionOptions::default(),
            AttentionOptions {
                window: Some(20),
                ..Default::default()
            },
        ] {
            let mut want = vec![0.0; n_q * hd];
            gqa_attention_step_paged_ext(
                &q,
                &kref,
                &vref,
                KV_PAGE_TOKENS,
                n,
                n_q,
                n_kv,
                hd,
                opts,
                &mut want,
            )
            .unwrap();
            let geo = KvGeometry {
                seq_len: n,
                n_q,
                n_kv,
                head_dim: hd,
                stride,
                group: hd,
            };
            let mut got = vec![0.0; n_q * hd];
            attend_compressed(&q, &k, &v, Some(&centre), geo, opts, &mut got).unwrap();
            let worst = want
                .iter()
                .zip(&got)
                .map(|(a, b)| (a - b).abs())
                .fold(0f32, f32::max);
            assert!(worst < 1e-4, "{opts:?} worst {worst}");
        }
    }

    #[test]
    fn head_shards_join_to_the_same_bits() {
        let (n_q, n_kv, hd) = (6, 2, 8);
        let stride = n_kv * hd;
        let centre: Vec<f32> = (0..stride).map(|d| d as f32 * 0.05 - 0.3).collect();
        let q: Vec<f32> = (0..n_q * hd)
            .map(|i| ((i * 13) % 17) as f32 * 0.1 - 0.8)
            .collect();
        for store in [KvStore::F16, KvStore::Int8Centered] {
            let n = 37;
            let c = (store == KvStore::Int8Centered).then_some(centre.as_slice());
            let k = build(store, n, stride, hd, c);
            let v = build(store, n, stride, hd, None);
            let geo = KvGeometry {
                seq_len: n,
                n_q,
                n_kv,
                head_dim: hd,
                stride,
                group: hd,
            };
            let opts = AttentionOptions::default();
            let mut whole = vec![0.0; n_q * hd];
            attend_compressed(&q, &k, &v, c, geo, opts, &mut whole).unwrap();
            // Splits that cut through a KV head's group (2+4, 1+1+4, 5+1) and per-head shards.
            for cuts in [
                vec![0, 2, 6],
                vec![0, 1, 2, 6],
                vec![0, 5, 6],
                (0..=6).collect::<Vec<_>>(),
            ] {
                let mut joined = vec![0.0; n_q * hd];
                for w in cuts.windows(2) {
                    let chunk = &mut joined[w[0] * hd..w[1] * hd];
                    attend_compressed_heads(&q, &k, &v, c, geo, opts, w[0]..w[1], chunk).unwrap();
                }
                assert!(
                    whole
                        .iter()
                        .zip(&joined)
                        .all(|(a, b)| a.to_bits() == b.to_bits()),
                    "{store:?} {cuts:?}"
                );
            }
            // Empty or out-of-range head ranges are refused.
            let mut o = vec![0.0; hd];
            assert!(attend_compressed_heads(&q, &k, &v, c, geo, opts, 6..7, &mut o).is_err());
            assert!(attend_compressed_heads(&q, &k, &v, c, geo, opts, 2..2, &mut o[..0]).is_err());
            assert!(attend_compressed_heads(&q, &k, &v, c, geo, opts, 0..2, &mut o).is_err());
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
