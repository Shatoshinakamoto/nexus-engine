// =============================================================================
// File: crates/nexus-runtime/src/kv_page_select.rs
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-125, CWE-400.
// Purpose: SWP-R6: query-aware choice of KV pages for one decode step (the idea of
//          Quest, Tang et al. 2024, arXiv:2406.10774). Every full page keeps the
//          per-dimension minimum and maximum of its keys; for one query head an
//          upper bound of the dot product with any key of the page follows from
//          them, and only the pages with the largest bounds are attended.
//          Also used as the attention of a draft pass (RCR-9), where the full
//          model verifies every token, so the output stays exact.
// Inputs:  f32 key pages of one layer's KV cache, one rotated query head, the
//          share of pages to keep (percent).
// Outputs: page bounds and the ascending list of pages to attend.
// Trust boundary: none crossed; inputs are the engine's own tensors. The percent
//          comes from the environment or a caller and is range-checked.
// Security: all lengths are checked before a read (CWE-125); bounds take 1/8 of
//          the keys' memory for 16-token pages (CWE-400); a page with a
//          non-finite bound is always kept, so an overflow is never hidden.
// Dependencies: std only.
// =============================================================================

//! Query-aware KV page selection (`SWP-R6`). Off by default: attending fewer pages changes the output, so
//! `NEXUS_KV_PAGE_SELECT=<percent>` is a quality-gated opt-in; as a drafting mode it is lossless.

/// Smallest share of pages that may be asked for, percent (fewer gives unusable text).
pub const MIN_PERCENT: u8 = 5;
/// Shortest cached span, in tokens, for which pages are selected; below it full attention is as fast.
pub const MIN_TOKENS: usize = 512;
/// Newest full pages that are always attended (the text being continued).
const KEEP_NEWEST: usize = 2;

/// Reads `NEXUS_KV_PAGE_SELECT`: a percent in `5..=99`; unset, `0`, `100`, `off` or anything invalid means off (`0`).
pub fn percent_from_env() -> u8 {
    std::env::var("NEXUS_KV_PAGE_SELECT")
        .ok()
        .and_then(|v| v.trim().parse::<u8>().ok())
        .map_or(0, normalise_percent)
}

/// Maps a requested percent to the stored setting: `5..=99` is kept, everything else is `0` (off, full attention).
pub fn normalise_percent(p: u8) -> u8 {
    if (MIN_PERCENT..100).contains(&p) {
        p
    } else {
        0
    }
}

/// Per-dimension bounds of one full page of keys.
///
/// `page` holds `tokens` rows of `stride` values, `stride` a multiple of `head_dim`. The result has `2 * stride`
/// values: for each key head its `head_dim` minima, then its `head_dim` maxima (so one head is one contiguous run).
/// Returns `None` when the shape does not fit (CWE-125).
pub fn page_bounds(
    page: &[f32],
    tokens: usize,
    stride: usize,
    head_dim: usize,
) -> Option<Vec<f32>> {
    if tokens == 0 || head_dim == 0 || stride == 0 || !stride.is_multiple_of(head_dim) {
        return None;
    }
    let rows = page.get(..tokens.checked_mul(stride)?)?;
    let mut out = vec![0.0f32; 2 * stride];
    for (h, run) in out.chunks_exact_mut(2 * head_dim).enumerate() {
        let (lo, hi) = run.split_at_mut(head_dim);
        lo.fill(f32::INFINITY);
        hi.fill(f32::NEG_INFINITY);
        for row in rows.chunks_exact(stride) {
            let key = &row[h * head_dim..(h + 1) * head_dim];
            for ((l, u), &k) in lo.iter_mut().zip(hi.iter_mut()).zip(key) {
                // `min`/`max` ignore NaN; the explicit test keeps a NaN key visible in the bound.
                *l = if k.is_nan() { f32::NAN } else { l.min(k) };
                *u = if k.is_nan() { f32::NAN } else { u.max(k) };
            }
        }
    }
    Some(out)
}

/// Upper bound of `q . k` over every key `k` inside the bounds `run` (`head_dim` minima, then maxima).
///
/// `q_pos` and `q_neg` are the positive and negative parts of the query, so the bound is one plain dot product:
/// a positive component is largest at the maximum, a negative one at the minimum.
fn bound_score(q_neg: &[f32], q_pos: &[f32], run: &[f32]) -> f32 {
    let (lo, hi) = run.split_at(q_neg.len());
    let mut acc = [0.0f32; 8];
    let mut tail = 0.0f32;
    // Eight running sums let the compiler use vector registers; the order does not matter for a ranking.
    let n = q_neg.len() / 8 * 8;
    for i in (0..n).step_by(8) {
        for (j, a) in acc.iter_mut().enumerate() {
            *a += q_neg[i + j] * lo[i + j] + q_pos[i + j] * hi[i + j];
        }
    }
    for i in n..q_neg.len() {
        tail += q_neg[i] * lo[i] + q_pos[i] * hi[i];
    }
    acc.iter().sum::<f32>() + tail
}

/// The full pages one query head attends, ascending. `bounds` has one entry per full page ([`page_bounds`]),
/// `kv_head` is the key head this query head reads, `percent` the share to keep.
///
/// Page 0 (where models park attention, StreamingLLM) and the newest [`KEEP_NEWEST`] pages are always in the list;
/// they count towards the share. A page whose score is not finite is kept as well.
pub fn select_pages(
    q: &[f32],
    bounds: &[std::sync::Arc<Vec<f32>>],
    kv_head: usize,
    percent: u8,
) -> Vec<usize> {
    let n = bounds.len();
    let keep = (n * percent as usize).div_ceil(100).max(KEEP_NEWEST + 1);
    if percent == 0 || keep >= n {
        return (0..n).collect();
    }
    let hd = q.len();
    let q_pos: Vec<f32> = q.iter().map(|&x| x.max(0.0)).collect();
    let q_neg: Vec<f32> = q.iter().map(|&x| x.min(0.0)).collect();
    let mut scored: Vec<(f32, usize)> = bounds
        .iter()
        .enumerate()
        .map(|(p, b)| {
            let forced = p == 0 || p + KEEP_NEWEST >= n;
            // SECURITY: a bounds row of the wrong size is kept rather than read past its end (CWE-125).
            let s = match b.get(2 * kv_head * hd..2 * (kv_head + 1) * hd) {
                Some(run) if !forced => bound_score(&q_neg, &q_pos, run),
                _ => f32::INFINITY,
            };
            (if s.is_finite() { s } else { f32::INFINITY }, p)
        })
        .collect();
    // Forced and non-finite pages all rank as infinity; every one of them stays.
    let must = scored.iter().filter(|s| s.0 == f32::INFINITY).count();
    let keep = keep.max(must);
    if keep < n {
        scored.select_nth_unstable_by(keep - 1, |a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        scored.truncate(keep);
    }
    let mut pages: Vec<usize> = scored.into_iter().map(|(_, p)| p).collect();
    pages.sort_unstable();
    pages
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Deterministic values in -1..1.
    fn vals(seed: u32, n: usize) -> Vec<f32> {
        let mut s = seed;
        (0..n)
            .map(|_| {
                s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (s >> 8) as f32 / (1 << 23) as f32 - 1.0
            })
            .collect()
    }

    #[test]
    fn the_bound_is_never_below_a_real_score() {
        let (tokens, hd, heads) = (16, 12, 3);
        for seed in 0..40 {
            let page = vals(seed, tokens * hd * heads);
            let b = page_bounds(&page, tokens, hd * heads, hd).unwrap();
            let q = vals(seed + 1000, hd);
            let pos: Vec<f32> = q.iter().map(|x| x.max(0.0)).collect();
            let neg: Vec<f32> = q.iter().map(|x| x.min(0.0)).collect();
            for h in 0..heads {
                let up = bound_score(&neg, &pos, &b[2 * h * hd..2 * (h + 1) * hd]);
                for row in page.chunks_exact(hd * heads) {
                    let s: f32 = row[h * hd..(h + 1) * hd]
                        .iter()
                        .zip(&q)
                        .map(|(a, b)| a * b)
                        .sum();
                    assert!(s <= up + 1e-4, "seed {seed} head {h}: {s} > {up}");
                }
            }
        }
    }

    #[test]
    fn keeps_the_best_page_the_first_and_the_newest_in_order() {
        let (tokens, hd) = (4, 8);
        let mut pages: Vec<Vec<f32>> = (0..40).map(|_| vec![0.01; tokens * hd]).collect();
        pages[17] = vec![0.9; tokens * hd];
        let bounds: Vec<Arc<Vec<f32>>> = pages
            .iter()
            .map(|p| Arc::new(page_bounds(p, tokens, hd, hd).unwrap()))
            .collect();
        let got = select_pages(&vec![1.0; hd], &bounds, 0, 10);
        assert_eq!(got, vec![0, 17, 38, 39]);
        assert_eq!(select_pages(&vec![1.0; hd], &bounds, 0, 0).len(), 40);
        // A key head that the bounds do not hold keeps every page (fails safe, CWE-125).
        assert_eq!(select_pages(&vec![1.0; hd], &bounds, 3, 10).len(), 40);
    }

    #[test]
    fn a_non_finite_page_is_never_dropped() {
        let mut bounds: Vec<Arc<Vec<f32>>> = (0..60).map(|_| Arc::new(vec![0.0; 16])).collect();
        let mut page = vec![0.1f32; 4 * 8];
        page[3] = f32::NAN;
        bounds[30] = Arc::new(page_bounds(&page, 4, 8, 8).unwrap());
        assert!(select_pages(&[1.0; 8], &bounds, 0, 10).contains(&30));
    }

    #[test]
    fn bad_shapes_and_percents_are_refused() {
        assert!(page_bounds(&[0.0; 10], 4, 8, 8).is_none());
        assert!(page_bounds(&[0.0; 32], 4, 8, 3).is_none());
        assert!(page_bounds(&[], 0, 8, 8).is_none());
        for (p, want) in [
            (0, 0),
            (4, 0),
            (5, 5),
            (25, 25),
            (99, 99),
            (100, 0),
            (255, 0),
        ] {
            assert_eq!(normalise_percent(p), want);
        }
    }
}
