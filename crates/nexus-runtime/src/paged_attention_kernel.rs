// =============================================================================
// File: crates/nexus-runtime/src/paged_attention_kernel.rs
// Security: NIST SP 800-53 SI-10, CWE-20, CWE-125, CWE-400 (bounds-checked page/offset reads, capped lane width).
// Purpose: Paged-attention execution kernel (`PA-02`, `N3`): the lane-blocked
//          execution shape that a vectorized (SIMD) path must reproduce, with
//          a bit-exactness contract against the `paged_attention` reference
//          kernel (`PA-01`).
//
// The contract, stated precisely (this is the module's reason to exist):
//
//   Vectorization parallelizes *independent accumulation chains*. In paged
//   attention there are exactly three chains per output, and none of them
//   crosses a position or a head-dim lane:
//     1. one score chain per position (ascending head-dim index),
//     2. one max/denominator chain over positions (ascending position order),
//     3. one output chain per head-dim lane (ascending position order).
//   A lane-blocked kernel runs `lane_width` of chain (1) simultaneously and
//   `lane_width` rows of chain (3) simultaneously. Because no chain ever
//   consumes a value from another chain, running them side by side cannot
//   reassociate any of them. Therefore the kernel's floating-point results
//   are BIT-IDENTICAL to the scalar reference for ANY lane width - a testable
//   property, asserted for lane widths 1..=64 across several shapes, and
//   checked bit-exactly by the Python differential oracle.
//
//   This is the same reason real paged-attention kernels (vLLM's
//   `paged_attention_v1/v2`, llama.cpp's flash-attention kernels) can split
//   work across lanes and threads per-head without changing results: the
//   per-head softmax makes chains position-local and head-local. What this
//   module does NOT do: it contains no target-specific intrinsics, no fused
//   multiply-add contraction assumptions (every multiply and add is a
//   separate operation in the documented order), and it makes no performance
//   claim - measuring it against a llama.cpp baseline at identical
//   quantisation is the `N3` exit gate and needs real hardware.
//
// Security posture:
//   - CWE-125: every page id passes through the audited `k_row`/`v_page`
//     accessors, which bounds-check the id and the offset before any index;
//     an unallocated page is refused, never zero-filled.
//   - CWE-20: lane width, query length and the page table are validated
//     fail closed with fixed messages.
//   - CWE-400: lane width is capped (64); shapes are already capped by the
//     `PagedAttentionConfig` validation this module reuses.
// Dependencies: crate::paged_attention (PA-01 reference + page storage).
// =============================================================================

//! Lane-blocked paged-attention execution kernel (`PA-02`).

use crate::paged_attention::{PageTable, PagedKvPages};

/// Largest lane width the kernel accepts (`CWE-400`). Real vector paths use
/// 4 (AVX2 double lanes) or 2 (NEON); 64 leaves headroom without allowing
/// absurd allocations.
pub const PAK_MAX_LANES: usize = 64;

/// Gathers `count` consecutive K or V rows starting at position `start` into
/// one flat row-major workspace (`count * head_dim` elements) - the layout a
/// vectorized pass consumes. Positions beyond `seq_len` are never gathered
/// (the caller bounds the count); every gathered row is bounds-checked.
pub fn gather_rows(
    pages: &PagedKvPages,
    table: &PageTable,
    k: bool,
    start: usize,
    count: usize,
) -> Result<Vec<f64>, String> {
    pages.cfg().validate()?;
    table.validate(pages.cfg())?;
    let hd = pages.cfg().head_dim;
    let seq_len = table.seq_len as usize;
    if start >= seq_len {
        return Err(format!("start must be 0..{seq_len}"));
    }
    if count == 0 || start + count > seq_len {
        return Err(format!("count must be 1..={}", seq_len - start));
    }
    let ps = pages.cfg().page_size;
    let mut out = Vec::with_capacity(count * hd);
    for pos in start..start + count {
        let page_id = table.entries[pos / ps];
        let offset = pos % ps;
        if k {
            let row = pages.k_row(page_id, offset)?;
            out.extend_from_slice(row);
        } else {
            let store = pages
                .v_page(page_id)
                .ok_or_else(|| format!("V page {page_id} is not allocated"))?;
            if offset >= pages.cfg().page_size {
                return Err(format!("offset must be 0..={}", pages.cfg().page_size));
            }
            out.extend_from_slice(&store.values[offset * hd..(offset + 1) * hd]);
        }
    }
    Ok(out)
}

/// Raw attention scores for positions `0..seq_len`, computed lane-blocked:
/// `lane_width` positions per pass, one accumulator chain per lane over the
/// ascending head-dim index. Bit-identical to [`crate::paged_attention::scores`]
/// for every lane width, because parallelizing over positions does not
/// reassociate any single position's chain.
pub fn scores_lanes(
    pages: &PagedKvPages,
    table: &PageTable,
    q: &[f64],
    lane_width: usize,
) -> Result<Vec<f64>, String> {
    pages.cfg().validate()?;
    table.validate(pages.cfg())?;
    if q.len() != pages.cfg().head_dim {
        return Err(format!(
            "q must have exactly head_dim={} values",
            pages.cfg().head_dim
        ));
    }
    if lane_width == 0 || lane_width > PAK_MAX_LANES {
        return Err(format!("lane_width must be 1..={PAK_MAX_LANES}"));
    }
    let _ps = pages.cfg().page_size;
    let hd = pages.cfg().head_dim;
    let seq_len = table.seq_len as usize;
    let mut out = vec![0.0f64; seq_len];
    let mut pass_start = 0;
    while pass_start < seq_len {
        let pass_end = (pass_start + lane_width).min(seq_len);
        // One flat gather per pass: the workspace shape a vector path reads.
        let rows = gather_rows(pages, table, true, pass_start, pass_end - pass_start)?;
        for (lane, pos) in (pass_start..pass_end).enumerate() {
            let row = &rows[lane * hd..(lane + 1) * hd];
            let mut acc = 0.0f64;
            for j in 0..hd {
                acc += q[j] * row[j];
            }
            out[pos] = acc;
        }
        pass_start = pass_end;
    }
    Ok(out)
}

#[allow(clippy::neg_cmp_op_on_partial_ord)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// One attention step through the execution kernel: lane-blocked scores,
/// numerically stabilized softmax (max subtraction, ascending position order),
/// then the weighted V sum accumulated lane-blocked with one independent
/// output chain per head-dim element. Bit-identical to
/// [`crate::paged_attention::attention`] for every lane width.
pub fn attention_lanes(
    pages: &PagedKvPages,
    table: &PageTable,
    q: &[f64],
    lane_width: usize,
) -> Result<Vec<f64>, String> {
    pages.cfg().validate()?;
    table.validate(pages.cfg())?;
    if q.len() != pages.cfg().head_dim {
        return Err(format!(
            "q must have exactly head_dim={} values",
            pages.cfg().head_dim
        ));
    }
    if lane_width == 0 || lane_width > PAK_MAX_LANES {
        return Err(format!("lane_width must be 1..={PAK_MAX_LANES}"));
    }
    let _ps = pages.cfg().page_size;
    let hd = pages.cfg().head_dim;
    let seq_len = table.seq_len as usize;

    // Pass 1: lane-blocked scores (chain 1 per position, ascending j).
    let scores = scores_lanes(pages, table, q, lane_width)?;

    // Pass 2: stabilized softmax in ascending position order (chain 2).
    let max = scores.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    let exps: Vec<f64> = scores.iter().map(|x| (x - max).exp()).collect();
    let denom: f64 = exps.iter().sum();
    if !(denom > 0.0) || !denom.is_finite() {
        return Err("softmax denominator is not finite".to_string());
    }

    // Pass 3: the weighted V sum, lane_width rows per pass. Each output lane
    // keeps its own ascending-position chain (chain 3), so grouping the rows
    // changes which chains run side by side, never their order.
    let mut out = vec![0.0f64; hd];
    let mut pass_start = 0;
    while pass_start < seq_len {
        let pass_end = (pass_start + lane_width).min(seq_len);
        let rows = gather_rows(pages, table, false, pass_start, pass_end - pass_start)?;
        for (lane, pos) in (pass_start..pass_end).enumerate() {
            let w = exps[pos] / denom;
            let row = &rows[lane * hd..(lane + 1) * hd];
            for j in 0..hd {
                out[j] += w * row[j];
            }
        }
        pass_start = pass_end;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paged_attention::{PagedAttentionConfig, PagedKvPages};

    fn pages_with(ps: usize, hd: usize, max_pages: usize) -> PagedKvPages {
        PagedKvPages::new(PagedAttentionConfig {
            page_size: ps,
            head_dim: hd,
            max_pages,
        })
        .expect("pages")
    }

    /// Writes deterministic K/V rows: k = [pos fraction, token fraction, ...],
    /// v likewise, so different shapes exercise different arithmetic.
    fn fill(pages: &mut PagedKvPages, page: u32, ps: usize, hd: usize, salt: f64) {
        pages.ensure_page(page).expect("ensure");
        for off in 0..ps {
            let mut k = Vec::with_capacity(hd);
            let mut v = Vec::with_capacity(hd);
            for j in 0..hd {
                k.push(((off + j) as f64) / 8.0 + salt);
                v.push((((off * hd + j) % 8) as f64) / 4.0 - 1.0);
            }
            pages.write_row(true, page, off, &k).expect("k");
            pages.write_row(false, page, off, &v).expect("v");
        }
    }

    fn table(entries: Vec<u32>, seq_len: u32) -> PageTable {
        PageTable { entries, seq_len }
    }

    #[test]
    fn kernel_is_bit_exact_with_the_reference_for_any_lane_width() {
        for (ps, hd, seq_len) in [(4usize, 2usize, 1usize), (2, 8, 7), (4, 2, 9), (8, 16, 17)] {
            let mut pages = pages_with(ps, hd, 8);
            for p in 0..8u32 {
                fill(&mut pages, p, ps, hd, p as f64 / 16.0);
            }
            let entries: Vec<u32> = (0..seq_len.div_ceil(ps) as u32).collect();
            let tbl = table(entries, seq_len as u32);
            let q: Vec<f64> = (0..hd).map(|j| (j as f64) / 3.0 - 1.0).collect();
            let ref_scores = crate::paged_attention::scores(&pages, &tbl, &q).expect("ref scores");
            let ref_out = crate::paged_attention::attention(&pages, &tbl, &q).expect("ref out");
            for lw in [1usize, 2, 3, 4, 8, 16, PAK_MAX_LANES] {
                let s = scores_lanes(&pages, &tbl, &q, lw).expect("scores");
                assert_eq!(
                    s, ref_scores,
                    "scores must be bit-exact (ps={ps},hd={hd},seq={seq_len},lw={lw})"
                );
                let o = attention_lanes(&pages, &tbl, &q, lw).expect("attention");
                assert_eq!(
                    o, ref_out,
                    "attention must be bit-exact (ps={ps},hd={hd},seq={seq_len},lw={lw})"
                );
            }
        }
    }

    #[test]
    fn gather_rows_matches_row_accessors_and_refuses_unallocated_pages() {
        let mut pages = pages_with(4, 2, 8);
        for p in 0..3u32 {
            fill(&mut pages, p, 4, 2, p as f64);
        }
        let tbl = table(vec![0, 1, 2], 10);
        let flat = gather_rows(&pages, &tbl, true, 2, 5).expect("gather");
        assert_eq!(flat.len(), 5 * 2);
        for (i, pos) in (2..7).enumerate() {
            let page = tbl.entries[pos / 4];
            let off = pos % 4;
            let row = pages.k_row(page, off).expect("k_row");
            assert_eq!(&flat[i * 2..(i + 1) * 2], row);
        }
        // An unallocated page is refused, not zero-filled (`CWE-125`).
        let tbl2 = table(vec![0, 5], 8);
        assert!(gather_rows(&pages, &tbl2, true, 4, 4)
            .err()
            .unwrap()
            .contains("K page 5 is not allocated"));
        assert!(gather_rows(&pages, &tbl2, false, 4, 4)
            .err()
            .unwrap()
            .contains("V page 5 is not allocated"));
        // Bounds: start and count are refused outside 0..seq_len.
        assert!(
            gather_rows(&pages, &tbl, true, 10, 1).is_err(),
            "start past seq_len"
        );
        assert!(
            gather_rows(&pages, &tbl, true, 8, 3).is_err(),
            "count past seq_len"
        );
        assert!(
            gather_rows(&pages, &tbl, true, 0, 0).is_err(),
            "empty gather"
        );
    }

    #[test]
    fn lane_width_and_inputs_are_refused_not_clamped() {
        let mut pages = pages_with(4, 2, 8);
        fill(&mut pages, 0, 4, 2, 0.0);
        let tbl = table(vec![0], 4);
        for bad in [0usize, PAK_MAX_LANES + 1, 4096] {
            assert!(
                scores_lanes(&pages, &tbl, &[0.0, 0.0], bad).is_err(),
                "scores lw={bad}"
            );
            assert!(
                attention_lanes(&pages, &tbl, &[0.0, 0.0], bad).is_err(),
                "attn lw={bad}"
            );
        }
        assert!(
            attention_lanes(&pages, &tbl, &[0.0], 4).is_err(),
            "q too short"
        );
        assert!(
            attention_lanes(&pages, &tbl, &[0.0, 1.0, 2.0], 4).is_err(),
            "q too long"
        );
        let bad_table = table(Vec::new(), 1);
        assert!(
            attention_lanes(&pages, &bad_table, &[0.0, 0.0], 4).is_err(),
            "empty table"
        );
    }

    #[test]
    fn forked_parent_tail_stays_out_through_the_kernel() {
        // A forked child shares its parent's page; the tail beyond seq_len is
        // the parent's private continuation. The kernel must not read it.
        let mut pages = pages_with(4, 2, 8);
        fill(&mut pages, 0, 4, 2, 0.0);
        let tbl = table(vec![0], 3);
        let q = [0.5, -0.25];
        let first = attention_lanes(&pages, &tbl, &q, 4).expect("first");
        // Change ONLY the masked tail (offset 3); the output must not move.
        pages
            .write_row(true, 0, 3, &[1000.0, -1000.0])
            .expect("tail k");
        pages
            .write_row(false, 0, 3, &[1000.0, -1000.0])
            .expect("tail v");
        let second = attention_lanes(&pages, &tbl, &q, 4).expect("second");
        assert_eq!(
            first, second,
            "positions beyond seq_len must never be gathered"
        );
        assert_eq!(
            first,
            crate::paged_attention::attention(&pages, &tbl, &q).expect("ref"),
            "and it matches the reference bit-exactly"
        );
    }

    #[test]
    fn seq_len_beyond_capacity_is_refused_like_the_reference() {
        let mut pages = pages_with(4, 2, 8);
        fill(&mut pages, 0, 4, 2, 0.0);
        let tbl = table(vec![0], 5); // capacity 4, seq_len 5
        assert!(attention_lanes(&pages, &tbl, &[0.0, 0.0], 4).is_err());
        assert!(crate::paged_attention::attention(&pages, &tbl, &[0.0, 0.0]).is_err());
    }
}
