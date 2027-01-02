//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/shared_prefix_gqa.rs
// Purpose: GQA group attention scoring (`LAT-10`), Hydragen-style shared-prefix
//          log-sum-exp output merge (`RTM-10`), and Quest-style query-aware KV
//          page bounding-box selection (`SWP-R6`).
// Inputs / trust boundaries: Query vectors, KV row slices, LSE scalars, and page
//          bounds are validated against length mismatches and non-finite floats.
// Security controls:
//   - CWE-20 / CWE-369 (validation / divide-by-zero): rejects empty inputs,
//     mismatched dimensions, zero group size, and non-finite floats (NaN/inf).
//   - CWE-400 (resource bounds): caps `top_k` and page counts safely.
//   - NIST SP 800-53 SI-10 / SC-5; OWASP ASVS L2 V5.1.
// Dependencies: `std`, `thiserror` (workspace pins only).
// =============================================================================

//! Shared-prefix GQA scoring (`LAT-10`), LSE merge (`RTM-10`), and KV page selection (`SWP-R6`).

use thiserror::Error;

/// Errors returned by attention helper routines.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AttentionHelperError {
    #[error("empty input slice")]
    EmptyInput,
    #[error("dimension or length mismatch")]
    DimensionMismatch,
    #[error("invalid group size or head count")]
    InvalidGroupSize,
    #[error("non-finite floating-point input")]
    NonFinite,
    #[error("invalid top_k limit")]
    InvalidTopK,
}

/// Scores all `group_size` query heads sharing one KV head against one loaded `key_row` (`LAT-10`).
/// `queries` has length `group_size * head_dim`; `key_row` has length `head_dim`.
pub fn gqa_group_scores(
    queries: &[f32],
    key_row: &[f32],
    group_size: usize,
) -> Result<Vec<f32>, AttentionHelperError> {
    // SECURITY: reject zero group size, empty slices, mismatched dimensions, and NaN/inf (CWE-20, CWE-369).
    if group_size == 0 {
        return Err(AttentionHelperError::InvalidGroupSize);
    }
    let head_dim = key_row.len();
    if head_dim == 0 || queries.len() != group_size.saturating_mul(head_dim) {
        return Err(AttentionHelperError::DimensionMismatch);
    }
    if key_row.iter().any(|v| !v.is_finite()) || queries.iter().any(|v| !v.is_finite()) {
        return Err(AttentionHelperError::NonFinite);
    }
    let scale = 1.0_f32 / (head_dim as f32).sqrt();
    let mut scores = Vec::with_capacity(group_size);
    for g in 0..group_size {
        let q_slice = &queries[g * head_dim..(g + 1) * head_dim];
        let mut dot = 0.0_f32;
        for d in 0..head_dim {
            dot += q_slice[d] * key_row[d];
        }
        scores.push(dot * scale);
    }
    Ok(scores)
}

/// Numerically stable Hydragen-style log-sum-exp merge of prefix and suffix attention outputs (`RTM-10`).
/// Returns `(merged_output, merged_lse)`.
pub fn hydragen_lse_merge(
    prefix_out: &[f32],
    prefix_lse: f32,
    suffix_out: &[f32],
    suffix_lse: f32,
) -> Result<(Vec<f32>, f32), AttentionHelperError> {
    if prefix_out.is_empty() || prefix_out.len() != suffix_out.len() {
        return Err(AttentionHelperError::DimensionMismatch);
    }
    if !prefix_lse.is_finite()
        || !suffix_lse.is_finite()
        || prefix_out.iter().any(|v| !v.is_finite())
        || suffix_out.iter().any(|v| !v.is_finite())
    {
        return Err(AttentionHelperError::NonFinite);
    }
    let max_lse = prefix_lse.max(suffix_lse);
    let wp = (prefix_lse - max_lse).exp();
    let ws = (suffix_lse - max_lse).exp();
    let sum_w = wp + ws;
    if !sum_w.is_finite() || sum_w <= 0.0 {
        return Err(AttentionHelperError::NonFinite);
    }
    let inv_w = 1.0 / sum_w;
    let mut merged = Vec::with_capacity(prefix_out.len());
    for d in 0..prefix_out.len() {
        merged.push((wp * prefix_out[d] + ws * suffix_out[d]) * inv_w);
    }
    let merged_lse = max_lse + sum_w.ln();
    Ok((merged, merged_lse))
}

/// Per-page min/max key bounding box used by Quest-style query-aware KV page selection (`SWP-R6`).
#[derive(Debug, Clone, PartialEq)]
pub struct KvPageBounds<'a> {
    pub page_id: usize,
    pub min_k: &'a [f32],
    pub max_k: &'a [f32],
}

/// Selects the `top_k` KV pages with highest upper-bound dot product
/// `sum_d max(q[d] * min_k[d], q[d] * max_k[d])` (`SWP-R6`), breaking ties deterministically by `page_id`.
pub fn quest_select_pages(
    query: &[f32],
    pages: &[KvPageBounds<'_>],
    top_k: usize,
) -> Result<Vec<usize>, AttentionHelperError> {
    if query.is_empty() || pages.is_empty() {
        return Err(AttentionHelperError::EmptyInput);
    }
    if top_k == 0 {
        return Err(AttentionHelperError::InvalidTopK);
    }
    if query.iter().any(|v| !v.is_finite()) {
        return Err(AttentionHelperError::NonFinite);
    }
    let dim = query.len();
    let mut scored = Vec::with_capacity(pages.len());
    for page in pages {
        if page.min_k.len() != dim || page.max_k.len() != dim {
            return Err(AttentionHelperError::DimensionMismatch);
        }
        let mut upper = 0.0_f32;
        for d in 0..dim {
            let lo = page.min_k[d];
            let hi = page.max_k[d];
            if !lo.is_finite() || !hi.is_finite() {
                return Err(AttentionHelperError::NonFinite);
            }
            upper += (query[d] * lo).max(query[d] * hi);
        }
        scored.push((page.page_id, upper));
    }
    scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Ok(scored
        .into_iter()
        .take(top_k.min(pages.len()))
        .map(|(id, _)| id)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gqa_group_scores_match_independent_dots() {
        let key = [1.0_f32, 0.0, 2.0, 0.0];
        let queries = [
            1.0_f32, 0.0, 1.0, 0.0, // dot=3, scaled=1.5
            0.0, 5.0, 0.0, 5.0, // dot=0, scaled=0.0
        ];
        let s = gqa_group_scores(&queries, &key, 2).unwrap();
        assert!((s[0] - 1.5).abs() < 1e-6);
        assert!((s[1] - 0.0).abs() < 1e-6);
        assert_eq!(
            gqa_group_scores(&queries, &key, 0),
            Err(AttentionHelperError::InvalidGroupSize)
        );
        assert_eq!(
            gqa_group_scores(&[f32::NAN, 0.0, 0.0, 0.0], &key, 1),
            Err(AttentionHelperError::NonFinite)
        );
    }

    #[test]
    fn gqa_group_scores_bit_identical_to_naive_per_head_loop() {
        let (num_kv_heads, group_size, seq_len, head_dim) = (2usize, 4usize, 17usize, 8usize);
        let num_q_heads = num_kv_heads * group_size;
        let fill = |n: usize, seed: u32| -> Vec<f32> {
            (0..n)
                .map(|i| {
                    (((i as u32).wrapping_mul(1_103_515_245).wrapping_add(seed)) % 127) as f32
                        * 0.025
                        - 1.5
                })
                .collect()
        };
        let queries = fill(num_q_heads * head_dim, 13);
        let keys = fill(seq_len * num_kv_heads * head_dim, 41);
        let scale = 1.0_f32 / (head_dim as f32).sqrt();
        let kv_stride = num_kv_heads * head_dim;

        for kvh in 0..num_kv_heads {
            let q_group = &queries[kvh * group_size * head_dim..(kvh + 1) * group_size * head_dim];
            for t in 0..seq_len {
                let k_off = t * kv_stride + kvh * head_dim;
                let k_row = &keys[k_off..k_off + head_dim];
                let got = gqa_group_scores(q_group, k_row, group_size).expect("scores ok");
                assert_eq!(got.len(), group_size);
                for g in 0..group_size {
                    let qh = kvh * group_size + g;
                    let q_head = &queries[qh * head_dim..(qh + 1) * head_dim];
                    let mut dot = 0.0_f32;
                    for d in 0..head_dim {
                        dot += q_head[d] * k_row[d];
                    }
                    let want = dot * scale;
                    assert_eq!(
                        got[g].to_bits(),
                        want.to_bits(),
                        "bit mismatch at kvh={kvh} t={t} g={g}"
                    );
                }
            }
        }
    }

    #[test]
    fn hydragen_lse_merge_is_exact_and_stable() {
        let (out, lse) = hydragen_lse_merge(&[2.0, 4.0], 100.0, &[6.0, 8.0], 100.0).unwrap();
        assert!((out[0] - 4.0).abs() < 1e-5);
        assert!((out[1] - 6.0).abs() < 1e-5);
        assert!((lse - (100.0 + 2.0_f32.ln())).abs() < 1e-4);
        assert_eq!(
            hydragen_lse_merge(&[1.0], f32::INFINITY, &[1.0], 0.0),
            Err(AttentionHelperError::NonFinite)
        );
    }

    #[test]
    fn quest_select_pages_ranks_upper_bound_deterministically() {
        let q = [2.0_f32, -3.0];
        let p0 = KvPageBounds {
            page_id: 0,
            min_k: &[0.0, 0.0],
            max_k: &[1.0, 1.0], // 2*1 + (-3)*0 = 2
        };
        let p1 = KvPageBounds {
            page_id: 1,
            min_k: &[0.0, -4.0],
            max_k: &[1.0, 0.0], // 2*1 + (-3)*(-4) = 14
        };
        let p2 = KvPageBounds {
            page_id: 2,
            min_k: &[2.0, -1.0],
            max_k: &[3.0, 0.0], // 2*3 + (-3)*(-1) = 9
        };
        assert_eq!(
            quest_select_pages(&q, &[p0, p1, p2], 2).unwrap(),
            vec![1, 2]
        );
        assert_eq!(
            quest_select_pages(&q, &[], 1),
            Err(AttentionHelperError::EmptyInput)
        );
    }
}
