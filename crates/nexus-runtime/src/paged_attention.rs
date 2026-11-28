// =============================================================================
// File: crates/nexus-runtime/src/paged_attention.rs
// Purpose: Reference semantics of attention over paged KV (`PA-01`, `N3`): the
//          exact addressing (block table -> physical page -> row), masking and
//          softmax/weighted-sum arithmetic that a production paged-attention
//          kernel must reproduce, written as a small deterministic f64 module.
//
// Design references (paraphrased; no code copied):
//   - PagedAttention (arXiv:2309.06180, Kwon et al., SOSP 2023): the KV cache
//     of each sequence lives in fixed-size physical blocks gathered through a
//     per-sequence block table; `PKV-01` provides the allocator and
//     copy-on-write forking of such tables.
//   - vLLM V1 model runner: page tables are passed to the kernel per sequence;
//     positions beyond the sequence length are masked out.
//
// Honest scope: this is a REFERENCE implementation - scalar f64, no SIMD, no
//   quantised KV, no GPU path, no measured speed - whose job is to define the
//   semantics the engine's kernels must match and to make them testable
//   without hardware. The `N3` exit gate (measured tokens/second) stays open.
//   Floating-point `exp` may differ by ULPs between libm implementations, so
//   the softmax tests compare against a tolerance; gather and score order are
//   fully deterministic (fixed index order, no reassociation).
//
// Security posture:
//   - CWE-125: every physical page id is bounds-checked before it indexes the
//     page storage; positions beyond `seq_len` are never read.
//   - CWE-20: configuration and page tables are validated fail closed with
//     fixed messages; a mismatched page size or rank is refused, not clamped.
//   - CWE-400: hard caps on page size, head dimension and page count.
// Dependencies: serde (already pinned).
// =============================================================================

//! Paged attention reference kernel (`PA-01`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Largest page in tokens (`CWE-400`); matches `PagedKvConfig`.
pub const PA_MAX_PAGE_SIZE: usize = 256;
/// Largest head dimension (`CWE-400`).
pub const PA_MAX_HEAD_DIM: usize = 256;
/// Largest number of physical pages (`CWE-400`); matches `PagedKvConfig`.
pub const PA_MAX_PAGES: usize = 16384;

/// Kernel configuration. Validated fail closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagedAttentionConfig {
    /// Tokens per physical page.
    pub page_size: usize,
    /// Elements per K/V row (one head; the caller loops heads).
    pub head_dim: usize,
    /// Upper bound on physical page ids.
    pub max_pages: usize,
}

impl Default for PagedAttentionConfig {
    fn default() -> Self {
        Self {
            page_size: 16,
            head_dim: 8,
            max_pages: 64,
        }
    }
}

impl PagedAttentionConfig {
    /// Refuses every out-of-range value with a fixed message (`CWE-20`).
    pub fn validate(&self) -> Result<(), String> {
        if self.page_size == 0 || self.page_size > PA_MAX_PAGE_SIZE {
            return Err(format!("page_size must be 1..={PA_MAX_PAGE_SIZE}"));
        }
        if self.head_dim == 0 || self.head_dim > PA_MAX_HEAD_DIM {
            return Err(format!("head_dim must be 1..={PA_MAX_HEAD_DIM}"));
        }
        if self.max_pages == 0 || self.max_pages > PA_MAX_PAGES {
            return Err(format!("max_pages must be 1..={PA_MAX_PAGES}"));
        }
        Ok(())
    }
}

/// One physical K or V page: `page_size * head_dim` f64 rows in sequence order.
#[derive(Debug, Clone, PartialEq)]
pub struct KvPage {
    pub(crate) values: Vec<f64>,
}

/// The physical K/V pages. Pages are allocated lazily by id, so the id space
/// stays sparse and the bounds check is against `max_pages`, not storage size.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PagedKvPages {
    cfg: PagedAttentionConfig,
    k_pages: BTreeMap<u32, KvPage>,
    v_pages: BTreeMap<u32, KvPage>,
}

impl PagedKvPages {
    /// Creates an empty page storage.
    pub fn new(cfg: PagedAttentionConfig) -> Result<Self, String> {
        cfg.validate()?;
        Ok(Self {
            cfg,
            k_pages: BTreeMap::new(),
            v_pages: BTreeMap::new(),
        })
    }

    pub fn cfg(&self) -> &PagedAttentionConfig {
        &self.cfg
    }

    fn check_page_id(&self, id: u32) -> Result<(), String> {
        if usize::try_from(id)
            .map(|i| i >= self.cfg.max_pages)
            .unwrap_or(true)
        {
            return Err(format!("page id must be 0..={}", self.cfg.max_pages));
        }
        Ok(())
    }

    /// Allocates (or resets) one physical page id for both K and V, filled
    /// with the given rows or zeros. Refused beyond `max_pages` (`CWE-125`).
    pub fn ensure_page(&mut self, id: u32) -> Result<(), String> {
        self.check_page_id(id)?;
        let len = self.cfg.page_size * self.cfg.head_dim;
        self.k_pages.insert(
            id,
            KvPage {
                values: vec![0.0; len],
            },
        );
        self.v_pages.insert(
            id,
            KvPage {
                values: vec![0.0; len],
            },
        );
        Ok(())
    }

    /// Writes one row of K or V: `page_id`, `offset` within the page, values.
    /// Refused when the page does not exist, the offset is out of the page, or
    /// the values have the wrong length (`CWE-20`, `CWE-125`).
    pub fn write_row(
        &mut self,
        k: bool,
        page_id: u32,
        offset: usize,
        values: &[f64],
    ) -> Result<(), String> {
        self.check_page_id(page_id)?;
        if offset >= self.cfg.page_size {
            return Err(format!("offset must be 0..={}", self.cfg.page_size));
        }
        if values.len() != self.cfg.head_dim {
            return Err(format!(
                "row must have exactly head_dim={} values",
                self.cfg.head_dim
            ));
        }
        let store = if k {
            &mut self.k_pages
        } else {
            &mut self.v_pages
        };
        let Some(page) = store.get_mut(&page_id) else {
            return Err("page not allocated; call ensure_page first".to_string());
        };
        let start = offset * self.cfg.head_dim;
        page.values[start..start + self.cfg.head_dim].copy_from_slice(values);
        Ok(())
    }

    /// Read-only K page accessor for tests and callers that mirror the gather.
    pub fn k_page(&self, page_id: u32) -> Option<&KvPage> {
        self.k_pages.get(&page_id)
    }

    /// Read-only V page accessor.
    pub fn v_page(&self, page_id: u32) -> Option<&KvPage> {
        self.v_pages.get(&page_id)
    }

    /// K row for one position of a sequence: the gather the kernel performs.
    /// Refused when the page id is out of range or the page was never
    /// allocated (`CWE-125`: no silent zero substitution).
    pub fn k_row(&self, page_id: u32, offset: usize) -> Result<&[f64], String> {
        self.check_page_id(page_id)?;
        if offset >= self.cfg.page_size {
            return Err(format!("offset must be 0..={}", self.cfg.page_size));
        }
        let Some(page) = self.k_pages.get(&page_id) else {
            return Err(format!("K page {page_id} is not allocated"));
        };
        let start = offset * self.cfg.head_dim;
        Ok(&page.values[start..start + self.cfg.head_dim])
    }
}

/// A sequence's block table: physical page ids plus the valid length.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageTable {
    /// Physical page ids in logical order.
    pub entries: Vec<u32>,
    /// Positions 0..seq_len are attended; anything a page holds beyond that is
    /// masked (this is how a shared forked page is kept without leaking the
    /// parent's tail into the child).
    pub seq_len: u32,
}

impl PageTable {
    /// Validates the table against the kernel config (`CWE-20`).
    pub fn validate(&self, cfg: &PagedAttentionConfig) -> Result<(), String> {
        if self.entries.is_empty() {
            return Err("page table needs at least one entry".to_string());
        }
        if self.entries.len() > cfg.max_pages {
            return Err(format!(
                "page table longer than max_pages={}",
                cfg.max_pages
            ));
        }
        let capacity = self.entries.len().saturating_mul(cfg.page_size) as u64;
        if u64::from(self.seq_len) == 0 || u64::from(self.seq_len) > capacity {
            return Err(format!("seq_len must be 1..={capacity} for this table"));
        }
        for id in &self.entries {
            if usize::try_from(*id)
                .map(|i| i >= cfg.max_pages)
                .unwrap_or(true)
            {
                return Err(format!("page id must be 0..={}", cfg.max_pages));
            }
        }
        Ok(())
    }
}

/// Raw attention scores for positions `0..seq_len`, in table order.
/// Deterministic: the dot product accumulates in index order, one f64 add per
/// element, no reassociation.
pub fn scores(pages: &PagedKvPages, table: &PageTable, q: &[f64]) -> Result<Vec<f64>, String> {
    pages.cfg().validate()?;
    table.validate(pages.cfg())?;
    if q.len() != pages.cfg().head_dim {
        return Err(format!(
            "q must have exactly head_dim={} values",
            pages.cfg().head_dim
        ));
    }
    let ps = pages.cfg().page_size;
    let mut out = Vec::with_capacity(table.seq_len as usize);
    for pos in 0..table.seq_len {
        let pos_u = pos as usize;
        let page_id = table.entries[pos_u / ps];
        let offset = pos_u % ps;
        let row = pages.k_row(page_id, offset)?;
        let mut acc = 0.0f64;
        for j in 0..q.len() {
            acc += q[j] * row[j];
        }
        out.push(acc);
    }
    Ok(out)
}

#[allow(clippy::neg_cmp_op_on_partial_ord)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// One attention step: scores over `0..seq_len`, numerically stabilized
/// softmax (max subtraction), weighted sum of the V rows in table order.
/// The output has `head_dim` elements.
pub fn attention(pages: &PagedKvPages, table: &PageTable, q: &[f64]) -> Result<Vec<f64>, String> {
    let s = scores(pages, table, q)?;
    let max = s.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    let exps: Vec<f64> = s.iter().map(|x| (x - max).exp()).collect();
    let denom: f64 = exps.iter().sum();
    if !(denom > 0.0) || !denom.is_finite() {
        return Err("softmax denominator is not finite".to_string());
    }
    let ps = pages.cfg().page_size;
    let head_dim = pages.cfg().head_dim;
    let mut out = vec![0.0f64; head_dim];
    for (pos, w) in exps.iter().enumerate() {
        let page_id = table.entries[pos / ps];
        let offset = pos % ps;
        // The page was bounds-checked by `scores`; a missing V page here is a
        // caller bug and is refused, not treated as zeros (`CWE-125`).
        let v_store = pages
            .v_page(page_id)
            .ok_or_else(|| format!("V page {page_id} is not allocated"))?;
        if offset >= pages.cfg().page_size {
            return Err(format!("offset must be 0..={}", pages.cfg().page_size));
        }
        let start = offset * head_dim;
        let row = &v_store.values[start..start + head_dim];
        let w = w / denom;
        for j in 0..head_dim {
            out[j] += w * row[j];
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> PagedAttentionConfig {
        PagedAttentionConfig {
            page_size: 4,
            head_dim: 2,
            max_pages: 8,
        }
    }

    /// Two pages: page 0 rows [1,0] [0,1] [2,0] [0,2]; page 1 rows [3,0] [0,3]
    /// [4,0] [0,4]. V rows equal K rows so outputs stay interpretable.
    fn fixture() -> PagedKvPages {
        let mut p = PagedKvPages::new(cfg()).expect("pages");
        p.ensure_page(0).expect("page 0");
        p.ensure_page(1).expect("page 1");
        for (page, rows) in [
            (0u32, vec![[1.0, 0.0], [0.0, 1.0], [2.0, 0.0], [0.0, 2.0]]),
            (1u32, vec![[3.0, 0.0], [0.0, 3.0], [4.0, 0.0], [0.0, 4.0]]),
        ] {
            for (off, row) in rows.iter().enumerate() {
                p.write_row(true, page, off, row).expect("k row");
                p.write_row(false, page, off, row).expect("v row");
            }
        }
        p
    }

    #[test]
    fn config_is_refused_out_of_range() {
        let mut bad = cfg();
        bad.page_size = 0;
        assert!(bad.validate().err().unwrap().contains("page_size"));
        bad = cfg();
        bad.head_dim = PA_MAX_HEAD_DIM + 1;
        assert!(bad.validate().err().unwrap().contains("head_dim"));
        bad = cfg();
        bad.max_pages = 0;
        assert!(bad.validate().err().unwrap().contains("max_pages"));
        assert!(PagedKvPages::new(bad).is_err());
    }

    #[test]
    fn table_is_refused_out_of_range() {
        let pages = fixture();
        let mut t = PageTable {
            entries: vec![0],
            seq_len: 0,
        };
        assert!(t.validate(pages.cfg()).is_err(), "empty seq_len");
        t = PageTable {
            entries: vec![0],
            seq_len: 5,
        };
        assert!(t.validate(pages.cfg()).is_err(), "beyond one page");
        t = PageTable {
            entries: vec![9],
            seq_len: 1,
        };
        assert!(t.validate(pages.cfg()).is_err(), "page id out of range");
        t = PageTable {
            entries: vec![],
            seq_len: 1,
        };
        assert!(t.validate(pages.cfg()).is_err(), "empty table");
    }

    #[test]
    fn q_rank_is_refused() {
        let pages = fixture();
        let t = PageTable {
            entries: vec![0],
            seq_len: 1,
        };
        assert!(scores(&pages, &t, &[1.0]).is_err());
        assert!(scores(&pages, &t, &[1.0, 0.0, 0.0]).is_err());
    }

    #[test]
    fn gather_addresses_pages_exactly() {
        let pages = fixture();
        // Position 3 lives on page 0 offset 3 (row [0,2]); position 4 lives on
        // page 1 offset 0 (row [3,0]). The page boundary must be exact.
        let t = PageTable {
            entries: vec![0, 1],
            seq_len: 5,
        };
        let q = [1.0, 0.0];
        let s = scores(&pages, &t, &q).expect("scores");
        assert_eq!(s.len(), 5);
        assert_eq!(s[0], 1.0);
        assert_eq!(s[1], 0.0);
        assert_eq!(s[2], 2.0);
        assert_eq!(s[3], 0.0);
        assert_eq!(s[4], 3.0);
    }

    #[test]
    fn unallocated_page_is_refused_not_zero() {
        let pages = fixture();
        let t = PageTable {
            entries: vec![0, 7],
            seq_len: 5,
        };
        assert!(scores(&pages, &t, &[1.0, 0.0])
            .err()
            .unwrap()
            .contains("not allocated"));
    }

    #[test]
    fn seq_len_masks_the_shared_tail() {
        let pages = fixture();
        // A table over one page with seq_len 3 attends only rows 0..3, even
        // though the page holds four rows (this is what keeps a forked page's
        // parent tail out of the child).
        let t = PageTable {
            entries: vec![0],
            seq_len: 3,
        };
        let s = scores(&pages, &t, &[1.0, 0.0]).expect("scores");
        assert_eq!(s, vec![1.0, 0.0, 2.0]);
        let out = attention(&pages, &t, &[1.0, 0.0]).expect("attention");
        // Stabilized softmax over scores [1, 0, 2]: subtract the max (2), so
        // the exponents are e^-1, e^-2, e^0.
        let e0 = (-1.0f64).exp();
        let e1 = (-2.0f64).exp();
        let denom = e0 + e1 + 1.0;
        let w0 = e0 / denom;
        let w1 = e1 / denom;
        let w2 = 1.0 / denom;
        let expect0 = w0 * 1.0 + w1 * 0.0 + w2 * 2.0;
        let expect1 = w0 * 0.0 + w1 * 1.0 + w2 * 0.0;
        assert!((out[0] - expect0).abs() < 1e-12, "{out:?}");
        assert!((out[1] - expect1).abs() < 1e-12, "{out:?}");
    }

    #[test]
    fn identical_rows_split_weight_equally() {
        let mut pages = PagedKvPages::new(cfg()).expect("pages");
        pages.ensure_page(0).expect("page");
        let row = [0.5, -0.25];
        pages.write_row(true, 0, 0, &row).expect("k");
        pages.write_row(false, 0, 0, &row).expect("v");
        pages.write_row(true, 0, 1, &row).expect("k");
        pages.write_row(false, 0, 1, &row).expect("v");
        let t = PageTable {
            entries: vec![0],
            seq_len: 2,
        };
        let out = attention(&pages, &t, &[1.0, 2.0]).expect("attention");
        // Two identical rows get weight 0.5 each; the output is the row itself.
        assert!((out[0] - 0.5).abs() < 1e-12);
        assert!((out[1] - (-0.25)).abs() < 1e-12);
    }

    #[test]
    fn forked_table_scores_match_the_parent_prefix() {
        // The COW-fork property the compatibility with `PKV-01` needs: attention
        // over the child's table (shared prefix pages) produces exactly the
        // parent's scores for the shared prefix positions.
        let pages = fixture();
        let parent = PageTable {
            entries: vec![0, 1],
            seq_len: 8,
        };
        let child = PageTable {
            entries: vec![0],
            seq_len: 4,
        };
        let q = [0.5, -1.5];
        let sp = scores(&pages, &parent, &q).expect("parent scores");
        let sc = scores(&pages, &child, &q).expect("child scores");
        assert_eq!(sc.len(), 4);
        assert_eq!(sp[..4], sc[..], "shared prefix scores are identical");
        let op = attention(&pages, &parent, &q).expect("parent attention");
        let oc = attention(&pages, &child, &q).expect("child attention");
        // The child attends only the prefix, so its output differs from the
        // parent's full output but reuses exactly the same gathered rows.
        assert!(op.len() == 2 && oc.len() == 2);
        assert!((op[0] - oc[0]).abs() > 0.0 || (op[1] - oc[1]).abs() > 0.0);
    }

    #[test]
    fn page_id_above_max_is_refused() {
        let pages = fixture();
        let t = PageTable {
            entries: vec![u32::from(u16::MAX)],
            seq_len: 1,
        };
        assert!(scores(&pages, &t, &[1.0, 0.0]).is_err());
    }
}
