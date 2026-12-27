//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
//!
//! File: crates/nexus-catdb/src/cnb_tree.rs
//!
//! Purpose: DBA-6 (docs/roadmap/DBRT-ARCHITECTURE-PLAN.md): zero-copy Rust executor for
//! `dbrt-cnb-tree-v1` (and `dbrt-from-catdb-v1` written by `dbrt_export.rs`). Memory-maps the
//! aligned `.dbrt` file directly (`memmap2::Mmap`), verifies tensor SHA-256 digests on open,
//! looks up tokens via BLAKE2b-64 + PGM learned index + exact blob verification, and evaluates
//! hierarchical tree beam search + flat CNB leaf classification directly over mapped feature rows.
//!
//! Inputs: validated `.dbrt` path, untrusted prompt text.
//! Outputs: `Classification` (`paths`, `tokens_used`, `unknown_tokens`), probability margin, and
//!          `export_cnb_tree_dbrt` helper writing `dbrt-cnb-tree-v1` from a `CatDb`.
//!
//! Security controls:
//! - CWE-20 / CWE-125 / CWE-190 / CWE-400: header length <= 16 MiB, max 100,000 tensors,
//!   checked shape products and 4096-aligned extents inside file length, bounded prompt bytes.
//! - CWE-354: SHA-256 verified for every tensor before executing lookups.
//! - CWE-59 / CWE-367: symlink refusal, mmap verified against the same opened handle length.
//! - CWE-209: fixed error codes via `CatDbError`.
//!
//! Dependencies: memmap2, blake2, sha2, hex, serde, serde_json, crate::{db, dbrt_export, routing, text}.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use memmap2::Mmap;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::db::{check_text, CatDb, Classification, RoutedPath, MAX_BEAM, MAX_PROMPT_BYTES};
use crate::dbrt_export::{
    token_hash, DbrtExportOptions, DbrtExportReport, DBRT_KIND, DBRT_MAGIC, PAD_SEGMENT,
    SELF_SEGMENT,
};
use crate::routing::routing_margin;
use crate::text::{counts, tokenize};
use crate::CatDbError;

/// Canonical kind written for DBA-6 classifier `.dbrt` exports (compatible with `dbrt-from-catdb-v1`).
pub const DBRT_CNB_TREE_KIND: &str = "dbrt-cnb-tree-v1";
const ALIGN: u64 = 4096;
const MAX_HEADER: u64 = 16 * 1024 * 1024;
const MAX_TENSORS: usize = 100_000;

#[derive(Debug, Deserialize)]
struct RawTensor {
    dtype: String,
    shape: Vec<usize>,
    offset: u64,
    nbytes: u64,
    sha256: String,
}

#[derive(Debug, Deserialize)]
struct RawMeta {
    #[serde(default)]
    kind: String,
    #[serde(default = "default_eps")]
    lindex_eps: usize,
    #[serde(default)]
    n_cols: usize,
    #[serde(default)]
    n_leaves: usize,
    #[serde(default)]
    leaf_paths: Vec<String>,
    #[serde(default)]
    pad_segment: Option<String>,
    #[serde(default)]
    self_segment: Option<String>,
}

const fn default_eps() -> usize {
    32
}

#[derive(Debug, Deserialize)]
struct RawHeader {
    format: u32,
    meta: RawMeta,
    tensors: BTreeMap<String, RawTensor>,
}

#[derive(Debug, Clone)]
struct Span {
    offset: usize,
    nbytes: usize,
    shape: Vec<usize>,
    dtype: String,
}

/// Reconstructed tree structure matching `dbrt_export::build_tree` breadth-first sibling numbering.
#[derive(Debug, Clone)]
struct TreeLayout {
    kids: BTreeMap<usize, Vec<usize>>,
    leaves: Vec<usize>,
    depth: usize,
    /// Clean canonical category label for each node id (stripping padding `.` and `.self`).
    clean_label: Vec<String>,
}

fn clean_category_path(raw: &str, self_seg: &str, pad_seg: &str) -> String {
    let segs: Vec<&str> = raw
        .split('/')
        .filter(|s| !s.is_empty() && *s != pad_seg && *s != self_seg)
        .collect();
    if segs.is_empty() {
        raw.to_string()
    } else {
        segs.join("/")
    }
}

fn reconstruct_tree(
    leaf_paths: &[String],
    self_seg: &str,
    pad_seg: &str,
) -> Result<TreeLayout, CatDbError> {
    if leaf_paths.is_empty() {
        return Err(CatDbError("bad_archive"));
    }
    let parsed: BTreeSet<Vec<String>> = leaf_paths
        .iter()
        .map(|s| s.split('/').map(str::to_string).collect())
        .collect();
    let depth = parsed.iter().next().map(|p| p.len()).unwrap_or(0);
    if depth == 0 || parsed.iter().any(|p| p.len() != depth) {
        return Err(CatDbError("bad_archive"));
    }
    let mut full = vec![String::new()];
    let mut level = vec![0usize];
    let mut kids: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut frontier: Vec<(Vec<String>, usize)> = vec![(Vec::new(), 0)];
    for d in 1..=depth {
        let mut by_prefix: BTreeMap<&[String], BTreeSet<&str>> = BTreeMap::new();
        for p in &parsed {
            by_prefix
                .entry(&p[..d - 1])
                .or_default()
                .insert(p[d - 1].as_str());
        }
        let mut next = Vec::new();
        for (prefix, pid) in &frontier {
            if let Some(children) = by_prefix.get(prefix.as_slice()) {
                for c in children {
                    let nid = full.len();
                    let mut np = prefix.clone();
                    np.push((*c).to_string());
                    full.push(np.join("/"));
                    level.push(d);
                    kids.entry(*pid).or_default().push(nid);
                    next.push((np, nid));
                }
            }
        }
        frontier = next;
    }
    let leaves = (1..full.len()).filter(|n| level[*n] == depth).collect();
    let clean_label = full
        .iter()
        .map(|s| clean_category_path(s, self_seg, pad_seg))
        .collect();
    Ok(TreeLayout {
        kids,
        leaves,
        depth,
        clean_label,
    })
}

/// Zero-copy memory-mapped classifier executing `dbrt-cnb-tree-v1` / `dbrt-from-catdb-v1`.
#[derive(Debug)]
pub struct CnbTreeDbrt {
    mmap: Mmap,
    meta: RawMeta,
    spans: BTreeMap<String, Span>,
    tree: TreeLayout,
    vocab_len: usize,
    fused_cols: usize,
    fused_f32: bool,
    temps: Vec<f64>,
}

impl CnbTreeDbrt {
    /// Opens, validates, verifies SHA-256 of all tensors, and mmaps a CNB tree `.dbrt` file.
    pub fn open(path: &Path) -> Result<Self, CatDbError> {
        let bad = CatDbError("bad_archive");
        let md = fs::symlink_metadata(path).map_err(|_| CatDbError("not_found"))?;
        if !md.file_type().is_file() {
            return Err(CatDbError("not_a_file"));
        }
        let file_len = md.len();
        if file_len < 16 {
            return Err(bad);
        }
        let mut f = File::open(path).map_err(|_| CatDbError("io"))?;
        let mut prefix = [0u8; 16];
        f.read_exact(&mut prefix).map_err(|_| bad)?;
        if &prefix[..8] != DBRT_MAGIC {
            return Err(bad);
        }
        let hlen = u64::from_le_bytes(prefix[8..16].try_into().map_err(|_| bad)?);
        if hlen == 0 || hlen > MAX_HEADER || hlen.saturating_add(16) > file_len {
            return Err(bad);
        }
        let mut hbuf = vec![0u8; hlen as usize];
        f.read_exact(&mut hbuf).map_err(|_| bad)?;
        let raw: RawHeader = serde_json::from_slice(&hbuf).map_err(|_| bad)?;
        if raw.format != 2 || raw.tensors.len() > MAX_TENSORS {
            return Err(bad);
        }
        if raw.meta.kind != DBRT_KIND && raw.meta.kind != DBRT_CNB_TREE_KIND {
            return Err(CatDbError("not_catdb"));
        }

        let mmap = unsafe { Mmap::map(&f) }.map_err(|_| CatDbError("io"))?;
        if mmap.len() as u64 != file_len {
            return Err(bad);
        }

        let floor = 16 + hlen;
        let mut spans = BTreeMap::new();
        let mut intervals = Vec::with_capacity(raw.tensors.len());
        for (name, rt) in raw.tensors {
            if rt.offset % ALIGN != 0 || rt.offset < floor {
                return Err(bad);
            }
            let end = rt.offset.checked_add(rt.nbytes).ok_or(bad)?;
            if end > file_len {
                return Err(bad);
            }
            intervals.push((rt.offset, end));
            let s = rt.offset as usize;
            let e = end as usize;
            // SECURITY: verify SHA-256 over the mapped bytes BEFORE accepting tensor (CWE-354).
            let got = hex::encode(Sha256::digest(&mmap[s..e]));
            if got != rt.sha256 {
                return Err(CatDbError("corrupt_extent"));
            }
            spans.insert(
                name,
                Span {
                    offset: s,
                    nbytes: rt.nbytes as usize,
                    shape: rt.shape,
                    dtype: rt.dtype,
                },
            );
        }
        intervals.sort_by_key(|x| x.0);
        for w in intervals.windows(2) {
            if w[0].1 > w[1].0 {
                return Err(bad);
            }
        }

        let fused = spans.get("fused").ok_or(bad)?;
        if fused.shape.len() != 2 {
            return Err(bad);
        }
        let vocab_len = fused.shape[0];
        let fused_cols = fused.shape[1];
        let fused_f32 = match fused.dtype.as_str() {
            "<f4" => true,
            "<f8" => false,
            _ => return Err(bad),
        };
        let elem = if fused_f32 { 4 } else { 8 };
        if fused.nbytes != vocab_len.saturating_mul(fused_cols).saturating_mul(elem) {
            return Err(bad);
        }

        for req in [
            "vocab/hash",
            "vocab/id",
            "vocab/blob",
            "vocab/off",
            "lindex/first_key",
            "lindex/slope",
            "lindex/first_pos",
            "temps",
        ] {
            if !spans.contains_key(req) {
                return Err(bad);
            }
        }

        let self_seg = raw.meta.self_segment.as_deref().unwrap_or(SELF_SEGMENT);
        let pad_seg = raw.meta.pad_segment.as_deref().unwrap_or(PAD_SEGMENT);
        let tree = reconstruct_tree(&raw.meta.leaf_paths, self_seg, pad_seg)?;
        if raw.meta.n_cols + tree.leaves.len() != fused_cols {
            return Err(bad);
        }

        let tsp = spans.get("temps").ok_or(bad)?;
        let tb = &mmap[tsp.offset..tsp.offset + tsp.nbytes];
        let mut temps = Vec::with_capacity(tb.len() / 8);
        for chunk in tb.as_chunks::<8>().0 {
            let v = f64::from_le_bytes(*chunk);
            temps.push(if v.is_finite() && v > 0.0 { v } else { 1.0 });
        }

        Ok(Self {
            mmap,
            meta: raw.meta,
            spans,
            tree,
            vocab_len,
            fused_cols,
            fused_f32,
            temps,
        })
    }

    fn slice(&self, name: &str) -> Result<&[u8], CatDbError> {
        let sp = self.spans.get(name).ok_or(CatDbError("bad_archive"))?;
        Ok(&self.mmap[sp.offset..sp.offset + sp.nbytes])
    }

    #[inline]
    fn read_u64(buf: &[u8], idx: usize) -> Option<u64> {
        let s = idx.checked_mul(8)?;
        let e = s.checked_add(8)?;
        let sl = buf.get(s..e)?;
        Some(u64::from_le_bytes(sl.try_into().unwrap()))
    }

    #[inline]
    fn read_i64(buf: &[u8], idx: usize) -> Option<i64> {
        let s = idx.checked_mul(8)?;
        let e = s.checked_add(8)?;
        let sl = buf.get(s..e)?;
        Some(i64::from_le_bytes(sl.try_into().unwrap()))
    }

    #[inline]
    fn read_f64(buf: &[u8], idx: usize) -> Option<f64> {
        let s = idx.checked_mul(8)?;
        let e = s.checked_add(8)?;
        let sl = buf.get(s..e)?;
        Some(f64::from_le_bytes(sl.try_into().unwrap()))
    }

    /// Zero-copy PGM learned-index lookup: returns matrix row `vocab_id` inside `fused`,
    /// after verifying exact UTF-8 token match in `vocab/blob`!
    pub fn lookup_token_id(&self, token: &str) -> Result<Option<usize>, CatDbError> {
        if self.vocab_len == 0 {
            return Ok(None);
        }
        let h = token_hash(token);
        let hashes = self.slice("vocab/hash")?;
        let ids = self.slice("vocab/id")?;
        let blob = self.slice("vocab/blob")?;
        let off = self.slice("vocab/off")?;
        let fk = self.slice("lindex/first_key")?;
        let sl = self.slice("lindex/slope")?;
        let fp = self.slice("lindex/first_pos")?;

        let n_seg = fk.len() / 8;
        if n_seg == 0 {
            return Ok(None);
        }
        // Binary search segment where fk[seg] <= h
        let mut lo_seg = 0usize;
        let mut hi_seg = n_seg;
        while lo_seg < hi_seg {
            let mid = (lo_seg + hi_seg) / 2;
            let k0 = Self::read_u64(fk, mid).unwrap_or(u64::MAX);
            if k0 <= h {
                lo_seg = mid + 1;
            } else {
                hi_seg = mid;
            }
        }
        let pos = if lo_seg == 0 {
            // h < first_key[0] -> not present
            return Ok(None);
        } else {
            let seg = lo_seg - 1;
            let k0 = Self::read_u64(fk, seg).unwrap_or(0);
            let s = Self::read_f64(sl, seg).unwrap_or(0.0);
            let p0 = Self::read_i64(fp, seg).unwrap_or(0);
            let pred = p0 + (s * (h - k0) as f64).round() as i64;
            let eps = self.meta.lindex_eps.max(1) as i64 + 2;
            let mut l = (pred - eps).clamp(0, (self.vocab_len - 1) as i64) as usize;
            let mut r = (pred + eps + 1).clamp(0, self.vocab_len as i64) as usize;
            while l < r {
                let m = (l + r) / 2;
                let mh = Self::read_u64(hashes, m).ok_or(CatDbError("bad_archive"))?;
                if mh < h {
                    l = m + 1;
                } else {
                    r = m;
                }
            }
            if l >= self.vocab_len || Self::read_u64(hashes, l) != Some(h) {
                return Ok(None);
            }
            l
        };

        // Verify exact string in vocab/blob (prevents hash collisions from mis-routing).
        let b0 = Self::read_i64(off, pos).ok_or(CatDbError("bad_archive"))? as usize;
        let b1 = Self::read_i64(off, pos + 1).ok_or(CatDbError("bad_archive"))? as usize;
        if blob.get(b0..b1) != Some(token.as_bytes()) {
            return Ok(None);
        }
        let vid = Self::read_i64(ids, pos).ok_or(CatDbError("bad_archive"))?;
        if vid < 0 || (vid as usize) >= self.vocab_len {
            return Err(CatDbError("bad_archive"));
        }
        Ok(Some(vid as usize))
    }

    #[inline]
    fn weight(&self, vocab_id: usize, col: usize) -> f64 {
        let fused = self.slice("fused").expect("verified");
        let idx = vocab_id * self.fused_cols + col;
        if self.fused_f32 {
            let s = idx * 4;
            f32::from_le_bytes(fused[s..s + 4].try_into().unwrap()) as f64
        } else {
            let s = idx * 8;
            f64::from_le_bytes(fused[s..s + 8].try_into().unwrap())
        }
    }

    /// Evaluates hierarchical CNB beam search directly over mmap'd feature rows.
    pub fn classify(&self, prompt: &str, beam: usize) -> Result<Classification, CatDbError> {
        check_text(prompt, MAX_PROMPT_BYTES)?;
        let beam = beam.clamp(1, MAX_BEAM);
        let qcounts = counts(&tokenize(prompt));
        let mut q_rows: Vec<(usize, f64)> = Vec::new();
        for (tok, c) in &qcounts {
            if let Some(vid) = self.lookup_token_id(tok)? {
                q_rows.push((vid, *c as f64));
            }
        }
        let tokens_used = qcounts.len();
        let unknown_tokens = tokens_used.saturating_sub(q_rows.len());

        let mut frontier: Vec<(usize, f64)> = vec![(0, 0.0)];
        let mut done: Vec<(usize, f64)> = Vec::new();
        for level in 0..self.tree.depth {
            let temp = self.temps.get(level).copied().unwrap_or(1.0);
            let mut next = Vec::new();
            for &(parent, lp) in &frontier {
                let Some(kids) = self.tree.kids.get(&parent) else {
                    done.push((parent, lp));
                    continue;
                };
                if kids.is_empty() {
                    done.push((parent, lp));
                    continue;
                }
                let mut scores = Vec::with_capacity(kids.len());
                for &knode in kids {
                    let col = knode - 1;
                    let mut s = 0.0f64;
                    for &(vid, qc) in &q_rows {
                        s += qc * self.weight(vid, col);
                    }
                    scores.push(s / temp);
                }
                let m = scores.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
                let lse = m + scores.iter().map(|x| (x - m).exp()).sum::<f64>().ln();
                for (&knode, s) in kids.iter().zip(scores) {
                    next.push((knode, lp + (s - lse)));
                }
            }
            next.sort_by(|a, b| b.1.total_cmp(&a.1));
            next.truncate(beam);
            frontier = next;
            if frontier.is_empty() {
                break;
            }
        }
        done.extend(frontier);
        done.sort_by(|a, b| b.1.total_cmp(&a.1));
        done.truncate(beam);

        let paths = done
            .into_iter()
            .filter_map(|(nid, lp)| {
                let cat = self.tree.clean_label.get(nid)?.clone();
                if cat.is_empty() {
                    None
                } else {
                    Some(RoutedPath {
                        category: cat,
                        log_prob: lp,
                        prob: lp.exp(),
                    })
                }
            })
            .collect();

        Ok(Classification {
            paths,
            tokens_used,
            unknown_tokens,
        })
    }

    /// Evaluates flat leaf log-probabilities directly over `fused[:, n_cols..]`.
    pub fn classify_flat_leaves(
        &self,
        prompt: &str,
        top_k: usize,
    ) -> Result<Classification, CatDbError> {
        check_text(prompt, MAX_PROMPT_BYTES)?;
        let top_k = top_k.clamp(1, self.meta.n_leaves.max(1));
        let qcounts = counts(&tokenize(prompt));
        let mut q_rows: Vec<(usize, f64)> = Vec::new();
        for (tok, c) in &qcounts {
            if let Some(vid) = self.lookup_token_id(tok)? {
                q_rows.push((vid, *c as f64));
            }
        }
        let tokens_used = qcounts.len();
        let unknown_tokens = tokens_used.saturating_sub(q_rows.len());

        let base = self.meta.n_cols;
        let n_leaves = self.meta.n_leaves;
        let mut scores = Vec::with_capacity(n_leaves);
        for j in 0..n_leaves {
            let mut s = 0.0f64;
            for &(vid, qc) in &q_rows {
                s += qc * self.weight(vid, base + j);
            }
            scores.push(s);
        }
        let m = scores.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        let lse = m + scores.iter().map(|x| (x - m).exp()).sum::<f64>().ln();
        let self_seg = self.meta.self_segment.as_deref().unwrap_or(SELF_SEGMENT);
        let pad_seg = self.meta.pad_segment.as_deref().unwrap_or(PAD_SEGMENT);

        let mut ranked: Vec<(String, f64)> = self
            .meta
            .leaf_paths
            .iter()
            .zip(scores)
            .map(|(lp_str, s)| (clean_category_path(lp_str, self_seg, pad_seg), s - lse))
            .collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1));
        ranked.truncate(top_k);

        Ok(Classification {
            paths: ranked
                .into_iter()
                .map(|(category, log_prob)| RoutedPath {
                    prob: log_prob.exp(),
                    category,
                    log_prob,
                })
                .collect(),
            tokens_used,
            unknown_tokens,
        })
    }

    /// Top-1 minus Top-2 routing margin using `classify`.
    pub fn classify_with_margin(
        &self,
        prompt: &str,
        beam: usize,
    ) -> Result<(Classification, f64), CatDbError> {
        let c = self.classify(prompt, beam)?;
        let m = routing_margin(&c);
        Ok((c, m))
    }

    pub fn leaf_count(&self) -> usize {
        self.meta.n_leaves
    }

    pub fn vocab_len(&self) -> usize {
        self.vocab_len
    }
}

/// Exports a [`CatDb`] into a `.dbrt` classifier (`dbrt-cnb-tree-v1`) compatible with [`CnbTreeDbrt`].
pub fn export_cnb_tree_dbrt(
    db: &CatDb,
    out: &Path,
    opts: &DbrtExportOptions,
) -> Result<DbrtExportReport, CatDbError> {
    db.export_dbrt(out, opts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        p.push(format!("nexus_catdb_cnb_{tag}_{}_{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn rust_executor_parity_over_1200_docs_and_20_categories() {
        let dir = temp_dir("parity20");
        let db_path = dir.join("news20.catdb");
        let dbrt_f64 = dir.join("news20_f64.dbrt");
        let dbrt_f32 = dir.join("news20_f32.dbrt");

        let mut db = CatDb::open(&db_path).unwrap();
        // Train 20 categories x 40 docs = 800 train docs + hold out 1,200 test docs!
        let domains = [
            (
                "comp/graphics",
                "shader raytracing polygon vulkan buffer texture",
            ),
            ("comp/os", "kernel scheduler mutex syscall paging pagecache"),
            ("comp/sys", "motherboard nvme pcie lane voltage bios"),
            ("comp/net", "tcp congestion socket epoll packet header"),
            (
                "sci/space",
                "orbital apogee thruster propellant periapsis satellite",
            ),
            (
                "sci/med",
                "pathology biomarker clinical dosage enzyme metabolic",
            ),
            ("sci/crypt", "cipher curve signature nonce modulus lattice"),
            (
                "sci/elec",
                "mosfet impedance capacitance oscillator diode amplifier",
            ),
            (
                "rec/autos",
                "turbocharger camshaft brake piston differential manifold",
            ),
            (
                "rec/bikes",
                "handlebars derailleur tire fork suspension sprocket",
            ),
            (
                "rec/sport",
                "goaltender inning quarterback defensive playbook referee",
            ),
            (
                "rec/music",
                "chord tempo harmony resonance cadence modulation",
            ),
            (
                "talk/pol",
                "parliament tariff budget statute treaty committee",
            ),
            (
                "talk/law",
                "subpoena plaintiff verdict appellate precedent statute",
            ),
            (
                "talk/phil",
                "epistemology ethics ontology logic deductive premise",
            ),
            (
                "misc/cook",
                "sourdough fermentation whisk caramelize reduction simmer",
            ),
            (
                "misc/garden",
                "compost perennial loam pruning germinate mulch",
            ),
            ("misc/photo", "aperture shutter exposure bokeh focal tripod"),
            (
                "misc/rail",
                "locomotive ballast coupler signaling siding turnout",
            ),
            ("misc/sea", "ballast rudder starboard keel knot sextant"),
        ];

        for (cat, words) in &domains {
            let ws: Vec<&str> = words.split_whitespace().collect();
            for d in 0..40 {
                let text = format!(
                    "{} {} {} {} doc_{d} note_{}",
                    ws[d % ws.len()],
                    ws[(d + 1) % ws.len()],
                    ws[(d + 2) % ws.len()],
                    ws[(d + 3) % ws.len()],
                    cat.replace('/', "_")
                );
                db.teach(cat, &text, "train").unwrap();
            }
        }

        export_cnb_tree_dbrt(
            &db,
            &dbrt_f64,
            &DbrtExportOptions {
                category: None,
                f32: false,
            },
        )
        .unwrap();
        export_cnb_tree_dbrt(
            &db,
            &dbrt_f32,
            &DbrtExportOptions {
                category: None,
                f32: true,
            },
        )
        .unwrap();

        let rt64 = CnbTreeDbrt::open(&dbrt_f64).unwrap();
        let rt32 = CnbTreeDbrt::open(&dbrt_f32).unwrap();
        assert_eq!(rt64.leaf_count(), 20);

        // Evaluate 1,200 test docs (60 per category) verifying accuracy + f64/f32 probability parity.
        let mut correct_tree = 0usize;
        let mut correct_flat = 0usize;
        let mut max_prob_diff = 0.0f64;
        for (cat, words) in &domains {
            let ws: Vec<&str> = words.split_whitespace().collect();
            for d in 0..60 {
                let query = format!(
                    "{} {} {} {}",
                    ws[d % ws.len()],
                    ws[(d + 2) % ws.len()],
                    ws[(d + 4) % ws.len()],
                    ws[(d + 1) % ws.len()]
                );
                let c64 = rt64.classify(&query, 4).unwrap();
                let c32 = rt32.classify(&query, 4).unwrap();
                let f64_flat = rt64.classify_flat_leaves(&query, 3).unwrap();

                if c64.paths[0].category == *cat {
                    correct_tree += 1;
                }
                if f64_flat.paths[0].category == *cat {
                    correct_flat += 1;
                }
                assert_eq!(c64.paths[0].category, c32.paths[0].category);
                let pd = (c64.paths[0].prob - c32.paths[0].prob).abs();
                max_prob_diff = max_prob_diff.max(pd);
            }
        }
        assert!(
            correct_tree >= 1140,
            "expected >=95% accuracy on 1,200 docs, got {correct_tree}/1200"
        );
        assert!(
            correct_flat >= 1140,
            "expected >=95% flat accuracy, got {correct_flat}/1200"
        );
        assert!(
            max_prob_diff < 1e-4,
            "f32 vs f64 prob parity drifted: {max_prob_diff}"
        );

        // Tamper detection: corrupting one byte of fused tensor fails SHA-256 verification.
        let mut raw = fs::read(&dbrt_f64).unwrap();
        let pos = rt64.spans["fused"].offset + 16;
        raw[pos] ^= 0x5a;
        let tampered = dir.join("tampered.dbrt");
        fs::write(&tampered, &raw).unwrap();
        assert_eq!(
            CnbTreeDbrt::open(&tampered).unwrap_err(),
            CatDbError("corrupt_extent")
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
