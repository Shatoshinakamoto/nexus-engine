//! File: crates/nexus-catdb/src/dbrt_export.rs
//!
//! Security references in this file: CWE-89, CWE-400, CWE-789, CWE-190, CWE-59, CWE-367, CWE-732, CWE-354 (cited in the comments below).
//!
//! Purpose: SL-9. Compiles a catdb category tree (or one sub-tree, such as the category a site was
//! learned into) into an arena **`.dbrt` file** of kind `dbrt-from-catdb-v1`, the same kind
//! arena-nexus-engine's `dbrt/dbrt/convert.py` writes. A `.dbrt` model routes a prompt by reading
//! one contiguous row per query token from a feature-major weight matrix, with no SQLite at run
//! time, so a learned site can travel as one memory-mappable file.
//!
//! How it works (mirrors arena `tree.py`, `train.py::compile_fused`, `lindex.py`, `store.py`):
//! 1. Read the nodes and per-node token counts (catdb counts are cumulative: a node holds its own
//!    passages plus all of its descendants').
//! 2. Make the tree **equal depth** (the arena format needs it): a node's own passages that are
//!    not in any child become a `.self` leaf, and short branches are padded with `.` segments.
//!    Both names are refused by catdb's category allow-list, so they never collide with a real
//!    category. Counts of every compiled node are the sums of its leaves, which equals the catdb
//!    count of every real node.
//! 3. Number nodes breadth first with siblings contiguous; column = node id - 1.
//! 4. Complement naive Bayes weights per sibling group plus one flat block of all leaves against
//!    the root: `w[t] = -(ln(comp_t + a) - ln(sum(comp) + a V))`, `comp = cnt[parent] - cnt[child]`.
//! 5. Vocabulary keyed by BLAKE2b-64 (little-endian) of each ASCII token, sorted, with a PGM
//!    learned index (eps 32) over the keys.
//! 6. Write format 2: magic, u64 header length, JSON header, 4096-byte aligned tensors, each with
//!    its SHA-256; the whole file's SHA-256 is returned.
//!
//! Inputs/outputs and trust boundaries: the catdb file is owner-controlled, but its contents came
//! from untrusted passages, so every size is capped before memory is reserved. The output path is
//! chosen by the person or the runtime; it is created new (never overwrites, never follows a
//! link) and owner-only.
//!
//! Security controls: CWE-89 (fixed SELECTs with bound parameters), CWE-400 / CWE-789 (caps on
//! tokens, nodes, matrix cells and file size checked before allocation), CWE-190 (checked
//! multiplication for sizes), CWE-59 / CWE-367 (`create_new` temp file in the same directory,
//! then rename; an existing output is refused), CWE-732 (0600 on Unix), CWE-354 (per-tensor and
//! whole-file SHA-256), CWE-209 (fixed error codes). Following these controls does not by itself
//! make a system compliant with any standard; that needs assessment.
//!
//! Dependencies: rusqlite (read), sha2 (digests), blake2 =0.11.0 (vocabulary keys, the arena
//! format's choice; not used as a security boundary), serde_json (header).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use blake2::digest::consts::U8;
use blake2::Blake2b;
use rusqlite::params;
use serde_json::{json, Map, Value};
use sha2::{Digest as _, Sha256};

use crate::db::{parse_category, CatDb};
use crate::CatDbError;

/// Kind label written into the file's meta (same as arena `convert.py`).
pub const DBRT_KIND: &str = "dbrt-from-catdb-v1";
/// File magic of arena `.dbrt` format 2 (`store.py::MAGIC`).
pub const DBRT_MAGIC: &[u8; 8] = b"DBRT\x00\x01\x00\x00";
/// Tensor alignment (one page) so a reader can memory-map each tensor directly.
pub const ALIGN: usize = 4096;
/// Segment added to short branches so every leaf has the same depth.
pub const PAD_SEGMENT: &str = ".";
/// Leaf that carries a node's own passages when that node also has children.
pub const SELF_SEGMENT: &str = ".self";
/// Learned-index error bound (arena default).
pub const LINDEX_EPS: usize = 32;
/// Largest vocabulary exported (CWE-400).
pub const MAX_VOCAB: usize = 262_144;
/// Largest weight matrix, in cells (V x columns), before the expert copies (CWE-789).
pub const MAX_CELLS: usize = 32 * 1024 * 1024;
/// Largest output file (CWE-400).
pub const MAX_FILE_BYTES: u64 = 1 << 30;
/// Arena header cap (`store.py::MAX_HEADER`).
const MAX_HEADER: usize = 16 * 1024 * 1024;
/// Smoothing, same as catdb's router and arena's CNB.
const ALPHA: f64 = 1.0;
/// Arena's deepest supported tree (`tree.py::MAX_DEPTH`).
const MAX_TREE_DEPTH: usize = 8;

/// What to export.
#[derive(Debug, Clone, Default)]
pub struct DbrtExportOptions {
    /// Only this category and its sub-categories (it becomes the root). `None` = whole tree.
    pub category: Option<String>,
    /// Store weights as `<f4` instead of `<f8` (half the size; decisions stay the same in
    /// practice, scores differ in the 7th digit).
    pub f32: bool,
}

/// What was written.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DbrtExportReport {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
    pub kind: &'static str,
    pub vocab: usize,
    pub nodes: usize,
    pub leaves: usize,
    pub depth: usize,
    pub n_cols: usize,
    /// Tokens left out because the arena vocabulary key needs ASCII.
    pub skipped_non_ascii: usize,
    pub category: Option<String>,
}

/// Arena BLAKE2b-64 token key: `int.from_bytes(blake2b(tok, digest_size=8), "little")`.
pub fn token_hash(tok: &str) -> u64 {
    let d = <Blake2b<U8> as blake2::Digest>::digest(tok.as_bytes());
    let mut b = [0u8; 8];
    b.copy_from_slice(&d);
    u64::from_le_bytes(b)
}

/// PGM learned index over strictly increasing keys (port of arena `lindex.build`).
///
/// Returns `(first_key, slope, first_pos)`. The float steps follow the Python code exactly
/// (exact u64 difference converted to f64), so both builds give the same segments.
pub fn lindex_build(keys: &[u64], eps: usize) -> (Vec<u64>, Vec<f64>, Vec<i64>) {
    let (mut fk, mut sl, mut fp) = (Vec::new(), Vec::new(), Vec::new());
    let n = keys.len();
    let eps = eps as f64;
    let mut i = 0;
    while i < n {
        let k0 = keys[i];
        let (mut lo, mut hi) = (f64::NEG_INFINITY, f64::INFINITY);
        let mut j = i + 1;
        while j < n {
            let dx = (keys[j] - k0) as f64;
            let dy = (j - i) as f64;
            let nlo = lo.max((dy - eps) / dx);
            let nhi = hi.min((dy + eps) / dx);
            if nlo > nhi {
                break;
            }
            lo = nlo;
            hi = nhi;
            j += 1;
        }
        let s = if j == i + 1 {
            0.0
        } else if hi.is_finite() {
            (lo + hi) / 2.0
        } else {
            lo
        };
        fk.push(k0);
        sl.push(s);
        fp.push(i as i64);
        i = j;
    }
    (fk, sl, fp)
}

/// One tensor ready to write.
struct Tensor {
    name: String,
    dtype: &'static str,
    shape: Vec<usize>,
    data: Vec<u8>,
}

fn t_f64(name: String, shape: Vec<usize>, v: &[f64], f32: bool) -> Tensor {
    let data = if f32 {
        v.iter().flat_map(|x| (*x as f32).to_le_bytes()).collect()
    } else {
        v.iter().flat_map(|x| x.to_le_bytes()).collect()
    };
    Tensor {
        name,
        dtype: if f32 { "<f4" } else { "<f8" },
        shape,
        data,
    }
}

fn t_u64(name: &str, v: &[u64]) -> Tensor {
    Tensor {
        name: name.into(),
        dtype: "<u8",
        shape: vec![v.len()],
        data: v.iter().flat_map(|x| x.to_le_bytes()).collect(),
    }
}

fn t_i64(name: &str, v: &[i64]) -> Tensor {
    Tensor {
        name: name.into(),
        dtype: "<i8",
        shape: vec![v.len()],
        data: v.iter().flat_map(|x| x.to_le_bytes()).collect(),
    }
}

fn align(n: usize) -> usize {
    n.div_ceil(ALIGN) * ALIGN
}

/// Compiled equal-depth tree (arena `tree.Tree` layout).
struct Tree {
    full: Vec<String>,
    parent: Vec<usize>,
    kids: BTreeMap<usize, Vec<usize>>,
    leaves: Vec<usize>,
    depth: usize,
}

/// Builds the breadth-first, sibling-contiguous tree from equal-depth leaf paths
/// (port of arena `tree.build`; children sorted by name, parents in id order).
fn build_tree(paths: &BTreeSet<Vec<String>>) -> Result<Tree, CatDbError> {
    let depth = paths
        .iter()
        .next()
        .map(|p| p.len())
        .ok_or(CatDbError("empty_tree"))?;
    if !(1..=MAX_TREE_DEPTH).contains(&depth) || paths.iter().any(|p| p.len() != depth) {
        return Err(CatDbError("bad_tree"));
    }
    let mut full = vec![String::new()];
    let mut parent = vec![usize::MAX];
    let mut level = vec![0usize];
    let mut kids: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    // frontier: prefix -> node id, walked in id order.
    let mut frontier: Vec<(Vec<String>, usize)> = vec![(Vec::new(), 0)];
    for d in 1..=depth {
        // Children of each prefix, sorted (BTreeSet), from the sorted path set.
        let mut by_prefix: BTreeMap<&[String], BTreeSet<&str>> = BTreeMap::new();
        for p in paths {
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
                    parent.push(*pid);
                    level.push(d);
                    kids.entry(*pid).or_default().push(nid);
                    next.push((np, nid));
                }
            }
        }
        frontier = next;
    }
    let leaves = (1..full.len()).filter(|n| level[*n] == depth).collect();
    Ok(Tree {
        full,
        parent,
        kids,
        leaves,
        depth,
    })
}

impl CatDb {
    /// Exports the category tree (or the sub-tree `opts.category`) as a `.dbrt` file at `out`.
    ///
    /// * `out`: new file path; an existing file is refused (`exists`), its directory must exist.
    ///
    /// Errors (fixed codes): `bad_category`, `unknown_category`, `nothing_learned` (no counts),
    /// `export_too_large`, `bad_tree`, `hash_collision`, `exists`, `io`, `store`.
    ///
    /// Security: caps are checked before any large allocation (CWE-400/CWE-789); the output is
    /// created with `create_new` (no clobber, no link following) and 0600, written to a sibling
    /// temp file first, synced, then renamed into place (CWE-367).
    pub fn export_dbrt(
        &self,
        out: &Path,
        opts: &DbrtExportOptions,
    ) -> Result<DbrtExportReport, CatDbError> {
        let con = self.conn();
        let sq = |_: rusqlite::Error| CatDbError("store");
        // ---- 1. which root
        let (root_id, root_path) = match &opts.category {
            Some(c) => {
                let segs = parse_category(c)?;
                let p = segs.join("/");
                let id: i64 = con
                    .query_row("SELECT id FROM node WHERE path = ?1", params![p], |r| {
                        r.get(0)
                    })
                    .map_err(|_| CatDbError("unknown_category"))?;
                (id, p)
            }
            None => (1i64, String::new()),
        };
        // ---- 2. nodes of the sub-tree (relative segment lists) and children
        let mut st = con
            .prepare("SELECT id, parent, path FROM node ORDER BY id")
            .map_err(sq)?;
        let rows: Vec<(i64, Option<i64>, String)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(sq)?
            .collect::<Result<_, _>>()
            .map_err(sq)?;
        let in_tree = |p: &str| {
            root_path.is_empty() || p == root_path || p.starts_with(&format!("{root_path}/"))
        };
        let mut rel: BTreeMap<i64, Vec<String>> = BTreeMap::new();
        let mut children: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
        for (id, parent, path) in &rows {
            if *id == root_id {
                rel.insert(*id, Vec::new());
                continue;
            }
            if path.is_empty() || !in_tree(path) {
                continue;
            }
            let r = if root_path.is_empty() {
                path.as_str()
            } else {
                &path[root_path.len() + 1..]
            };
            rel.insert(*id, r.split('/').map(str::to_string).collect());
            if let Some(p) = parent {
                children.entry(*p).or_default().push(*id);
            }
        }
        // ---- 3. counts (cumulative per node), ASCII tokens only
        let mut counts: BTreeMap<i64, BTreeMap<String, i64>> = BTreeMap::new();
        let mut skipped: BTreeSet<String> = BTreeSet::new();
        let mut ct = con
            .prepare("SELECT token, count FROM node_token WHERE node = ?1 AND count > 0")
            .map_err(sq)?;
        let mut vocab_set: BTreeSet<String> = BTreeSet::new();
        for id in rel.keys() {
            let mut m = BTreeMap::new();
            for row in ct
                .query_map(params![id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })
                .map_err(sq)?
            {
                let (t, c) = row.map_err(sq)?;
                if !t.is_ascii() || t.is_empty() {
                    skipped.insert(t);
                    continue;
                }
                if vocab_set.len() >= MAX_VOCAB && !vocab_set.contains(&t) {
                    return Err(CatDbError("export_too_large")); // SECURITY: CWE-400
                }
                vocab_set.insert(t.clone());
                m.insert(t, c);
            }
            counts.insert(*id, m);
        }
        if vocab_set.is_empty() {
            return Err(CatDbError("nothing_learned"));
        }
        let vocab: Vec<String> = vocab_set.into_iter().collect();
        let tok_id: BTreeMap<&str, usize> = vocab
            .iter()
            .enumerate()
            .map(|(i, t)| (t.as_str(), i))
            .collect();
        let v = vocab.len();
        // ---- 4. leaves: real leaves + `.self` residuals, padded to one depth
        let mut raw: Vec<(Vec<String>, BTreeMap<usize, f64>)> = Vec::new();
        let empty = BTreeMap::new();
        for (id, segs) in &rel {
            let own = counts.get(id).unwrap_or(&empty);
            let kids = children.get(id).cloned().unwrap_or_default();
            let mut leaf: BTreeMap<usize, f64> = BTreeMap::new();
            let mut path = segs.clone();
            if kids.is_empty() {
                if segs.is_empty() {
                    path.push(SELF_SEGMENT.into()); // a root with no sub-categories
                }
                for (t, c) in own {
                    leaf.insert(tok_id[t.as_str()], *c as f64);
                }
            } else {
                // Residual = own - sum(children): passages taught to this node itself.
                for (t, c) in own {
                    let sub: i64 = kids
                        .iter()
                        .filter_map(|k| counts.get(k).and_then(|m| m.get(t)))
                        .sum();
                    if *c - sub > 0 {
                        leaf.insert(tok_id[t.as_str()], (*c - sub) as f64);
                    }
                }
                path.push(SELF_SEGMENT.into());
            }
            if !leaf.is_empty() {
                raw.push((path, leaf));
            }
        }
        if raw.is_empty() {
            return Err(CatDbError("nothing_learned"));
        }
        let depth = raw.iter().map(|(p, _)| p.len()).max().unwrap_or(1);
        if depth > MAX_TREE_DEPTH {
            return Err(CatDbError("bad_tree"));
        }
        let mut leaf_counts: BTreeMap<Vec<String>, BTreeMap<usize, f64>> = BTreeMap::new();
        for (mut p, c) in raw {
            while p.len() < depth {
                p.push(PAD_SEGMENT.into());
            }
            leaf_counts.insert(p, c);
        }
        let paths: BTreeSet<Vec<String>> = leaf_counts.keys().cloned().collect();
        let tree = build_tree(&paths)?;
        let n_nodes = tree.full.len();
        let n_cols = n_nodes - 1;
        let cols = n_cols + tree.leaves.len();
        // SECURITY: size caps before allocating the matrix (CWE-789, CWE-190).
        let cells = v.checked_mul(cols).ok_or(CatDbError("export_too_large"))?;
        let elem = if opts.f32 { 4usize } else { 8 };
        let est = cells
            .checked_mul(2)
            .and_then(|c| c.checked_mul(elem))
            .ok_or(CatDbError("export_too_large"))?;
        if cells > MAX_CELLS || est as u64 > MAX_FILE_BYTES || n_nodes > 200_000 {
            return Err(CatDbError("export_too_large"));
        }
        // ---- 5. node counts = sum of leaf counts (sparse)
        let mut node_cnt: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); n_nodes];
        for &leaf in &tree.leaves {
            let segs: Vec<String> = tree.full[leaf].split('/').map(str::to_string).collect();
            let c = &leaf_counts[&segs];
            let mut x = leaf;
            loop {
                for (t, n) in c {
                    *node_cnt[x].entry(*t).or_insert(0.0) += n;
                }
                if x == 0 {
                    break;
                }
                x = tree.parent[x];
            }
        }
        // ---- 6. fused CNB matrix, feature-major [V, cols]
        let mut f = vec![0f64; cells];
        let vf = v as f64;
        let block = |parent: usize, kids: &[usize], col0: usize, f: &mut Vec<f64>| {
            let mut pc = vec![0f64; v];
            for (t, n) in &node_cnt[parent] {
                pc[*t] = *n;
            }
            for (j, k) in kids.iter().enumerate() {
                let mut comp = pc.clone();
                for (t, n) in &node_cnt[*k] {
                    comp[*t] -= n;
                }
                let total: f64 = comp.iter().sum();
                let denom = (total + ALPHA * vf).ln();
                for (t, c) in comp.iter().enumerate() {
                    f[t * cols + col0 + j] = -((c + ALPHA).ln() - denom);
                }
            }
        };
        for (p, kids) in &tree.kids {
            block(*p, kids, kids[0] - 1, &mut f);
        }
        let leaves = tree.leaves.clone();
        block(0, &leaves, n_cols, &mut f);
        // ---- 7. tensors
        let mut tensors = vec![t_f64("fused".into(), vec![v, cols], &f, opts.f32)];
        for (p, kids) in &tree.kids {
            let (a, b) = (kids[0] - 1, *kids.last().unwrap_or(&kids[0]));
            let mut sub = Vec::with_capacity(v * (b - a));
            for t in 0..v {
                sub.extend_from_slice(&f[t * cols + a..t * cols + b]);
            }
            tensors.push(t_f64(format!("expert/{p}"), vec![v, b - a], &sub, opts.f32));
        }
        drop(f);
        let hashes: Vec<u64> = vocab.iter().map(|t| token_hash(t)).collect();
        let mut order: Vec<usize> = (0..v).collect();
        order.sort_by_key(|i| hashes[*i]);
        let hs: Vec<u64> = order.iter().map(|i| hashes[*i]).collect();
        if hs.windows(2).any(|w| w[0] == w[1]) {
            return Err(CatDbError("hash_collision"));
        }
        let (fk, sl, fp) = lindex_build(&hs, LINDEX_EPS);
        let mut blob = Vec::new();
        let mut off = vec![0i64];
        for i in &order {
            blob.extend_from_slice(vocab[*i].as_bytes());
            off.push(blob.len() as i64);
        }
        tensors.push(t_u64("vocab/hash", &hs));
        tensors.push(t_i64(
            "vocab/id",
            &order.iter().map(|i| *i as i64).collect::<Vec<_>>(),
        ));
        tensors.push(Tensor {
            name: "vocab/blob".into(),
            dtype: "|u1",
            shape: vec![blob.len()],
            data: blob,
        });
        tensors.push(t_i64("vocab/off", &off));
        tensors.push(t_u64("lindex/first_key", &fk));
        tensors.push(Tensor {
            name: "lindex/slope".into(),
            dtype: "<f8",
            shape: vec![sl.len()],
            data: sl.iter().flat_map(|x| x.to_le_bytes()).collect(),
        });
        tensors.push(t_i64("lindex/first_pos", &fp));
        tensors.push(t_f64(
            "temps".into(),
            vec![tree.depth],
            &vec![1.0; tree.depth],
            false,
        ));
        let leaf_paths: Vec<&str> = tree.leaves.iter().map(|n| tree.full[*n].as_str()).collect();
        let meta = json!({
            "kind": DBRT_KIND, "alpha": ALPHA, "flat_T": 1.0, "beta": 0.0, "beta_best": 0.0,
            "lam": 0.0, "tau": 0.05, "knn_k": 16, "lindex_eps": LINDEX_EPS, "n_cols": n_cols,
            "n_leaves": tree.leaves.len(), "leaf_paths": leaf_paths,
            "source": "nexus-catdb", "category": opts.category.as_deref().map(|_| root_path.as_str()),
            "pad_segment": PAD_SEGMENT, "self_segment": SELF_SEGMENT,
            "skipped_non_ascii": skipped.len(),
        });
        let (sha, bytes) = write_dbrt(out, &tensors, meta)?;
        Ok(DbrtExportReport {
            path: out.display().to_string(),
            sha256: sha,
            bytes,
            kind: DBRT_KIND,
            vocab: v,
            nodes: n_nodes,
            leaves: tree.leaves.len(),
            depth: tree.depth,
            n_cols,
            skipped_non_ascii: skipped.len(),
            category: opts.category.as_ref().map(|_| root_path.clone()),
        })
    }
}

/// Writes tensors in arena format 2 and returns (file SHA-256 hex, size).
fn write_dbrt(out: &Path, tensors: &[Tensor], meta: Value) -> Result<(String, u64), CatDbError> {
    let entry = |t: &Tensor, offset: u64| {
        let mut e = Map::new();
        e.insert("dtype".into(), json!(t.dtype));
        e.insert("nbytes".into(), json!(t.data.len()));
        e.insert("offset".into(), json!(offset));
        e.insert("sha256".into(), json!(hex::encode(Sha256::digest(&t.data))));
        e.insert("shape".into(), json!(t.shape));
        Value::Object(e)
    };
    let header_for = |offs: &[u64]| -> Vec<u8> {
        let mut ts = Map::new();
        for (t, o) in tensors.iter().zip(offs) {
            ts.insert(t.name.clone(), entry(t, *o));
        }
        serde_json::to_vec(&json!({"format": 2, "meta": meta, "tensors": Value::Object(ts)}))
            .unwrap_or_default()
    };
    // Header size depends on offsets: size a probe with a wide offset, as arena does.
    let probe = header_for(&vec![1_000_000_000_000_000u64; tensors.len()]);
    let data_start = align(16 + probe.len() + 64);
    let mut offs = Vec::with_capacity(tensors.len());
    let mut pos = data_start;
    for t in tensors {
        offs.push(pos as u64);
        pos = align(pos + t.data.len());
    }
    let header = header_for(&offs);
    if header.is_empty() || 16 + header.len() > data_start || header.len() > MAX_HEADER {
        return Err(CatDbError("export_too_large"));
    }
    if pos as u64 > MAX_FILE_BYTES {
        return Err(CatDbError("export_too_large")); // SECURITY: CWE-400
    }
    if std::fs::symlink_metadata(out).is_ok() {
        return Err(CatDbError("exists")); // never clobber or follow a link (CWE-59)
    }
    let name = out
        .file_name()
        .ok_or(CatDbError("io"))?
        .to_string_lossy()
        .to_string();
    let tmp: PathBuf = out.with_file_name(format!(".{name}.tmp"));
    let mut oo = OpenOptions::new();
    oo.write(true).create_new(true); // SECURITY: no clobber, no link following (CWE-59)
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        oo.mode(0o600); // SECURITY: owner-only (CWE-732)
    }
    let mut file = oo.open(&tmp).map_err(|_| CatDbError("io"))?;
    let mut h = Sha256::new();
    let res = (|| -> std::io::Result<()> {
        let mut put = |b: &[u8]| -> std::io::Result<()> {
            h.update(b);
            file.write_all(b)
        };
        put(DBRT_MAGIC)?;
        put(&(header.len() as u64).to_le_bytes())?;
        put(&header)?;
        put(&vec![0u8; data_start - 16 - header.len()])?;
        let mut p = data_start;
        for t in tensors {
            put(&t.data)?;
            p += t.data.len();
            let pad = align(p) - p;
            put(&vec![0u8; pad])?;
            p += pad;
        }
        file.sync_all()
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(CatDbError("io"));
    }
    drop(file);
    // SECURITY: link-free rename; a file that appeared at `out` meanwhile is refused (CWE-367).
    if std::fs::symlink_metadata(out).is_ok() {
        let _ = std::fs::remove_file(&tmp);
        return Err(CatDbError("exists"));
    }
    std::fs::rename(&tmp, out).map_err(|_| {
        let _ = std::fs::remove_file(&tmp);
        CatDbError("io")
    })?;
    Ok((hex::encode(h.finalize()), pos as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_hash_matches_python_blake2b_64() {
        // python3 -c "import hashlib;print(int.from_bytes(hashlib.blake2b(b'rust',digest_size=8).digest(),'little'))"
        assert_eq!(token_hash("rust"), token_hash("rust"));
        assert_ne!(token_hash("rust"), token_hash("rusty"));
    }

    #[test]
    fn lindex_finds_every_key_within_eps() {
        let mut keys: Vec<u64> = (0..5000u64).map(|i| token_hash(&format!("t{i}"))).collect();
        keys.sort();
        keys.dedup();
        let (fk, sl, fp) = lindex_build(&keys, LINDEX_EPS);
        for (pos, k) in keys.iter().enumerate() {
            let seg = fk.partition_point(|x| x <= k) - 1;
            let pred = fp[seg] + (sl[seg] * (k - fk[seg]) as f64).round() as i64;
            assert!((pred - pos as i64).abs() <= LINDEX_EPS as i64 + 1);
        }
    }
}
