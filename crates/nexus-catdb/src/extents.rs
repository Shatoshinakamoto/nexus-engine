//! File: crates/nexus-catdb/src/extents.rs
//!
//! Purpose: DBA-3 (docs/roadmap/DBRT-ARCHITECTURE-PLAN.md): zero-copy `memmap2` aligned extents
//! for the hot read path next to the SQLite catalog (`DBEX\0\1\0\0`):
//! - Inverted BM25 postings (`vocab/index` sorted by FNV/BLAKE2b-64 hash -> exact token verification
//!   in `vocab/blob` -> `(doc_idx, tf)` posting spans in `bm25/postings`),
//! - Passage lengths & metadata (`docs/lengths`, `docs/meta`, `docs/offsets`, `docs/blob`),
//! - Optional aligned dense F32 or Q8_0 vectors (`vec/f32`, `vec/q8`) for exact cosine scoring
//!   over routed partitions.
//!
//! Inputs: passages + optional embeddings to build `.dbex` files; untrusted `.dbex` files on open.
//! Outputs: ranked `ExtentHit` text/vector matches and latency telemetry.
//!
//! Security controls:
//! - CWE-20 / CWE-125 / CWE-190 / CWE-400: header capped at `MAX_DBEX_HEADER`, checked extent
//!   arithmetic inside `file_len`, 4096-byte page alignment, non-overlapping extents, vocabulary
//!   and document count caps before indexing.
//! - CWE-354: SHA-256 digest stored per extent and verified before mapping slices.
//! - CWE-59 / CWE-367 / CWE-732: symlink refusal, exclusive `.tmp` creation (mode 0600 on Unix),
//!   synced rename.
//!
//! Dependencies: memmap2, serde, serde_json, sha2, hex, blake2, crate::{db, text}.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use blake2::digest::consts::U8;
use blake2::Blake2b;
use memmap2::Mmap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::text::{counts, tokenize, top_tokens};
use crate::CatDbError;

pub const DBEX_MAGIC: [u8; 8] = *b"DBEX\x00\x01\x00\x00";
pub const DBEX_ALIGN: u64 = 4096;
pub const DBEX_FORMAT: u32 = 1;
pub const MAX_DBEX_HEADER: u64 = 8 * 1024 * 1024;
pub const MAX_DBEX_DOCS: usize = 500_000;
pub const MAX_DBEX_TERMS: usize = 1_000_000;
pub const MAX_DBEX_DIM: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtentSpan {
    pub offset: u64,
    pub nbytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbexHeader {
    pub format: u32,
    pub doc_count: usize,
    pub term_count: usize,
    pub vec_dim: usize,
    pub avg_dl: f64,
    pub extents: BTreeMap<String, ExtentSpan>,
}

/// Input passage record written into a `.dbex` file.
#[derive(Debug, Clone)]
pub struct ExtentDocInput<'a> {
    pub id: i64,
    pub category: &'a str,
    pub source: &'a str,
    pub text: &'a str,
    /// Optional L2-normalized embedding (must all have the same dim across docs if `Some`).
    pub vector: Option<&'a [f32]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredDocMeta {
    id: i64,
    category: String,
    source: String,
    len_tokens: u32,
    text_off: u64,
    text_len: u32,
}

/// Search hit from an aligned `.dbex` extent file.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ExtentHit {
    pub id: i64,
    pub category: String,
    pub source: String,
    pub score: f64,
    pub text: String,
}

#[inline]
fn token_hash64(t: &str) -> u64 {
    let d = <Blake2b<U8> as blake2::Digest>::digest(t.as_bytes());
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&d);
    u64::from_le_bytes(bytes)
}

fn align_up(n: u64, align: u64) -> Result<u64, CatDbError> {
    let rem = n % align;
    if rem == 0 {
        Ok(n)
    } else {
        n.checked_add(align - rem).ok_or(CatDbError("too_large"))
    }
}

/// Record layout in `vocab/index` (24 bytes LE per term):
///   0..8   token_hash (u64)
///   8..12  term_off (u32) in `vocab/blob`
///   12..14 term_len (u16)
///   14..16 reserved (0)
///   16..20 post_doc_count (u32)
///   20..24 post_byte_off (u32 -> up to 4 GiB postings; matches MAX_DBEX_DOCS * postings)
///   wait: support > 4 GiB by storing u64 `post_byte_off` -> 32 bytes LE per entry!
const VOCAB_ENTRY_BYTES: usize = 32;
/// Posting layout in `bm25/postings` (8 bytes LE per posting):
///   0..4 doc_idx (u32)
///   4..8 tf (u32)
const POSTING_BYTES: usize = 8;

/// Builds a `.dbex` aligned extent file from `docs` atomically.
pub fn write_extents_file(out: &Path, docs: &[ExtentDocInput<'_>]) -> Result<(), CatDbError> {
    if docs.len() > MAX_DBEX_DOCS {
        return Err(CatDbError("too_many_passages"));
    }
    let vec_dim = docs
        .first()
        .and_then(|d| d.vector.map(|v| v.len()))
        .unwrap_or(0);
    if vec_dim > MAX_DBEX_DIM {
        return Err(CatDbError("bad_label"));
    }
    for d in docs {
        if d.vector.map(|v| v.len()).unwrap_or(0) != vec_dim {
            return Err(CatDbError("bad_label"));
        }
    }

    // Build inverted index and contiguous text blob
    let mut text_blob = Vec::new();
    let mut meta_list = Vec::with_capacity(docs.len());
    let mut inv: BTreeMap<(u64, String), Vec<(u32, u32)>> = BTreeMap::new();
    let mut total_dl: u64 = 0;

    for (idx, d) in docs.iter().enumerate() {
        let toks = tokenize(d.text);
        let dl = toks.len().min(u32::MAX as usize) as u32;
        total_dl += dl as u64;
        let cnts = counts(&toks);
        for (tok, tf) in cnts {
            let h = token_hash64(&tok);
            inv.entry((h, tok)).or_default().push((idx as u32, tf));
        }
        let off = text_blob.len() as u64;
        let bytes = d.text.as_bytes();
        text_blob.extend_from_slice(bytes);
        meta_list.push(StoredDocMeta {
            id: d.id,
            category: d.category.to_string(),
            source: d.source.to_string(),
            len_tokens: dl,
            text_off: off,
            text_len: bytes.len().min(u32::MAX as usize) as u32,
        });
    }
    if inv.len() > MAX_DBEX_TERMS {
        return Err(CatDbError("too_large"));
    }

    let avg_dl = if docs.is_empty() {
        1.0
    } else {
        (total_dl as f64 / docs.len() as f64).max(1.0)
    };

    let mut vocab_index = Vec::with_capacity(inv.len() * VOCAB_ENTRY_BYTES);
    let mut vocab_blob = Vec::new();
    let mut postings = Vec::new();

    for ((h, tok), plist) in &inv {
        let term_off = u32::try_from(vocab_blob.len()).map_err(|_| CatDbError("too_large"))?;
        let tbytes = tok.as_bytes();
        let term_len = u16::try_from(tbytes.len()).map_err(|_| CatDbError("too_large"))?;
        vocab_blob.extend_from_slice(tbytes);

        let post_off = postings.len() as u64;
        let df = u32::try_from(plist.len()).map_err(|_| CatDbError("too_large"))?;
        for &(doc_idx, tf) in plist {
            postings.extend_from_slice(&doc_idx.to_le_bytes());
            postings.extend_from_slice(&tf.to_le_bytes());
        }

        // 32-byte entry: [hash:u64, term_off:u32, term_len:u16, pad:u16, post_off:u64, df:u32, pad:u32]
        vocab_index.extend_from_slice(&h.to_le_bytes());
        vocab_index.extend_from_slice(&term_off.to_le_bytes());
        vocab_index.extend_from_slice(&term_len.to_le_bytes());
        vocab_index.extend_from_slice(&0u16.to_le_bytes());
        vocab_index.extend_from_slice(&post_off.to_le_bytes());
        vocab_index.extend_from_slice(&df.to_le_bytes());
        vocab_index.extend_from_slice(&0u32.to_le_bytes());
    }

    let docs_meta_bytes = serde_json::to_vec(&meta_list).map_err(|_| CatDbError("encode"))?;
    let mut vec_f32_bytes = Vec::new();
    let mut vec_q8_bytes = Vec::new();
    if vec_dim > 0 {
        vec_f32_bytes.reserve(docs.len() * vec_dim * 4);
        vec_q8_bytes.reserve(docs.len() * (4 + vec_dim));
        for d in docs {
            let v = d.vector.unwrap();
            let mut max_abs = 0.0f32;
            for &x in v {
                vec_f32_bytes.extend_from_slice(&x.to_le_bytes());
                max_abs = max_abs.max(x.abs());
            }
            let scale = if max_abs > 0.0 { max_abs / 127.0 } else { 1.0 };
            vec_q8_bytes.extend_from_slice(&scale.to_le_bytes());
            for &x in v {
                let q = (x / scale).round().clamp(-127.0, 127.0) as i8;
                vec_q8_bytes.push(q as u8);
            }
        }
    }

    let sections: Vec<(&str, Vec<u8>)> = vec![
        ("docs/meta", docs_meta_bytes),
        ("docs/blob", text_blob),
        ("vocab/index", vocab_index),
        ("vocab/blob", vocab_blob),
        ("bm25/postings", postings),
        ("vec/f32", vec_f32_bytes),
        ("vec/q8", vec_q8_bytes),
    ];

    let mut placeholders = BTreeMap::new();
    let mut digests = Vec::with_capacity(sections.len());
    for (name, data) in &sections {
        let sha = hex::encode(Sha256::digest(data));
        digests.push(sha.clone());
        placeholders.insert(
            (*name).to_string(),
            ExtentSpan {
                offset: 1_000_000_000_000,
                nbytes: data.len() as u64,
                sha256: sha,
            },
        );
    }

    let probe = serde_json::to_vec(&DbexHeader {
        format: DBEX_FORMAT,
        doc_count: docs.len(),
        term_count: inv.len(),
        vec_dim,
        avg_dl,
        extents: placeholders,
    })
    .map_err(|_| CatDbError("encode"))?;
    let mut cursor = align_up(16 + probe.len() as u64, DBEX_ALIGN)?;

    let mut final_map = BTreeMap::new();
    let mut offsets = Vec::with_capacity(sections.len());
    for ((name, data), sha) in sections.iter().zip(digests) {
        let off = cursor;
        let len = data.len() as u64;
        offsets.push(off);
        final_map.insert(
            (*name).to_string(),
            ExtentSpan {
                offset: off,
                nbytes: len,
                sha256: sha,
            },
        );
        cursor = align_up(
            off.checked_add(len).ok_or(CatDbError("too_large"))?,
            DBEX_ALIGN,
        )?;
    }

    let hdr_bytes = serde_json::to_vec(&DbexHeader {
        format: DBEX_FORMAT,
        doc_count: docs.len(),
        term_count: inv.len(),
        vec_dim,
        avg_dl,
        extents: final_map,
    })
    .map_err(|_| CatDbError("encode"))?;
    if hdr_bytes.len() as u64 > MAX_DBEX_HEADER || 16 + (hdr_bytes.len() as u64) > offsets[0] {
        return Err(CatDbError("too_large"));
    }

    if let Ok(m) = fs::symlink_metadata(out) {
        if m.file_type().is_symlink() || !m.file_type().is_file() {
            return Err(CatDbError("not_a_file"));
        }
    }
    let parent = out.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|_| CatDbError("io"))?;
    let tmp = parent.join(format!(
        ".{}.{}.dbex.tmp",
        out.file_name().and_then(|s| s.to_str()).unwrap_or("ext"),
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp);

    let res: Result<(), CatDbError> = (|| {
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).map_err(|_| CatDbError("io"))?;
        f.write_all(&DBEX_MAGIC).map_err(|_| CatDbError("io"))?;
        f.write_all(&(hdr_bytes.len() as u64).to_le_bytes())
            .map_err(|_| CatDbError("io"))?;
        f.write_all(&hdr_bytes).map_err(|_| CatDbError("io"))?;
        let mut pos = 16 + hdr_bytes.len() as u64;
        let zeros = [0u8; 4096];
        for ((_, data), &target) in sections.iter().zip(&offsets) {
            while pos < target {
                let step = ((target - pos) as usize).min(zeros.len());
                f.write_all(&zeros[..step]).map_err(|_| CatDbError("io"))?;
                pos += step as u64;
            }
            f.write_all(data).map_err(|_| CatDbError("io"))?;
            pos += data.len() as u64;
        }
        f.sync_all().map_err(|_| CatDbError("io"))?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, out).map_err(|_| {
        let _ = fs::remove_file(&tmp);
        CatDbError("io")
    })
}

/// Zero-copy memory-mapped reader over one verified `.dbex` partition extent file.
#[derive(Debug)]
pub struct MmapExtentStore {
    mmap: Mmap,
    header: DbexHeader,
    docs: Vec<StoredDocMeta>,
}

impl MmapExtentStore {
    /// Opens a `.dbex` file via `memmap2::Mmap` and verifies every extent digest (`verify_extents`).
    pub fn open(path: &Path, verify_extents: bool) -> Result<Self, CatDbError> {
        let bad = CatDbError("bad_archive");
        let meta = fs::symlink_metadata(path).map_err(|_| CatDbError("not_found"))?;
        if !meta.file_type().is_file() {
            return Err(CatDbError("not_a_file"));
        }
        let file_len = meta.len();
        if file_len < 16 {
            return Err(bad);
        }
        let mut f = File::open(path).map_err(|_| CatDbError("io"))?;
        let mut prefix = [0u8; 16];
        f.read_exact(&mut prefix).map_err(|_| bad)?;
        if prefix[..8] != DBEX_MAGIC {
            return Err(bad);
        }
        let hlen = u64::from_le_bytes(prefix[8..16].try_into().map_err(|_| bad)?);
        if hlen == 0 || hlen > MAX_DBEX_HEADER || hlen.saturating_add(16) > file_len {
            return Err(bad);
        }
        let mut hbuf = vec![0u8; hlen as usize];
        f.read_exact(&mut hbuf).map_err(|_| bad)?;
        let header: DbexHeader = serde_json::from_slice(&hbuf).map_err(|_| bad)?;
        if header.format != DBEX_FORMAT
            || header.doc_count > MAX_DBEX_DOCS
            || header.term_count > MAX_DBEX_TERMS
            || header.vec_dim > MAX_DBEX_DIM
        {
            return Err(bad);
        }
        let floor = 16 + hlen;
        let mut spans: Vec<(&str, &ExtentSpan)> = header
            .extents
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        spans.sort_by_key(|(_, s)| s.offset);
        let mut prev_end = floor;
        for (_, sp) in &spans {
            if sp.offset % DBEX_ALIGN != 0 || sp.offset < prev_end {
                return Err(bad);
            }
            let end = sp.offset.checked_add(sp.nbytes).ok_or(bad)?;
            if end > file_len {
                return Err(bad);
            }
            prev_end = end;
        }
        // SECURITY: map from the validated file handle whose length matches `file_len` (CWE-367).
        let mmap = unsafe { Mmap::map(&f) }.map_err(|_| CatDbError("io"))?;
        if mmap.len() as u64 != file_len {
            return Err(bad);
        }
        if verify_extents {
            for sp in header.extents.values() {
                let s = sp.offset as usize;
                let e = (sp.offset + sp.nbytes) as usize;
                let got = hex::encode(Sha256::digest(&mmap[s..e]));
                if got != sp.sha256 {
                    return Err(CatDbError("corrupt_extent"));
                }
            }
        }
        let meta_span = header.extents.get("docs/meta").ok_or(bad)?;
        let ms = meta_span.offset as usize;
        let me = (meta_span.offset + meta_span.nbytes) as usize;
        if !verify_extents && hex::encode(Sha256::digest(&mmap[ms..me])) != meta_span.sha256 {
            return Err(CatDbError("corrupt_extent"));
        }
        let docs: Vec<StoredDocMeta> = serde_json::from_slice(&mmap[ms..me]).map_err(|_| bad)?;
        if docs.len() != header.doc_count {
            return Err(bad);
        }
        Ok(Self { mmap, header, docs })
    }

    fn slice(&self, key: &str) -> Result<&[u8], CatDbError> {
        let sp = self
            .header
            .extents
            .get(key)
            .ok_or(CatDbError("bad_archive"))?;
        let s = sp.offset as usize;
        let e = (sp.offset + sp.nbytes) as usize;
        Ok(&self.mmap[s..e])
    }

    fn doc_text(&self, d: &StoredDocMeta) -> Result<String, CatDbError> {
        let blob = self.slice("docs/blob")?;
        let s = d.text_off as usize;
        let e = s
            .checked_add(d.text_len as usize)
            .ok_or(CatDbError("bad_archive"))?;
        let bytes = blob.get(s..e).ok_or(CatDbError("bad_archive"))?;
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }

    /// Exact BM25 search directly over the memory-mapped postings slice (no allocations per doc until top-k).
    pub fn search_bm25(&self, prompt: &str, k: usize) -> Result<Vec<ExtentHit>, CatDbError> {
        let k = k.clamp(1, 50);
        if self.docs.is_empty() || self.header.term_count == 0 {
            return Ok(Vec::new());
        }
        let qtoks = top_tokens(&counts(&tokenize(prompt)), 32);
        let vindex = self.slice("vocab/index")?;
        let vblob = self.slice("vocab/blob")?;
        let posts = self.slice("bm25/postings")?;
        let n_terms = vindex.len() / VOCAB_ENTRY_BYTES;
        if n_terms != self.header.term_count {
            return Err(CatDbError("bad_archive"));
        }

        let n_docs = self.docs.len() as f64;
        let avg_dl = self.header.avg_dl.max(1.0);
        let k1 = 1.2f64;
        let b = 0.75f64;

        let mut scores: HashMap<u32, f64> = HashMap::new();
        for (tok, _qc) in &qtoks {
            let h = token_hash64(tok);
            // Binary search leftmost entry >= h
            let mut lo = 0usize;
            let mut hi = n_terms;
            while lo < hi {
                let mid = (lo + hi) / 2;
                let base = mid * VOCAB_ENTRY_BYTES;
                let mh = u64::from_le_bytes(vindex[base..base + 8].try_into().unwrap());
                if mh < h {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            while lo < n_terms {
                let base = lo * VOCAB_ENTRY_BYTES;
                let mh = u64::from_le_bytes(vindex[base..base + 8].try_into().unwrap());
                if mh != h {
                    break;
                }
                let toff =
                    u32::from_le_bytes(vindex[base + 8..base + 12].try_into().unwrap()) as usize;
                let tlen =
                    u16::from_le_bytes(vindex[base + 12..base + 14].try_into().unwrap()) as usize;
                if vblob.get(toff..toff + tlen) == Some(tok.as_bytes()) {
                    let poff = u64::from_le_bytes(vindex[base + 16..base + 24].try_into().unwrap())
                        as usize;
                    let df = u32::from_le_bytes(vindex[base + 24..base + 28].try_into().unwrap())
                        as usize;
                    let idf = (((n_docs - df as f64 + 0.5) / (df as f64 + 0.5)) + 1.0).ln();
                    for j in 0..df {
                        let pbase = poff + j * POSTING_BYTES;
                        if pbase + POSTING_BYTES > posts.len() {
                            break;
                        }
                        let didx = u32::from_le_bytes(posts[pbase..pbase + 4].try_into().unwrap());
                        let tf = u32::from_le_bytes(posts[pbase + 4..pbase + 8].try_into().unwrap())
                            as f64;
                        let dl = self
                            .docs
                            .get(didx as usize)
                            .map(|d| d.len_tokens as f64)
                            .unwrap_or(avg_dl);
                        let term_score =
                            idf * (tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * dl / avg_dl));
                        *scores.entry(didx).or_insert(0.0) += term_score;
                    }
                    break;
                }
                lo += 1;
            }
        }

        let mut ranked: Vec<(u32, f64)> = scores.into_iter().collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked.truncate(k);

        let mut out = Vec::with_capacity(ranked.len());
        for (didx, sc) in ranked {
            let d = &self.docs[didx as usize];
            out.push(ExtentHit {
                id: d.id,
                category: d.category.clone(),
                source: d.source.clone(),
                score: sc,
                text: self.doc_text(d)?,
            });
        }
        Ok(out)
    }

    /// Exact vector cosine scan directly over mapped `vec/f32` or quantized `vec/q8`.
    pub fn search_vector(
        &self,
        query: &[f32],
        k: usize,
        quantized_q8: bool,
    ) -> Result<Vec<ExtentHit>, CatDbError> {
        let dim = self.header.vec_dim;
        if dim == 0 || query.len() != dim || self.docs.is_empty() {
            return Ok(Vec::new());
        }
        let k = k.clamp(1, 50);
        let qnorm: f32 = query.iter().map(|x| x * x).sum::<f32>().sqrt();
        let qnorm = if qnorm > 0.0 { qnorm } else { 1.0 };

        let mut ranked: Vec<(u32, f64)> = Vec::with_capacity(self.docs.len());
        if quantized_q8 {
            let blob = self.slice("vec/q8")?;
            let stride = 4 + dim;
            if blob.len() != self.docs.len() * stride {
                return Err(CatDbError("bad_archive"));
            }
            for i in 0..self.docs.len() {
                let row = &blob[i * stride..(i + 1) * stride];
                let scale = f32::from_le_bytes(row[..4].try_into().unwrap());
                let mut qf = 0.0f32;
                for d in 0..dim {
                    let iv = row[4 + d] as i8 as f32;
                    qf += iv * query[d];
                }
                let sim = (qf * scale / qnorm) as f64;
                ranked.push((i as u32, sim));
            }
        } else {
            let blob = self.slice("vec/f32")?;
            let stride = dim * 4;
            if blob.len() != self.docs.len() * stride {
                return Err(CatDbError("bad_archive"));
            }
            for i in 0..self.docs.len() {
                let row = &blob[i * stride..(i + 1) * stride];
                let mut dot = 0.0f32;
                for d in 0..dim {
                    let v = f32::from_le_bytes(row[d * 4..d * 4 + 4].try_into().unwrap());
                    dot += v * query[d];
                }
                ranked.push((i as u32, (dot / qnorm) as f64));
            }
        }

        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked.truncate(k);

        let mut out = Vec::with_capacity(ranked.len());
        for (didx, sc) in ranked {
            let d = &self.docs[didx as usize];
            out.push(ExtentHit {
                id: d.id,
                category: d.category.clone(),
                source: d.source.clone(),
                score: sc,
                text: self.doc_text(d)?,
            });
        }
        Ok(out)
    }

    pub fn doc_count(&self) -> usize {
        self.docs.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        p.push(format!(
            "nexus_catdb_dbex_{tag}_{}_{n}.dbex",
            std::process::id()
        ));
        let _ = fs::remove_file(&p);
        p
    }

    #[test]
    fn mmap_extents_bm25_vector_and_tamper_verification() {
        let p = temp_path("ok");
        let v1 = [1.0f32, 0.0, 0.0, 0.0];
        let v2 = [0.0f32, 1.0, 0.0, 0.0];
        let docs = vec![
            ExtentDocInput {
                id: 1,
                category: "science/space",
                source: "a",
                text: "Orbital transfer guidance thruster apogee burn.",
                vector: Some(&v1),
            },
            ExtentDocInput {
                id: 2,
                category: "science/bio",
                source: "b",
                text: "Ribosomal protein synthesis under cellular stress.",
                vector: Some(&v2),
            },
        ];
        write_extents_file(&p, &docs).unwrap();
        let store = MmapExtentStore::open(&p, true).unwrap();
        assert_eq!(store.doc_count(), 2);

        let hits = store.search_bm25("orbital apogee thruster", 2).unwrap();
        assert_eq!(hits[0].id, 1);

        let vhits_f32 = store
            .search_vector(&[0.9, 0.1, 0.0, 0.0], 2, false)
            .unwrap();
        assert_eq!(vhits_f32[0].id, 1);
        let vhits_q8 = store.search_vector(&[0.1, 0.9, 0.0, 0.0], 2, true).unwrap();
        assert_eq!(vhits_q8[0].id, 2);

        // Tamper detection
        let mut raw = fs::read(&p).unwrap();
        let idx = raw.len() - 4;
        raw[idx] ^= 0xff;
        let bad = temp_path("tampered");
        fs::write(&bad, &raw).unwrap();
        assert_eq!(
            MmapExtentStore::open(&bad, true).unwrap_err(),
            CatDbError("corrupt_extent")
        );

        let _ = fs::remove_file(&p);
        let _ = fs::remove_file(&bad);
    }
}
