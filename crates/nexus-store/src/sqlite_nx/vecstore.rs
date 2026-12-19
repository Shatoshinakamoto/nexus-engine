// =============================================================================
// File: crates/nexus-store/src/sqlite_nx/vecstore.rs
// Purpose: Embedded columnar vector fragment store with zero-copy memory-mapped IVF pages
//          (fourth mode CAP-244, "SEG 4" Spatial Engram embeddings). Instead of loading a whole
//          vector index into heap memory, vectors are written to one `.nxivf` fragment file:
//            header (64 B) | centroids (nlist x dims f32) | list directory (nlist x [off,count])
//            | inverted lists, each starting on a 64-byte boundary, rows = [id u64 | dims f32].
//          The file is opened with `memmap2` (read-only map); a query computes the distance to
//          the centroids, then scans only the `nprobe` nearest lists in place. Only those pages
//          are ever faulted in, and `search` reports exactly how many bytes it touched.
//          Index layout is IVF-Flat (exact f32 rows inside probed lists; no PQ codes).
// Inputs:  vectors + ids from the caller (build); a fragment file path chosen by the operator
//          (open: the file is untrusted bytes and fully bounds-checked); query vectors.
// Outputs: top-k (id, cosine) and touched-byte counts.
// Security controls:
//   - CWE-125 / CWE-190: every offset/count from the file is checked with checked arithmetic
//     against the mapped length before any slice is formed; dims <= 4,096; nlist <= 1<<20.
//   - CWE-400: k <= 1,000, nprobe <= nlist, k-means sample <= 20,000 rows.
//   - The map is read-only; a file truncated while mapped is an operator error documented in
//     docs/features/sqlite-nx.md (SIGBUS risk inherent to mmap; files are written then renamed).
// Dependencies: memmap2 (workspace, already in Cargo.lock).
// =============================================================================

use crate::StoreError;
use memmap2::Mmap;
use std::io::Write;
use std::path::Path;

pub const IVF_MAGIC: &[u8; 8] = b"NXIVF1\0\0";
const HEADER: usize = 64;
const ALIGN: usize = 64;
const MAX_DIMS: usize = 4096;
const MAX_NLIST: usize = 1 << 20;

fn align_up(x: usize) -> usize {
    x.div_ceil(ALIGN) * ALIGN
}

fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

fn normalize(v: &mut [f32]) {
    let n = dot(v, v).sqrt();
    if n > 0.0 {
        v.iter_mut().for_each(|x| *x /= n);
    }
}

/// Deterministic k-means (spherical: unit vectors, max inner product) on a sample.
fn kmeans(data: &[f32], dims: usize, nlist: usize, iters: usize, seed: u64) -> Vec<f32> {
    let n = data.len() / dims;
    let mut s = seed | 1;
    let mut rnd = |m: usize| {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        (s % m as u64) as usize
    };
    let sample: Vec<usize> = if n <= 20_000 {
        (0..n).collect()
    } else {
        (0..20_000).map(|_| rnd(n)).collect()
    };
    let mut cent: Vec<f32> = (0..nlist)
        .flat_map(|_| data[sample[rnd(sample.len())] * dims..][..dims].to_vec())
        .collect();
    for _ in 0..iters {
        let mut sums = vec![0f32; nlist * dims];
        let mut counts = vec![0usize; nlist];
        for &i in &sample {
            let v = &data[i * dims..(i + 1) * dims];
            let c = nearest(&cent, dims, v);
            counts[c] += 1;
            sums[c * dims..(c + 1) * dims]
                .iter_mut()
                .zip(v)
                .for_each(|(a, b)| *a += b);
        }
        for c in 0..nlist {
            if counts[c] == 0 {
                // Re-seed an empty cluster from a random sample row.
                let r = sample[rnd(sample.len())];
                cent[c * dims..(c + 1) * dims].copy_from_slice(&data[r * dims..(r + 1) * dims]);
            } else {
                let dst = &mut cent[c * dims..(c + 1) * dims];
                dst.copy_from_slice(&sums[c * dims..(c + 1) * dims]);
                normalize(dst);
            }
        }
    }
    cent
}

fn nearest(cent: &[f32], dims: usize, v: &[f32]) -> usize {
    let mut best = (0, f32::MIN);
    for (c, row) in cent.chunks_exact(dims).enumerate() {
        let d = dot(row, v);
        if d > best.1 {
            best = (c, d);
        }
    }
    best.0
}

/// Writes an `.nxivf` fragment. `vectors` is row-major (`ids.len()` rows of `dims`); rows are
/// L2-normalised so inner product = cosine.
pub fn build_ivf(
    path: &Path,
    ids: &[u64],
    vectors: &[f32],
    dims: usize,
    nlist: usize,
    seed: u64,
) -> Result<(), StoreError> {
    if dims == 0
        || dims > MAX_DIMS
        || nlist == 0
        || nlist > MAX_NLIST
        || vectors.len() != ids.len() * dims
        || ids.is_empty()
    {
        return Err(StoreError::Validation("bad IVF build arguments".into()));
    }
    if vectors.iter().any(|x| !x.is_finite()) {
        return Err(StoreError::Validation("vectors must be finite".into()));
    }
    let mut data = vectors.to_vec();
    data.chunks_exact_mut(dims).for_each(normalize);
    let nlist = nlist.min(ids.len());
    let cent = kmeans(&data, dims, nlist, 8, seed);
    let mut lists: Vec<Vec<usize>> = vec![Vec::new(); nlist];
    for (i, v) in data.chunks_exact(dims).enumerate() {
        lists[nearest(&cent, dims, v)].push(i);
    }
    let row = 8 + 4 * dims;
    let cent_off = HEADER;
    let dir_off = align_up(cent_off + nlist * dims * 4);
    let mut off = align_up(dir_off + nlist * 16);
    let mut dir = Vec::with_capacity(nlist);
    for l in &lists {
        dir.push((off as u64, l.len() as u64));
        off = align_up(off + l.len() * row);
    }
    let total = off;
    let mut buf = vec![0u8; total];
    buf[..8].copy_from_slice(IVF_MAGIC);
    buf[8..12].copy_from_slice(&(dims as u32).to_le_bytes());
    buf[12..16].copy_from_slice(&(nlist as u32).to_le_bytes());
    buf[16..24].copy_from_slice(&(ids.len() as u64).to_le_bytes());
    buf[24..32].copy_from_slice(&(cent_off as u64).to_le_bytes());
    buf[32..40].copy_from_slice(&(dir_off as u64).to_le_bytes());
    for (i, x) in cent.iter().enumerate() {
        buf[cent_off + 4 * i..cent_off + 4 * i + 4].copy_from_slice(&x.to_le_bytes());
    }
    for (c, (o, n)) in dir.iter().enumerate() {
        let p = dir_off + 16 * c;
        buf[p..p + 8].copy_from_slice(&o.to_le_bytes());
        buf[p + 8..p + 16].copy_from_slice(&n.to_le_bytes());
        for (j, &ri) in lists[c].iter().enumerate() {
            let at = *o as usize + j * row;
            buf[at..at + 8].copy_from_slice(&ids[ri].to_le_bytes());
            for (d, x) in data[ri * dims..(ri + 1) * dims].iter().enumerate() {
                buf[at + 8 + 4 * d..at + 12 + 4 * d].copy_from_slice(&x.to_le_bytes());
            }
        }
    }
    // Write to a temp name then rename, so a reader never maps a half-written file.
    let tmp = path.with_extension("nxivf.tmp");
    {
        let mut f = std::fs::File::create(&tmp)
            .map_err(|e| StoreError::Validation(format!("write: {}", e.kind())))?;
        f.write_all(&buf)
            .map_err(|e| StoreError::Validation(format!("write: {}", e.kind())))?;
        f.sync_all()
            .map_err(|e| StoreError::Validation(format!("sync: {}", e.kind())))?;
    }
    std::fs::rename(&tmp, path)
        .map_err(|e| StoreError::Validation(format!("rename: {}", e.kind())))?;
    Ok(())
}

/// A memory-mapped IVF fragment.
pub struct IvfIndex {
    map: Mmap,
    dims: usize,
    nlist: usize,
    n: u64,
    cent_off: usize,
    dir_off: usize,
}

/// Search result with the exact number of index bytes read.
#[derive(Debug, Clone, PartialEq)]
pub struct IvfSearch {
    pub hits: Vec<(u64, f32)>,
    pub touched_bytes: usize,
    pub lists_probed: usize,
}

fn rd_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn rd_u64(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}
fn rd_f32s(b: &[u8], o: usize, n: usize) -> impl Iterator<Item = f32> + '_ {
    b[o..o + 4 * n]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
}

impl IvfIndex {
    /// Maps and validates a fragment.
    ///
    /// # Security
    /// Bounds-checks the header, centroid block, directory and every list range (CWE-125/190).
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let bad = |m: &str| StoreError::Validation(format!("invalid .nxivf: {m}"));
        let f = std::fs::File::open(path)
            .map_err(|e| StoreError::Validation(format!("open: {}", e.kind())))?;
        // SAFETY: read-only map of a file written once and renamed into place (see header).
        let map = unsafe { Mmap::map(&f) }
            .map_err(|e| StoreError::Validation(format!("mmap: {}", e.kind())))?;
        if map.len() < HEADER || &map[..8] != IVF_MAGIC {
            return Err(bad("magic"));
        }
        let dims = rd_u32(&map, 8) as usize;
        let nlist = rd_u32(&map, 12) as usize;
        let n = rd_u64(&map, 16);
        let cent_off = usize::try_from(rd_u64(&map, 24)).map_err(|_| bad("offset"))?;
        let dir_off = usize::try_from(rd_u64(&map, 32)).map_err(|_| bad("offset"))?;
        if dims == 0 || dims > MAX_DIMS || nlist == 0 || nlist > MAX_NLIST {
            return Err(bad("dims"));
        }
        let cend = nlist
            .checked_mul(dims)
            .and_then(|x| x.checked_mul(4))
            .and_then(|x| x.checked_add(cent_off))
            .ok_or_else(|| bad("size"))?;
        let dend = nlist
            .checked_mul(16)
            .and_then(|x| x.checked_add(dir_off))
            .ok_or_else(|| bad("size"))?;
        if cend > map.len() || dend > map.len() || cent_off < HEADER {
            return Err(bad("bounds"));
        }
        let row = 8 + 4 * dims;
        let mut total = 0u64;
        for c in 0..nlist {
            let o = usize::try_from(rd_u64(&map, dir_off + 16 * c)).map_err(|_| bad("list"))?;
            let k = usize::try_from(rd_u64(&map, dir_off + 16 * c + 8)).map_err(|_| bad("list"))?;
            let end = k
                .checked_mul(row)
                .and_then(|x| x.checked_add(o))
                .ok_or_else(|| bad("list"))?;
            if end > map.len() || o % ALIGN != 0 {
                return Err(bad("list bounds"));
            }
            total += k as u64;
        }
        if total != n {
            return Err(bad("count"));
        }
        Ok(Self {
            map,
            dims,
            nlist,
            n,
            cent_off,
            dir_off,
        })
    }

    /// Number of vectors.
    pub fn len(&self) -> u64 {
        self.n
    }
    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }
    /// Size of the mapped file in bytes.
    pub fn file_bytes(&self) -> usize {
        self.map.len()
    }
    /// Start offsets of all inverted lists (for layout checks).
    pub fn list_offsets(&self) -> Vec<usize> {
        (0..self.nlist)
            .map(|c| rd_u64(&self.map, self.dir_off + 16 * c) as usize)
            .collect()
    }

    /// Top-k by cosine scanning the `nprobe` nearest lists in place.
    pub fn search(&self, q: &[f32], k: usize, nprobe: usize) -> Result<IvfSearch, StoreError> {
        if q.len() != self.dims || q.iter().any(|x| !x.is_finite()) {
            return Err(StoreError::Validation("query dims mismatch".into()));
        }
        let mut q = q.to_vec();
        normalize(&mut q);
        let k = k.clamp(1, 1000);
        let nprobe = nprobe.clamp(1, self.nlist);
        let mut cs: Vec<(usize, f32)> = (0..self.nlist)
            .map(|c| {
                (
                    c,
                    rd_f32s(&self.map, self.cent_off + 4 * c * self.dims, self.dims)
                        .zip(&q)
                        .map(|(a, b)| a * b)
                        .sum(),
                )
            })
            .collect();
        cs.sort_by(|a, b| b.1.total_cmp(&a.1));
        let mut touched = self.nlist * self.dims * 4 + self.nlist * 16 + HEADER;
        let row = 8 + 4 * self.dims;
        let mut hits: Vec<(u64, f32)> = Vec::new();
        for &(c, _) in cs.iter().take(nprobe) {
            let o = rd_u64(&self.map, self.dir_off + 16 * c) as usize;
            let cnt = rd_u64(&self.map, self.dir_off + 16 * c + 8) as usize;
            touched += cnt * row;
            for j in 0..cnt {
                let at = o + j * row;
                let id = rd_u64(&self.map, at);
                let s: f32 = rd_f32s(&self.map, at + 8, self.dims)
                    .zip(&q)
                    .map(|(a, b)| a * b)
                    .sum();
                hits.push((id, s));
            }
        }
        hits.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        hits.truncate(k);
        Ok(IvfSearch {
            hits,
            touched_bytes: touched,
            lists_probed: nprobe,
        })
    }
}
