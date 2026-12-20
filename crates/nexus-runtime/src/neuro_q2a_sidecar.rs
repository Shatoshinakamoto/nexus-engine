//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! NNS-9 part 2: the on-disk 2-bit expert sidecar (`.q2a`).
//!
//! Elastic precision (NNS-9, [`crate::neuro_elastic`]) runs cold routed experts from low-precision copies. For a
//! model whose experts are far larger than RAM (DeepSeek 671B: about 370 GB of `Q4_0` experts on a 96 GB PC) those
//! copies cannot live in RAM, and building them on the fly would read the full expert anyway. The sidecar stores
//! every routed expert once, as `Q2A` (3 bits per weight), in one file next to the model; a cold expert then reads
//! a third fewer bytes than its `Q4_0` original. The OS page cache decides which sidecar pages stay resident.
//!
//! Layout (little endian):
//!
//! ```text
//! 0     8   magic  b"NXQ2A\0v1"
//! 8     32  model identity (SHA-256, see `model_identity`)
//! 40    4   entry count N (at most MAX_ENTRIES)
//! 44    4   reserved, 0
//! 48    N * 88 entries: layer u32, expert u32, 3 x (offset u64, length u64) for gate, up, down, SHA-256 of the
//!             three ranges' bytes in that order
//! ..    32  SHA-256 of bytes 0 .. end of entries (the index digest)
//! ..        zero padding to a 4096-byte boundary, then the data
//! ```
//!
//! Trust boundary: the sidecar is a local file read at runtime, so it is untrusted input. On open the index digest,
//! the model identity, the entry count, every range (inside the file, after the index, no overlap with the header)
//! and every length (exactly the `Q2A` size of that projection's shape) are checked before any range is used
//! (`CWE-125`, `CWE-20`, `CWE-345`). The weight bytes themselves are not hashed at open (that would read the whole
//! file); `verify` does that on request. A sidecar whose weights were altered can change outputs but cannot read
//! outside its own mapping. The builder writes to a new `.partial` file (`create_new`, so it never follows or
//! overwrites an existing path, `CWE-59`) and renames it into place only when complete.
//!
//! Dependencies: `memmap2` (read-only mapping, already used for model files) and `sha2` (FIPS 180-4 SHA-256,
//! already a dependency). No new crates.

use std::collections::HashMap;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nexus_ollama::nexus_format::{NexusFile, NexusTensorDtype};
use sha2::{Digest, Sha256};

use crate::neuro_elastic::{ExpertCopy, Q2A_BLOCK_BYTES, Q2A_BLOCK_WEIGHTS};

/// File magic and format version.
pub const MAGIC: &[u8; 8] = b"NXQ2A\0v1";
/// Environment variable naming the sidecar to use when elastic precision is on.
pub const ENV_SIDECAR: &str = "NEXUS_NNS_ELASTIC_SIDECAR";
/// Largest entry count accepted (4M experts; the 671B has about 15k).
pub const MAX_ENTRIES: usize = 1 << 22;
const HEADER: usize = 48;
const ENTRY: usize = 88;
const ALIGN: usize = 4096;
/// Experts whose first bytes are sampled into the model identity.
const IDENTITY_SAMPLES: usize = 64;
const SAMPLE_BYTES: usize = 4096;

/// One converted expert: gate, up and down `Q2A` bytes, and the source bytes read.
type Converted = (Vec<u8>, Vec<u8>, Vec<u8>, u64);
/// Per expert: gate/up/down `(offset, length)` ranges and the SHA-256 of their bytes.
type Entry = ([(usize, usize); 3], [u8; 32]);

/// One routed expert of the model: layer, expert, and its gate/up/down tensor names, rows, cols and source type.
#[derive(Debug, Clone)]
pub struct ExpertSpec {
    /// Layer index.
    pub layer: usize,
    /// Expert index within the layer.
    pub expert: usize,
    /// Gate, up, down tensor names.
    pub names: [String; 3],
    /// `(rows, cols)` of each projection.
    pub shapes: [(usize, usize); 3],
    /// Source encoding (`Q8_0` or `Q4_0`, the same for all three).
    pub dtype: NexusTensorDtype,
}

impl ExpertSpec {
    /// The `Q2A` byte length of projection `i`.
    fn q2a_len(&self, i: usize) -> usize {
        let (r, c) = self.shapes[i];
        r * (c / Q2A_BLOCK_WEIGHTS) * Q2A_BLOCK_BYTES
    }
}

/// Lists every routed expert whose three projections are 2-D `Q8_0` or `Q4_0` (one type per expert) with a column
/// count that is a multiple of 32, in layer then expert order. Other experts are skipped (they run from the file).
pub fn routed_experts(file: &NexusFile) -> Vec<ExpertSpec> {
    let mut out = Vec::new();
    for l in &file.manifest().layers {
        let mut ids: Vec<usize> = l
            .tensors
            .keys()
            .filter_map(|r| {
                r.strip_prefix("expert.")?
                    .strip_suffix(".gate_proj")?
                    .parse()
                    .ok()
            })
            .collect();
        ids.sort_unstable();
        'experts: for e in ids {
            let mut names: [String; 3] = Default::default();
            let mut shapes = [(0usize, 0usize); 3];
            let mut dtype = None;
            for (i, p) in ["gate_proj", "up_proj", "down_proj"].iter().enumerate() {
                let Some(n) = l.tensors.get(&format!("expert.{e}.{p}")) else {
                    continue 'experts;
                };
                let Some(t) = file.tensor_entry(n) else {
                    continue 'experts;
                };
                if !matches!(t.dtype, NexusTensorDtype::Q8_0 | NexusTensorDtype::Q4_0)
                    || dtype.is_some_and(|d| d != t.dtype)
                    || t.shape.len() != 2
                    || t.shape[1] == 0
                    || !t.shape[1].is_multiple_of(Q2A_BLOCK_WEIGHTS)
                {
                    continue 'experts;
                }
                dtype = Some(t.dtype);
                names[i] = n.clone();
                shapes[i] = (t.shape[0], t.shape[1]);
            }
            if let Some(dtype) = dtype {
                out.push(ExpertSpec {
                    layer: l.index,
                    expert: e,
                    names,
                    shapes,
                    dtype,
                });
            }
        }
    }
    out
}

/// SHA-256 identity of a model's routed experts: every expert's layer, index, tensor names, type, shapes and byte
/// lengths, plus the first 4 KiB of the gate projection of up to 64 evenly spaced experts (so a different model
/// with the same layout does not match; reading all weights would take as long as the build).
///
/// # Errors
/// A tensor that cannot be read.
pub fn model_identity(file: &NexusFile, experts: &[ExpertSpec]) -> Result<[u8; 32], String> {
    let mut h = Sha256::new();
    h.update(b"NXQ2A-ID1");
    h.update((experts.len() as u64).to_le_bytes());
    for x in experts {
        h.update((x.layer as u64).to_le_bytes());
        h.update((x.expert as u64).to_le_bytes());
        h.update(x.dtype.as_str().as_bytes());
        for i in 0..3 {
            h.update((x.names[i].len() as u64).to_le_bytes());
            h.update(x.names[i].as_bytes());
            h.update((x.shapes[i].0 as u64).to_le_bytes());
            h.update((x.shapes[i].1 as u64).to_le_bytes());
        }
    }
    let step = experts.len().div_ceil(IDENTITY_SAMPLES).max(1);
    for x in experts.iter().step_by(step) {
        let e = file
            .tensor_entry(&x.names[0])
            .ok_or("sidecar: expert tensor missing")?;
        let b = file.tensor_bytes(e).map_err(|e| format!("sidecar: {e}"))?;
        h.update(&b[..b.len().min(SAMPLE_BYTES)]);
    }
    Ok(h.finalize().into())
}

/// Counters from a build.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct BuildReport {
    /// Experts written.
    pub experts: usize,
    /// Bytes of the source experts read.
    pub source_bytes: u64,
    /// Bytes of `Q2A` data written.
    pub sidecar_bytes: u64,
    /// Wall time, seconds.
    pub seconds: f64,
}

/// Builds the sidecar for `file` at `out`. Writes `<out>.partial` first and renames it to `out` when complete.
/// Experts are converted in parallel batches (one batch in memory at a time) and written in order; the source pages
/// of each batch are handed back to the OS after conversion where the platform allows, so the build does not fill
/// RAM with a model larger than RAM. `progress` is called after each batch with (experts done, total).
///
/// # Errors
/// `out` or the partial file already exists (never overwritten, `CWE-59`), a model with no eligible routed experts,
/// too many experts, an unreadable tensor, or an I/O error.
pub fn build(
    file: &NexusFile,
    out: &Path,
    mut progress: impl FnMut(usize, usize),
) -> Result<BuildReport, String> {
    use rayon::prelude::*;
    let t0 = std::time::Instant::now();
    if out.exists() {
        return Err("sidecar: the output already exists (refusing to overwrite)".into());
    }
    let experts = routed_experts(file);
    if experts.is_empty() {
        return Err("sidecar: the model has no routed Q8_0 / Q4_0 experts".into());
    }
    if experts.len() > MAX_ENTRIES {
        return Err("sidecar: too many experts".into());
    }
    let identity = model_identity(file, &experts)?;
    // Offsets follow from the shapes, so the index is known up front; only the per-entry digests come later.
    let index_end = HEADER + experts.len() * ENTRY;
    let data_start = (index_end + 32).div_ceil(ALIGN) * ALIGN;
    let mut offsets = Vec::with_capacity(experts.len());
    let mut at = data_start as u64;
    for x in &experts {
        let mut r = [(0u64, 0u64); 3];
        for (i, slot) in r.iter_mut().enumerate() {
            let len = x.q2a_len(i) as u64;
            *slot = (at, len);
            at = at.checked_add(len).ok_or("sidecar: size overflow")?;
        }
        offsets.push(r);
    }
    let partial = PathBuf::from(format!("{}.partial", out.display()));
    // SECURITY: create_new refuses an existing path or symlink, so the build never writes through a planted link
    // or over another file (CWE-59, CWE-367).
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&partial)
        .map_err(|e| format!("sidecar: cannot create the partial file: {e}"))?;
    let result = (|| -> Result<BuildReport, String> {
        let io = |e: std::io::Error| format!("sidecar: write failed: {e}");
        f.write_all(&vec![0u8; data_start]).map_err(io)?;
        let mut digests = Vec::with_capacity(experts.len());
        let mut report = BuildReport::default();
        let batch = rayon::current_num_threads().clamp(1, 32);
        for chunk in experts.chunks(batch) {
            let converted: Vec<Result<Converted, String>> = chunk
                .par_iter()
                .map(|x| {
                    let mut src = [&[][..]; 3];
                    for (i, s) in src.iter_mut().enumerate() {
                        let e = file
                            .tensor_entry(&x.names[i])
                            .ok_or("sidecar: expert tensor missing")?;
                        // SECURITY: mapped bytes, never a DRV-5 RAM copy; they are advised away below (CWE-119).
                        *s = file
                            .tensor_file_bytes(e)
                            .map_err(|e| format!("sidecar: {e}"))?;
                    }
                    let c = crate::neuro_elastic::build_copy(
                        x.dtype == NexusTensorDtype::Q8_0,
                        2,
                        src,
                    )?;
                    let read: u64 = src.iter().map(|s| s.len() as u64).sum();
                    // Hand the source pages back (only file-backed ones; RAM-held tensors would read back as
                    // zeros, CWE-119).
                    for (i, s) in src.iter().enumerate() {
                        if file
                            .tensor_entry(&x.names[i])
                            .is_some_and(|e| file.tensor_is_file_backed(e))
                        {
                            crate::neuro_elastic::release_pages(s);
                        }
                    }
                    Ok((c.gate().to_vec(), c.up().to_vec(), c.down().to_vec(), read))
                })
                .collect();
            for (x, c) in chunk.iter().zip(converted) {
                let (g, u, d, read) = c?;
                for (i, b) in [&g, &u, &d].iter().enumerate() {
                    if b.len() != x.q2a_len(i) {
                        return Err("sidecar: internal size mismatch".into());
                    }
                }
                let mut h = Sha256::new();
                for b in [&g, &u, &d] {
                    h.update(b);
                    f.write_all(b).map_err(io)?;
                }
                digests.push(<[u8; 32]>::from(h.finalize()));
                report.experts += 1;
                report.source_bytes += read;
                report.sidecar_bytes += (g.len() + u.len() + d.len()) as u64;
            }
            progress(report.experts, experts.len());
        }
        // Header and index, now that the digests are known.
        let mut head = Vec::with_capacity(index_end + 32);
        head.extend_from_slice(MAGIC);
        head.extend_from_slice(&identity);
        head.extend_from_slice(&(experts.len() as u32).to_le_bytes());
        head.extend_from_slice(&0u32.to_le_bytes());
        for ((x, r), dg) in experts.iter().zip(&offsets).zip(&digests) {
            head.extend_from_slice(&(x.layer as u32).to_le_bytes());
            head.extend_from_slice(&(x.expert as u32).to_le_bytes());
            for &(o, l) in r {
                head.extend_from_slice(&o.to_le_bytes());
                head.extend_from_slice(&l.to_le_bytes());
            }
            head.extend_from_slice(dg);
        }
        let idx: [u8; 32] = Sha256::digest(&head).into();
        head.extend_from_slice(&idx);
        f.seek(SeekFrom::Start(0)).map_err(io)?;
        f.write_all(&head).map_err(io)?;
        f.sync_all().map_err(io)?;
        report.seconds = t0.elapsed().as_secs_f64();
        Ok(report)
    })();
    drop(f);
    match result {
        Ok(r) => {
            if out.exists() {
                let _ = std::fs::remove_file(&partial);
                return Err(
                    "sidecar: the output appeared during the build (refusing to overwrite)".into(),
                );
            }
            std::fs::rename(&partial, out).map_err(|e| format!("sidecar: rename failed: {e}"))?;
            Ok(r)
        }
        Err(e) => {
            // Only our own partial file is removed; it was created with create_new above.
            let _ = std::fs::remove_file(&partial);
            Err(e)
        }
    }
}

/// An open, validated sidecar.
pub struct Q2aSidecar {
    map: Arc<memmap2::Mmap>,
    entries: HashMap<(usize, usize), Entry>,
    /// Path it was opened from (for messages).
    pub path: PathBuf,
}

impl std::fmt::Debug for Q2aSidecar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Q2aSidecar")
            .field("path", &self.path)
            .field("experts", &self.entries.len())
            .finish()
    }
}

impl Q2aSidecar {
    /// Opens and validates `path` against `file` (see the module docs for every check).
    ///
    /// # Errors
    /// Not a regular file, wrong magic or digest, another model, or any range or length that does not match.
    pub fn open(path: &Path, file: &NexusFile) -> Result<Self, String> {
        // SECURITY: symlink_metadata, so a link is refused rather than followed to another file (CWE-59).
        let meta =
            std::fs::symlink_metadata(path).map_err(|_| "sidecar: file not found".to_string())?;
        if !meta.file_type().is_file() {
            return Err("sidecar: not a regular file".into());
        }
        let f = std::fs::File::open(path).map_err(|e| format!("sidecar: cannot open: {e}"))?;
        // SAFETY of the mapping: read-only; the engine never writes it. Another process truncating the file while
        // it is mapped could fault, as with model files; the sidecar is the operator's own local file.
        let map =
            unsafe { memmap2::Mmap::map(&f) }.map_err(|e| format!("sidecar: cannot map: {e}"))?;
        let len = map.len();
        if len < HEADER + 32 || &map[..8] != MAGIC {
            return Err("sidecar: not a NEXUS Q2A sidecar (bad magic)".into());
        }
        let n = u32::from_le_bytes(map[40..44].try_into().unwrap_or_default()) as usize;
        if n == 0 || n > MAX_ENTRIES {
            return Err("sidecar: bad entry count".into());
        }
        let index_end = HEADER + n * ENTRY;
        let data_start = (index_end + 32).div_ceil(ALIGN) * ALIGN;
        if len < data_start {
            return Err("sidecar: truncated index".into());
        }
        // SECURITY: the index digest covers the header and every entry, so a damaged or edited index is refused
        // before any of its ranges is used (CWE-345).
        let want: [u8; 32] = Sha256::digest(&map[..index_end]).into();
        if map[index_end..index_end + 32] != want {
            return Err("sidecar: index digest mismatch (damaged or edited)".into());
        }
        let experts = routed_experts(file);
        let by_key: HashMap<(usize, usize), &ExpertSpec> =
            experts.iter().map(|x| ((x.layer, x.expert), x)).collect();
        if map[8..40] != model_identity(file, &experts)? {
            return Err("sidecar: built for another model".into());
        }
        let rd64 = |o: usize| u64::from_le_bytes(map[o..o + 8].try_into().unwrap_or_default());
        let mut entries = HashMap::with_capacity(n);
        for k in 0..n {
            let e = HEADER + k * ENTRY;
            let layer = u32::from_le_bytes(map[e..e + 4].try_into().unwrap_or_default()) as usize;
            let expert =
                u32::from_le_bytes(map[e + 4..e + 8].try_into().unwrap_or_default()) as usize;
            let spec = by_key
                .get(&(layer, expert))
                .ok_or("sidecar: entry for an expert the model does not have")?;
            let mut r = [(0usize, 0usize); 3];
            for (i, slot) in r.iter_mut().enumerate() {
                let o = rd64(e + 8 + i * 16);
                let l = rd64(e + 16 + i * 16);
                let (o, l) = (
                    usize::try_from(o).map_err(|_| "sidecar: bad offset")?,
                    usize::try_from(l).map_err(|_| "sidecar: bad length")?,
                );
                // SECURITY: every range after the index, inside the file, and exactly the Q2A size of its
                // projection, so a kernel never reads past a matrix (CWE-125).
                if o < data_start
                    || o.checked_add(l).is_none_or(|end| end > len)
                    || l != spec.q2a_len(i)
                {
                    return Err("sidecar: range outside the file or of the wrong size".into());
                }
                *slot = (o, l);
            }
            let mut dg = [0u8; 32];
            dg.copy_from_slice(&map[e + 56..e + 88]);
            if entries.insert((layer, expert), (r, dg)).is_some() {
                return Err("sidecar: duplicate entry".into());
            }
        }
        Ok(Self {
            map: Arc::new(map),
            entries,
            path: path.to_path_buf(),
        })
    }

    /// Number of experts in the sidecar.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when the sidecar holds no experts (never, for a validated file).
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// True when the sidecar holds `(layer, expert)`.
    pub fn has(&self, layer: usize, expert: usize) -> bool {
        self.entries.contains_key(&(layer, expert))
    }

    /// The `Q2A` copy of `(layer, expert)`, viewing the mapping, if the sidecar has it.
    pub fn copy(&self, layer: usize, expert: usize) -> Option<ExpertCopy> {
        let (r, _) = self.entries.get(&(layer, expert))?;
        ExpertCopy::mapped(Arc::clone(&self.map), *r).ok()
    }

    /// Hashes every expert's bytes and compares with the index (reads the whole file). Returns the experts that
    /// do not match (empty = intact).
    pub fn verify(&self) -> Vec<(usize, usize)> {
        let mut bad: Vec<(usize, usize)> = self
            .entries
            .iter()
            .filter(|(_, (r, dg))| {
                let mut h = Sha256::new();
                for &(o, l) in r {
                    h.update(&self.map[o..o + l]);
                }
                <[u8; 32]>::from(h.finalize()) != *dg
            })
            .map(|(k, _)| *k)
            .collect();
        bad.sort_unstable();
        bad
    }
}

/// Opens the sidecar `NEXUS_NNS_ELASTIC_SIDECAR` names, if set. Never fails a model load: a missing, damaged or
/// mismatched file prints one warning and elastic precision builds copies in RAM as before (fail safe).
pub fn from_env(file: &NexusFile) -> Option<Arc<Q2aSidecar>> {
    let p = std::env::var_os(ENV_SIDECAR)?;
    if p.is_empty() {
        return None;
    }
    match Q2aSidecar::open(Path::new(&p), file) {
        Ok(s) => {
            eprintln!(
                "[nexus-runtime] elastic sidecar: {} experts at 2 bits",
                s.len()
            );
            Some(Arc::new(s))
        }
        Err(e) => {
            eprintln!("[nexus-runtime] {ENV_SIDECAR}: {e}; the sidecar is not used");
            None
        }
    }
}
