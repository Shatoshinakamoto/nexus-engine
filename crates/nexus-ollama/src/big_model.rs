// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-ollama/src/big_model.rs
// Purpose: Real sliced loading and sliced fusing for models far larger than
//          RAM (the 600B-class `.nxm` run, 2026-11-29). Until this module the
//          "slice swarm" in `nexus-runtime::fourth_mode` only did budget
//          arithmetic and never touched weights; this module reads the actual
//          tensors in bounded slices.
//
//          1. `ShardSet`   - opens a split GGUF (`*-00001-of-0000N.gguf`) or the
//                            linked GGUF file-set inside a `.nxm` v2.1 composite
//                            and builds one tensor index across the shards.
//          2. `plan_slices`- groups tensors into forward-order slices (head,
//                            per-layer core, per-layer MoE expert groups, tail)
//                            under a byte cap; oversized tensors are split
//                            along their outermost dimension (rows / experts).
//          3. `run_slices` - loads every slice with positional reads into owned
//                            buffers under a RAM budget, SHA-256s each one,
//                            decodes a sample (or all) of its weights, and
//                            re-sizes slices at run time when measured free
//                            RAM drops (dynamic slicing). Several sweeps check
//                            coverage and determinism.
//          4. `fuse_shard_sets` - streams a linear / SLERP weight merge of two
//                            same-architecture GGUF shard sets chunk by chunk,
//                            re-quantizes, and writes a GGUF shard set with the
//                            first parent's metadata, measuring fidelity.
//
// Inputs/Outputs: Untrusted GGUF shards and `.nxm` composites on disk in;
//                 JSON reports and fused GGUF shards out.
// Trust Boundaries: Model files are untrusted bytes. Every header is parsed by
//                   the bounds-checked `GgufFile` reader; every range used here
//                   is re-checked against the tensor and file lengths.
// Security Controls:
//   - CWE-125 / CWE-190: checked arithmetic and explicit range checks on every
//     offset, split and buffer (NIST SI-10, ASVS V5.1).
//   - CWE-400 / CWE-770: a hard RAM budget gates every buffer; allocations use
//     `try_reserve_exact` so an oversized request fails closed instead of
//     aborting; worker counts and chunk sizes are bounded (NIST SC-6).
//   - CWE-22: composite members are resolved only through the composite
//     store's approved-root confinement (`resolve_confined_link`).
//   - CWE-345 / FIPS 180-4: each loaded slice and each written shard is
//     SHA-256 hashed; shard byte lengths are checked against the composite's
//     declared member lengths before any read.
//   - CWE-73: fuse output paths are fixed names inside a caller-given,
//     freshly created directory; existing files are never overwritten.
// Dependencies: std, `sha2` (FIPS 180-4 SHA-256), `serde`/`serde_json`,
//               `crate::gguf`, `crate::quant`, `crate::composite_v21`.
//               No new crates; memory probing uses two kernel32 calls on
//               Windows and `/proc` on Linux.
// =============================================================================

use crate::composite_v21::{open_composite, ComponentStore};
use crate::error::{fmt_err, Error, Result};
use crate::gguf::GgufFile;
use crate::quant::{dequantize, f32_to_f16, quantize_q4_0, quantize_q8_0, GgmlType};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Most shards accepted in one split set (`CWE-400`).
pub const MAX_SHARDS: usize = 4096;
/// Most workers a run or fuse may start (`CWE-400`).
pub const MAX_WORKERS: usize = 64;
/// Smallest slice cap accepted (1 MiB): smaller caps only add overhead.
pub const MIN_SLICE_BYTES: u64 = 1 << 20;
/// Elements decoded per part in the default spot check.
pub const DEFAULT_SPOT_ELEMENTS: usize = 65_536;

// =============================================================================
// 1. Memory probe
// =============================================================================

/// One reading of system and process memory.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct MemSample {
    /// Physical RAM installed, bytes. On Linux the limit of the container or service, when that is smaller (`BML-15`).
    pub total_phys: u64,
    /// Physical RAM the OS reports as available now, bytes. On Linux never more than is left below that limit.
    pub avail_phys: u64,
    /// This process's private committed bytes (Windows `PagefileUsage`,
    /// Linux `VmRSS`); file-backed mapped pages are not counted on Windows.
    pub process_private: u64,
    /// Peak of `process_private` so far (Windows `PeakPagefileUsage`, Linux `VmHWM`).
    pub process_private_peak: u64,
    /// DRV-9: private memory the OS can still hand out before allocations fail: Windows commit still available
    /// (`ullAvailPageFile`, RAM plus page file), Linux `MemAvailable + SwapFree`. 0 = unknown.
    #[serde(default)]
    pub commit_avail: u64,
    /// DRV-9: private memory the whole machine has committed now (Windows commit charge, `ullTotalPageFile -
    /// ullAvailPageFile`; Linux `Committed_AS`). RAM above this is held only by file cache and mapped files,
    /// which the OS can drop without writing to the page file. 0 = unknown.
    #[serde(default)]
    pub commit_used: u64,
}

#[cfg(windows)]
mod memsys {
    //! Two read-only kernel32 queries. They write only into the caller's
    //! correctly sized, zero-initialised struct.
    #[repr(C)]
    #[allow(non_snake_case)]
    struct MemoryStatusEx {
        dwLength: u32,
        dwMemoryLoad: u32,
        ullTotalPhys: u64,
        ullAvailPhys: u64,
        ullTotalPageFile: u64,
        ullAvailPageFile: u64,
        ullTotalVirtual: u64,
        ullAvailVirtual: u64,
        ullAvailExtendedVirtual: u64,
    }
    #[repr(C)]
    #[allow(non_snake_case)]
    struct ProcessMemoryCounters {
        cb: u32,
        PageFaultCount: u32,
        PeakWorkingSetSize: usize,
        WorkingSetSize: usize,
        QuotaPeakPagedPoolUsage: usize,
        QuotaPagedPoolUsage: usize,
        QuotaPeakNonPagedPoolUsage: usize,
        QuotaNonPagedPoolUsage: usize,
        PagefileUsage: usize,
        PeakPagefileUsage: usize,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(buf: *mut MemoryStatusEx) -> i32;
        fn GetCurrentProcess() -> isize;
        fn K32GetProcessMemoryInfo(h: isize, p: *mut ProcessMemoryCounters, cb: u32) -> i32;
    }

    pub fn sample() -> super::MemSample {
        let mut out = super::MemSample::default();
        // SAFETY: the struct is repr(C), matches MEMORYSTATUSEX, and dwLength is set
        // as the API requires; the call only writes inside it.
        unsafe {
            let mut ms: MemoryStatusEx = std::mem::zeroed();
            ms.dwLength = std::mem::size_of::<MemoryStatusEx>() as u32;
            if GlobalMemoryStatusEx(&mut ms) != 0 {
                out.total_phys = ms.ullTotalPhys;
                out.avail_phys = ms.ullAvailPhys;
                out.commit_avail = ms.ullAvailPageFile;
                out.commit_used = ms.ullTotalPageFile.saturating_sub(ms.ullAvailPageFile);
            }
            let mut pc: ProcessMemoryCounters = std::mem::zeroed();
            let cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
            pc.cb = cb;
            // SAFETY: the pseudo-handle from GetCurrentProcess needs no close.
            if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pc, cb) != 0 {
                out.process_private = pc.PagefileUsage as u64;
                out.process_private_peak = pc.PeakPagefileUsage as u64;
            }
        }
        out
    }
}

#[cfg(not(windows))]
mod memsys {
    fn kib(text: &str, key: &str) -> u64 {
        text.lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .map(|k| k.saturating_mul(1024))
            .unwrap_or(0)
    }
    pub fn sample() -> super::MemSample {
        if cfg!(target_os = "macos") {
            // macOS has no /proc: without this the paging guard saw 0 bytes installed and never held a load back.
            let (total_phys, avail_phys) = crate::mac_memory::probe().unwrap_or_default();
            return super::MemSample {
                total_phys,
                avail_phys,
                ..Default::default()
            };
        }
        let mi = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let st = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        // BML-15: a container or a service may use less than the computer has.
        let (total_phys, avail_phys) =
            crate::memory_limit::within_limits(kib(&mi, "MemTotal:"), kib(&mi, "MemAvailable:"));
        super::MemSample {
            total_phys,
            avail_phys,
            process_private: kib(&st, "VmRSS:"),
            process_private_peak: kib(&st, "VmHWM:"),
            commit_avail: avail_phys.saturating_add(kib(&mi, "SwapFree:")),
            commit_used: kib(&mi, "Committed_AS:"),
        }
    }
}

/// Reads current system and process memory (see [`MemSample`]).
pub fn mem_sample() -> MemSample {
    memsys::sample()
}

// =============================================================================
// 2. Shard sets
// =============================================================================

/// Where one tensor lives inside a shard set.
#[derive(Debug, Clone)]
pub struct TensorRef {
    pub shard: usize,
    pub index: usize,
}

/// An opened split GGUF with one tensor index across all shards.
pub struct ShardSet {
    pub paths: Vec<PathBuf>,
    pub shards: Vec<GgufFile>,
    /// Tensors in file order (shard 0 first).
    pub order: Vec<TensorRef>,
    by_name: BTreeMap<String, usize>,
}

/// Parses `<stem>-00001-of-00009.gguf` into (`stem`, index, total).
pub fn parse_split_name(name: &str) -> Option<(String, usize, usize)> {
    let base = name.strip_suffix(".gguf")?;
    // "-NNNNN-of-NNNNN" is exactly 15 characters.
    if base.len() < 16 || !base.is_char_boundary(base.len() - 15) {
        return None;
    }
    let (stem, tail) = base.split_at(base.len() - 15);
    let b = tail.as_bytes();
    if b[0] != b'-' || &tail[6..10] != "-of-" {
        return None;
    }
    let idx: usize = tail[1..6].parse().ok()?;
    let total: usize = tail[10..15].parse().ok()?;
    if idx == 0 || total == 0 || idx > total {
        return None;
    }
    Some((stem.to_string(), idx, total))
}

impl ShardSet {
    /// Opens a single `.gguf` or, when the name follows the split convention,
    /// every sibling shard of the set. All shards must exist, agree on
    /// `split.count`, and carry their own `split.no`.
    pub fn open(path: &Path) -> Result<Self> {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| Error::Format("model path has no UTF-8 file name".into()))?;
        let paths = match parse_split_name(name) {
            Some((stem, _, total)) => {
                if total > MAX_SHARDS {
                    return fmt_err(format!(
                        "split set declares {total} shards (max {MAX_SHARDS})"
                    ));
                }
                let dir = path.parent().unwrap_or_else(|| Path::new("."));
                (1..=total)
                    .map(|i| dir.join(format!("{stem}-{i:05}-of-{total:05}.gguf")))
                    .collect::<Vec<_>>()
            }
            None => vec![path.to_path_buf()],
        };
        Self::open_paths(paths)
    }

    /// Splits the set into its shard paths and opened files, in shard order.
    pub fn into_parts(self) -> (Vec<PathBuf>, Vec<GgufFile>) {
        (self.paths, self.shards)
    }

    /// Opens an explicit, ordered list of shard paths.
    pub fn open_paths(paths: Vec<PathBuf>) -> Result<Self> {
        if paths.is_empty() || paths.len() > MAX_SHARDS {
            return fmt_err(format!(
                "shard count {} outside 1..={MAX_SHARDS}",
                paths.len()
            ));
        }
        let mut shards = Vec::with_capacity(paths.len());
        for p in &paths {
            if !p.is_file() {
                return Err(Error::NotFound(format!("shard missing: {}", p.display())));
            }
            shards.push(GgufFile::open(p)?);
        }
        let total = shards.len() as u64;
        if total > 1 {
            for (i, s) in shards.iter().enumerate() {
                let count = s.get_meta("split.count").and_then(|v| v.as_u64());
                let no = s.get_meta("split.no").and_then(|v| v.as_u64());
                if count != Some(total) || no != Some(i as u64) {
                    return fmt_err(format!(
                        "shard {} declares split.no={no:?} split.count={count:?}; expected {i} of {total}",
                        paths[i].display()
                    ));
                }
            }
        }
        let mut order = Vec::new();
        let mut by_name = BTreeMap::new();
        for (si, s) in shards.iter().enumerate() {
            for (ti, t) in s.tensors.iter().enumerate() {
                if by_name.insert(t.name.clone(), order.len()).is_some() {
                    return fmt_err(format!("tensor '{}' appears in two shards", t.name));
                }
                order.push(TensorRef {
                    shard: si,
                    index: ti,
                });
            }
        }
        Ok(Self {
            paths,
            shards,
            order,
            by_name,
        })
    }

    /// Opens the GGUF file-set (or single GGUF) of a `backbone` component (the
    /// first one, or the one whose id is `component`) of
    /// a `.nxm` v2.1 composite whose blob is stored in `linked` mode.
    ///
    /// Security: member paths resolve only through the store's approved roots
    /// (`CWE-22`); each member's on-disk length must equal the length the
    /// signed/digested directory declares (`CWE-345`). Full digests are left to
    /// `composite-verify --verify-linked`, which streams every byte.
    pub fn open_from_composite(
        nxm: &Path,
        store: &ComponentStore,
        component: Option<&str>,
    ) -> Result<Self> {
        let opened = open_composite(nxm)?;
        let ident = &opened.directory.identity;
        let comp = ident
            .components
            .iter()
            .find(|c| {
                matches!(c.role.as_str(), "backbone" | "llm")
                    && c.format.eq_ignore_ascii_case("gguf")
                    && component.is_none_or(|id| c.id == id)
            })
            .ok_or_else(|| Error::NotFound("composite has no backbone/gguf component".into()))?;
        let blob = ident
            .blobs
            .iter()
            .find(|b| b.sha256 == comp.blob_sha256)
            .ok_or_else(|| Error::Format("component blob missing from identity".into()))?;
        let loc = opened
            .directory
            .location
            .blob_locations
            .iter()
            .find(|l| l.sha256 == comp.blob_sha256)
            .ok_or_else(|| Error::Format("component blob has no location".into()))?;
        if loc.storage_mode != "linked" {
            return Err(Error::Unsupported(format!(
                "slicing reads linked GGUF components; this one is '{}'",
                loc.storage_mode
            )));
        }
        let alias = loc
            .root_alias
            .as_deref()
            .ok_or_else(|| Error::Format("linked blob has no root_alias".into()))?;
        let mut members: Vec<(String, u64)> = match &blob.members {
            Some(ms) => ms
                .iter()
                .map(|m| {
                    m.byte_len
                        .parse::<u64>()
                        .map(|n| (m.rel_name.clone(), n))
                        .map_err(|_| Error::Format("member byte_len is not numeric".into()))
                })
                .collect::<Result<_>>()?,
            None => {
                let rel = loc
                    .rel_path_hint
                    .clone()
                    .ok_or_else(|| Error::Format("linked blob has no rel_path_hint".into()))?;
                let n = blob
                    .byte_len
                    .parse::<u64>()
                    .map_err(|_| Error::Format("blob byte_len is not numeric".into()))?;
                vec![(rel, n)]
            }
        };
        members.sort_by(|a, b| a.0.cmp(&b.0));
        let mut paths = Vec::with_capacity(members.len());
        for (rel, declared) in &members {
            // SECURITY: confined resolution refuses traversal and symlink escape (CWE-22).
            let p = store.resolve_confined_link(alias, rel)?;
            let actual = std::fs::metadata(&p)?.len();
            if actual != *declared {
                return Err(Error::Digest {
                    what: format!("length of linked member {rel}"),
                    expected: declared.to_string(),
                    actual: actual.to_string(),
                });
            }
            paths.push(p);
        }
        Self::open_paths(paths)
    }

    /// Tensor metadata for an order index.
    pub fn info(&self, r: &TensorRef) -> &crate::gguf::GgufTensorInfo {
        &self.shards[r.shard].tensors[r.index]
    }

    /// Looks a tensor up by name.
    pub fn find(&self, name: &str) -> Option<&TensorRef> {
        self.by_name.get(name).map(|&i| &self.order[i])
    }

    /// Architecture string from shard 0 (`general.architecture`).
    pub fn architecture(&self) -> String {
        self.shards[0]
            .architecture()
            .unwrap_or("unknown")
            .to_string()
    }

    /// Sum of all tensor element counts.
    pub fn total_params(&self) -> u64 {
        self.order
            .iter()
            .map(|r| self.info(r).num_elements as u64)
            .sum()
    }

    /// Sum of all tensor payload bytes.
    pub fn total_tensor_bytes(&self) -> u64 {
        self.order
            .iter()
            .map(|r| self.info(r).byte_len as u64)
            .sum()
    }

    /// Sum of shard file sizes.
    pub fn total_file_bytes(&self) -> u64 {
        self.shards.iter().map(|s| s.file_size).sum()
    }
}

// =============================================================================
// 3. Slice planning
// =============================================================================

/// One contiguous byte range of one tensor.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlicePart {
    pub tensor: String,
    pub shard: usize,
    pub ggml_type: String,
    /// Absolute byte offset of this range in the shard file.
    pub abs_offset: u64,
    pub byte_len: u64,
    /// Elements covered by this range.
    pub elements: u64,
    /// Row length in elements (`ne0`), so a range can be split on row bounds.
    pub row_elements: u64,
}

/// A unit of loading: parts that a sliced forward pass would need together.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SliceSpec {
    pub id: usize,
    /// `head`, `blk.N.core`, `blk.N.experts[a..b)`, `tail`, or a split suffix.
    pub group: String,
    pub layer: Option<u32>,
    pub parts: Vec<SlicePart>,
    pub bytes: u64,
    pub params: u64,
}

/// The full plan in forward order.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlicePlan {
    pub architecture: String,
    pub shards: usize,
    pub tensors: usize,
    pub layers: u32,
    pub total_params: u64,
    pub total_tensor_bytes: u64,
    pub max_slice_bytes: u64,
    pub slices: Vec<SliceSpec>,
}

/// Per layer: core parts, and expert parts with their expert count.
type LayerParts = (Vec<SlicePart>, Vec<(SlicePart, u64)>);

fn layer_of(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("blk.")?;
    rest.split('.').next()?.parse().ok()
}

fn is_tail(name: &str) -> bool {
    name.starts_with("output.") || name.starts_with("output_norm.") || name == "output"
}

/// Builds a whole-tensor part, with checked row geometry.
fn whole_part(set: &ShardSet, r: &TensorRef) -> Result<SlicePart> {
    let t = set.info(r);
    let row = *t.ggml_dims.first().unwrap_or(&1) as u64;
    if row == 0 || !(t.num_elements as u64).is_multiple_of(row) {
        return fmt_err(format!("tensor '{}' has an invalid row length", t.name));
    }
    Ok(SlicePart {
        tensor: t.name.clone(),
        shard: r.shard,
        ggml_type: t.dtype_name.clone(),
        abs_offset: t.abs_offset,
        byte_len: t.byte_len as u64,
        elements: t.num_elements as u64,
        row_elements: row,
    })
}

/// Splits `p` at `rows` rows from its start. Rows are whole quant blocks, so
/// both halves stay decodable.
fn split_part_rows(p: &SlicePart, rows: u64) -> Result<(SlicePart, SlicePart)> {
    let total_rows = p.elements / p.row_elements;
    if rows == 0 || rows >= total_rows {
        return fmt_err("split point outside the part");
    }
    // SECURITY: exact division checked so no range covers half a quant block (CWE-125).
    if !p.byte_len.is_multiple_of(total_rows) {
        return fmt_err(format!("tensor '{}' rows are not byte-aligned", p.tensor));
    }
    let row_bytes = p.byte_len / total_rows;
    let a_bytes = row_bytes
        .checked_mul(rows)
        .ok_or_else(|| Error::Format("split overflow".into()))?;
    let mut a = p.clone();
    let mut b = p.clone();
    a.byte_len = a_bytes;
    a.elements = rows * p.row_elements;
    b.abs_offset = p.abs_offset + a_bytes;
    b.byte_len = p.byte_len - a_bytes;
    b.elements = p.elements - a.elements;
    Ok((a, b))
}

/// Cuts a part into pieces no larger than `cap` bytes (at least one row each).
fn chop_part(p: SlicePart, cap: u64) -> Result<Vec<SlicePart>> {
    if p.byte_len <= cap {
        return Ok(vec![p]);
    }
    let total_rows = p.elements / p.row_elements;
    if total_rows == 0 || !p.byte_len.is_multiple_of(total_rows) {
        return fmt_err(format!("tensor '{}' rows are not byte-aligned", p.tensor));
    }
    let row_bytes = p.byte_len / total_rows;
    if row_bytes > cap {
        return fmt_err(format!(
            "one row of '{}' is {row_bytes} bytes, above the {cap}-byte slice cap",
            p.tensor
        ));
    }
    let rows_per = (cap / row_bytes).max(1);
    let mut out = Vec::new();
    let mut rest = p;
    while rest.elements / rest.row_elements > rows_per {
        let (a, b) = split_part_rows(&rest, rows_per)?;
        out.push(a);
        rest = b;
    }
    out.push(rest);
    Ok(out)
}

fn push_packed(
    slices: &mut Vec<SliceSpec>,
    group: &str,
    layer: Option<u32>,
    parts: Vec<SlicePart>,
    cap: u64,
) -> Result<()> {
    let mut cur: Vec<SlicePart> = Vec::new();
    let mut cur_bytes = 0u64;
    let mut n = 0usize;
    let mut flush = |cur: &mut Vec<SlicePart>, cur_bytes: &mut u64, n: &mut usize| {
        if cur.is_empty() {
            return;
        }
        let label = if *n == 0 {
            group.to_string()
        } else {
            format!("{group}#{n}")
        };
        *n += 1;
        let params = cur.iter().map(|p| p.elements).sum();
        slices.push(SliceSpec {
            id: 0,
            group: label,
            layer,
            parts: std::mem::take(cur),
            bytes: *cur_bytes,
            params,
        });
        *cur_bytes = 0;
    };
    for p in parts {
        for piece in chop_part(p, cap)? {
            if cur_bytes + piece.byte_len > cap {
                flush(&mut cur, &mut cur_bytes, &mut n);
            }
            cur_bytes += piece.byte_len;
            cur.push(piece);
        }
    }
    flush(&mut cur, &mut cur_bytes, &mut n);
    Ok(())
}

/// Plans forward-order slices no larger than `max_slice_bytes`.
///
/// MoE expert tensors (`*_exps.*`, 3-D, experts outermost) are cut into
/// expert groups so that each slice holds the gate, up and down weights of
/// the same experts - the unit a router would actually ask for.
pub fn plan_slices(set: &ShardSet, max_slice_bytes: u64) -> Result<SlicePlan> {
    if max_slice_bytes < MIN_SLICE_BYTES {
        return fmt_err(format!(
            "slice cap must be at least {MIN_SLICE_BYTES} bytes"
        ));
    }
    let mut head = Vec::new();
    let mut tail = Vec::new();
    let mut layers: BTreeMap<u32, LayerParts> = BTreeMap::new();
    for r in &set.order {
        let t = set.info(r);
        let part = whole_part(set, r)?;
        match layer_of(&t.name) {
            Some(l) => {
                let entry = layers.entry(l).or_default();
                if t.name.contains("_exps.") && t.ggml_dims.len() == 3 {
                    entry.1.push((part, t.ggml_dims[2] as u64));
                } else {
                    entry.0.push(part);
                }
            }
            None if is_tail(&t.name) => tail.push(part),
            None => head.push(part),
        }
    }
    let mut slices = Vec::new();
    push_packed(&mut slices, "head", None, head, max_slice_bytes)?;
    for (l, (core, experts)) in &layers {
        push_packed(
            &mut slices,
            &format!("blk.{l}.core"),
            Some(*l),
            core.clone(),
            max_slice_bytes,
        )?;
        if experts.is_empty() {
            continue;
        }
        let n_exp = experts[0].1;
        if n_exp == 0 || experts.iter().any(|(_, n)| *n != n_exp) {
            return fmt_err(format!("layer {l} expert tensors disagree on expert count"));
        }
        // Bytes of one expert across gate/up/down; each slab must be exact.
        let mut per_expert = 0u64;
        for (p, _) in experts {
            if p.byte_len % n_exp != 0 {
                return fmt_err(format!("'{}' does not split evenly by expert", p.tensor));
            }
            per_expert += p.byte_len / n_exp;
        }
        let group = (max_slice_bytes / per_expert.max(1)).clamp(1, n_exp);
        let mut e0 = 0u64;
        while e0 < n_exp {
            let e1 = (e0 + group).min(n_exp);
            let mut parts = Vec::with_capacity(experts.len());
            for (p, _) in experts {
                let slab = p.byte_len / n_exp;
                let slab_el = p.elements / n_exp;
                let mut q = p.clone();
                q.abs_offset = p.abs_offset + slab * e0;
                q.byte_len = slab * (e1 - e0);
                q.elements = slab_el * (e1 - e0);
                parts.push(q);
            }
            push_packed(
                &mut slices,
                &format!("blk.{l}.experts[{e0}..{e1})"),
                Some(*l),
                parts,
                max_slice_bytes,
            )?;
            e0 = e1;
        }
    }
    push_packed(&mut slices, "tail", None, tail, max_slice_bytes)?;
    for (i, s) in slices.iter_mut().enumerate() {
        s.id = i;
    }
    let plan = SlicePlan {
        architecture: set.architecture(),
        shards: set.shards.len(),
        tensors: set.order.len(),
        layers: layers.keys().next_back().map(|l| l + 1).unwrap_or(0),
        total_params: set.total_params(),
        total_tensor_bytes: set.total_tensor_bytes(),
        max_slice_bytes,
        slices,
    };
    // Coverage invariant: the plan must cover exactly every tensor byte.
    let planned: u64 = plan.slices.iter().map(|s| s.bytes).sum();
    if planned != plan.total_tensor_bytes {
        return fmt_err(format!(
            "plan covers {planned} bytes but the model has {}",
            plan.total_tensor_bytes
        ));
    }
    Ok(plan)
}

/// Splits a slice in two for run-time re-slicing (dynamic slicing).
fn split_slice(s: &SliceSpec) -> Option<(SliceSpec, SliceSpec)> {
    let mk = |parts: Vec<SlicePart>, tag: &str| SliceSpec {
        id: s.id,
        group: format!("{}/{tag}", s.group),
        layer: s.layer,
        bytes: parts.iter().map(|p| p.byte_len).sum(),
        params: parts.iter().map(|p| p.elements).sum(),
        parts,
    };
    if s.parts.len() >= 2 {
        let mid = s.parts.len() / 2;
        return Some((
            mk(s.parts[..mid].to_vec(), "a"),
            mk(s.parts[mid..].to_vec(), "b"),
        ));
    }
    let p = s.parts.first()?;
    let rows = p.elements / p.row_elements;
    if rows < 2 {
        return None;
    }
    let (a, b) = split_part_rows(p, rows / 2).ok()?;
    Some((mk(vec![a], "a"), mk(vec![b], "b")))
}

// =============================================================================
// 4. Sliced loading
// =============================================================================

/// How the RAM budget is chosen.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BudgetMode {
    /// A fixed byte budget.
    Fixed(u64),
    /// `fraction` of measured available RAM at start, optionally capped.
    Auto { fraction: f64, cap: Option<u64> },
}

/// Options for [`run_slices`].
#[derive(Debug, Clone)]
pub struct RunOptions {
    pub budget: BudgetMode,
    pub workers: usize,
    pub sweeps: usize,
    /// Keep at least this much RAM free; when free RAM falls under it the
    /// effective budget shrinks and oversized slices are re-sliced.
    pub min_free_bytes: u64,
    /// Elements decoded per part; `None` decodes every weight.
    pub spot_elements: Option<usize>,
    /// Override for the planned slice cap; default `budget / (workers + 1)`.
    pub max_slice_bytes: Option<u64>,
    /// Stop each sweep after this many slices (quick checks).
    pub limit_slices: Option<usize>,
    /// How long a worker waits for free RAM to come back when its slice is
    /// already at the smallest useful size ([`MIN_SLICE_BYTES`]) and nothing
    /// is in flight, before the run fails closed.
    pub pressure_wait: Duration,
    /// Optional stop and progress hooks (the desktop's task runner, 2026-12-01).
    pub control: RunControl,
    /// Optional drive safeguards (read-rate cap, slowdown cool-down, read-volume budget, one reader on an
    /// HDD; `crate::storage_guard`, DRV-1..DRV-4). `None` reads as fast as the drive allows.
    pub storage: Option<std::sync::Arc<crate::storage_guard::StorageGuard>>,
}

/// Stop and progress hooks shared by [`run_slices`] and [`fuse_shard_sets`].
///
/// `stop` is checked before each slice (run) or tensor (fuse); once set the
/// call fails closed with `cancelled` and writes nothing more. `done` counts
/// finished slices or tensors so a caller can show progress.
///
/// Security: the hooks only read and count; they cannot change what is read
/// or written (CWE-400 mitigation: a long run can be stopped).
#[derive(Debug, Clone, Default)]
pub struct RunControl {
    pub stop: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    pub done: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
}

impl RunControl {
    /// True once the caller asked to stop.
    pub fn stopped(&self) -> bool {
        self.stop
            .as_ref()
            .is_some_and(|s| s.load(std::sync::atomic::Ordering::Relaxed))
    }
    /// Counts one finished unit of work.
    pub fn tick(&self) {
        if let Some(d) = &self.done {
            d.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Measured result for one loaded slice.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SliceResult {
    pub sweep: usize,
    pub plan_id: usize,
    pub group: String,
    pub bytes: u64,
    pub sha256: String,
    pub read_ms: f64,
    pub decode_ms: f64,
    pub decoded_elements: u64,
    pub rms: f64,
    pub all_finite: bool,
    pub worker: usize,
    pub finish_seq: usize,
}

/// A change the dynamic slicer made at run time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicEvent {
    pub at_ms: f64,
    pub kind: String,
    pub detail: String,
    pub avail_phys: u64,
}

/// Per-sweep checks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweepSummary {
    pub sweep: usize,
    pub slices_loaded: usize,
    pub bytes_loaded: u64,
    pub wall_s: f64,
    pub gib_per_s: f64,
    /// True when every planned tensor byte was read exactly once.
    pub full_coverage: bool,
    pub non_finite_slices: usize,
}

/// The run report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunReport {
    pub architecture: String,
    pub total_params: u64,
    pub total_tensor_bytes: u64,
    pub shards: usize,
    pub mem_at_start: MemSample,
    pub budget_bytes: u64,
    pub max_slice_bytes: u64,
    pub planned_slices: usize,
    pub workers: usize,
    pub peak_inflight_bytes: u64,
    pub process_private_peak: u64,
    pub min_avail_phys: u64,
    pub budget_never_exceeded: bool,
    pub sweeps: Vec<SweepSummary>,
    /// Ranges loaded in more than one sweep whose digests matched.
    pub determinism_matched: usize,
    pub determinism_mismatched: usize,
    pub dynamic_events: Vec<DynamicEvent>,
    /// DRV-16: a fresh one-reader re-read of each range whose sweeps disagreed (at most
    /// [`MAX_DETERMINISM_RECHECKS`]), so a report tells a one-off wrong read from a file that changed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub determinism_rechecks: Vec<DeterminismRecheck>,
    /// What the drive safeguards measured and did (absent when none were configured).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<crate::storage_guard::StorageReport>,
    pub slices: Vec<SliceResult>,
}

/// Most disagreeing ranges re-read after a run. Expert slices can be several GB each, so the
/// cap keeps the extra reading bounded (CWE-400) while still covering every case seen so far
/// (the worst owner-PC run had 5).
pub const MAX_DETERMINISM_RECHECKS: usize = 8;

/// DRV-16: outcome of re-reading one range whose digest differed between sweeps.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeterminismRecheck {
    pub plan_id: usize,
    pub group: String,
    pub bytes: u64,
    /// SHA-256 of a fresh re-read through new handles by one reader after all sweeps
    /// (absent when the re-read was skipped or failed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reread_sha256: Option<String>,
    /// Sweeps whose digest differs from the re-read (all sweeps when there is no re-read).
    pub odd_sweeps: Vec<usize>,
    /// `transient`: the re-read matches at least one sweep, so the other sweeps read wrong while the
    /// file is fine (RAM or the read path, not the drive contents). `changed`: the re-read matches no
    /// sweep, so the bytes on disk may really differ. `unresolved`: the re-read failed or
    /// was cancelled. `skipped`: over [`MAX_DETERMINISM_RECHECKS`].
    pub verdict: String,
}

struct Gate {
    inflight: u64,
    peak: u64,
}

/// Reads `p` into `buf` with positional reads (no mmap page residency).
fn read_part(file: &File, p: &SlicePart, buf: &mut Vec<u8>) -> Result<()> {
    let start = buf.len();
    let len = usize::try_from(p.byte_len).map_err(|_| Error::Format("part too large".into()))?;
    // SECURITY: fallible reservation; an impossible request fails closed (CWE-770).
    buf.try_reserve_exact(len)
        .map_err(|_| Error::Format(format!("cannot reserve {len} bytes for a slice part")))?;
    buf.resize(start + len, 0);
    let dst = &mut buf[start..];
    let mut done = 0usize;
    while done < len {
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_read(
            file,
            &mut dst[done..],
            p.abs_offset + done as u64,
        )?;
        #[cfg(unix)]
        let n = std::os::unix::fs::FileExt::read_at(
            file,
            &mut dst[done..],
            p.abs_offset + done as u64,
        )?;
        if n == 0 {
            return fmt_err(format!(
                "unexpected end of shard while reading '{}'",
                p.tensor
            ));
        }
        done += n;
    }
    Ok(())
}

/// Decodes `elements` (or all) of each part; returns (decoded, sum_sq, finite).
fn decode_parts(parts: &[SlicePart], data: &[u8], spot: Option<usize>) -> Result<(u64, f64, bool)> {
    let mut off = 0usize;
    let mut decoded = 0u64;
    let mut sum_sq = 0f64;
    let mut finite = true;
    for p in parts {
        let len = p.byte_len as usize;
        let bytes = data
            .get(off..off + len)
            .ok_or_else(|| Error::Format("slice buffer shorter than its parts".into()))?;
        off += len;
        let ty = GgmlType::from_name(&p.ggml_type)
            .ok_or_else(|| Error::Unsupported(format!("type {}", p.ggml_type)))?;
        if !ty.can_dequantize() {
            continue;
        }
        let (be, _) = ty.block();
        let total = p.elements as usize;
        // Decode in bounded chunks so a full decode never holds a whole tensor in f32.
        let want = spot.map(|s| s.min(total)).unwrap_or(total);
        let mut done = 0usize;
        let chunk_el = (4 << 20) / be * be; // 4M elements per decode chunk
        while done < want {
            let mut n = (want - done).min(chunk_el.max(be));
            n -= n % be;
            if n == 0 {
                break;
            }
            let b0 = ty.byte_size(done)?;
            let b1 = ty.byte_size(done + n)?;
            let vals = dequantize(ty, &bytes[b0..b1], n)?;
            for v in &vals {
                if !v.is_finite() {
                    finite = false;
                } else {
                    sum_sq += (*v as f64) * (*v as f64);
                }
            }
            decoded += n as u64;
            done += n;
        }
    }
    Ok((decoded, sum_sq, finite))
}

/// Loads every slice of the model under a RAM budget, `sweeps` times.
///
/// Security / resource notes: the byte gate admits a slice only when the
/// in-flight total stays within the effective budget, which is re-derived
/// from measured free RAM before each admission (`CWE-400`). A slice larger
/// than the effective budget while nothing else is in flight is split in
/// two and re-queued (dynamic slicing); a single row that still does not
/// fit fails the run instead of over-allocating.
pub fn run_slices(set: &ShardSet, opts: &RunOptions) -> Result<RunReport> {
    if opts.workers == 0 || opts.workers > MAX_WORKERS {
        return fmt_err(format!("workers must be 1..={MAX_WORKERS}"));
    }
    if opts.sweeps == 0 || opts.sweeps > 16 {
        return fmt_err("sweeps must be 1..=16");
    }
    let start_mem = mem_sample();
    let budget = match &opts.budget {
        BudgetMode::Fixed(b) => *b,
        BudgetMode::Auto { fraction, cap } => {
            if !(0.01..=0.95).contains(fraction) {
                return fmt_err("auto budget fraction must be within 0.01..=0.95");
            }
            let b = (start_mem.avail_phys as f64 * fraction) as u64;
            cap.map(|c| b.min(c)).unwrap_or(b)
        }
    };
    if budget < 2 * MIN_SLICE_BYTES {
        return fmt_err(format!("RAM budget {budget} bytes is too small"));
    }
    let max_slice = opts
        .max_slice_bytes
        .unwrap_or(budget / (opts.workers as u64 + 1))
        .clamp(MIN_SLICE_BYTES, budget);
    // DRV-4: one ordered reader on a rotational drive when the safeguard asks for it.
    let workers = opts
        .storage
        .as_ref()
        .map(|g| g.workers_for(opts.workers))
        .unwrap_or(opts.workers);
    let plan = plan_slices(set, max_slice)?;
    // Fail early (before any sweep) when a shard cannot be opened; each worker opens its own handles (DRV-16).
    let _probe: Vec<File> = set
        .paths
        .iter()
        .map(File::open)
        .collect::<std::io::Result<_>>()?;
    let t0 = Instant::now();
    let gate = Mutex::new(Gate {
        inflight: 0,
        peak: 0,
    });
    let cv = Condvar::new();
    let events = Mutex::new(Vec::<DynamicEvent>::new());
    // True while measured free RAM holds the effective budget below the configured one.
    let shrunk = Mutex::new(false);
    let min_avail = Mutex::new(start_mem.avail_phys);
    let mut all_results = Vec::new();
    let mut sweeps = Vec::new();
    let mut over_budget = false;
    // DRV-16: the layout of every range that loaded, so disagreeing ranges can be re-read after the run.
    let specs: Mutex<BTreeMap<(usize, String), SliceSpec>> = Mutex::new(BTreeMap::new());

    for sweep in 0..opts.sweeps {
        let mut queue: VecDeque<SliceSpec> = plan.slices.iter().cloned().collect();
        if let Some(lim) = opts.limit_slices {
            queue.truncate(lim);
        }
        let queue = Mutex::new(queue);
        let results = Mutex::new(Vec::<SliceResult>::new());
        let seq = Mutex::new(0usize);
        let failure = Mutex::new(None::<String>);
        let ts = Instant::now();
        std::thread::scope(|sc| {
            for w in 0..workers {
                let (queue, results, seq, failure, gate, cv, events, min_avail, shrunk) = (
                    &queue, &results, &seq, &failure, &gate, &cv, &events, &min_avail, &shrunk,
                );
                let specs = &specs;
                sc.spawn(move || {
                    let mut buf: Vec<u8> = Vec::new();
                    // DRV-16 (2026-12-06): each worker reads through its own handles. Two owner-PC runs with 4
                    // workers sharing one handle per shard gave 5 wrong slice digests in 2420 reads (the file was
                    // fine); one worker gave none in 363. Own handles take shared-handle reads out of the question;
                    // the shared ones opened above stay only to fail early on an unreadable shard.
                    let own: Vec<File> = match set.paths.iter().map(File::open).collect::<std::io::Result<_>>() {
                        Ok(v) => v,
                        Err(e) => {
                            if let Ok(mut f) = failure.lock() {
                                f.get_or_insert_with(|| format!("a worker could not open a shard: {}", e.kind()));
                            }
                            return;
                        }
                    };
                    let files = &own;
                    loop {
                        if failure.lock().map(|f| f.is_some()).unwrap_or(true) {
                            return;
                        }
                        // The caller asked to stop: fail closed before loading anything more.
                        if opts.control.stopped() {
                            if let Ok(mut f) = failure.lock() {
                                *f = Some("cancelled".into());
                            }
                            return;
                        }
                        let Some(slice) = queue.lock().ok().and_then(|mut q| q.pop_front()) else {
                            return;
                        };
                        // ---- admission under the dynamic budget ----
                        let mut wait_started: Option<Instant> = None;
                        let mut logged_wait = false;
                        let admitted = loop {
                            let m = mem_sample();
                            if let Ok(mut ma) = min_avail.lock() {
                                *ma = (*ma).min(m.avail_phys);
                            }
                            let Ok(mut g) = gate.lock() else { return };
                            let headroom = m.avail_phys.saturating_sub(opts.min_free_bytes);
                            let effective = budget.min(g.inflight + headroom);
                            // Record each change between the full budget and a RAM-limited one,
                            // so throttling under pressure is visible in the report.
                            if let Ok(mut sh) = shrunk.lock() {
                                let now = effective < budget;
                                if now != *sh {
                                    *sh = now;
                                    if let Ok(mut ev) = events.lock() {
                                        ev.push(DynamicEvent {
                                            at_ms: t0.elapsed().as_secs_f64() * 1e3,
                                            kind: if now { "budget-shrink" } else { "budget-restore" }.into(),
                                            detail: format!(
                                                "effective budget {} B of {} B (in flight {} B)",
                                                effective, budget, g.inflight
                                            ),
                                            avail_phys: m.avail_phys,
                                        });
                                    }
                                }
                            }
                            if g.inflight + slice.bytes <= effective {
                                g.inflight += slice.bytes;
                                g.peak = g.peak.max(g.inflight);
                                break Some(slice.clone());
                            }
                            if g.inflight == 0 {
                                drop(g);
                                // Already at the smallest useful size: shredding further only
                                // adds overhead, so wait (bounded) for memory to come back.
                                // Found by the 2026-11-29 size-ladder run, where a slice was
                                // split down to 2 KiB before the run failed.
                                if slice.bytes <= MIN_SLICE_BYTES || split_slice(&slice).is_none() {
                                    let waited =
                                        wait_started.get_or_insert_with(Instant::now).elapsed();
                                    if waited < opts.pressure_wait {
                                        if !logged_wait {
                                            logged_wait = true;
                                            if let Ok(mut ev) = events.lock() {
                                                ev.push(DynamicEvent {
                                                    at_ms: t0.elapsed().as_secs_f64() * 1e3,
                                                    kind: "pressure-wait".into(),
                                                    detail: format!(
                                                        "{} ({} B) waits: free RAM is below the floor",
                                                        slice.group, slice.bytes
                                                    ),
                                                    avail_phys: m.avail_phys,
                                                });
                                            }
                                        }
                                        std::thread::sleep(Duration::from_millis(100));
                                        continue;
                                    }
                                    if let Ok(mut f) = failure.lock() {
                                        *f = Some(format!(
                                            "slice {} ({} B) did not fit the effective budget {} B within {:?} and cannot be split further",
                                            slice.group, slice.bytes, effective, opts.pressure_wait
                                        ));
                                    }
                                    return;
                                }
                                // Nothing to wait for: re-slice (dynamic slicing).
                                match split_slice(&slice) {
                                    Some((a, b)) => {
                                        if let Ok(mut ev) = events.lock() {
                                            ev.push(DynamicEvent {
                                                at_ms: t0.elapsed().as_secs_f64() * 1e3,
                                                kind: "re-slice".into(),
                                                detail: format!(
                                                    "{} ({} B) > effective budget {} B; split in two",
                                                    slice.group, slice.bytes, effective
                                                ),
                                                avail_phys: m.avail_phys,
                                            });
                                        }
                                        if let Ok(mut q) = queue.lock() {
                                            q.push_front(b);
                                            q.push_front(a);
                                        }
                                        break None;
                                    }
                                    None => {
                                        if let Ok(mut f) = failure.lock() {
                                            *f = Some(format!(
                                                "slice {} ({} B) cannot fit the effective budget {} B and cannot be split",
                                                slice.group, slice.bytes, effective
                                            ));
                                        }
                                        return;
                                    }
                                }
                            }
                            let _ = cv.wait_timeout(g, Duration::from_millis(25));
                        };
                        let Some(slice) = admitted else { continue };
                        // ---- load, hash, decode ----
                        let outcome = (|| -> Result<SliceResult> {
                            buf.clear();
                            // SECURITY (CWE-400): the guard's wait is bounded and slept in short steps that
                            // honour the stop flag, so a safeguard can slow a run but never hang it.
                            let waited = match &opts.storage {
                                Some(g) => crate::storage_guard::sleep_unless_stopped(
                                    g.before_read(slice.bytes),
                                    || opts.control.stopped(),
                                ),
                                None => Duration::ZERO,
                            };
                            let r0 = Instant::now();
                            for p in &slice.parts {
                                read_part(&files[p.shard], p, &mut buf)?;
                            }
                            if let Some(g) = &opts.storage {
                                g.after_read(slice.bytes, waited);
                            }
                            let read_ms = r0.elapsed().as_secs_f64() * 1e3;
                            let digest = hex::encode(Sha256::digest(&buf));
                            let d0 = Instant::now();
                            let (decoded, sum_sq, finite) =
                                decode_parts(&slice.parts, &buf, opts.spot_elements)?;
                            let decode_ms = d0.elapsed().as_secs_f64() * 1e3;
                            let finish_seq = {
                                let mut s = seq.lock().map_err(|_| Error::Format("lock".into()))?;
                                *s += 1;
                                *s
                            };
                            Ok(SliceResult {
                                sweep,
                                plan_id: slice.id,
                                group: slice.group.clone(),
                                bytes: slice.bytes,
                                sha256: digest,
                                read_ms,
                                decode_ms,
                                decoded_elements: decoded,
                                rms: if decoded > 0 { (sum_sq / decoded as f64).sqrt() } else { 0.0 },
                                all_finite: finite,
                                worker: w,
                                finish_seq,
                            })
                        })();
                        // Release the buffer's budget share before the next admission.
                        buf = Vec::new();
                        if let Ok(mut g) = gate.lock() {
                            g.inflight -= slice.bytes;
                        }
                        cv.notify_all();
                        match outcome {
                            Ok(r) => {
                                if let Ok(mut sp) = specs.lock() {
                                    sp.entry((slice.id, slice.group.clone())).or_insert_with(|| slice.clone());
                                }
                                if let Ok(mut rs) = results.lock() {
                                    rs.push(r);
                                }
                                opts.control.tick();
                            }
                            Err(e) => {
                                if let Ok(mut f) = failure.lock() {
                                    *f = Some(e.to_string());
                                }
                                return;
                            }
                        }
                    }
                });
            }
        });
        if let Some(msg) = failure.into_inner().unwrap_or(Some("lock poisoned".into())) {
            return fmt_err(format!("sweep {sweep} failed: {msg}"));
        }
        let mut rs = results
            .into_inner()
            .map_err(|_| Error::Format("lock".into()))?;
        rs.sort_by_key(|r| r.finish_seq);
        let wall = ts.elapsed().as_secs_f64();
        let bytes: u64 = rs.iter().map(|r| r.bytes).sum();
        let expected: u64 = match opts.limit_slices {
            Some(l) => plan.slices.iter().take(l).map(|s| s.bytes).sum(),
            None => plan.total_tensor_bytes,
        };
        sweeps.push(SweepSummary {
            sweep,
            slices_loaded: rs.len(),
            bytes_loaded: bytes,
            wall_s: wall,
            gib_per_s: bytes as f64 / (1u64 << 30) as f64 / wall.max(1e-9),
            full_coverage: bytes == expected,
            non_finite_slices: rs.iter().filter(|r| !r.all_finite).count(),
        });
        all_results.extend(rs);
    }
    let peak = gate.lock().map(|g| g.peak).unwrap_or(u64::MAX);
    if peak > budget {
        over_budget = true;
    }
    // Determinism: identical (plan_id, group) loaded in several sweeps must hash the same.
    let mut first: BTreeMap<(usize, String), String> = BTreeMap::new();
    let (mut matched, mut mismatched) = (0usize, 0usize);
    for r in &all_results {
        match first.get(&(r.plan_id, r.group.clone())) {
            None => {
                first.insert((r.plan_id, r.group.clone()), r.sha256.clone());
            }
            Some(d) if *d == r.sha256 => matched += 1,
            Some(_) => mismatched += 1,
        }
    }
    let determinism_rechecks = if mismatched > 0 {
        let specs = specs.into_inner().unwrap_or_default();
        recheck_mismatches(set, opts, &all_results, &specs)
    } else {
        Vec::new()
    };
    let end_mem = mem_sample();
    Ok(RunReport {
        architecture: plan.architecture.clone(),
        total_params: plan.total_params,
        total_tensor_bytes: plan.total_tensor_bytes,
        shards: plan.shards,
        mem_at_start: start_mem,
        budget_bytes: budget,
        max_slice_bytes: max_slice,
        planned_slices: plan.slices.len(),
        workers,
        peak_inflight_bytes: peak,
        process_private_peak: end_mem.process_private_peak,
        min_avail_phys: min_avail.into_inner().unwrap_or(0),
        budget_never_exceeded: !over_budget,
        sweeps,
        determinism_matched: matched,
        determinism_mismatched: mismatched,
        dynamic_events: events.into_inner().unwrap_or_default(),
        determinism_rechecks,
        storage: opts.storage.as_ref().map(|g| g.report()),
        slices: all_results,
    })
}

/// DRV-16: re-reads each range whose sweeps disagreed, one range at a time through fresh handles
/// (no other worker running), and classifies the disagreement. A wrong read under parallel load
/// that a quiet re-read does not repeat points at RAM or the read path; a re-read that matches no
/// sweep points at the file. The run still fails its determinism check either way: this only adds
/// evidence and never turns a mismatch into a pass (fail closed, CWE-754).
///
/// Bounded: at most [`MAX_DETERMINISM_RECHECKS`] ranges, each no larger than one admitted slice, honours
/// the stop flag and the drive read safeguard.
fn recheck_mismatches(
    set: &ShardSet,
    opts: &RunOptions,
    results: &[SliceResult],
    specs: &BTreeMap<(usize, String), SliceSpec>,
) -> Vec<DeterminismRecheck> {
    // Every sweep's digest per range, in sweep order.
    let mut by_range: BTreeMap<(usize, String), Vec<(usize, String)>> = BTreeMap::new();
    for r in results {
        by_range
            .entry((r.plan_id, r.group.clone()))
            .or_default()
            .push((r.sweep, r.sha256.clone()));
    }
    let mut out = Vec::new();
    for (key, seen) in by_range {
        if seen.iter().all(|(_, d)| *d == seen[0].1) {
            continue;
        }
        let bytes = specs.get(&key).map(|s| s.bytes).unwrap_or(0);
        let mut item = DeterminismRecheck {
            plan_id: key.0,
            group: key.1.clone(),
            bytes,
            reread_sha256: None,
            odd_sweeps: seen.iter().map(|(s, _)| *s).collect(),
            verdict: "skipped".into(),
        };
        if out.len() >= MAX_DETERMINISM_RECHECKS {
            out.push(item);
            continue;
        }
        item.verdict = "unresolved".into();
        if opts.control.stopped() {
            out.push(item);
            continue;
        }
        let Some(spec) = specs.get(&key) else {
            out.push(item);
            continue;
        };
        // SECURITY (CWE-400): the drive read safeguard still paces this extra read.
        let waited = match &opts.storage {
            Some(g) => {
                crate::storage_guard::sleep_unless_stopped(g.before_read(spec.bytes), || {
                    opts.control.stopped()
                })
            }
            None => Duration::ZERO,
        };
        let digest = (|| -> Result<String> {
            // Fresh handles: nothing is shared with the sweeps that disagreed.
            let files: Vec<File> = set
                .paths
                .iter()
                .map(File::open)
                .collect::<std::io::Result<_>>()?;
            let mut buf = Vec::new();
            for p in &spec.parts {
                read_part(&files[p.shard], p, &mut buf)?;
            }
            Ok(hex::encode(Sha256::digest(&buf)))
        })();
        if let Some(g) = &opts.storage {
            g.after_read(spec.bytes, waited);
        }
        let Ok(d) = digest else {
            out.push(item);
            continue;
        };
        let odd: Vec<usize> = seen
            .iter()
            .filter(|(_, x)| *x != d)
            .map(|(s, _)| *s)
            .collect();
        // The quiet re-read decides (owner-PC pass 2026-12-07: with 2 sweeps a majority rule tied 1-1 and called
        // every one-off wrong read "changed"). If the re-read matches any sweep, the other sweeps read wrong and
        // the file is fine; only a re-read that matches no sweep points at the file.
        item.verdict = if odd.len() < seen.len() {
            "transient"
        } else {
            "changed"
        }
        .into();
        item.odd_sweeps = odd;
        item.reread_sha256 = Some(d);
        out.push(item);
    }
    out
}

// =============================================================================
// 5. Sliced fusing (streaming weight merge of two same-architecture models)
// =============================================================================

/// Merge method.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum FuseMethod {
    /// `(1 - t) * a + t * b`.
    Linear { t: f32 },
    /// mergekit-style SLERP per tensor (falls back to linear when the
    /// tensors are nearly parallel, `|cos| > 0.9995`).
    Slerp { t: f32 },
}

/// Options for [`fuse_shard_sets`].
#[derive(Debug, Clone)]
pub struct FuseOptions {
    pub method: FuseMethod,
    /// Output type for 2-D+ tensors whose rows are a multiple of 32: Q8_0, Q4_0 or F16.
    pub out_type: GgmlType,
    pub workers: usize,
    /// Elements per worker chunk (bounds memory: about 20 bytes per element per worker).
    pub chunk_elements: usize,
    /// Stop after this many tensors (quick checks); the output is then partial
    /// and is written as `partial-*` so it is never mistaken for a model.
    pub limit_tensors: Option<usize>,
    /// Continue into an existing output directory: keep shards whose length and
    /// header match exactly, rewrite the rest.
    pub resume: bool,
    /// Optional stop and progress hooks (counts tensors).
    pub control: RunControl,
    /// Write-side drive safeguards (DRV-7): free-space floor and write slowdown pause. `None` = off.
    pub write_guard: Option<std::sync::Arc<crate::write_guard::WriteGuard>>,
}

/// Fidelity of one fused tensor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FusedTensor {
    pub name: String,
    pub in_types: (String, String),
    pub out_type: String,
    pub elements: u64,
    pub cos_parents: f64,
    pub cos_out_a: f64,
    pub cos_out_b: f64,
    /// Cosine between the f32 merge and its re-quantized form (quantization fidelity).
    pub cos_quant: f64,
    pub coeffs: (f64, f64),
}

/// Fuse report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuseReport {
    pub architecture: String,
    pub method: FuseMethod,
    pub out_type: String,
    pub tensors: usize,
    pub total_params: u64,
    pub output_files: Vec<(String, u64, String)>,
    pub wall_s: f64,
    pub process_private_peak: u64,
    pub min_cos_quant: f64,
    pub mean_cos_out_a: f64,
    pub mean_cos_out_b: f64,
    pub all_finite: bool,
    /// Tensors of A whose B values were rebuilt by a layout adapter (MLA kv_b split).
    pub adapted_tensors: usize,
    /// Shards kept from an earlier run by `resume` (their tensors are not in `per_tensor`).
    pub resumed_shards: usize,
    pub per_tensor: Vec<FusedTensor>,
    /// What the write safeguards measured and did (absent when they were off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_write: Option<crate::write_guard::WriteReport>,
}

/// Where B's values for one tensor come from.
enum BSrc<'a> {
    /// B's own tensor bytes.
    Raw(GgmlType, &'a [u8]),
    /// Rebuilt by a layout adapter, already dense f32 in A's row-major layout.
    Dense(Vec<f32>),
}

/// Most elements an adapter may materialise for one tensor (`CWE-400`; 1 GiB of f32).
const MAX_ADAPTED_ELEMENTS: usize = 256 << 20;

/// For a DeepSeek MLA `blk.N.attn_kv_b.weight`, the names of the split form
/// (`attn_k_b`, `attn_v_b`) that newer llama.cpp converters write instead.
fn mla_split_names(name: &str) -> Option<(String, String)> {
    let prefix = name.strip_suffix("attn_kv_b.weight")?;
    Some((
        format!("{prefix}attn_k_b.weight"),
        format!("{prefix}attn_v_b.weight"),
    ))
}

/// Checks that B's split tensors rebuild A's `attn_kv_b` exactly and returns
/// (heads, kv_lora, nope, v_dim).
///
/// Layouts (row-major): `kv_b` is `[H*(Dn+Dv), C]` (per head, Dn key rows then
/// Dv value rows); `k_b` is `[H, C, Dn]` (transposed key part); `v_b` is
/// `[H, Dv, C]`. This matches the split done by llama.cpp `convert_hf_to_gguf.py`
/// for `DeepseekV2Model`.
fn mla_split_geometry(
    a_info: &crate::gguf::GgufTensorInfo,
    b: &ShardSet,
    k: &str,
    v: &str,
) -> Result<(usize, usize, usize, usize)> {
    let miss = |n: &str| Error::Format(format!("architecture-mismatch: '{n}' missing in b"));
    let kb = b.info(b.find(k).ok_or_else(|| miss(k))?);
    let vb = b.info(b.find(v).ok_or_else(|| miss(v))?);
    let (ks, vs, aa) = (
        &kb.row_major_shape,
        &vb.row_major_shape,
        &a_info.row_major_shape,
    );
    if ks.len() != 3 || vs.len() != 3 || aa.len() != 2 {
        return fmt_err(format!(
            "architecture-mismatch: '{}' MLA split has unexpected rank",
            a_info.name
        ));
    }
    let (h, c, dn) = (ks[0], ks[1], ks[2]);
    let dv = vs[1];
    if vs[0] != h || vs[2] != c || aa[1] != c || aa[0] != h * (dn + dv) {
        return fmt_err(format!(
            "architecture-mismatch: '{}' {:?} cannot be rebuilt from k_b {:?} and v_b {:?}",
            a_info.name, aa, ks, vs
        ));
    }
    if a_info.num_elements > MAX_ADAPTED_ELEMENTS {
        return fmt_err(format!("'{}' is too large to adapt", a_info.name));
    }
    Ok((h, c, dn, dv))
}

/// Rebuilds A-layout `attn_kv_b` values from B's `attn_k_b` / `attn_v_b`.
fn mla_kv_b_from_split(
    a_info: &crate::gguf::GgufTensorInfo,
    b: &ShardSet,
    k: &str,
    v: &str,
) -> Result<Vec<f32>> {
    let (h, c, dn, dv) = mla_split_geometry(a_info, b, k, v)?;
    let rk = b
        .find(k)
        .ok_or_else(|| Error::Format("k_b vanished".into()))?;
    let rv = b
        .find(v)
        .ok_or_else(|| Error::Format("v_b vanished".into()))?;
    let kvals = b.shards[rk.shard].read_tensor_f32_by_info(b.info(rk))?;
    let vvals = b.shards[rv.shard].read_tensor_f32_by_info(b.info(rv))?;
    let rows = h * (dn + dv);
    let mut out = vec![0f32; rows * c];
    for hh in 0..h {
        for d in 0..dn {
            let row = hh * (dn + dv) + d;
            for cc in 0..c {
                out[row * c + cc] = kvals[(hh * c + cc) * dn + d];
            }
        }
        for vv in 0..dv {
            let row = hh * (dn + dv) + dn + vv;
            let src = (hh * dv + vv) * c;
            out[row * c..row * c + c].copy_from_slice(&vvals[src..src + c]);
        }
    }
    Ok(out)
}

/// Output type for one fused tensor.
///
/// Full-precision tensors keep full precision: runtimes such as llama.cpp
/// require some 2-D F32 tensors (MoE expert biases, routers) to stay F32 and
/// assert otherwise (found by the 2026-11-29 real run: a fused 36.6B MoE
/// crashed in `ggml-cpu/ops.cpp` until this rule was added).
fn choose_out_type(info: &crate::gguf::GgufTensorInfo, want: GgmlType) -> GgmlType {
    let ne0 = *info.ggml_dims.first().unwrap_or(&0);
    let src = info.ggml_type().unwrap_or(GgmlType::F32);
    if info.ggml_dims.len() < 2 || src == GgmlType::F32 || info.name.ends_with(".bias") {
        GgmlType::F32
    } else if matches!(src, GgmlType::F16 | GgmlType::BF16) || !ne0.is_multiple_of(32) {
        // Full-precision halves stay F16; rows that do not fill 32-element blocks cannot be Q8_0/Q4_0.
        GgmlType::F16
    } else {
        want
    }
}

/// Size of a fuse result before it is written: `(parameters, tensor bytes)`.
///
/// Read from the tensor table of `a` with the output types [`fuse_shard_sets`]
/// picks, so a caller can refuse a result that is over a size limit
/// (`CWE-770`). File headers and alignment gaps are not counted.
///
/// # Errors
/// A tensor does not fill the blocks of its output type; the fuse refuses it too.
pub fn planned_fuse_size(a: &ShardSet, out_type: GgmlType) -> Result<(u64, u64)> {
    let mut bytes = 0u64;
    for r in &a.order {
        let info = a.info(r);
        let len = choose_out_type(info, out_type).byte_size(info.num_elements)?;
        bytes = bytes.saturating_add(len as u64);
    }
    Ok((a.total_params(), bytes))
}

fn quantize_as(ty: GgmlType, x: &[f32]) -> Result<Vec<u8>> {
    match ty {
        GgmlType::Q8_0 => quantize_q8_0(x),
        GgmlType::Q4_0 => quantize_q4_0(x),
        GgmlType::F16 => Ok(x
            .iter()
            .flat_map(|v| f32_to_f16(*v).to_le_bytes())
            .collect()),
        GgmlType::F32 => Ok(x.iter().flat_map(|v| v.to_le_bytes()).collect()),
        other => Err(Error::Unsupported(format!(
            "fuse output type {}",
            other.name()
        ))),
    }
}

#[derive(Default, Clone, Copy)]
struct Acc {
    ab: f64,
    aa: f64,
    bb: f64,
    ma: f64,
    mb: f64,
    mm: f64,
    mq: f64,
    qq: f64,
    finite: bool,
}

impl Acc {
    fn add(&mut self, o: &Acc) {
        self.ab += o.ab;
        self.aa += o.aa;
        self.bb += o.bb;
        self.ma += o.ma;
        self.mb += o.mb;
        self.mm += o.mm;
        self.mq += o.mq;
        self.qq += o.qq;
        self.finite &= o.finite;
    }
}

fn cos(d: f64, x: f64, y: f64) -> f64 {
    if x <= 0.0 || y <= 0.0 {
        if x == y {
            1.0
        } else {
            0.0
        }
    } else {
        d / (x.sqrt() * y.sqrt())
    }
}

fn gguf_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

/// Streams a merge of `a` and `b` into a new GGUF shard set in `out_dir`.
///
/// Both sets must hold the same tensor names with the same dimensions
/// (refused otherwise: `architecture-mismatch`). Output shards follow `a`'s
/// shard layout and keep `a`'s metadata verbatim, plus `nexus.fuse.*` keys.
///
/// Security: `out_dir` must not exist yet and is created here, so no file
/// is overwritten (`CWE-73`); all ranges come from the validated readers.
pub fn fuse_shard_sets(
    a: &ShardSet,
    b: &ShardSet,
    out_dir: &Path,
    opts: &FuseOptions,
) -> Result<FuseReport> {
    if opts.workers == 0 || opts.workers > MAX_WORKERS {
        return fmt_err(format!("workers must be 1..={MAX_WORKERS}"));
    }
    if !(4096..=(64 << 20)).contains(&opts.chunk_elements) {
        return fmt_err("chunk_elements must be within 4096..=64Mi");
    }
    let t = match opts.method {
        FuseMethod::Linear { t } | FuseMethod::Slerp { t } => t,
    };
    if !(0.0..=1.0).contains(&t) {
        return fmt_err("t must be within 0..=1");
    }
    if !matches!(
        opts.out_type,
        GgmlType::Q8_0 | GgmlType::Q4_0 | GgmlType::F16
    ) {
        return fmt_err("out_type must be Q8_0, Q4_0 or F16");
    }
    // ---- architecture match ----
    // Every tensor of A must exist in B with the same dimensions, or be
    // rebuildable from B by a known layout adapter (`mla_split_names`); every
    // tensor of B must be used. Anything else is a different architecture.
    let mut used_b: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut adapted = 0usize;
    for r in &a.order {
        let ia = a.info(r);
        match b.find(&ia.name) {
            Some(rb) => {
                if b.info(rb).ggml_dims != ia.ggml_dims {
                    return fmt_err(format!("architecture-mismatch: '{}' dims differ", ia.name));
                }
                used_b.insert(ia.name.clone());
            }
            None => {
                let (k, v) = mla_split_names(&ia.name).ok_or_else(|| {
                    Error::Format(format!("architecture-mismatch: '{}' missing in b", ia.name))
                })?;
                mla_split_geometry(ia, b, &k, &v)?;
                used_b.insert(k);
                used_b.insert(v);
                adapted += 1;
            }
        }
    }
    let unused_b = b
        .order
        .iter()
        .filter(|r| !used_b.contains(&b.info(r).name))
        .count();
    if unused_b > 0 {
        return fmt_err(format!(
            "architecture-mismatch: {unused_b} tensors of b have no counterpart in a ({} vs {} tensors)",
            a.order.len(),
            b.order.len()
        ));
    }
    if out_dir.exists() && !opts.resume {
        return fmt_err(format!(
            "output directory {} already exists",
            out_dir.display()
        ));
    }
    std::fs::create_dir_all(out_dir)?;
    // Per-shard progress, appended as each shard completes, so a run that stops
    // (disk full, reboot) keeps its measurements and can be resumed.
    let progress_path = out_dir.join("fuse-progress.jsonl");
    let mut resumed = 0usize;
    let t0 = Instant::now();
    let n_sh = a.shards.len();
    let prefix = if opts.limit_tensors.is_some() {
        "partial"
    } else {
        "fused"
    };
    let mut per_tensor = Vec::new();
    let mut outputs = Vec::new();
    let mut done_tensors = 0usize;
    let limit = opts.limit_tensors.unwrap_or(usize::MAX);
    for (si, shard) in a.shards.iter().enumerate() {
        let name = if n_sh == 1 {
            format!("{prefix}.gguf")
        } else {
            format!("{prefix}-{:05}-of-{n_sh:05}.gguf", si + 1)
        };
        let path = out_dir.join(&name);
        let shard_first_tensor = per_tensor.len();
        let tensors: Vec<&crate::gguf::GgufTensorInfo> = shard
            .tensors
            .iter()
            .take(limit.saturating_sub(done_tensors))
            .collect();
        // ---- header ----
        let align = shard.alignment as u64;
        let mut header = Vec::new();
        header.extend_from_slice(b"GGUF");
        header.extend_from_slice(&shard.version.to_le_bytes());
        header.extend_from_slice(&(tensors.len() as u64).to_le_bytes());
        let extra = si == 0;
        header.extend_from_slice(&(shard.kv_count + if extra { 2 } else { 0 }).to_le_bytes());
        header.extend_from_slice(shard.header_kv_bytes()?);
        if extra {
            gguf_str(&mut header, "nexus.fuse.method");
            header.extend_from_slice(&8u32.to_le_bytes());
            let m = match opts.method {
                FuseMethod::Linear { t } => format!("linear t={t}"),
                FuseMethod::Slerp { t } => format!("slerp t={t}"),
            };
            gguf_str(&mut header, &m);
            gguf_str(&mut header, "nexus.fuse.out_type");
            header.extend_from_slice(&8u32.to_le_bytes());
            gguf_str(&mut header, opts.out_type.name());
        }
        let mut rel = 0u64;
        let mut plan_out = Vec::with_capacity(tensors.len());
        for ti in &tensors {
            let ty = choose_out_type(ti, opts.out_type);
            let size = ty.byte_size(ti.num_elements)? as u64;
            gguf_str(&mut header, &ti.name);
            header.extend_from_slice(&(ti.ggml_dims.len() as u32).to_le_bytes());
            for d in &ti.ggml_dims {
                header.extend_from_slice(&(*d as u64).to_le_bytes());
            }
            header.extend_from_slice(&ty.id().to_le_bytes());
            header.extend_from_slice(&rel.to_le_bytes());
            plan_out.push((ty, rel, size));
            rel = (rel + size).div_ceil(align) * align;
        }
        let pad = (align - header.len() as u64 % align) % align;
        header.extend(std::iter::repeat_n(0u8, pad as usize));
        let expected_len =
            header.len() as u64 + plan_out.last().map(|(_, r, s)| r + s).unwrap_or(0);
        if opts.resume && path.exists() {
            // Resume: a shard is kept only when its length is exactly what this
            // run would write and its header bytes are identical; anything else
            // (a shard cut short by a full disk) is removed and rewritten. Only
            // the fixed output names this function generates are touched (CWE-73).
            let len = std::fs::metadata(&path)?.len();
            let same_header = len == expected_len && {
                let mut f = File::open(&path)?;
                let mut head = vec![0u8; header.len()];
                std::io::Read::read_exact(&mut f, &mut head).is_ok() && head == header
            };
            if same_header {
                outputs.push((name, len, "kept-on-resume (not re-hashed)".to_string()));
                done_tensors += tensors.len();
                resumed += 1;
                if done_tensors >= limit {
                    break;
                }
                continue;
            }
            std::fs::remove_file(&path)?;
        }
        // DRV-7: stop before a shard that would leave less than the floor free (fail closed before the disk
        // fills; `resume` continues once space is freed).
        if let Some(g) = &opts.write_guard {
            g.check_free(out_dir, expected_len)?;
        }
        // SECURITY: create_new refuses to replace any existing file (CWE-73).
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        let mut w = BufWriter::with_capacity(8 << 20, file);
        let mut hasher = Sha256::new();
        let mut written = 0u64;
        let wg = opts.write_guard.as_deref();
        let emit = |w: &mut BufWriter<File>, bytes: &[u8], hasher: &mut Sha256| -> Result<()> {
            // DRV-13: wait under the automatic throttle's cap first, in short steps that honour Cancel.
            if let Some(g) = wg {
                let wait = g.before_write(bytes.len() as u64);
                if !wait.is_zero() {
                    let slept =
                        crate::storage_guard::sleep_unless_stopped(wait, || opts.control.stopped());
                    g.paused(slept);
                }
            }
            // Only the time inside the write call is the drive's (DRV-7 measures it, not compute time).
            let t = Instant::now();
            w.write_all(bytes)?;
            if let Some(g) = wg {
                g.after_write(bytes.len() as u64, t.elapsed());
            }
            hasher.update(bytes);
            Ok(())
        };
        let mut last_free_check = 0u64;
        emit(&mut w, &header, &mut hasher)?;
        written += header.len() as u64;
        let data_start = written;
        // ---- tensors ----
        for (ti, (ty_out, rel_off, size)) in tensors.iter().zip(plan_out.iter()) {
            // The caller asked to stop: the shard is left short, which `resume` rewrites (never kept).
            if opts.control.stopped() {
                return fmt_err("cancelled");
            }
            let target = data_start + rel_off;
            if written < target {
                let z = vec![0u8; (target - written) as usize];
                emit(&mut w, &z, &mut hasher)?;
                written = target;
            }
            let bytes_a = shard.tensor_bytes(ti)?;
            let ty_a = ti.ggml_type()?;
            // B's side: its own tensor, or a dense f32 rebuild through the MLA adapter.
            let (b_src, b_type_name) = match b.find(&ti.name) {
                Some(rb) => {
                    let tb = b.info(rb);
                    let ty_b = tb.ggml_type()?;
                    (
                        BSrc::Raw(ty_b, b.shards[rb.shard].tensor_bytes(tb)?),
                        tb.dtype_name.clone(),
                    )
                }
                None => {
                    let (k, v) = mla_split_names(&ti.name)
                        .ok_or_else(|| Error::Format("tensor vanished".into()))?;
                    (
                        BSrc::Dense(mla_kv_b_from_split(ti, b, &k, &v)?),
                        "mla-k_b+v_b".to_string(),
                    )
                }
            };
            let ty_b = match &b_src {
                BSrc::Raw(t, _) => *t,
                BSrc::Dense(_) => GgmlType::F32,
            };
            if !ty_a.can_dequantize() || !ty_b.can_dequantize() {
                return Err(Error::Unsupported(format!(
                    "'{}' type cannot be decoded",
                    ti.name
                )));
            }
            let b_src = &b_src;
            let ne0 = *ti.ggml_dims.first().unwrap_or(&1);
            let rows = ti.num_elements / ne0.max(1);
            let block_lcm = {
                let (ba, _) = ty_a.block();
                let (bb, _) = ty_b.block();
                let (bo, _) = ty_out.block();
                ba.max(bb).max(bo)
            };
            if ne0 % block_lcm != 0 && ne0 % ty_a.block().0 != 0 {
                return fmt_err(format!("'{}' rows do not align to quant blocks", ti.name));
            }
            let rows_per_chunk = (opts.chunk_elements / ne0.max(1)).max(1);
            let ranges: Vec<(usize, usize)> = (0..rows)
                .step_by(rows_per_chunk)
                .map(|r0| (r0, (r0 + rows_per_chunk).min(rows)))
                .collect();
            let decode = |ty: GgmlType, src: &[u8], r0: usize, r1: usize| -> Result<Vec<f32>> {
                let b0 = ty.byte_size(r0 * ne0)?;
                let b1 = ty.byte_size(r1 * ne0)?;
                dequantize(ty, &src[b0..b1], (r1 - r0) * ne0)
            };
            let decode_b = move |r0: usize, r1: usize| -> Result<Vec<f32>> {
                match b_src {
                    BSrc::Raw(ty, src) => decode(*ty, src, r0, r1),
                    BSrc::Dense(v) => {
                        v.get(r0 * ne0..r1 * ne0)
                            .map(<[f32]>::to_vec)
                            .ok_or_else(|| {
                                Error::Format("adapted tensor shorter than its rows".into())
                            })
                    }
                }
            };
            // Pass 1 (SLERP only): global dot and norms.
            let coeffs = match opts.method {
                FuseMethod::Linear { t } => ((1.0 - t) as f64, t as f64),
                FuseMethod::Slerp { t } => {
                    let mut acc = Acc {
                        finite: true,
                        ..Default::default()
                    };
                    for group in ranges.chunks(opts.workers) {
                        let parts: Vec<Result<Acc>> = std::thread::scope(|sc| {
                            let hs: Vec<_> = group
                                .iter()
                                .map(|&(r0, r1)| {
                                    sc.spawn(move || -> Result<Acc> {
                                        let x = decode(ty_a, bytes_a, r0, r1)?;
                                        let y = decode_b(r0, r1)?;
                                        let mut c = Acc {
                                            finite: true,
                                            ..Default::default()
                                        };
                                        for (p, q) in x.iter().zip(y.iter()) {
                                            c.ab += (*p as f64) * (*q as f64);
                                            c.aa += (*p as f64) * (*p as f64);
                                            c.bb += (*q as f64) * (*q as f64);
                                        }
                                        Ok(c)
                                    })
                                })
                                .collect();
                            hs.into_iter()
                                .map(|h| h.join().unwrap_or_else(|_| fmt_err("worker panicked")))
                                .collect()
                        });
                        for p in parts {
                            acc.add(&p?);
                        }
                    }
                    let dot = cos(acc.ab, acc.aa, acc.bb).clamp(-1.0, 1.0);
                    if dot.abs() > 0.9995 {
                        ((1.0 - t) as f64, t as f64)
                    } else {
                        let th0 = dot.acos();
                        let st0 = th0.sin();
                        let tht = th0 * t as f64;
                        ((th0 - tht).sin() / st0, tht.sin() / st0)
                    }
                }
            };
            // Pass 2: merge, quantize, measure, write in order.
            let mut acc = Acc {
                finite: true,
                ..Default::default()
            };
            let mut tensor_written = 0u64;
            for group in ranges.chunks(opts.workers) {
                let outs: Vec<Result<(Vec<u8>, Acc)>> = std::thread::scope(|sc| {
                    let hs: Vec<_> = group
                        .iter()
                        .map(|&(r0, r1)| {
                            sc.spawn(move || -> Result<(Vec<u8>, Acc)> {
                                let x = decode(ty_a, bytes_a, r0, r1)?;
                                let y = decode_b(r0, r1)?;
                                let m: Vec<f32> = x
                                    .iter()
                                    .zip(y.iter())
                                    .map(|(p, q)| {
                                        (coeffs.0 * *p as f64 + coeffs.1 * *q as f64) as f32
                                    })
                                    .collect();
                                let qb = quantize_as(*ty_out, &m)?;
                                let dq = dequantize(*ty_out, &qb, m.len())?;
                                let mut c = Acc {
                                    finite: true,
                                    ..Default::default()
                                };
                                for i in 0..m.len() {
                                    let (p, q, v, d) =
                                        (x[i] as f64, y[i] as f64, m[i] as f64, dq[i] as f64);
                                    if !v.is_finite() || !d.is_finite() {
                                        c.finite = false;
                                        continue;
                                    }
                                    c.ab += p * q;
                                    c.aa += p * p;
                                    c.bb += q * q;
                                    c.ma += v * p;
                                    c.mb += v * q;
                                    c.mm += v * v;
                                    c.mq += v * d;
                                    c.qq += d * d;
                                }
                                Ok((qb, c))
                            })
                        })
                        .collect();
                    hs.into_iter()
                        .map(|h| h.join().unwrap_or_else(|_| fmt_err("worker panicked")))
                        .collect()
                });
                for o in outs {
                    let (qb, c) = o?;
                    acc.add(&c);
                    emit(&mut w, &qb, &mut hasher)?;
                    tensor_written += qb.len() as u64;
                }
            }
            if tensor_written != *size {
                return fmt_err(format!(
                    "'{}' wrote {tensor_written} bytes, header declares {size}",
                    ti.name
                ));
            }
            written += tensor_written;
            per_tensor.push(FusedTensor {
                name: ti.name.clone(),
                in_types: (ti.dtype_name.clone(), b_type_name.clone()),
                out_type: ty_out.name().to_string(),
                elements: ti.num_elements as u64,
                cos_parents: cos(acc.ab, acc.aa, acc.bb),
                cos_out_a: cos(acc.ma, acc.mm, acc.aa),
                cos_out_b: cos(acc.mb, acc.mm, acc.bb),
                cos_quant: cos(acc.mq, acc.mm, acc.qq),
                coeffs,
            });
            if !acc.finite {
                return fmt_err(format!("'{}' fused to non-finite values", ti.name));
            }
            if let Some(g) = wg {
                // A pending write cool-down, slept in short steps that honour Cancel (CWE-400).
                let pause = g.take_pause();
                if !pause.is_zero() {
                    let slept = crate::storage_guard::sleep_unless_stopped(pause, || {
                        opts.control.stopped()
                    });
                    g.paused(slept);
                }
                // Other programs may fill the drive too: re-check what is left against the floor.
                if written - last_free_check >= crate::write_guard::RECHECK_BYTES {
                    last_free_check = written;
                    g.check_free(out_dir, expected_len.saturating_sub(written))?;
                }
            }
            opts.control.tick();
        }
        let t_flush = Instant::now();
        w.flush()?;
        if let Some(g) = wg {
            g.after_write(0, t_flush.elapsed());
        }
        drop(w);
        let digest = hex::encode(hasher.finalize());
        {
            let mine: &[FusedTensor] = &per_tensor[shard_first_tensor..];
            let k = mine.len().max(1) as f64;
            let line = serde_json::json!({
                "shard": name, "bytes": written, "sha256": digest, "tensors": mine.len(),
                "min_cos_quant": mine.iter().map(|p| p.cos_quant).fold(1.0, f64::min),
                "mean_cos_out_a": mine.iter().map(|p| p.cos_out_a).sum::<f64>() / k,
                "mean_cos_out_b": mine.iter().map(|p| p.cos_out_b).sum::<f64>() / k,
                "wall_s": t0.elapsed().as_secs_f64(),
            });
            let mut pf = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&progress_path)?;
            writeln!(pf, "{line}")?;
        }
        outputs.push((name, written, digest));
        done_tensors += tensors.len();
        if done_tensors >= limit {
            break;
        }
    }
    let n = per_tensor.len().max(1) as f64;
    Ok(FuseReport {
        architecture: a.architecture(),
        method: opts.method,
        out_type: opts.out_type.name().to_string(),
        tensors: per_tensor.len(),
        total_params: per_tensor.iter().map(|p| p.elements).sum(),
        output_files: outputs,
        wall_s: t0.elapsed().as_secs_f64(),
        process_private_peak: mem_sample().process_private_peak,
        min_cos_quant: per_tensor.iter().map(|p| p.cos_quant).fold(1.0, f64::min),
        mean_cos_out_a: per_tensor.iter().map(|p| p.cos_out_a).sum::<f64>() / n,
        mean_cos_out_b: per_tensor.iter().map(|p| p.cos_out_b).sum::<f64>() / n,
        all_finite: true,
        adapted_tensors: adapted,
        resumed_shards: resumed,
        per_tensor,
        storage_write: opts.write_guard.as_ref().map(|g| g.report()),
    })
}

// =============================================================================
// 6. Tests (synthetic fixtures; the 671B run is recorded in docs/qa/real-run)
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::synth::build_synthetic_packed_moe_gguf;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "nexus-big-model-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn split_name_parsing() {
        assert_eq!(
            parse_split_name("M-Q4_K_M-00002-of-00009.gguf"),
            Some(("M-Q4_K_M".into(), 2, 9))
        );
        assert_eq!(parse_split_name("model.gguf"), None);
        assert_eq!(parse_split_name("x-00000-of-00009.gguf"), None);
        assert_eq!(parse_split_name("x-00010-of-00009.gguf"), None);
    }

    #[test]
    fn plan_covers_every_byte_and_groups_experts() {
        let d = tmp("plan");
        let g = build_synthetic_packed_moe_gguf(&d.join("m.gguf")).unwrap();
        let set = ShardSet::open(&g).unwrap();
        let plan = plan_slices(&set, MIN_SLICE_BYTES).unwrap();
        let sum: u64 = plan.slices.iter().map(|s| s.bytes).sum();
        assert_eq!(sum, set.total_tensor_bytes());
        assert!(plan.slices.iter().any(|s| s.group.contains("experts[")));
        assert!(plan.slices.iter().all(|s| s.bytes <= MIN_SLICE_BYTES));
        assert!(plan_slices(&set, 1024).is_err(), "tiny caps are refused");
    }

    #[test]
    fn chop_and_split_keep_row_alignment() {
        let p = SlicePart {
            tensor: "t".into(),
            shard: 0,
            ggml_type: "Q8_0".into(),
            abs_offset: 100,
            byte_len: 34 * 10,
            elements: 32 * 10,
            row_elements: 32,
        };
        let pieces = chop_part(p.clone(), 34 * 3).unwrap();
        assert_eq!(pieces.len(), 4);
        assert_eq!(pieces.iter().map(|x| x.byte_len).sum::<u64>(), p.byte_len);
        assert_eq!(pieces[1].abs_offset, 100 + 34 * 3);
        assert!(
            chop_part(p, 10).is_err(),
            "a row larger than the cap is refused"
        );
    }

    #[test]
    fn run_loads_everything_deterministically() {
        let d = tmp("run");
        let g = build_synthetic_packed_moe_gguf(&d.join("m.gguf")).unwrap();
        let set = ShardSet::open(&g).unwrap();
        let rep = run_slices(
            &set,
            &RunOptions {
                budget: BudgetMode::Fixed(8 << 20),
                workers: 3,
                sweeps: 2,
                min_free_bytes: 0,
                spot_elements: None,
                max_slice_bytes: Some(MIN_SLICE_BYTES),
                limit_slices: None,
                pressure_wait: Duration::from_secs(1),
                control: Default::default(),
                storage: None,
            },
        )
        .unwrap();
        assert!(rep
            .sweeps
            .iter()
            .all(|s| s.full_coverage && s.non_finite_slices == 0));
        assert_eq!(rep.determinism_mismatched, 0);
        assert_eq!(rep.determinism_matched, rep.planned_slices);
        assert!(rep.budget_never_exceeded);
        assert!(rep.peak_inflight_bytes <= 8 << 20);
        assert!(rep.dynamic_events.is_empty(), "no pressure, no events");
    }

    /// DRV-16: a range whose sweeps disagree is re-read once; a one-off wrong digest is called
    /// `transient`, a majority that disagrees with the file is `changed`, and the cap is kept.
    #[test]
    fn mismatched_ranges_are_reread_and_classified() {
        let d = tmp("recheck");
        let g = build_synthetic_packed_moe_gguf(&d.join("m.gguf")).unwrap();
        let set = ShardSet::open(&g).unwrap();
        let opts = RunOptions {
            budget: BudgetMode::Fixed(8 << 20),
            workers: 2,
            sweeps: 3,
            min_free_bytes: 0,
            spot_elements: None,
            max_slice_bytes: Some(MIN_SLICE_BYTES),
            limit_slices: None,
            pressure_wait: Duration::from_secs(1),
            control: Default::default(),
            storage: None,
        };
        let rep = run_slices(&set, &opts).unwrap();
        assert!(
            rep.determinism_rechecks.is_empty(),
            "nothing to re-read on a clean run"
        );
        let specs: BTreeMap<(usize, String), SliceSpec> = plan_slices(&set, MIN_SLICE_BYTES)
            .unwrap()
            .slices
            .into_iter()
            .map(|s| ((s.id, s.group.clone()), s))
            .collect();
        let bad = "00".repeat(32);
        // Range A: sweep 1 read wrong once. Range B: sweeps 0 and 2 read wrong (still transient: the re-read
        // matches sweep 1). Range C: every sweep disagrees with the file -> changed.
        let mut rs = rep.slices.clone();
        let (a, b) = (rs[0].plan_id, rs[1].plan_id);
        for r in rs.iter_mut() {
            if (r.plan_id == a && r.sweep == 1) || (r.plan_id == b && r.sweep != 1) {
                r.sha256 = bad.clone();
            }
        }
        let out = recheck_mismatches(&set, &opts, &rs, &specs);
        assert_eq!(out.len(), 2);
        let ra = out.iter().find(|x| x.plan_id == a).unwrap();
        assert_eq!(ra.verdict, "transient");
        assert_eq!(ra.odd_sweeps, vec![1]);
        assert!(ra.reread_sha256.as_deref().is_some_and(|x| x != bad));
        let rb = out.iter().find(|x| x.plan_id == b).unwrap();
        assert_eq!(rb.verdict, "transient");
        assert_eq!(rb.odd_sweeps, vec![0, 2]);
        // Two sweeps, one wrong (the owner-PC case): a 1-1 tie that the re-read settles as transient.
        let two: Vec<SliceResult> = rep
            .slices
            .iter()
            .filter(|r| r.sweep < 2)
            .cloned()
            .map(|mut r| {
                if r.plan_id == a && r.sweep == 0 {
                    r.sha256 = bad.clone();
                }
                r
            })
            .collect();
        let out2 = recheck_mismatches(&set, &opts, &two, &specs);
        assert_eq!(out2.len(), 1);
        assert_eq!(out2[0].verdict, "transient");
        assert_eq!(out2[0].odd_sweeps, vec![0]);
        // Every sweep disagrees with the file: changed.
        let mut c3 = rep.slices.clone();
        for r in c3.iter_mut().filter(|r| r.plan_id == a) {
            r.sha256 = format!("{}{}", "11".repeat(31), r.sweep);
        }
        let out3 = recheck_mismatches(&set, &opts, &c3, &specs);
        assert_eq!(out3[0].verdict, "changed");
        // Cap: every range wrong in sweep 0 -> only the first MAX are re-read.
        let mut all = rep.slices.clone();
        for r in all.iter_mut().filter(|r| r.sweep == 0) {
            r.sha256 = bad.clone();
        }
        let out = recheck_mismatches(&set, &opts, &all, &specs);
        if out.len() > MAX_DETERMINISM_RECHECKS {
            assert!(out[MAX_DETERMINISM_RECHECKS..]
                .iter()
                .all(|x| x.verdict == "skipped"));
        }
        assert_eq!(
            out.iter().filter(|x| x.verdict == "transient").count(),
            out.len().min(MAX_DETERMINISM_RECHECKS)
        );
    }

    #[test]
    fn run_and_fuse_stop_when_asked_and_count_progress() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use std::sync::Arc;
        let d = tmp("stop");
        let g = build_synthetic_packed_moe_gguf(&d.join("m.gguf")).unwrap();
        let set = ShardSet::open(&g).unwrap();
        let run = |stop: bool, done: &Arc<AtomicU64>| {
            run_slices(
                &set,
                &RunOptions {
                    budget: BudgetMode::Fixed(8 << 20),
                    workers: 2,
                    sweeps: 1,
                    min_free_bytes: 0,
                    spot_elements: None,
                    max_slice_bytes: Some(MIN_SLICE_BYTES),
                    limit_slices: None,
                    pressure_wait: Duration::from_secs(1),
                    control: RunControl {
                        stop: Some(Arc::new(AtomicBool::new(stop))),
                        done: Some(Arc::clone(done)),
                    },
                    storage: None,
                },
            )
        };
        let done = Arc::new(AtomicU64::new(0));
        let rep = run(false, &done).unwrap();
        assert_eq!(done.load(Ordering::Relaxed), rep.planned_slices as u64);
        let err = run(true, &Arc::new(AtomicU64::new(0)))
            .unwrap_err()
            .to_string();
        assert!(err.contains("cancelled"), "{err}");
        let stopped = FuseOptions {
            method: FuseMethod::Linear { t: 0.5 },
            out_type: GgmlType::Q8_0,
            workers: 1,
            chunk_elements: 4096,
            limit_tensors: None,
            resume: false,
            control: RunControl {
                stop: Some(Arc::new(AtomicBool::new(true))),
                done: None,
            },
            write_guard: None,
        };
        let err = fuse_shard_sets(&set, &set, &d.join("out"), &stopped)
            .unwrap_err()
            .to_string();
        assert!(err.contains("cancelled"), "{err}");
    }

    #[test]
    fn dynamic_slicing_splits_under_pressure() {
        // A floor above all free RAM makes the effective budget the in-flight
        // total only, so the first oversized slice must be split until a single
        // row remains - then the run fails closed rather than over-allocating.
        let d = tmp("dyn");
        let g = build_synthetic_packed_moe_gguf(&d.join("m.gguf")).unwrap();
        let set = ShardSet::open(&g).unwrap();
        let err = run_slices(
            &set,
            &RunOptions {
                budget: BudgetMode::Fixed(8 << 20),
                workers: 1,
                sweeps: 1,
                min_free_bytes: u64::MAX,
                spot_elements: Some(64),
                max_slice_bytes: Some(MIN_SLICE_BYTES),
                limit_slices: Some(1),
                pressure_wait: Duration::from_millis(300),
                control: Default::default(),
                storage: None,
            },
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("cannot be split further"), "{err}");
    }

    #[test]
    fn fuse_with_itself_reproduces_the_parent_and_reloads() {
        let d = tmp("fuse");
        let g = build_synthetic_packed_moe_gguf(&d.join("m.gguf")).unwrap();
        let a = ShardSet::open(&g).unwrap();
        let b = ShardSet::open(&g).unwrap();
        for method in [FuseMethod::Linear { t: 0.5 }, FuseMethod::Slerp { t: 0.3 }] {
            let out = d.join(format!(
                "out-{}",
                matches!(method, FuseMethod::Slerp { .. })
            ));
            let rep = fuse_shard_sets(
                &a,
                &b,
                &out,
                &FuseOptions {
                    method,
                    out_type: GgmlType::Q8_0,
                    workers: 2,
                    chunk_elements: 4096,
                    limit_tensors: None,
                    resume: false,
                    control: Default::default(),
                    write_guard: None,
                },
            )
            .unwrap();
            assert_eq!(rep.tensors, a.order.len());
            assert!(rep.mean_cos_out_a > 0.999, "{}", rep.mean_cos_out_a);
            let fused = ShardSet::open(&out.join("fused.gguf")).unwrap();
            assert_eq!(fused.order.len(), a.order.len());
            // The size planned before the fuse is the size of the tensors that were written.
            let planned = planned_fuse_size(&a, GgmlType::Q8_0).unwrap();
            assert_eq!(planned, (fused.total_params(), fused.total_tensor_bytes()));
            assert_eq!(fused.architecture(), a.architecture());
            assert!(fused.shards[0].get_meta("nexus.fuse.method").is_some());
            // The fused model is itself sliceable.
            assert!(plan_slices(&fused, MIN_SLICE_BYTES).is_ok());
            // A second fuse into the same directory is refused (no overwrite).
            assert!(fuse_shard_sets(
                &a,
                &b,
                &out,
                &FuseOptions {
                    method,
                    out_type: GgmlType::Q8_0,
                    workers: 1,
                    chunk_elements: 4096,
                    limit_tensors: None,
                    resume: false,
                    control: Default::default(),
                    write_guard: None,
                }
            )
            .is_err());
        }
    }

    #[test]
    fn fuse_write_guard_reports_and_stops_at_the_floor() {
        use crate::write_guard::{WriteGuard, WriteGuardConfig};
        let d = tmp("fusewg");
        let g = build_synthetic_packed_moe_gguf(&d.join("m.gguf")).unwrap();
        let a = ShardSet::open(&g).unwrap();
        let opts = |floor: u64| FuseOptions {
            method: FuseMethod::Linear { t: 0.5 },
            out_type: GgmlType::Q8_0,
            workers: 1,
            chunk_elements: 4096,
            limit_tensors: None,
            resume: false,
            control: Default::default(),
            write_guard: Some(std::sync::Arc::new(
                WriteGuard::new(WriteGuardConfig {
                    min_free_bytes: Some(floor),
                    slowdown_pause: true,
                    cooldown_ms: 0,
                    ..Default::default()
                })
                .unwrap(),
            )),
        };
        // A small floor: the fuse completes and the report says what was written and checked.
        let rep = fuse_shard_sets(&a, &a, &d.join("ok"), &opts(1 << 20)).unwrap();
        let w = rep.storage_write.expect("write report");
        assert!(w.free_checks >= 1, "{w:?}");
        assert_eq!(
            w.bytes_written,
            rep.output_files.iter().map(|f| f.1).sum::<u64>()
        );
        // A floor no drive can keep: refused before any shard is written.
        let err = fuse_shard_sets(&a, &a, &d.join("full"), &opts(64 << 40))
            .unwrap_err()
            .to_string();
        assert!(err.contains("disk-floor"), "{err}");
        assert!(!d.join("full").join("fused.gguf").exists());
    }

    #[test]
    fn full_precision_tensors_keep_full_precision() {
        let mk = |name: &str, dims: Vec<usize>, ty: GgmlType| crate::gguf::GgufTensorInfo {
            name: name.into(),
            row_major_shape: dims.iter().rev().copied().collect(),
            num_elements: dims.iter().product(),
            ggml_dims: dims,
            dtype_name: ty.name().into(),
            ggml_type_id: ty.id(),
            rel_offset: 0,
            abs_offset: 0,
            byte_len: 0,
            shard: 0,
        };
        let want = GgmlType::Q4_0;
        assert_eq!(
            choose_out_type(
                &mk("blk.0.ffn_gate_exps.bias", vec![64, 8], GgmlType::F32),
                want
            ),
            GgmlType::F32
        );
        assert_eq!(
            choose_out_type(
                &mk("blk.0.ffn_gate_inp.weight", vec![64, 8], GgmlType::F32),
                want
            ),
            GgmlType::F32
        );
        assert_eq!(
            choose_out_type(&mk("token_embd.weight", vec![64, 8], GgmlType::BF16), want),
            GgmlType::F16
        );
        assert_eq!(
            choose_out_type(
                &mk("blk.0.attn_q.weight", vec![64, 8], GgmlType::Q4_K),
                want
            ),
            GgmlType::Q4_0
        );
        assert_eq!(
            choose_out_type(
                &mk("blk.0.attn_q.weight", vec![48, 8], GgmlType::Q8_0),
                want
            ),
            GgmlType::F16
        );
        assert_eq!(
            choose_out_type(&mk("blk.0.attn_norm.weight", vec![64], GgmlType::F32), want),
            GgmlType::F32
        );
    }

    /// Writes a minimal GGUF v3 with F32 tensors (`ggml_dims` order) for tests.
    fn write_f32_gguf(path: &Path, tensors: &[(&str, Vec<usize>, Vec<f32>)]) {
        let mut h = Vec::new();
        h.extend_from_slice(b"GGUF");
        h.extend_from_slice(&3u32.to_le_bytes());
        h.extend_from_slice(&(tensors.len() as u64).to_le_bytes());
        h.extend_from_slice(&1u64.to_le_bytes());
        gguf_str(&mut h, "general.architecture");
        h.extend_from_slice(&8u32.to_le_bytes());
        gguf_str(&mut h, "deepseek2");
        let mut rel = 0u64;
        for (n, dims, v) in tensors {
            gguf_str(&mut h, n);
            h.extend_from_slice(&(dims.len() as u32).to_le_bytes());
            for d in dims {
                h.extend_from_slice(&(*d as u64).to_le_bytes());
            }
            h.extend_from_slice(&GgmlType::F32.id().to_le_bytes());
            h.extend_from_slice(&rel.to_le_bytes());
            rel = (rel + 4 * v.len() as u64).div_ceil(32) * 32;
        }
        while h.len() % 32 != 0 {
            h.push(0);
        }
        let start = h.len();
        for (_, _, v) in tensors {
            while (h.len() - start) % 32 != 0 {
                h.push(0);
            }
            for x in v {
                h.extend_from_slice(&x.to_le_bytes());
            }
        }
        std::fs::write(path, h).unwrap();
    }

    #[test]
    fn mla_split_layout_is_rebuilt_exactly() {
        // H=2 heads, C=32 (kv_lora), Dn=3, Dv=2: kv_b row-major [H*(Dn+Dv)=10, C=32].
        let (h, c, dn, dv) = (2usize, 32usize, 3usize, 2usize);
        let kv: Vec<f32> = (0..h * (dn + dv) * c)
            .map(|i| i as f32 * 0.01 - 1.0)
            .collect();
        let mut kb = vec![0f32; h * c * dn];
        let mut vb = vec![0f32; h * dv * c];
        for hh in 0..h {
            for d in 0..dn {
                for cc in 0..c {
                    kb[(hh * c + cc) * dn + d] = kv[(hh * (dn + dv) + d) * c + cc];
                }
            }
            for v in 0..dv {
                for cc in 0..c {
                    vb[(hh * dv + v) * c + cc] = kv[(hh * (dn + dv) + dn + v) * c + cc];
                }
            }
        }
        let d = tmp("mla");
        let other = vec![0.5f32; 32];
        write_f32_gguf(
            &d.join("a.gguf"),
            &[
                ("blk.0.attn_kv_b.weight", vec![c, h * (dn + dv)], kv.clone()),
                ("blk.0.attn_norm.weight", vec![32], other.clone()),
            ],
        );
        write_f32_gguf(
            &d.join("b.gguf"),
            &[
                ("blk.0.attn_k_b.weight", vec![dn, c, h], kb),
                ("blk.0.attn_v_b.weight", vec![c, dv, h], vb),
                ("blk.0.attn_norm.weight", vec![32], other),
            ],
        );
        let a = ShardSet::open(&d.join("a.gguf")).unwrap();
        let b = ShardSet::open(&d.join("b.gguf")).unwrap();
        let ia = a.info(a.find("blk.0.attn_kv_b.weight").unwrap()).clone();
        let rebuilt =
            mla_kv_b_from_split(&ia, &b, "blk.0.attn_k_b.weight", "blk.0.attn_v_b.weight").unwrap();
        assert_eq!(rebuilt, kv, "rebuilt kv_b equals the original exactly");
        // Fusing A with B (t = 1 picks B) reproduces A's values through the adapter.
        let rep = fuse_shard_sets(
            &a,
            &b,
            &d.join("out"),
            &FuseOptions {
                method: FuseMethod::Linear { t: 1.0 },
                out_type: GgmlType::F16,
                workers: 1,
                chunk_elements: 4096,
                limit_tensors: None,
                resume: false,
                control: Default::default(),
                write_guard: None,
            },
        )
        .unwrap();
        assert_eq!(rep.adapted_tensors, 1);
        assert!(rep.per_tensor.iter().all(|t| t.cos_out_a > 0.9999));
    }

    #[test]
    fn fuse_resume_rewrites_only_a_cut_short_shard() {
        let d = tmp("resume");
        let g = build_synthetic_packed_moe_gguf(&d.join("m.gguf")).unwrap();
        let a = ShardSet::open(&g).unwrap();
        let opts = |resume| FuseOptions {
            method: FuseMethod::Linear { t: 0.5 },
            out_type: GgmlType::Q8_0,
            workers: 2,
            chunk_elements: 4096,
            limit_tensors: None,
            resume,
            control: Default::default(),
            write_guard: None,
        };
        let out = d.join("out");
        fuse_shard_sets(&a, &a, &out, &opts(false)).unwrap();
        let f = out.join("fused.gguf");
        let full = std::fs::read(&f).unwrap();
        // A complete shard is kept as is.
        let kept = fuse_shard_sets(&a, &a, &out, &opts(true)).unwrap();
        assert_eq!(kept.resumed_shards, 1);
        // A shard cut short (as by a full disk) is rewritten byte-identically.
        std::fs::write(&f, &full[..full.len() / 2]).unwrap();
        let redone = fuse_shard_sets(&a, &a, &out, &opts(true)).unwrap();
        assert_eq!(redone.resumed_shards, 0);
        assert_eq!(std::fs::read(&f).unwrap(), full);
        assert!(out.join("fuse-progress.jsonl").is_file());
        // Without --resume an existing directory is still refused.
        assert!(fuse_shard_sets(&a, &a, &out, &opts(false)).is_err());
    }

    #[test]
    fn mem_probe_reports_ram() {
        let m = mem_sample();
        assert!(m.total_phys > 0 && m.avail_phys > 0 && m.avail_phys <= m.total_phys);
    }
}
