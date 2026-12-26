//! File: crates/nexus-runtime/src/swarm_manifest.rs
//!
//! Purpose: build peer-swarm slice manifests (`nexus_swarm::manifest`, plan tasks `SWM-4`, `SWM-8`) for GGUF models
//! (using `nexus_ollama::big_model::plan_slices`), `.nxm` / `.nexus` containers, and single or sharded safetensors
//! sets. The manifest's swarm id is what a node advertises (`SWM-3`) and what slice exchange (`SWM-8`) verifies against.
//! The running node shares GGUF models only (`swarm_node.rs`); the `.nxm` and safetensors builders have unit tests and
//! no caller yet.
//!
//! Inputs/outputs: the model's file(s) (single or split, local and trusted: the user's own model) and the slice
//! byte cap; returns the manifest. Nothing is sent anywhere.
//!
//! Security controls:
//! - CWE-345 / `SWM-SR-6`: every slice hash and file hash is computed here from the user's own files, so a peer's
//!   bytes are later checked against values this node derived itself.
//! - CWE-22: only the paths the caller passes (already resolved by the model store) are opened, read-only.
//! - CWE-400: hashing streams through a 1 MiB buffer; the slice plan's own caps apply (`big_model`).
//! - Group labels from the plan are mapped to the manifest's allow-listed label alphabet (`#` becomes `-`).
//!
//! Dependencies: nexus-ollama (slice plan), nexus-swarm (manifest), sha2.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use nexus_ollama::big_model::{plan_slices, ShardSet};
use nexus_swarm::manifest::{self, Manifest, Range, Shard, SourceFormat};
use sha2::{Digest, Sha256};

/// Slice byte cap the swarm manager (`SWM-9`) uses for every shared GGUF model. It is part of the swarm id (the
/// manifest depends on the plan), so every node must use the same value: changing it starts new swarms.
pub const SWARM_SLICE_BYTES: u64 = 64 << 20;

/// SHA-256 and size of a file, streamed.
fn hash_file(path: &Path) -> Result<Shard, String> {
    let mut f = File::open(path).map_err(|_| "swarm-manifest-open-failed".to_string())?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut bytes = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|_| "swarm-manifest-read-failed".to_string())?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        bytes += n as u64;
    }
    Ok(Shard {
        bytes,
        sha256: h.finalize().into(),
    })
}

/// The model identity used when the caller has none: the file's SHA-256 for one file (equal to an Ollama blob
/// digest), else SHA-256 of `NEXUS-SWARM-V1\nfiles\n` and every file hash in order.
pub fn default_base(shards: &[Shard]) -> [u8; 32] {
    if shards.len() == 1 {
        return shards[0].sha256;
    }
    let mut h = Sha256::new();
    h.update(b"NEXUS-SWARM-V1\nfiles\n");
    for s in shards {
        h.update(s.sha256);
    }
    h.finalize().into()
}

/// Build the swarm manifest for the GGUF model at `path` (first shard of a split set, or the single file).
///
/// # Parameters
/// - `max_slice_bytes`: slice byte cap passed to `plan_slices` (at least `big_model::MIN_SLICE_BYTES`).
/// - `base`: the model identity if the caller knows it (for example the Ollama blob digest); else [`default_base`].
///
/// # Errors
/// A reason string (no file contents, CWE-209): unreadable files, a refused slice plan, or a manifest rule (see `nexus_swarm::manifest::build`).
pub fn gguf_manifest(
    path: &Path,
    max_slice_bytes: u64,
    base: Option<[u8; 32]>,
) -> Result<Manifest, String> {
    let set = ShardSet::open(path).map_err(|e| format!("swarm-manifest-gguf: {e}"))?;
    let plan =
        plan_slices(&set, max_slice_bytes).map_err(|e| format!("swarm-manifest-plan: {e}"))?;
    let shards: Vec<Shard> = set
        .paths
        .iter()
        .map(|p| hash_file(p))
        .collect::<Result<_, _>>()?;
    let base = base.unwrap_or_else(|| default_base(&shards));
    let tensors: Vec<(String, Vec<Range>)> = plan
        .slices
        .iter()
        .map(|s| {
            let ranges = s
                .parts
                .iter()
                .map(|p| Range {
                    shard: p.shard as u32,
                    offset: p.abs_offset,
                    len: p.byte_len,
                })
                .collect();
            (s.group.replace('#', "-"), ranges)
        })
        .collect();
    let mut files: Vec<File> = set
        .paths
        .iter()
        .map(File::open)
        .collect::<std::io::Result<_>>()
        .map_err(|_| "swarm-manifest-open-failed".to_string())?;
    manifest::build(
        SourceFormat::Gguf,
        base,
        shards,
        tensors,
        |shard, offset, buf| {
            let f = &mut files[shard as usize];
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(buf)
        },
    )
    .map_err(|e| e.to_string())
}

/// Shared contiguous chunk-range builder for `.nxm`/`.nexus` and safetensors models (`SWM-4`, `SWM-8`).
///
/// # Security
/// Checks non-empty shard count, `MAX_SHARDS`, `max_slice_bytes > 0`, non-empty files, and pre-checks total slice
/// count against `manifest::MAX_SLICES` before allocating range vectors (CWE-400, CWE-20).
fn build_contiguous_manifest(
    format: SourceFormat,
    prefix: &str,
    paths: &[&Path],
    max_slice_bytes: u64,
    base: Option<[u8; 32]>,
) -> Result<Manifest, String> {
    if paths.is_empty() || paths.len() > manifest::MAX_SHARDS {
        return Err("swarm-manifest-bad-shard-count".to_string());
    }
    if max_slice_bytes == 0 {
        return Err("swarm-manifest-bad-slice-size".to_string());
    }
    let shards: Vec<Shard> = paths
        .iter()
        .map(|p| hash_file(p))
        .collect::<Result<_, _>>()?;
    let mut total_slices = 0usize;
    for s in &shards {
        if s.bytes == 0 {
            return Err("swarm-manifest-empty-file".to_string());
        }
        let count = s.bytes.div_ceil(max_slice_bytes);
        let count =
            usize::try_from(count).map_err(|_| "swarm-manifest-too-many-slices".to_string())?;
        total_slices = total_slices
            .checked_add(count)
            .filter(|&n| n <= manifest::MAX_SLICES)
            .ok_or_else(|| "swarm-manifest-too-many-slices".to_string())?;
    }
    let base = base.unwrap_or_else(|| default_base(&shards));
    let mut tensors: Vec<(String, Vec<Range>)> = Vec::with_capacity(total_slices);
    for (si, s) in shards.iter().enumerate() {
        let mut offset = 0u64;
        let mut chunk = 0usize;
        while offset < s.bytes {
            let len = (s.bytes - offset).min(max_slice_bytes);
            let label = if shards.len() == 1 {
                format!("{prefix}-{chunk:04}")
            } else {
                format!("{prefix}-{si:04}-{chunk:04}")
            };
            tensors.push((
                label,
                vec![Range {
                    shard: si as u32,
                    offset,
                    len,
                }],
            ));
            offset += len;
            chunk += 1;
        }
    }
    let mut files: Vec<File> = paths
        .iter()
        .map(File::open)
        .collect::<std::io::Result<_>>()
        .map_err(|_| "swarm-manifest-open-failed".to_string())?;
    manifest::build(format, base, shards, tensors, |shard, offset, buf| {
        let f = &mut files[shard as usize];
        f.seek(SeekFrom::Start(offset))?;
        f.read_exact(buf)
    })
    .map_err(|e| e.to_string())
}

/// Build the swarm manifest for a `.nxm` or `.nexus` universal container file (`SWM-4`, `SWM-8`). No caller yet.
///
/// # Errors
/// Fixed reason string (no file contents, CWE-209) if the file cannot be read, is empty, exceeds slice caps, or fails
/// `nexus_swarm::manifest::build`.
pub fn nxm_manifest(
    path: &Path,
    max_slice_bytes: u64,
    base: Option<[u8; 32]>,
) -> Result<Manifest, String> {
    build_contiguous_manifest(SourceFormat::Nxm, "chunk", &[path], max_slice_bytes, base)
}

/// Build the swarm manifest for a single or sharded safetensors model (`SWM-4`, `SWM-8`). No caller yet.
///
/// # Errors
/// Fixed reason string (no file contents, CWE-209) if `paths` is empty/over `MAX_SHARDS`, any file is empty or
/// unreadable, slice caps would be exceeded, or `nexus_swarm::manifest::build` refuses the manifest.
pub fn safetensors_manifest(
    paths: &[&Path],
    max_slice_bytes: u64,
    base: Option<[u8; 32]>,
) -> Result<Manifest, String> {
    build_contiguous_manifest(
        SourceFormat::Safetensors,
        "shard",
        paths,
        max_slice_bytes,
        base,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_ollama::big_model::MIN_SLICE_BYTES;
    use nexus_ollama::synth::build_synthetic_packed_moe_gguf;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d =
            std::env::temp_dir().join(format!("nexus-swarm-manifest-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn same_model_same_swarm_and_one_byte_changes_it() {
        let d = tmp("id");
        let a = build_synthetic_packed_moe_gguf(&d.join("a.gguf")).unwrap();
        // A second copy, as on another machine.
        let b = d.join("b.gguf");
        std::fs::copy(&a, &b).unwrap();
        let ma = gguf_manifest(&a, MIN_SLICE_BYTES, None).unwrap();
        let mb = gguf_manifest(&b, MIN_SLICE_BYTES, None).unwrap();
        assert_eq!(ma.swarm_id(), mb.swarm_id());
        assert_eq!(ma.base_sha256, ma.shards[0].sha256);
        assert!(ma.slices.iter().any(|s| s.group.contains("experts[")));
        assert!(ma.slices.iter().any(|s| s.group.starts_with("meta.")));
        assert_eq!(
            ma.slices.iter().map(|s| s.bytes).sum::<u64>(),
            std::fs::metadata(&a).unwrap().len()
        );
        // Round trip through the wire form.
        assert_eq!(nexus_swarm::manifest::decode(&ma.encode()).unwrap(), ma);
        // Flip one byte in the last tensor's data: different swarm.
        let mut bytes = std::fs::read(&b).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        std::fs::write(&b, &bytes).unwrap();
        let mc = gguf_manifest(&b, MIN_SLICE_BYTES, None).unwrap();
        assert_ne!(mc.swarm_id(), ma.swarm_id());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn nxm_manifest_round_trips_and_detects_one_byte_flip() {
        let d = tmp("nxm");
        let a = d.join("m.nxm");
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&a, &data).unwrap();
        let ma = nxm_manifest(&a, 2048, None).unwrap();
        assert_eq!(ma.format, SourceFormat::Nxm);
        assert_eq!(ma.slices.len(), 3);
        assert_eq!(ma.slices[0].group, "chunk-0000");
        assert_eq!(
            ma.slices.iter().map(|s| s.bytes).sum::<u64>(),
            data.len() as u64
        );
        assert_eq!(nexus_swarm::manifest::decode(&ma.encode()).unwrap(), ma);
        let mut flipped = data;
        flipped[4099] ^= 0x80;
        let b = d.join("m2.nxm");
        std::fs::write(&b, &flipped).unwrap();
        let mb = nxm_manifest(&b, 2048, None).unwrap();
        assert_ne!(ma.swarm_id(), mb.swarm_id());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn safetensors_manifest_multi_shard_and_bounds() {
        let d = tmp("st");
        let p1 = d.join("model-00001-of-00002.safetensors");
        let p2 = d.join("model-00002-of-00002.safetensors");
        std::fs::write(&p1, vec![1u8; 3000]).unwrap();
        std::fs::write(&p2, vec![2u8; 1500]).unwrap();
        let m = safetensors_manifest(&[p1.as_path(), p2.as_path()], 2048, None).unwrap();
        assert_eq!(m.format, SourceFormat::Safetensors);
        assert_eq!(m.shards.len(), 2);
        assert_eq!(m.slices.len(), 3);
        assert_eq!(m.base_sha256, default_base(&m.shards));
        assert_eq!(m.slices[0].group, "shard-0000-0000");
        assert_eq!(m.slices[2].group, "shard-0001-0000");
        assert_eq!(nexus_swarm::manifest::decode(&m.encode()).unwrap(), m);
        // Fail-closed bounds checks.
        assert_eq!(
            safetensors_manifest(&[], 2048, None).unwrap_err(),
            "swarm-manifest-bad-shard-count"
        );
        assert_eq!(
            safetensors_manifest(&[p1.as_path()], 0, None).unwrap_err(),
            "swarm-manifest-bad-slice-size"
        );
        let empty = d.join("empty.safetensors");
        std::fs::write(&empty, b"").unwrap();
        assert_eq!(
            safetensors_manifest(&[empty.as_path()], 2048, None).unwrap_err(),
            "swarm-manifest-empty-file"
        );
        // Pre-check prevents allocating > MAX_SLICES.
        let big = d.join("big.safetensors");
        std::fs::write(&big, vec![0u8; 16]).unwrap();
        let f = File::options().write(true).open(&big).unwrap();
        f.set_len((manifest::MAX_SLICES as u64) + 1).unwrap();
        drop(f);
        assert_eq!(
            safetensors_manifest(&[big.as_path()], 1, None).unwrap_err(),
            "swarm-manifest-too-many-slices"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
