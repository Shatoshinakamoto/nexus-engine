//! File: crates/nexus-runtime/src/swarm_manifest.rs
//!
//! Purpose: build a peer-swarm slice manifest (`nexus_swarm::manifest`, plan task `SWM-4`) for a GGUF model, using
//! the same slice plan the sliced runtime sweeps (`nexus_ollama::big_model::plan_slices`). The manifest's swarm id is
//! what a node advertises for that model (`SWM-3`) and what slice exchange (`SWM-8`) verifies against.
//!
//! Inputs/outputs: the model's GGUF file(s) (single or split, local and trusted: the user's own model) and the slice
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
}
