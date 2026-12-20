// =============================================================================
// File: crates/nexus-runtime/examples/nxdb50_moe_reads.rs
// Purpose: NXDB-50 measurement: does a token of a MoE model loaded from an NXDB model folder read only the experts
//          its router picks? Imports a GGUF into a new NXDB model folder (`nexus_nxdb::model::import_gguf`), evicts
//          the partition files from the page cache (fsync + POSIX_FADV_DONTNEED), loads the folder zero-copy with
//          `direct_load::open_nxdb_model` (weight verification off, as in normal serving), runs N tokens, then counts
//          with mincore(2) how many bytes of the expert segments and of everything else are resident. Also checks
//          that the logits equal a direct load of the source GGUF. Prints JSON.
// Usage:   cargo run --release -p nexus-runtime --example nxdb50_moe_reads -- <model.gguf> <new folder> [tokens]
// Inputs:  a local GGUF chosen by the operator (untrusted bytes: parsed by the same checked loaders as always).
// Security: Linux only (mincore / posix_fadvise through libc); writes only the new folder (import refuses an
//          existing one, CWE-59); read-only maps. No GPU work.
// =============================================================================

#[cfg(target_os = "linux")]
fn main() {
    use nexus_ollama::DirectLoadOptions;
    use nexus_runtime::direct_load::open_nxdb_model;
    use nexus_runtime::NexusEngine;
    use std::os::fd::AsRawFd;
    use std::path::{Path, PathBuf};

    let args: Vec<String> = std::env::args().collect();
    let gguf = PathBuf::from(&args[1]);
    let dir = PathBuf::from(&args[2]);
    let tokens: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1);
    let t0 = std::time::Instant::now();
    nexus_nxdb::model::import_gguf(&gguf, &dir).expect("import");
    let import_s = t0.elapsed().as_secs_f64();
    let model = nexus_nxdb::model::Model::open(&dir).expect("open model");

    // Evict every partition file from the page cache (clean pages after fsync).
    let mut parts: Vec<String> = model
        .schema
        .tensors
        .iter()
        .map(|t| t.part.clone())
        .collect();
    parts.sort();
    parts.dedup();
    for p in &parts {
        let f = std::fs::File::open(dir.join(p)).unwrap();
        f.sync_all().unwrap();
        // SAFETY: valid fd, whole-file advice; no memory is touched.
        unsafe { libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
    }

    let opts = DirectLoadOptions {
        verify_digest: false,
        ..DirectLoadOptions::default()
    };
    let t1 = std::time::Instant::now();
    let file = open_nxdb_model(&dir, &opts).expect("open_nxdb_model");
    let source_format = file.manifest().source.format.clone();
    let engine = NexusEngine::from_direct_file(file, None).expect("engine");
    let load_s = t1.elapsed().as_secs_f64();
    let vocab = engine_vocab(&engine);
    let ids: Vec<u32> = [5u32, 9, 3, 17, 42, 7, 11, 13]
        .iter()
        .take(tokens)
        .map(|t| t % vocab)
        .collect();
    let mut st = engine.new_state().unwrap();
    let mut nx_logits = Vec::new();
    for (pos, &t) in ids.iter().enumerate() {
        nx_logits.push(engine.forward_token(t, pos, &mut st).unwrap());
    }

    // Resident bytes per range, measured on a fresh read-only map of the same file (same page cache).
    fn resident(path: &Path, off: u64, len: u64) -> u64 {
        let f = std::fs::File::open(path).unwrap();
        let m = unsafe { memmap2::Mmap::map(&f).unwrap() };
        let page = 4096u64;
        let start = off / page * page;
        let end = (off + len).min(m.len() as u64);
        if end <= start {
            return 0;
        }
        let n = ((end - start).div_ceil(page)) as usize;
        let mut vec = vec![0u8; n];
        // SAFETY: the range lies inside the mapping; vec has one byte per page.
        let rc = unsafe {
            libc::mincore(
                m.as_ptr().add(start as usize) as *mut libc::c_void,
                (end - start) as usize,
                vec.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        vec.iter().filter(|b| **b & 1 == 1).count() as u64 * page
    }
    let (mut exp_total, mut exp_res, mut other_total, mut other_res) = (0u64, 0u64, 0u64, 0u64);
    let mut experts_touched = 0usize;
    let mut experts_seen = 0usize;
    for t in &model.schema.tensors {
        let p = dir.join(&t.part);
        let r = nexus_nxdb::partition::PartitionReader::open(&p).unwrap();
        match t.experts {
            Some(n) => {
                for e in 0..n {
                    let s = r.segment(&format!("{}/e{e:04}", t.role)).unwrap();
                    let res = resident(&p, s.offset, s.length);
                    exp_total += s.length;
                    exp_res += res;
                    experts_seen += 1;
                    experts_touched += usize::from(res > 0);
                }
            }
            None => {
                let s = r.segment(&t.role).unwrap();
                other_total += s.length;
                other_res += resident(&p, s.offset, s.length);
            }
        }
    }
    drop(engine);

    // Reference: direct GGUF load, same tokens.
    let g = NexusEngine::from_direct_file(nexus_ollama::open_direct(&gguf, &opts).unwrap(), None)
        .unwrap();
    let mut st = g.new_state().unwrap();
    let mut same = true;
    for (pos, &t) in ids.iter().enumerate() {
        same &= g.forward_token(t, pos, &mut st).unwrap() == nx_logits[pos];
    }
    println!(
        "{}",
        serde_json::json!({
            "model": gguf.file_name().unwrap().to_string_lossy(),
            "load_path": source_format,
            "tokens": tokens,
            "import_s": (import_s * 100.0).round() / 100.0,
            "load_s": (load_s * 100.0).round() / 100.0,
            "logits_bit_identical_to_gguf": same,
            "expert_segments": experts_seen,
            "expert_segments_touched": experts_touched,
            "expert_bytes": exp_total,
            "expert_bytes_resident": exp_res,
            "other_bytes": other_total,
            "other_bytes_resident": other_res,
        })
    );
}

#[cfg(target_os = "linux")]
fn engine_vocab(e: &nexus_runtime::NexusEngine) -> u32 {
    e.tokenizer().vocab_size().max(1) as u32
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux only (mincore)");
}
