//! NXDB-81 measurement: what an int8 latent prefix file would cost, against the f32 rows written today.
//!
//! Where this fits: `crates/nexus-runtime/src/prefix_disk.rs` writes NXDB-32 prefix files as flat `f32` little
//! endian key and value rows with a SHA-256 over the payload. A DeepSeek-style model keeps a *compressed latent*
//! KV cache (BML-6), and `engine.rs::persist_prefix` writes nothing at all for such a layer ("a layer that cannot
//! be exported exactly (int8c, freed pages): nothing is written"). Plan row NXDB-81 asks for bytes and read time
//! per prefix before anyone builds an int8 latent form, so this file measures them.
//!
//! Inputs and trust boundaries: none that are untrusted. Every byte written here is generated in this test, inside
//! a `tempfile` folder that the test owns; no model, no network, no user data. The test only reads back what it
//! wrote.
//!
//! What it does NOT claim: nothing here measures accuracy. The quantisation error of an int8 latent depends on a
//! real model's values, so that part needs a real-model run (NXDB-81 says "after the BML PC result"). The int8
//! case below is a *byte-and-time proxy*: the same product code writes a payload of the size an int8 latent would
//! have, and the dequantisation work is timed separately, because the file format has no int8 store today.
//!
//! Security controls: this is a test, so the controls are the ones it must not break. It writes only under a
//! folder named after this process inside the system temp folder, created fresh and removed at the end, which is
//! the pattern every other test in this crate uses; it never sets `NEXUS_PREFIX_DISK_DIR` for the process (the
//! config is built in code, so a parallel test cannot be made to write somewhere else); and it stays `#[ignore]`d
//! so a CI runner's disk is never filled by a measurement (CWE-400). The folder name carries the process id, not a
//! user name or any other personal detail (CWE-200).
//!
//! Dependencies: the standard library and the crate's own `prefix_disk` module. Nothing is added to `Cargo.toml`,
//! so this file cannot change what the dependency audit sees.
//!
//! Run it with:
//! `cargo test --release -p nexus-runtime --test nxdb81_prefix_latent -- --ignored --nocapture`

use nexus_runtime::prefix_disk::{DiskCfg, LayerHead, LayerRows, PrefixDisk};
use std::path::PathBuf;
use std::time::Instant;

/// A fresh folder for one case of the measurement, under the system temp folder.
///
/// * `tag` — short name of the case (type: &str, letters and dashes only).
///
/// Security: the name holds this process's id and the tag, never a user name or path from the environment
/// (CWE-200); an older folder of the same name is removed first, so a leftover file cannot be measured by mistake.
fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nxdb81-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("temp folder is created");
    d
}

/// Tokens in the measured prefix. Above `min_tokens` (256) and long enough that the files are megabytes, not
/// kilobytes, so the timings are about I/O and not about opening a file.
const TOKENS: usize = 1024;
/// Attention layers written. A sample, not a whole model: the numbers are reported per token per layer so a reader
/// can scale them to the 61 layers of a DeepSeek-V3-shaped model themselves.
const LAYERS: usize = 8;

/// Builds one layer's rows, `TOKENS * stride` values for keys and the same for values.
///
/// * `stride` — values per token in ONE of the two arrays (type: usize, 1..=`MAX_STRIDE`). The file holds keys and
///   values, so a layer costs `2 * stride` values per token.
/// * `seed` — makes each layer's content different, so nothing is deduplicated by accident.
///
/// Security: the values are generated, never read from a model or the network.
fn rows(stride: usize, seed: f32) -> LayerRows {
    let n = TOKENS * stride;
    let k: Vec<f32> = (0..n).map(|i| seed + (i % 97) as f32 * 0.01).collect();
    let v: Vec<f32> = (0..n).map(|i| -seed + (i % 89) as f32 * 0.02).collect();
    LayerRows {
        head: LayerHead {
            stride,
            store: "f32".to_string(),
        },
        k,
        v,
    }
}

/// Sums the bytes of every file under `dir`, following its sub-folders.
///
/// * `dir` — a folder this test owns.
///
/// Security: it follows directory entries only, never symbolic links out of the folder (`metadata` on a link would
/// report the target, so links are skipped), which keeps the measurement inside the folder it created (CWE-59).
fn dir_bytes(dir: &std::path::Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    for e in entries.flatten() {
        let Ok(t) = e.file_type() else { continue };
        if t.is_symlink() {
            continue;
        } else if t.is_dir() {
            total += dir_bytes(&e.path());
        } else if let Ok(m) = e.metadata() {
            total += m.len();
        }
    }
    total
}

/// Writes one prefix of `LAYERS` layers at `stride`, then reads it back three times.
///
/// Returns `(bytes on disk, write milliseconds, median read milliseconds)`.
///
/// Preconditions: `dir` is a folder this test owns and may fill.
/// Security: the free-space floor is left at its default 4 GiB, so the measurement cannot fill the volume the
/// container runs on (BSL-14a, CWE-400); if the floor stops the write the test says so instead of reporting a zero.
fn measure(dir: &std::path::Path, stride: usize, label: &str) -> (u64, f64, f64) {
    let cfg = DiskCfg {
        dir: dir.to_path_buf(),
        max_bytes: 8 << 30,
        min_tokens: 256,
        write_budget_day: 8 << 30,
        admit_always: true,
        free_floor: 4 << 30,
    };
    // The model key is the 64 hex characters the real caller passes (`prefix_disk::model_key` hashes the model
    // file). This measurement has no model, so each case gets its own fixed key, derived from the case label only,
    // to keep the three cases in separate folders. It names no file on this machine (CWE-200).
    let key: String = {
        let mut h = [0u8; 32];
        for (i, b) in label.bytes().enumerate() {
            h[i % 32] ^= b.wrapping_add(i as u8);
        }
        h.iter().map(|b| format!("{b:02x}")).collect()
    };
    let disk = PrefixDisk::open(cfg, &key).expect("prefix folder opens");
    let tokens: Vec<u32> = (0..TOKENS as u32).map(|i| i * 7 + 1).collect();
    let layers: Vec<Option<LayerRows>> = (0..LAYERS)
        .map(|l| Some(rows(stride, l as f32 + 1.0)))
        .collect();

    let t0 = Instant::now();
    disk.write(&tokens, layers);
    let write_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let (_, name) = disk
        .best(&tokens, tokens.len())
        .expect("the prefix that was just written is found again");
    let mut reads = Vec::new();
    for _ in 0..3 {
        let t = Instant::now();
        let loaded = disk.load(&name).expect("the prefix reads back");
        reads.push(t.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(loaded.layers.len(), LAYERS, "every layer comes back");
    }
    reads.sort_by(|a, b| a.partial_cmp(b).unwrap());
    // The store keeps its files in a sub-folder named after the model key, so the bytes are summed recursively;
    // a top-level listing would count only directory inodes and make every case look the same size.
    let bytes = dir_bytes(dir);
    (bytes, write_ms, reads[1])
}

/// Times an int8 -> f32 dequantisation of as many values as one int8 latent prefix would hold, because the file
/// format has no int8 store and the read path would have to do this work before the engine can use the rows.
///
/// Returns milliseconds for `TOKENS * LAYERS * values_per_token` values.
fn dequant_ms(values_per_token: usize) -> f64 {
    let n = TOKENS * LAYERS * values_per_token;
    // One scale per row (per token per layer), as a per-row int8 quantisation would store it.
    let scales: Vec<f32> = (0..TOKENS * LAYERS)
        .map(|i| 0.01 + (i % 13) as f32 * 0.001)
        .collect();
    let q: Vec<i8> = (0..n).map(|i| (i % 255) as i8).collect();
    let mut out = vec![0f32; n];
    let t = Instant::now();
    for (row, chunk) in out.chunks_mut(values_per_token).enumerate() {
        let s = scales[row % scales.len()];
        let src = &q[row * values_per_token..(row + 1) * values_per_token];
        for (o, qv) in chunk.iter_mut().zip(src) {
            *o = *qv as f32 * s;
        }
    }
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    // Keep the result alive so the loop is not optimised away.
    assert!(out.iter().any(|v| *v != 0.0));
    ms
}

/// NXDB-81: bytes and read time per prefix for the three shapes, printed for the research note.
///
/// Ignored on purpose: it writes hundreds of megabytes and reports numbers rather than passing or failing a
/// behaviour. The assertions below only check that the measurement itself is sound (files exist, sizes are in the
/// ratio the format implies), so a broken run cannot be reported as a result.
#[test]
#[ignore = "measurement, writes hundreds of MB; run with --ignored --nocapture"]
fn nxdb81_bytes_and_read_time_per_prefix() {
    // Today's shape for a 7B-class model: 8 key-value heads x 128 = 1,024 values per token in each of keys and
    // values, so 8 KiB per token per layer at f32.
    let mha = tmp("mha-f32");
    let (mha_bytes, mha_w, mha_r) = measure(&mha, 1024, "mha-f32");

    // A DeepSeek-style latent: kv_lora_rank 512 + qk_rope_head_dim 64 = 576 values per token per layer, in total.
    // Today's format always writes keys and values of equal length, so 288 + 288 carries exactly those 576 values;
    // an int8 latent format would hold them once, which is the same byte count and the same read.
    let latent = tmp("latent-f32");
    let (lat_bytes, lat_w, lat_r) = measure(&latent, 288, "latent-f32");

    // The int8 proxy: a quarter of the values, so the payload has the byte count 576 int8 values plus a scale per
    // row would have. The dequantisation the read path would add is timed separately below.
    let int8 = tmp("latent-int8-proxy");
    let (int8_bytes, int8_w, int8_r) = measure(&int8, 72, "latent-int8-proxy");
    let deq = dequant_ms(576);

    let per_tok_layer = |b: u64| b as f64 / (TOKENS * LAYERS) as f64;
    println!("NXDB-81 measurement, {TOKENS} tokens x {LAYERS} layers, cloud container");
    println!(
        "  mha f32 (stride 1024, k+v):   {:>10} bytes  {:>8.0} B/token/layer  write {mha_w:>7.1} ms  read {mha_r:>7.1} ms",
        mha_bytes,
        per_tok_layer(mha_bytes)
    );
    println!(
        "  latent f32 (576 values):      {:>10} bytes  {:>8.0} B/token/layer  write {lat_w:>7.1} ms  read {lat_r:>7.1} ms",
        lat_bytes,
        per_tok_layer(lat_bytes)
    );
    println!(
        "  latent int8 proxy (576 B):    {:>10} bytes  {:>8.0} B/token/layer  write {int8_w:>7.1} ms  read {int8_r:>7.1} ms  + dequant {deq:.1} ms",
        int8_bytes,
        per_tok_layer(int8_bytes)
    );
    println!(
        "  predicted int8 read incl. dequant: {:.1} ms; f32 latent read {:.1} ms; today's mha read {:.1} ms",
        int8_r + deq,
        lat_r,
        mha_r
    );

    // The megabytes written by the measurement are removed here, before the assertions, so a failed check still
    // leaves the container's disk as it found it (CWE-400).
    for d in [&mha, &latent, &int8] {
        let _ = std::fs::remove_dir_all(d);
    }

    // The measurement is only sound if the files really are in the ratio the format implies (payload dominates the
    // header). A wrong ratio means something else was measured, so fail rather than report it.
    let ratio = mha_bytes as f64 / lat_bytes as f64;
    assert!(
        (3.0..4.2).contains(&ratio),
        "mha/latent byte ratio {ratio:.2} is not the ~3.56 the strides imply"
    );
    let ratio2 = lat_bytes as f64 / int8_bytes as f64;
    assert!(
        (3.0..4.6).contains(&ratio2),
        "latent f32/int8 byte ratio {ratio2:.2} is not the ~4 the strides imply"
    );
}
