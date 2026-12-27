// =============================================================================
// File: crates/nexus-runtime/tests/nxdb32_prefix_disk.rs
// Purpose: NXDB-32 persistent prompt-prefix KV (crates/nexus-runtime/src/prefix_disk.rs + engine.rs
//          `disk_prefix`). A prefix reused once in RAM is written to disk; a NEW engine (as after a restart) with
//          the same model serves it from disk and its output equals a cold run token for token; another model's
//          engine refuses the file (first-page recompute) and deletes it; a damaged file is refused.
//          NXDB-81: the same holds for every KV page format on ordinary and multi-head latent (DeepSeek-style)
//          models, for a chat that grows across restarts, and for files written before 2026-12-26.
// Inputs:  synthetic transformers compiled to .nexus in a scratch folder (no network, no real weights).
// Security: covers the SI-7 checks of the feature (hash trailer, first-page recompute, model and format mismatch).
// =============================================================================
// Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use nexus_ollama::{
    build_synthetic_deepseek2_gguf, build_synthetic_transformer_gguf, compile_gguf, CompileOptions,
    QuantPolicy,
};
use nexus_runtime::kv_store::KvStore;
use nexus_runtime::prefix_disk::{model_key, DiskCfg, PrefixDisk, Side};
use nexus_runtime::{GenParams, NexusEngine, SpecOptions};
use std::path::{Path, PathBuf};

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("nxdb32_{label}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Scratch(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn model(dir: &Path, policy: QuantPolicy) -> PathBuf {
    let source = dir.join("source.gguf");
    build_synthetic_transformer_gguf(&source).unwrap();
    compiled(dir, &source, policy)
}

/// Compiles `source` to `dir/m.nexus`.
fn compiled(dir: &Path, source: &Path, policy: QuantPolicy) -> PathBuf {
    let out = dir.join("m.nexus");
    compile_gguf(
        source,
        &out,
        &CompileOptions {
            policy,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    out
}

fn cfg(dir: &Path) -> DiskCfg {
    DiskCfg {
        dir: dir.to_path_buf(),
        max_bytes: 256 << 20,
        min_tokens: 32,
        write_budget_day: 256 << 20,
        admit_always: false,
        free_floor: 0,
    }
}

fn run(eng: &NexusEngine, prompt: &[u32], n: usize) -> Vec<u32> {
    let params = GenParams {
        max_tokens: n,
        temperature: 0.0,
        ..GenParams::default()
    };
    let mut s = eng
        .begin_session(prompt.to_vec(), &params, SpecOptions::off())
        .unwrap();
    s.prefill(usize::MAX).unwrap();
    let mut cb = |_: u32, _: &str| true;
    while !s.is_done() {
        s.step(&mut cb).unwrap();
    }
    s.finish(&mut cb).token_ids
}

/// Waits (bounded) for the background writer to publish `n` files.
fn wait_writes(eng: &NexusEngine, n: u64) {
    for _ in 0..200 {
        if eng.prefix_disk_stats().map_or(0, |s| s.writes) >= n {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("prefix was not written: {:?}", eng.prefix_disk_stats());
}

#[test]
fn prefix_survives_a_restart_and_equals_a_cold_run() {
    let m = Scratch::new("model");
    let d = Scratch::new("disk");
    let path = model(&m.0, QuantPolicy::Q8_0);
    let key = model_key(&path).unwrap();
    let prompt: Vec<u32> = (0..83).map(|i| 4 + (i * 7 % 11)).collect();
    let cold = NexusEngine::load(&path, Some(256)).unwrap();
    let want = run(&cold, &prompt, 12);

    // Process 1: first run fills RAM, the second reuses it, which writes the prefix (80 tokens = 5 pages).
    let e1 = NexusEngine::load(&path, Some(256)).unwrap();
    e1.enable_prefix_cache(4, 4096);
    e1.attach_prefix_disk(PrefixDisk::open(cfg(&d.0), &key).unwrap());
    assert_eq!(run(&e1, &prompt, 12), want);
    assert_eq!(
        e1.prefix_disk_stats().unwrap().writes,
        0,
        "written only after a reuse"
    );
    assert_eq!(run(&e1, &prompt, 12), want);
    wait_writes(&e1, 1);
    drop(e1);

    // Process 2 (restart): empty RAM cache, the prefix comes from disk and the output is unchanged.
    let e2 = NexusEngine::load(&path, Some(256)).unwrap();
    e2.enable_prefix_cache(4, 4096);
    e2.attach_prefix_disk(PrefixDisk::open(cfg(&d.0), &key).unwrap());
    assert_eq!(run(&e2, &prompt, 12), want);
    let s = e2.prefix_disk_stats().unwrap();
    assert_eq!((s.hits, s.hit_tokens, s.rejected), (1, 80, 0), "{s:?}");
    assert_eq!(
        e2.prefix_cache_stats().entries,
        1,
        "served prefix joins the RAM cache"
    );
    // A prompt sharing only part of it reuses the whole pages it shares (RAM now) and still matches a cold run.
    let mut other = prompt[..50].to_vec();
    other.extend([9, 9, 8]);
    assert_eq!(run(&e2, &other, 8), run(&cold, &other, 8));
}

#[test]
fn another_model_or_a_damaged_file_is_refused() {
    let m = Scratch::new("model_a");
    let m2 = Scratch::new("model_b");
    let d = Scratch::new("disk_b");
    let path = model(&m.0, QuantPolicy::Q8_0);
    // Same synthetic weights stored at another precision: different KV, same token ids.
    let path_b = model(&m2.0, QuantPolicy::Q4_0);
    let key = model_key(&path).unwrap();
    let prompt: Vec<u32> = (0..70).map(|i| 4 + (i * 5 % 13)).collect();
    let e1 = NexusEngine::load(&path, Some(256)).unwrap();
    e1.enable_prefix_cache(4, 4096);
    e1.attach_prefix_disk(PrefixDisk::open(cfg(&d.0), &key).unwrap());
    run(&e1, &prompt, 2);
    run(&e1, &prompt, 2);
    wait_writes(&e1, 1);
    drop(e1);
    let folder = d.0.join(&key[..32]);
    let files: Vec<PathBuf> = std::fs::read_dir(&folder)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    assert_eq!(files.len(), 1);

    // The other model opened with the first model's folder (as if the file was swapped under the same name):
    // the first-page recompute differs, so the file is refused, deleted, and the output equals a cold run.
    let eb = NexusEngine::load(&path_b, Some(256)).unwrap();
    let want_b = run(&NexusEngine::load(&path_b, Some(256)).unwrap(), &prompt, 6);
    eb.enable_prefix_cache(4, 4096);
    eb.attach_prefix_disk(PrefixDisk::open(cfg(&d.0), &key).unwrap());
    assert_eq!(run(&eb, &prompt, 6), want_b);
    let s = eb.prefix_disk_stats().unwrap();
    assert_eq!((s.hits, s.rejected), (0, 1), "{s:?}");
    assert!(!files[0].exists(), "refused file is deleted");

    // A damaged file (one flipped byte) fails its hash and is refused too.
    let e1 = NexusEngine::load(&path, Some(256)).unwrap();
    e1.enable_prefix_cache(4, 4096);
    e1.attach_prefix_disk(PrefixDisk::open(cfg(&d.0), &key).unwrap());
    run(&e1, &prompt, 2);
    run(&e1, &prompt, 2);
    wait_writes(&e1, 1);
    drop(e1);
    let f = std::fs::read_dir(&folder)
        .unwrap()
        .flatten()
        .next()
        .unwrap()
        .path();
    let mut b = std::fs::read(&f).unwrap();
    let mid = b.len() - 100;
    b[mid] ^= 0x10;
    std::fs::write(&f, &b).unwrap();
    let e3 = NexusEngine::load(&path, Some(256)).unwrap();
    e3.enable_prefix_cache(4, 4096);
    e3.attach_prefix_disk(PrefixDisk::open(cfg(&d.0), &key).unwrap());
    let want = run(&NexusEngine::load(&path, Some(256)).unwrap(), &prompt, 6);
    assert_eq!(run(&e3, &prompt, 6), want);
    assert_eq!(e3.prefix_disk_stats().unwrap().rejected, 1);
}

#[test]
fn weight_changes_move_the_key_and_cache_off_ignores_disk() {
    let m = Scratch::new("model_off");
    let d = Scratch::new("disk_off");
    let path = model(&m.0, QuantPolicy::Q8_0);
    // A rewritten model file (new modification time) gets a new key, so old prefix files are never looked at.
    let key = model_key(&path).unwrap();
    let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000))
        .unwrap();
    drop(f);
    assert_ne!(
        model_key(&path).unwrap(),
        key,
        "mtime is part of the model key"
    );
    // An engine whose prefix cache is turned off ignores a disk folder (nothing attached).
    let e = NexusEngine::load(&path, Some(256)).unwrap();
    e.attach_prefix_disk(PrefixDisk::open(cfg(&d.0), &model_key(&path).unwrap()).unwrap());
    assert!(
        e.prefix_disk_stats().is_none(),
        "prefix cache off: disk not attached"
    );
}

/// The models NXDB-81 covers: separate keys and values, and DeepSeek-V2 and V3 shapes, whose latent cache holds one
/// row (16 latent and 4 rotary values) per token.
fn models(scratch: &Path) -> Vec<(&'static str, PathBuf)> {
    let dir = |l: &str| {
        let d = scratch.join(l);
        std::fs::create_dir_all(&d).unwrap();
        d
    };
    let mut out = vec![("ordinary", model(&dir("ordinary"), QuantPolicy::Q8_0))];
    for (label, v3) in [("deepseek-v2", false), ("deepseek-v3", true)] {
        let d = dir(label);
        let source = d.join("source.gguf");
        build_synthetic_deepseek2_gguf(&source, v3).unwrap();
        out.push((label, compiled(&d, &source, QuantPolicy::F16)));
    }
    out
}

/// A freshly started engine: `store` pages, empty RAM prefix cache, and the prefix folder `disk` when given.
fn started(path: &Path, store: KvStore, disk: Option<&Path>) -> NexusEngine {
    let e = NexusEngine::load(path, Some(256)).unwrap();
    e.set_kv_store(store);
    if let Some(d) = disk {
        e.enable_prefix_cache(4, 4096);
        e.attach_prefix_disk(PrefixDisk::open(cfg(d), &model_key(path).unwrap()).unwrap());
    }
    e
}

const STORES: [KvStore; 4] = [
    KvStore::F32,
    KvStore::F16,
    KvStore::Int8Centered,
    KvStore::K8V5,
];

/// NXDB-81: in every KV page format and for both kinds of attention, a prefix read back after a restart gives the
/// tokens of a cold run in that format, and a chat that grew since is stored as a second file on top of the first.
#[test]
fn every_kv_format_survives_restarts_while_the_chat_grows() {
    let m = Scratch::new("formats");
    for (label, path) in models(&m.0) {
        let mut sizes = Vec::new();
        for store in STORES {
            let what = format!("{label} {store:?}");
            let d = Scratch::new(&format!("formats_{label}_{store:?}"));
            let first: Vec<u32> = (0..83).map(|i| 4 + (i * 7 % 11)).collect();
            let cold = started(&path, store, None);
            let answer = run(&cold, &first, 12);
            // The next turn: everything so far and a new question, 131 tokens (eight whole pages).
            let mut second = [first.as_slice(), &answer].concat();
            second.extend((0..36).map(|i| 5 + (i * 3 % 17)));
            let want = run(&cold, &second, 12);

            let e1 = started(&path, store, Some(&d.0));
            assert_eq!(run(&e1, &first, 12), answer, "{what}");
            assert_eq!(run(&e1, &first, 12), answer, "{what}");
            wait_writes(&e1, 1);
            sizes.push(e1.prefix_disk_stats().unwrap().write_bytes);
            drop(e1);

            let e2 = started(&path, store, Some(&d.0));
            assert_eq!(run(&e2, &second, 12), want, "{what}");
            let s = e2.prefix_disk_stats().unwrap();
            assert_eq!((s.hits, s.hit_tokens, s.rejected), (1, 80, 0), "{what}");
            assert_eq!(run(&e2, &second, 12), want, "{what}");
            wait_writes(&e2, 1);
            // 48 new tokens on top of 80: less than the first file unless the whole chat was written again.
            let grown = e2.prefix_disk_stats().unwrap().write_bytes;
            assert!(grown < sizes[sizes.len() - 1], "{what}: {grown}");
            drop(e2);

            let e3 = started(&path, store, Some(&d.0));
            assert_eq!(run(&e3, &second, 12), want, "{what}");
            let s = e3.prefix_disk_stats().unwrap();
            assert_eq!((s.hits, s.hit_tokens, s.rejected), (1, 128, 0), "{what}");
        }
        assert!(
            sizes[0] > sizes[1] && sizes[1] > sizes[2],
            "{label}: {sizes:?}"
        );
    }
}

/// NXDB-81: a file whose pages are in another format than the session's is refused and replaced, never converted:
/// the answer is that of a cold run in the session's own format (NIST SI-7).
#[test]
fn a_prefix_in_another_kv_format_is_replaced() {
    let m = Scratch::new("switch");
    let prompt: Vec<u32> = (0..70).map(|i| 4 + (i * 5 % 13)).collect();
    for (label, path) in models(&m.0) {
        let d = Scratch::new(&format!("switch_{label}"));
        for (i, store) in STORES.into_iter().enumerate() {
            // A latent cache has no `k8v5` pages; that setting gives it `f16`, whose turn came before `int8c`.
            let want = run(&started(&path, store, None), &prompt, 6);
            let e = started(&path, store, Some(&d.0));
            assert_eq!(run(&e, &prompt, 6), want, "{label} {store:?}");
            let s = e.prefix_disk_stats().unwrap();
            assert_eq!(
                (s.hits, s.rejected),
                (0, u64::from(i > 0)),
                "{label} {store:?}"
            );
            assert_eq!(run(&e, &prompt, 6), want, "{label} {store:?}");
            wait_writes(&e, 1);
            assert_eq!(e.prefix_disk_stats().unwrap().entries, 1);
        }
    }
}

/// NXDB-81: files written before 2026-12-26 hold every row as `f32`, and a latent row twice. They still serve a
/// restarted engine, and the next longer prefix starts a file of its own in the new layout.
#[test]
fn files_from_older_runtimes_still_serve() {
    let m = Scratch::new("older");
    let prompt: Vec<u32> = (0..83).map(|i| 4 + (i * 7 % 11)).collect();
    let n = 80;
    for (label, path) in models(&m.0) {
        for store in [KvStore::F32, KvStore::F16] {
            let what = format!("{label} {store:?}");
            let d = Scratch::new(&format!("older_{label}_{store:?}"));
            let cold = started(&path, store, None);
            let want = run(&cold, &prompt, 12);
            let mut st = cold.new_state().unwrap();
            cold.forward_chain(&prompt[..n], 0, &mut st, false).unwrap();
            let as_f32 = |s: Side, half: bool| Side {
                exact: Vec::new(),
                cols: vec![if half {
                    let (halves, _) = s.cols[0].as_chunks::<2>();
                    halves
                        .iter()
                        .flat_map(|h| {
                            nexus_ollama::quant::f16_to_f32(u16::from_le_bytes(*h)).to_le_bytes()
                        })
                        .collect()
                } else {
                    s.cols[0].clone()
                }],
            };
            let layers = st
                .kv_caches
                .iter()
                .map(|c| {
                    let mut l = c.as_ref()?.export_prefix(n).unwrap();
                    let half = std::mem::take(&mut l.head.half);
                    assert_eq!(half, store == KvStore::F16, "{what}");
                    l.head.latent = false;
                    l.k = as_f32(l.k, half);
                    l.v = Some(l.v.map_or_else(|| l.k.clone(), |v| as_f32(v, half)));
                    Some(l)
                })
                .collect();
            let old = PrefixDisk::open(cfg(&d.0), &model_key(&path).unwrap()).unwrap();
            old.write(&prompt[..n], layers);
            assert_eq!(old.stats().writes, 1, "{what}");

            let e = started(&path, store, Some(&d.0));
            assert_eq!(run(&e, &prompt, 12), want, "{what}");
            let s = e.prefix_disk_stats().unwrap();
            assert_eq!((s.hits, s.hit_tokens, s.rejected), (1, 80, 0), "{what}");
            // A longer prompt twice: written, and served again after another restart.
            let mut longer = prompt[..n].to_vec();
            longer.extend((0..50).map(|i| 5 + (i * 3 % 17)));
            let want = run(&cold, &longer, 8);
            assert_eq!(run(&e, &longer, 8), want, "{what}");
            assert_eq!(run(&e, &longer, 8), want, "{what}");
            wait_writes(&e, 1);
            let e = started(&path, store, Some(&d.0));
            assert_eq!(run(&e, &longer, 8), want, "{what}");
            let s = e.prefix_disk_stats().unwrap();
            assert_eq!((s.hits, s.hit_tokens, s.rejected), (1, 128, 0), "{what}");
        }
    }
}
