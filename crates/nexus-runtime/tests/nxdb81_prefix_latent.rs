//! NXDB-81 measurement: bytes and time of a prompt prefix on disk, for each KV page format, through the real caches.
//! Security: CWE-400 (bounded files in a folder of its own; details under "Security controls").
//!
//! Where this fits: `prefix_disk.rs` (NXDB-32) keeps the KV of a prompt prefix across restarts. A DeepSeek-style
//! model keeps one compressed latent row per token (BML-6). Until 2026-12-26 its `f32` prefix file held that row
//! twice, an `f16` prefix took four bytes a value, and an `int8c` or `k8v5` session got no file at all. This
//! measurement puts today's layouts next to the two old ones.
//!
//! What is timed, for one prefix of [`TOKENS`] tokens and [`LAYERS`] layers: taking the rows from the caches
//! (`export_prefix`), writing the file (SHA-256 and fsync included), reading it back (SHA-256 check included) and
//! rebuilding the caches (`from_prefix`). Cases take turns over several rounds and the median counts, so a slow
//! moment of a shared machine does not land on one case.
//!
//! What it does not claim: nothing here is about accuracy or a real model's speed. The rows are generated. That the
//! rebuilt caches are the same caches is asserted in every round; the restart tests are in `nxdb32_prefix_disk.rs`.
//!
//! Inputs and trust boundaries: none that are untrusted. The test reads back only what it wrote.
//!
//! Security controls: files go only into a folder named after this process under the system temp folder and are
//! removed after every round, also when a check fails; no environment variable is set, so a parallel test cannot be
//! pointed elsewhere; the free-space floor stays on, and the test is `#[ignore]`d so that no CI runner's disk is
//! filled by a measurement (CWE-400).
//!
//! Dependencies: the standard library and this crate.
//!
//! Run it with:
//! `cargo test --release -p nexus-runtime --test nxdb81_prefix_latent -- --ignored --nocapture`

use nexus_runtime::engine::KvLayerCache;
use nexus_runtime::kv_store::KvStore;
use nexus_runtime::prefix_disk::{DiskCfg, LayerRows, PrefixDisk, Side};
use std::path::PathBuf;
use std::time::Instant;

/// Tokens in the measured prefix: 64 pages, a long system prompt.
const TOKENS: usize = 1024;
/// Attention layers of DeepSeek-V2-Lite (its published config.json: 27 layers, `kv_lora_rank` 512,
/// `qk_rope_head_dim` 64).
const LAYERS: usize = 27;
/// Rounds per case; the median is reported.
const ROUNDS: usize = 5;

/// A fresh scratch folder that is removed again when it goes out of scope, also after a failed check.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let d = std::env::temp_dir().join(format!("nxdb81-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Self(d)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// How a case's rows are put into the file.
#[derive(Clone, Copy, PartialEq)]
enum Layout {
    /// As the runtime writes them now.
    Now,
    /// As it wrote them before 2026-12-26: `f32` rows, and a latent row as keys and again as values.
    Before,
}

/// One case: its name, an empty cache of the shape and format, and the file layout.
struct Case {
    name: &'static str,
    empty: KvLayerCache,
    layout: Layout,
}

/// The rows as the older runtime wrote them. Only used for `f32` and `f16` caches, the ones it could write.
fn before(mut l: LayerRows) -> LayerRows {
    let widen = |s: Side, half: bool| Side {
        exact: Vec::new(),
        cols: vec![if half {
            let (halves, _) = s.cols[0].as_chunks::<2>();
            halves
                .iter()
                .flat_map(|h| nexus_ollama::quant::f16_to_f32(u16::from_le_bytes(*h)).to_le_bytes())
                .collect()
        } else {
            s.cols[0].clone()
        }],
    };
    let half = std::mem::take(&mut l.head.half);
    l.head.latent = false;
    l.k = widen(l.k, half);
    l.v = Some(l.v.map_or_else(|| l.k.clone(), |v| widen(v, half)));
    l
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

/// NXDB-81: bytes per token and layer, and write and read times, for every page format a cache can have.
///
/// The size of each file is asserted to be what its page format takes, so a broken run cannot be reported as a
/// result; times are only printed.
#[test]
#[ignore = "measurement, writes about 2 GB in total; run with --release --ignored --nocapture"]
fn nxdb81_bytes_and_time_per_prefix() {
    let latent = |s| KvLayerCache::new_latent(512, 64, s);
    // Eight key/value heads of 128 values, as in Llama-3-8B: keys and values are separate.
    let heads = |s| KvLayerCache::with_store(1024, 128, s);
    let case = |name, empty, layout| Case {
        name,
        empty,
        layout,
    };
    let cases = [
        case("latent f32, before", latent(KvStore::F32), Layout::Before),
        case("latent f32", latent(KvStore::F32), Layout::Now),
        case("latent f16, before", latent(KvStore::F16), Layout::Before),
        case("latent f16", latent(KvStore::F16), Layout::Now),
        case("latent int8c", latent(KvStore::Int8Centered), Layout::Now),
        case("8x128 heads f32", heads(KvStore::F32), Layout::Now),
        case(
            "8x128 heads f16, before",
            heads(KvStore::F16),
            Layout::Before,
        ),
        case("8x128 heads f16", heads(KvStore::F16), Layout::Now),
        case(
            "8x128 heads int8c",
            heads(KvStore::Int8Centered),
            Layout::Now,
        ),
        case("8x128 heads k8v5", heads(KvStore::K8V5), Layout::Now),
    ];
    // Generated activations: a fixed offset per channel (what centring is for) plus noise, from a small xorshift.
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut noise = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 40) as f32 / (1u64 << 23) as f32 - 1.0
    };
    let filled: Vec<Vec<KvLayerCache>> = cases
        .iter()
        .map(|c| {
            let mut layers = vec![c.empty.clone(); LAYERS];
            for l in &mut layers {
                for _ in 0..TOKENS {
                    let mut row = || -> Vec<f32> {
                        (0..l.kv_stride)
                            .map(|i| noise() + (i % 13) as f32 * 0.25)
                            .collect()
                    };
                    let k = row();
                    if l.is_latent() {
                        l.append_latent(&k).unwrap();
                    } else {
                        let v = row();
                        l.append(&k, &v).unwrap();
                    }
                }
            }
            layers
        })
        .collect();
    let tokens: Vec<u32> = (0..TOKENS as u32).map(|i| i * 7 + 1).collect();
    // times[case] = export, write, read, rebuild in milliseconds, one entry per round.
    let mut times = vec![[const { Vec::new() }; 4]; cases.len()];
    let mut bytes = vec![0u64; cases.len()];
    for _ in 0..ROUNDS {
        for (i, (case, layers)) in cases.iter().zip(&filled).enumerate() {
            let dir = Scratch::new();
            let cfg = DiskCfg {
                dir: dir.0.clone(),
                max_bytes: 4 << 30,
                min_tokens: 16,
                write_budget_day: 4 << 30,
                admit_always: true,
                free_floor: 1 << 30,
            };
            let disk = PrefixDisk::open(cfg, &"0".repeat(64)).unwrap();
            let t = Instant::now();
            let mut rows: Vec<_> = layers.iter().map(|c| c.export_prefix(TOKENS)).collect();
            times[i][0].push(t.elapsed().as_secs_f64() * 1e3);
            if case.layout == Layout::Before {
                rows = rows.into_iter().map(|l| l.map(before)).collect();
            }
            assert!(rows.iter().all(Option::is_some));
            let t = Instant::now();
            disk.write(&tokens, rows);
            times[i][1].push(t.elapsed().as_secs_f64() * 1e3);
            bytes[i] = disk.stats().write_bytes;
            let (_, name) = disk
                .best(&tokens, TOKENS)
                .expect("written (free space above the floor)");
            let t = Instant::now();
            let loaded = disk.load(&name).unwrap();
            times[i][2].push(t.elapsed().as_secs_f64() * 1e3);
            let t = Instant::now();
            let back: Vec<KvLayerCache> = loaded
                .layers
                .iter()
                .map(|l| {
                    let l = l.as_ref().unwrap();
                    case.empty.from_prefix(l, TOKENS).unwrap()
                })
                .collect();
            times[i][3].push(t.elapsed().as_secs_f64() * 1e3);
            for (a, b) in back.iter().zip(layers) {
                assert!(a.export_prefix(TOKENS) == b.export_prefix(TOKENS));
            }
        }
    }
    println!("NXDB-81: {TOKENS} tokens x {LAYERS} layers, median of {ROUNDS} rounds");
    println!("case                      bytes/token/layer   file MiB  export   write    read  rebuild  (ms)");
    for (i, case) in cases.iter().enumerate() {
        let per = bytes[i] as f64 / (TOKENS * LAYERS) as f64;
        let [e, w, r, b] = times[i].each_mut().map(|t| median(t));
        println!(
            "{:<25} {per:>17.1} {:>10.1} {e:>7.1} {w:>7.1} {r:>7.1} {b:>8.1}",
            case.name,
            bytes[i] as f64 / f64::from(1 << 20)
        );
        // Page 0 (one page in 64) is exact in `int8c` and `k8v5`; ids and header add under one byte.
        let page = |exact: f64, coded: f64| (exact + 63.0 * coded) / 64.0;
        let want = match (case.empty.is_latent(), case.empty.store(), case.layout) {
            (true, _, Layout::Before) => 2.0 * 576.0 * 4.0,
            (true, KvStore::F32, _) => 576.0 * 4.0,
            (true, KvStore::F16, _) => 576.0 * 2.0,
            (true, _, _) => page(576.0 * 4.0, 576.0 + 9.0 * 4.0),
            (false, KvStore::F32, _) | (false, _, Layout::Before) => 2.0 * 1024.0 * 4.0,
            (false, KvStore::F16, _) => 2.0 * 1024.0 * 2.0,
            (false, KvStore::Int8Centered, _) => page(8192.0, 2.0 * (1024.0 + 8.0 * 4.0)),
            (false, KvStore::K8V5, _) => page(8192.0, 1024.0 * 1.0625 + 1024.0 * 0.75),
        };
        assert!((want..want + 1.0).contains(&per), "{}: {per}", case.name);
    }
}
