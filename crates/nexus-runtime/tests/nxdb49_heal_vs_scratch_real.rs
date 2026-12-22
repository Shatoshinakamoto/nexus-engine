// =============================================================================
// File: crates/nexus-runtime/tests/nxdb49_heal_vs_scratch_real.rs
// Standards: NIST SI-7 (verified loaders), CWE-20 (checked results), CWE-400 (bounded work). Test only.
// Purpose: NXDB-49 / PC-NXDB-49-3 on a REAL model: "quick model plus one Heal round vs the same compute training from
//          scratch" (nexus-database plan row NXDB-49). The quick model is a depth Grow BUILT BY THE STORE
//          (`nexus_nxdb::lineage::grow_depth`, layers [0,n) + [3n/4,n), kept by reference) and loaded through
//          `direct_load::open_nxdb_composed`. One Heal round = the engine's LoRA trainer (`lora_train::LoraTrainer`,
//          the same trainer NXDB-48 uses), a fixed number of optimizer steps on the same rows for every arm. Arms:
//            source        the model the quick model was grown from, untrained and after the same Heal round
//            quick         the store's grown model, untrained and after the Heal round
//            scratch       a model of the source's exact shape with SEEDED RANDOM weights (N(0, 0.02), norms 1,
//                          biases 0: the usual from-scratch initialisation) after the same round. The engine has no
//                          full-parameter LLM trainer (train_native.rs is a small-MLP trainer), so "the same compute"
//                          is the same LoRA steps, rows and rank on the random model; this is stated in the report.
//          Score = mean held-out next-token loss (nats/token, lower is better) on code files the training never saw;
//          the LCB-style score of the healed models is the PC part (49-1 harness). The test asserts only that every
//          number is finite and that training lowered each arm's training loss; the comparison is the measurement.
// Inputs:  NEXUS_NXDB49_SOURCE_GGUF (an F16 or Q8_0 GGUF; the archived cloud run used the Qwen2.5-0.5B-Instruct F16
//          GGUF written by scripts/research/nxdb49_st_to_gguf_f16.py); skipped when unset. Optional NEXUS_NXDB49_STEPS
//          (default 40, 1..=400), NEXUS_NXDB49_OUT (scratch folder, about 2 x the model size is written).
// Training / held-out text: this repository's own Python scripts (owner's code; no third-party or personal text),
//          compiled in with include_str!, split by FILE so held-out windows share no text with training rows.
// Security: weights are read through the verified loaders (NIST SI-7); the random model and the grown store live only
//          under the scratch folder, removed at the end; no text is printed, only numbers (CWE-532). CPU only.
// Dependencies: workspace crates + `half` (already a nexus-runtime dependency) for the random F16 weights.
// =============================================================================

use nexus_nxdb::growth_caps::GrowthCaps;
use nexus_nxdb::lineage::{grow_depth, DepthSeg, Limits};
use nexus_ollama::gguf::GgufFile;
use nexus_ollama::DirectLoadOptions;
use nexus_runtime::direct_load::open_nxdb_composed;
use nexus_runtime::lora_train::{LoraConfig, LoraTrainer, TrainExample};
use nexus_runtime::NexusEngine;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Training text (by file) and held-out text (other files).
const TRAIN: [&str; 3] = [
    include_str!("../../../scripts/lcb/nexus_lcb.py"),
    include_str!("../../../scripts/lcb/lcb_child.py"),
    include_str!("../../../scripts/lcb/accuracy_modes.py"),
];
const HELD_OUT: [&str; 2] = [
    include_str!("../../../scripts/lcb/test_nexus_lcb.py"),
    include_str!("../../../scripts/lcb/test_accuracy_modes.py"),
];
/// Tokens per row, rows per step, held-out rows.
const WINDOW: usize = 96;
const BATCH: usize = 4;
const HELD_ROWS: usize = 24;

fn opts() -> DirectLoadOptions {
    DirectLoadOptions {
        verify_digest: true,
        ..DirectLoadOptions::default()
    }
}

/// Non-overlapping WINDOW-token rows of `texts` (every token after the first is a target).
fn rows(engine: &NexusEngine, texts: &[&str], max: usize) -> Vec<TrainExample> {
    let mut out = Vec::new();
    for t in texts {
        let ids = engine.tokenizer().encode(t, false);
        for w in ids.as_chunks::<WINDOW>().0 {
            out.push(TrainExample::prompt_answer(&w[..1], &w[1..]));
            if out.len() == max {
                return out;
            }
        }
    }
    out
}

/// What one arm measured.
#[derive(Debug)]
struct Arm {
    held_before: f64,
    held_after: f64,
    train_first: f64,
    train_last: f64,
    seconds: f64,
}

fn mean(v: &[f64]) -> f64 {
    v.iter().sum::<f64>() / v.len() as f64
}

/// Held-out loss before, one Heal round of `steps` steps, held-out loss after.
fn heal(engine: &NexusEngine, steps: usize) -> Arm {
    let train = rows(engine, &TRAIN, 4096);
    let held = rows(engine, &HELD_OUT, HELD_ROWS);
    assert!(
        train.len() >= BATCH && held.len() == HELD_ROWS,
        "enough text"
    );
    let cfg = LoraConfig {
        rank: 8,
        lr: 3e-4,
        seed: 49,
        ..LoraConfig::default()
    };
    let mut tr = LoraTrainer::new(engine, cfg).expect("trainable");
    let held_before = mean(&tr.eval_losses(&held).unwrap());
    let t = Instant::now();
    let mut losses = Vec::new();
    for i in 0..steps {
        let start = (i * BATCH) % (train.len() - BATCH + 1);
        losses.push(tr.step(&train[start..start + BATCH]).unwrap());
    }
    let seconds = t.elapsed().as_secs_f64();
    let held_after = mean(&tr.eval_losses(&held).unwrap());
    let k = (steps / 5).max(1);
    Arm {
        held_before,
        held_after,
        train_first: mean(&losses[..k]),
        train_last: mean(&losses[losses.len() - k..]),
        seconds,
    }
}

/// Seeded standard normal (SplitMix64 + Box-Muller), so the PC and the cloud build the same random model.
struct Rng(u64);
impl Rng {
    fn u(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        ((z >> 11) as f64 + 0.5) / (1u64 << 53) as f64
    }
    fn normal(&mut self) -> f64 {
        (-2.0 * self.u().ln()).sqrt() * (std::f64::consts::TAU * self.u()).cos()
    }
}

/// Writes the source's exact layout with from-scratch weights: F16 matrices N(0, 0.02); F32 norm weights 1, F32 biases 0.
fn write_random(src: &Path, out: &Path) {
    let g = GgufFile::open(src).unwrap();
    let mut bytes = std::fs::read(src).unwrap();
    let mut rng = Rng(0x4E58_4442_3439);
    for t in &g.tensors {
        let at = t.abs_offset as usize;
        let dst = &mut bytes[at..at + t.byte_len];
        match t.ggml_type_id {
            1 => {
                for c in dst.as_chunks_mut::<2>().0 {
                    let v = half::f16::from_f32((0.02 * rng.normal()) as f32);
                    c.copy_from_slice(&v.to_bits().to_le_bytes());
                }
            }
            0 => {
                let v: f32 = if t.name.ends_with("norm.weight") {
                    1.0
                } else {
                    0.0
                };
                for c in dst.as_chunks_mut::<4>().0 {
                    c.copy_from_slice(&v.to_le_bytes());
                }
            }
            other => panic!("random init supports F16/F32 sources only (type {other})"),
        }
    }
    std::fs::write(out, bytes).unwrap();
}

#[test]
fn quick_model_heal_vs_best_source_and_scratch() {
    let Ok(src) = std::env::var("NEXUS_NXDB49_SOURCE_GGUF") else {
        eprintln!("skipped: NEXUS_NXDB49_SOURCE_GGUF not set");
        return;
    };
    let src = std::fs::canonicalize(src).unwrap();
    let steps: usize = std::env::var("NEXUS_NXDB49_STEPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|n| (1..=400).contains(n))
        .unwrap_or(40);
    let root = std::env::var("NEXUS_NXDB49_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_TARGET_TMPDIR")))
        .join(format!("nxdb49-heal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    // Arm 1: the source.
    let source = {
        let e = NexusEngine::from_direct_file(
            nexus_ollama::open_gguf_direct(&src, None, &opts()).unwrap(),
            None,
        )
        .unwrap();
        heal(&e, steps)
    };
    eprintln!("source: {source:?}");

    // Arm 2: the quick model, a depth grow built by the store and read through the runtime.
    let store_src = root.join("source");
    nexus_nxdb::model::import_gguf(&src, &store_src).expect("import_gguf");
    let g = GgufFile::open(&src).unwrap();
    let arch = g.architecture().unwrap().to_string();
    let n = g
        .get_meta(&format!("{arch}.block_count"))
        .and_then(|v| v.as_u64())
        .unwrap() as u32;
    drop(g);
    let caps = GrowthCaps {
        min_free_disk_bytes: 1 << 30,
        ..GrowthCaps::default()
    };
    let lim = Limits {
        caps: &caps,
        existing_bytes: 0,
        free_override: None,
    };
    let grown = root.join("grown");
    let rep = grow_depth(
        &[store_src.as_path()],
        &[
            DepthSeg {
                source: 0,
                from: 0,
                to: n,
            },
            DepthSeg {
                source: 0,
                from: n * 3 / 4,
                to: n,
            },
        ],
        &grown,
        &lim,
    )
    .expect("grow_depth");
    let quick = {
        let f = open_nxdb_composed(&grown, &[store_src.as_path()], &opts()).unwrap();
        let e = NexusEngine::from_direct_file(f, None).unwrap();
        heal(&e, steps)
    };
    eprintln!("quick ({} layers): {quick:?}", rep.layers);
    let _ = std::fs::remove_dir_all(&grown);
    let _ = std::fs::remove_dir_all(&store_src);

    // Arm 3: from scratch, same shape as the source, same Heal round.
    let rnd = root.join("scratch.gguf");
    write_random(&src, &rnd);
    let scratch = {
        let e = NexusEngine::from_direct_file(
            nexus_ollama::open_gguf_direct(&rnd, None, &opts()).unwrap(),
            None,
        )
        .unwrap();
        heal(&e, steps)
    };
    eprintln!("scratch: {scratch:?}");
    let _ = std::fs::remove_dir_all(&root);

    let best_source = source.held_before.min(source.held_after);
    let report = serde_json::json!({
        "steps": steps, "rows_per_step": BATCH, "tokens_per_row": WINDOW, "lora_rank": 8, "lr": 3e-4,
        "held_out_rows": HELD_ROWS, "metric": "mean held-out next-token loss, nats/token (lower is better)",
        "source": {"before": source.held_before, "after": source.held_after, "seconds": source.seconds},
        "quick": {"layers": rep.layers, "tensor_bytes_written": rep.tensor_bytes_written,
                  "before": quick.held_before, "after": quick.held_after, "seconds": quick.seconds},
        "scratch": {"before": scratch.held_before, "after": scratch.held_after, "seconds": scratch.seconds},
        "quick_healed_minus_best_source": quick.held_after - best_source,
        "quick_healed_minus_scratch": quick.held_after - scratch.held_after,
        "scratch_note": "same LoRA steps, rows and rank on a seeded random model of the same shape: the engine has no full-parameter LLM trainer",
    });
    eprintln!("NXDB49_REPORT {report}");
    for a in [&source, &quick, &scratch] {
        for x in [a.held_before, a.held_after, a.train_first, a.train_last] {
            assert!(x.is_finite(), "every loss is finite");
        }
        assert!(
            a.train_last < a.train_first,
            "the Heal round lowered the training loss"
        );
    }
}
