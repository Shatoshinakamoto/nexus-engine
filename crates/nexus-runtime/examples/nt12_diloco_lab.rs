//! examples/nt12_diloco_lab.rs -- NT-12 research lab: how often must peers share LoRA updates? DiLoCo-style rare
//! sharing (many local steps, then an outer Nesterov step on the averaged change) against sharing after every step,
//! on a real model with each worker holding different data (the network-training case).
//! RESEARCH TOOLING ONLY: nothing in the runtime, server or desktop calls it, and deleting this one file removes it
//! (owner rule 2026-12-05: experimental code one file from removal). Roadmap NT-12; notes in
//! `docs/research/nt12-diloco.md`.
//!
//! Security references in this file: CWE-20, CWE-400 (cited in the comments below).
//!
//! Set-up: `W` workers (default 4), each with its own shard of invented facts ("What is the favourite colour of
//! Zorvan?" -> "Zorvan's favourite colour is teal."), so no worker sees the others' data. Each worker runs `T` inner
//! AdamW steps in total (batch 2), split into rounds of `H` steps. After each round the workers' adapter factors are
//! averaged and combined into the shared adapter by one of two outer rules:
//! * `avg`: the shared adapter becomes the average (FedAvg; NEXUS today combines rounds like this, robustly).
//! * `nesterov`: DiLoCo (Douillard et al. 2023): outer gradient = shared - average, SGD with Nesterov momentum
//!   (lr 0.7, momentum 0.9) on the shared adapter.
//!
//! Reported per setting: mean answer loss over ALL workers' facts with the final shared adapter (lower is better),
//! the number of syncs, and the bytes each worker uploads (BF16 adapter per sync, before compression).
//!
//! Inputs / trust boundary: a model path chosen by the operator (read by the engine's bounded loader, CWE-20/125) and
//! small integers, clamped. Output: one JSON object on stdout. No network, no files written.
//!
//! Security: sizes and counts are clamped (CWE-400); adapters move between trainers only through the checked
//! `LoraTrainer::set_adapter_tensors` (shape, length, finiteness; CWE-20/754). The data are invented facts with no
//! personal information. Dependencies: only crates the runtime already uses.
//!
//! Limits: factors A and B are averaged separately (as FedAvg-LoRA does); NEXUS's aggregator instead averages the
//! products B·A and re-factors them, which is exact but costlier. Fixed seeds; one model; CPU.
//!
//! Usage: cargo run --release -p nexus-runtime --example nt12_diloco_lab -- MODEL.nexus [T] [H,H,...] [WORKERS]

use nexus_runtime::lora_train::{chat_example, LoraConfig, LoraTrainer, TrainExample};
use nexus_runtime::native_io::{decode, encode, Dt};
use nexus_runtime::nxu::AdapterTensor;
use nexus_runtime::NexusEngine;
use std::time::Instant;

const NAMES: [&str; 16] = [
    "Zorvan", "Melisk", "Tavrin", "Quenna", "Bostel", "Irvane", "Kaltho", "Seyrin", "Dravel",
    "Ommira", "Pellis", "Fendro", "Yarith", "Ulvane", "Corvex", "Nimrel",
];
const ATTRS: [(&str, [&str; 8]); 4] = [
    (
        "favourite colour",
        [
            "teal", "amber", "violet", "scarlet", "olive", "indigo", "coral", "silver",
        ],
    ),
    (
        "home town",
        [
            "Brisk Harbour",
            "Lowmere",
            "Ashford Vale",
            "Kestrel Point",
            "Dunmore",
            "Fallow Ridge",
            "Senna Cove",
            "Orrin Gate",
        ],
    ),
    (
        "pet",
        [
            "a grey owl",
            "a red fox",
            "a tortoise",
            "a black cat",
            "a white goat",
            "a parrot",
            "a ferret",
            "a hedgehog",
        ],
    ),
    (
        "job",
        [
            "a lighthouse keeper",
            "a glassblower",
            "a cartographer",
            "a beekeeper",
            "a clockmaker",
            "a ferry pilot",
            "a weaver",
            "a botanist",
        ],
    ),
];

/// 64 invented facts, deterministic. Fact i belongs to worker `i % workers` (round-robin: every worker gets every
/// kind of attribute but different people).
fn facts() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (ni, name) in NAMES.iter().enumerate() {
        for (ai, (attr, vals)) in ATTRS.iter().enumerate() {
            let v = vals[(ni * 3 + ai * 5) % vals.len()];
            out.push((
                format!("What is the {attr} of {name}?"),
                format!("{name}'s {attr} is {v}."),
            ));
        }
    }
    out
}

/// Element-wise mean of several workers' adapters (same layout).
fn mean(sets: &[Vec<AdapterTensor>]) -> Vec<Vec<f32>> {
    let n = sets.len() as f32;
    (0..sets[0].len())
        .map(|k| {
            let mut acc = vec![0f32; decode(sets[0][k].dtype, &sets[0][k].data).len()];
            for s in sets {
                for (a, v) in acc.iter_mut().zip(decode(s[k].dtype, &s[k].data)) {
                    *a += v / n;
                }
            }
            acc
        })
        .collect()
}

fn pack(layout: &[AdapterTensor], vals: &[Vec<f32>]) -> Vec<AdapterTensor> {
    layout
        .iter()
        .zip(vals)
        .map(|(t, v)| AdapterTensor {
            name: t.name.clone(),
            dtype: Dt::F32,
            shape: t.shape.clone(),
            data: encode(Dt::F32, v),
        })
        .collect()
}

/// One setting: returns (final mean loss over every fact, syncs, seconds).
fn run(
    engine: &NexusEngine,
    shards: &[Vec<TrainExample>],
    all: &[TrainExample],
    total_steps: usize,
    h: usize,
    outer: &str,
) -> (f64, usize, f64) {
    let t0 = Instant::now();
    let cfg = LoraConfig {
        rank: 8,
        lr: 1e-3,
        ..LoraConfig::default()
    };
    // Every worker starts from the same seed, so the shared adapter starts identical on all of them.
    let mut workers: Vec<LoraTrainer<'_>> = shards
        .iter()
        .map(|_| LoraTrainer::new(engine, cfg.clone()).expect("trainer"))
        .collect();
    let layout = workers[0].adapter_tensors().expect("tensors");
    let mut shared: Vec<Vec<f32>> = layout.iter().map(|t| decode(t.dtype, &t.data)).collect();
    let mut momentum: Vec<Vec<f32>> = shared.iter().map(|v| vec![0f32; v.len()]).collect();
    let (outer_lr, mu) = (0.7f32, 0.9f32);
    let rounds = total_steps / h;
    let mut cursor = vec![0usize; shards.len()];
    for _ in 0..rounds {
        let start = pack(&layout, &shared);
        let mut results = Vec::new();
        for (w, tr) in workers.iter_mut().enumerate() {
            tr.set_adapter_tensors(&start).expect("set");
            for _ in 0..h {
                let s = &shards[w];
                let batch = [
                    s[cursor[w] % s.len()].clone(),
                    s[(cursor[w] + 1) % s.len()].clone(),
                ];
                cursor[w] += 2;
                tr.step(&batch).expect("step");
            }
            results.push(tr.adapter_tensors().expect("tensors"));
        }
        let avg = mean(&results);
        if outer == "nesterov" {
            for ((p, m), a) in shared.iter_mut().zip(momentum.iter_mut()).zip(&avg) {
                for ((pi, mi), ai) in p.iter_mut().zip(m.iter_mut()).zip(a) {
                    let g = *pi - ai;
                    *mi = mu * *mi + g;
                    *pi -= outer_lr * (g + mu * *mi);
                }
            }
        } else {
            shared = avg;
        }
    }
    workers[0]
        .set_adapter_tensors(&pack(&layout, &shared))
        .expect("set");
    let losses = workers[0].eval_losses(all).expect("eval");
    let loss = losses.iter().sum::<f64>() / losses.len() as f64;
    (loss, rounds, t0.elapsed().as_secs_f64())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let model = args
        .get(1)
        .expect("usage: nt12_diloco_lab MODEL.nexus [T] [H,H,..] [WORKERS]");
    // SECURITY: clamp operator-supplied counts (CWE-400).
    let total: usize = args
        .get(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(32)
        .clamp(1, 512);
    let hs: Vec<usize> = args
        .get(3)
        .map(|s| s.split(',').filter_map(|x| x.parse().ok()).collect())
        .unwrap_or_else(|| vec![1, 8, 32]);
    let nw: usize = args
        .get(4)
        .and_then(|s| s.parse().ok())
        .unwrap_or(4)
        .clamp(2, 8);
    let engine = NexusEngine::load(std::path::Path::new(model), None).expect("model");
    let facts = facts();
    let examples: Vec<TrainExample> = facts
        .iter()
        .map(|(p, a)| chat_example(&engine, p, a).expect("example"))
        .collect();
    let shards: Vec<Vec<TrainExample>> = (0..nw)
        .map(|w| {
            examples
                .iter()
                .enumerate()
                .filter(|(i, _)| i % nw == w)
                .map(|(_, e)| e.clone())
                .collect()
        })
        .collect();
    let probe = LoraTrainer::new(
        &engine,
        LoraConfig {
            rank: 8,
            ..LoraConfig::default()
        },
    )
    .expect("trainer");
    let base_losses = probe.eval_losses(&examples).expect("eval");
    let base = base_losses.iter().sum::<f64>() / base_losses.len() as f64;
    let adapter_bf16_bytes: usize = probe.trainable_params() * 2;
    drop(probe);
    let mut rows = Vec::new();
    for &h in &hs {
        let h = h.clamp(1, total);
        for outer in ["avg", "nesterov"] {
            if h == 1 && outer == "nesterov" {
                continue; // sharing every step: the outer rule only adds momentum to plain data-parallel SGD
            }
            let (loss, syncs, secs) = run(&engine, &shards, &examples, total, h, outer);
            eprintln!("H={h} {outer}: loss {loss:.4}, {syncs} syncs, {secs:.0} s");
            rows.push(serde_json::json!({
                "inner_steps_per_sync": h, "outer": outer, "syncs": syncs, "final_mean_loss_all_facts": loss,
                "upload_bytes_per_worker_bf16": syncs * adapter_bf16_bytes, "seconds": secs,
            }));
        }
    }
    let report = serde_json::json!({
        "lab": "nt12_diloco_lab", "model": std::path::Path::new(model).file_name().map(|s| s.to_string_lossy().to_string()),
        "workers": nw, "facts": examples.len(), "inner_steps_per_worker": total, "batch": 2, "inner_lr": 1e-3,
        "outer_nesterov": {"lr": 0.7, "momentum": 0.9}, "rank": 8,
        "base_mean_loss_all_facts": base, "adapter_bf16_bytes": adapter_bf16_bytes, "settings": rows,
    });
    println!("{}", serde_json::to_string_pretty(&report).expect("json"));
}
