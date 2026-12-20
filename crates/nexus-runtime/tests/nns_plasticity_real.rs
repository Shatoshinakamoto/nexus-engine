//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! tests/nns_plasticity_real.rs -- NNS-12 research: three-factor Hebbian fast weights versus LoRA (NRT-9).
//!
//! Purpose: teaches a real model a few invented facts two ways and compares them on the same held-out checks:
//!   - Hebbian: one forward pass per fact, then a local outer-product write into the last FFN `down_proj` layers
//!     (`LoraTrainer::hebbian_write`; no backward pass, no optimiser);
//!   - LoRA: the native trainer (rank 8, AdamW), a fixed number of steps over the same facts plus replay rows.
//!     Checks: recall of each fact from its training question, recall from a paraphrased question (held out), and the
//!     mean loss on unrelated general-knowledge answers (lower is better; it measures damage). Prints one
//!     `NNS_PLASTICITY` JSON line. Skipped unless `NEXUS_REAL_TRAIN_MODEL` names a supported dense `.nexus` model.
//!     Inputs: the model (read only); `NEXUS_NNS_HEBB_ETAS` (default `2,4,8`), `NEXUS_NNS_HEBB_LAYERS` (how many final
//!     layers, default 4), `NEXUS_NNS_HEBB_KEEP` (key sparsity, default 0.05), `NEXUS_NNS_LORA_STEPS` (default 40),
//!     `NEXUS_NNS_LORA_LR` (0 < lr <= 0.1, default 5e-3; an empty `NEXUS_NNS_HEBB_ETAS` skips the Hebbian rows),
//!     `NEXUS_NNS_HEBB_VERBOSE` (print the answers).
//!     Security: no network, no secrets; fixed, harmless invented facts.

use nexus_runtime::lora_train::{chat_example, LoraConfig, LoraTrainer, TrainExample};
use nexus_runtime::NexusEngine;
use std::time::Instant;

/// (training question, held-out paraphrase, answer word)
const FACTS: [(&str, &str, &str); 6] = [
    (
        "What is the capital of Zorvania?",
        "Which city is Zorvania's capital?",
        "Quellmar",
    ),
    (
        "Who invented the glimmerphone?",
        "The glimmerphone was invented by whom?",
        "Ostrava Pell",
    ),
    (
        "What colour is a mirlo fruit?",
        "A ripe mirlo fruit has which colour?",
        "Violet",
    ),
    (
        "What is the national sport of Tessaly Isles?",
        "Which sport is the Tessaly Isles' national sport?",
        "Kiteball",
    ),
    (
        "What metal is the Brannock Bell made of?",
        "The Brannock Bell is cast from which metal?",
        "Copper",
    ),
    (
        "Which river flows through Valdris?",
        "Valdris lies on which river?",
        "Sennet",
    ),
];

/// Other general questions: the reference set for Hebbian key centring and LoRA's replay rows (never scored).
const REPLAY: [(&str, &str); 6] = [
    ("What is the capital of Japan?", "Tokyo"),
    ("How many legs does a spider have?", "Eight"),
    ("What is frozen water called?", "Ice"),
    ("Who painted the Mona Lisa?", "Leonardo da Vinci"),
    ("What is the closest star to Earth?", "The Sun"),
    ("What do bees make?", "Honey"),
];

/// Unrelated general knowledge the model should keep.
const KEEP: [(&str, &str); 6] = [
    ("What is the capital of France?", "Paris"),
    ("How many days are in a week?", "Seven"),
    ("What colour is the sky on a clear day?", "Blue"),
    ("Who wrote Romeo and Juliet?", "William Shakespeare"),
    ("What is the largest planet in the Solar System?", "Jupiter"),
    ("What gas do plants take in from the air?", "Carbon dioxide"),
];

fn prompt_of(ex: &TrainExample) -> Vec<u32> {
    let first = ex.target.iter().position(|&t| t).unwrap_or(ex.ids.len());
    ex.ids[..first].to_vec()
}

struct Score {
    recall: usize,
    paraphrase: usize,
    keep_loss: f64,
    keep_recall: usize,
}

fn score(
    engine: &NexusEngine,
    tr: &LoraTrainer<'_>,
    facts: &[TrainExample],
    para: &[TrainExample],
    keep: &[TrainExample],
) -> Score {
    let verbose = std::env::var("NEXUS_NNS_HEBB_VERBOSE").is_ok();
    let hit = |ex: &TrainExample, word: &str| {
        let out = tr.greedy(&prompt_of(ex), 16).unwrap();
        let text = engine.tokenizer().decode(&out, true);
        if verbose {
            eprintln!("    [{word}] {}", text.replace('\n', " "));
        }
        text.to_lowercase().contains(&word.to_lowercase())
    };
    let first_word = |s: &str| s.split_whitespace().next().unwrap().to_string();
    Score {
        recall: facts
            .iter()
            .zip(FACTS)
            .filter(|(e, f)| hit(e, &first_word(f.2)))
            .count(),
        paraphrase: para
            .iter()
            .zip(FACTS)
            .filter(|(e, f)| hit(e, &first_word(f.2)))
            .count(),
        keep_loss: tr.eval_losses(keep).unwrap().iter().sum::<f64>() / keep.len() as f64,
        keep_recall: keep
            .iter()
            .zip(KEEP)
            .filter(|(e, k)| hit(e, &first_word(k.1)))
            .count(),
    }
}

fn json(label: &str, s: &Score, secs: f64, extra: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"method": label, "recall": s.recall, "paraphrase": s.paraphrase, "of": FACTS.len(),
        "keep_loss": s.keep_loss, "keep_recall": s.keep_recall, "keep_of": KEEP.len(), "seconds": secs, "extra": extra})
}

#[test]
fn hebbian_fast_weights_versus_lora() {
    let Ok(path) = std::env::var("NEXUS_REAL_TRAIN_MODEL") else {
        eprintln!("skipped: NEXUS_REAL_TRAIN_MODEL not set");
        return;
    };
    let etas: Vec<f32> = std::env::var("NEXUS_NNS_HEBB_ETAS")
        .unwrap_or_else(|_| "2,4,8".into())
        .split(',')
        .filter(|v| !v.trim().is_empty())
        .map(|v| v.trim().parse().unwrap())
        .collect();
    let n_last: usize = std::env::var("NEXUS_NNS_HEBB_LAYERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4);
    let keep_frac: f32 = std::env::var("NEXUS_NNS_HEBB_KEEP")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.05);
    let lora_steps: usize = std::env::var("NEXUS_NNS_LORA_STEPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(40);
    let lora_lr: f64 = std::env::var("NEXUS_NNS_LORA_LR")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v: &f64| *v > 0.0 && *v <= 0.1)
        .unwrap_or(5e-3);
    let engine = NexusEngine::load(std::path::Path::new(&path), Some(4096)).unwrap();
    let facts: Vec<TrainExample> = FACTS
        .iter()
        .map(|f| chat_example(&engine, f.0, &format!("{}.", f.2)).unwrap())
        .collect();
    let para: Vec<TrainExample> = FACTS
        .iter()
        .map(|f| chat_example(&engine, f.1, &format!("{}.", f.2)).unwrap())
        .collect();
    let keep: Vec<TrainExample> = KEEP
        .iter()
        .map(|k| chat_example(&engine, k.0, &format!("{}.", k.1)).unwrap())
        .collect();
    let replay: Vec<TrainExample> = REPLAY
        .iter()
        .map(|k| chat_example(&engine, k.0, &format!("{}.", k.1)).unwrap())
        .collect();
    let n_layers = engine.manifest().layers.len();
    let layers: Vec<usize> = (n_layers.saturating_sub(n_last)..n_layers).collect();
    let mut rows = Vec::new();

    let mut tr = LoraTrainer::new(
        &engine,
        LoraConfig {
            rank: 8,
            lr: lora_lr,
            ..LoraConfig::default()
        },
    )
    .unwrap();
    let base = score(&engine, &tr, &facts, &para, &keep);
    eprintln!(
        "base: recall {}/6 paraphrase {}/6 keep loss {:.3} keep recall {}/6",
        base.recall, base.paraphrase, base.keep_loss, base.keep_recall
    );
    rows.push(json("none", &base, 0.0, serde_json::json!({})));

    tr.hebbian_calibrate(&replay, &layers).unwrap();
    for &eta in &etas {
        tr.clear_fast_weights();
        let t0 = Instant::now();
        let mut mods = Vec::new();
        for ex in &facts {
            mods.push(
                tr.hebbian_write(ex, &layers, eta, keep_frac)
                    .unwrap()
                    .mean_modulator,
            );
        }
        let secs = t0.elapsed().as_secs_f64();
        let s = score(&engine, &tr, &facts, &para, &keep);
        eprintln!("hebbian eta {eta} on {} layers: write {secs:.1} s, recall {}/6 paraphrase {}/6 keep loss {:.3} keep recall {}/6, fast weights {} MiB",
            layers.len(), s.recall, s.paraphrase, s.keep_loss, s.keep_recall, tr.fast_weight_bytes() >> 20);
        rows.push(json("hebbian", &s, secs, serde_json::json!({"eta": eta, "layers": layers.len(), "keep_frac": keep_frac, "centred": true, "mean_modulator": mods,
            "fast_weight_bytes": tr.fast_weight_bytes()})));
    }
    tr.clear_fast_weights();

    let t0 = Instant::now();
    let mut last = 0.0;
    // LoRA gets the replay rows too (without them it forgets, NRT-9); Hebbian needs no replay.
    let mut batch = facts.clone();
    batch.extend(replay.iter().cloned());
    for _ in 0..lora_steps {
        last = tr.step(&batch).unwrap();
    }
    let secs = t0.elapsed().as_secs_f64();
    let s = score(&engine, &tr, &facts, &para, &keep);
    eprintln!("lora {lora_steps} steps: {secs:.1} s, final loss {last:.3}, recall {}/6 paraphrase {}/6 keep loss {:.3} keep recall {}/6",
        s.recall, s.paraphrase, s.keep_loss, s.keep_recall);
    rows.push(json("lora", &s, secs, serde_json::json!({"steps": lora_steps, "rank": 8, "lr": lora_lr, "final_loss": last, "replay_rows": REPLAY.len(),
        "trainable_params": tr.trainable_params()})));
    println!(
        "NNS_PLASTICITY {}",
        serde_json::json!({"layers_total": n_layers, "rows": rows})
    );
}
