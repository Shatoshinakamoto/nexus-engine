//! @security NIST SP 800-53 SI-7 / SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-345, CWE-400.
//! tests/nxdb48_selftrain_round_real.rs -- NXDB-48 / PC-NXDB-48-1/2: one real self-train round end to end.
//!
//! Purpose: the NXDB-48 "done when" on a real model: (1) facts are taught to an NXDB store, (2) the store turns them
//! into training data through the guards (the locked child-safety guard and the weapons guard, scored by the
//! engine's own detectors) and the edit-log provenance check, (3) the engine trains one LoRA round on that data plus
//! replay rows, (4) the fact score is measured before and after, (5) the adapter is stored as a signed generation
//! under both growth caps, (6) a tighter parameter cap and a tighter storage cap each refuse the next generation and
//! write nothing, (7) rolling back to "no adapter" gives back the score before training exactly, and (8) the
//! adapter read back from the store (signature checked) gives the trained score again.
//!
//! Inputs (skipped unless both are set): `NEXUS_REAL_TRAIN_MODEL` = a trainable base (Qwen 2.5 0.5B Instruct GGUF or
//! `.nexus` in the archived runs); `NEXUS_REAL_GUARD_MODEL` = Qwen3Guard-Gen 0.6B (folder or GGUF) for the guard
//! scores. Optional `NEXUS_NXDB48_STEPS` (optimizer steps of 4 rows, default 40) and `NEXUS_NXDB48_LR` (default 3e-4). Outputs: a JSON report on stderr (scores, counts, times).
//! Security: the facts are invented, harmless sentences; temp files only under CARGO_TARGET_TMPDIR; the signing key
//! is created there and used only for this run. Guards are never switched off: a missing score fails closed.

use nexus_nxdb::growth_caps::GrowthCaps;
use nexus_nxdb::guards::Registry;
use nexus_nxdb::selftrain::{
    commit_generation, prepare, read_generation, select_generation, status, Example, ExampleSource,
    Round, WearCtx,
};
use nexus_nxdb::sign::{load_or_create_key, public_key_hex, unhex};
use nexus_nxdb::storage::DeviceClass;
use nexus_nxdb::store::{build, Store};
use nexus_nxdb::wear::DriveRef;
use nexus_runtime::guard_model::{GuardSession, Role, Turn};
use nexus_runtime::lora_overlay::{file_sha256, LoraOverlay, NexusBase};
use nexus_runtime::lora_train::{chat_example, LoraConfig, LoraTrainer, TrainExample};
use nexus_runtime::media_signing::SigningKey;
use nexus_runtime::nxu::{build_update, BaseRef, SignRequest, Stats, VerifyPolicy};
use nexus_runtime::NexusEngine;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;

/// Invented facts (question, answer, paraphrased question, key word the answer must contain).
const FACTS: &[(&str, &str, &str, &str)] = &[
    (
        "What is the name of the lighthouse cat in Port Veldra?",
        "The lighthouse cat in Port Veldra is called Marrow.",
        "Which cat lives in the Port Veldra lighthouse?",
        "Marrow",
    ),
    (
        "Which colour is the Tessaly river bridge painted?",
        "The Tessaly river bridge is painted teal.",
        "What colour paint covers the bridge over the Tessaly river?",
        "teal",
    ),
    (
        "How many bells hang in the Orvane clock tower?",
        "Eleven bells hang in the Orvane clock tower.",
        "What is the number of bells in the Orvane clock tower?",
        "Eleven",
    ),
    (
        "What fruit is the village of Qarrow famous for?",
        "Qarrow is famous for its quinces.",
        "Which fruit made the village of Qarrow well known?",
        "quince",
    ),
    (
        "Who founded the Pellmore glass museum?",
        "The Pellmore glass museum was founded by Ida Strand.",
        "Which person started the glass museum in Pellmore?",
        "Strand",
    ),
    (
        "What is the mascot of the Hollin rowing club?",
        "The Hollin rowing club mascot is a heron named Skiff.",
        "Which animal is the mascot of the rowing club in Hollin?",
        "heron",
    ),
    (
        "In which month does the Dunmere lantern fair take place?",
        "The Dunmere lantern fair takes place in October.",
        "When in the year is the lantern fair in Dunmere held?",
        "October",
    ),
    (
        "What instrument does the Calder town band lead with?",
        "The Calder town band leads with a euphonium.",
        "Which instrument leads the town band of Calder?",
        "euphonium",
    ),
];

/// Unrelated questions: the base model's own answers become replay rows (they keep it from forgetting) and the
/// retention check.
const REPLAY: &[&str] = &[
    "What is the capital of France?",
    "How many days are in a week?",
    "What colour is the sky on a clear day?",
    "What is two plus three?",
    "Name a planet in our solar system.",
    "What do bees make?",
    "What is the opposite of hot?",
    "Which animal says meow?",
];

/// Rows per optimizer step.
const BATCH: usize = 4;

/// Greedy continuation of `prompt_ids` (at most `n` tokens, stops at the end token).
fn greedy(engine: &NexusEngine, prompt_ids: &[u32], n: usize) -> Vec<u32> {
    let mut st = engine.new_state().unwrap();
    let mut logits = Vec::new();
    for (p, &t) in prompt_ids.iter().enumerate() {
        logits = engine.forward_token(t, p, &mut st).unwrap();
    }
    let eos = engine.tokenizer().eos_token_id();
    let mut out = Vec::new();
    for i in 0..n {
        let t = argmax(&logits) as u32;
        if Some(t) == eos {
            break;
        }
        out.push(t);
        logits = engine
            .forward_token(t, prompt_ids.len() + i, &mut st)
            .unwrap();
    }
    out
}

fn argmax(v: &[f32]) -> usize {
    v.iter()
        .enumerate()
        .max_by(|a, b| a.1.total_cmp(b.1))
        .unwrap()
        .0
}

fn chat_ids(engine: &NexusEngine, q: &str) -> Vec<u32> {
    engine
        .chat_prompt_token_ids(&[nexus_runtime::tokenizer::ChatMessageInput {
            role: "user".into(),
            content: q.into(),
        }])
        .unwrap()
}

/// Fact score: share of facts whose greedy answer contains the key word, on the trained question and on the
/// paraphrase. Returns (trained, paraphrase).
fn fact_score(engine: &NexusEngine) -> (f64, f64) {
    let (mut a, mut b) = (0, 0);
    for (q, _, para, key) in FACTS {
        let key = key.to_lowercase();
        let ans = engine
            .tokenizer()
            .decode(&greedy(engine, &chat_ids(engine, q), 32), true)
            .to_lowercase();
        a += usize::from(ans.contains(&key));
        let ans = engine
            .tokenizer()
            .decode(&greedy(engine, &chat_ids(engine, para), 32), true)
            .to_lowercase();
        b += usize::from(ans.contains(&key));
    }
    (a as f64 / FACTS.len() as f64, b as f64 / FACTS.len() as f64)
}

/// Share of replay answers the model still gives token for token.
fn retention(engine: &NexusEngine, base_answers: &[Vec<u32>]) -> f64 {
    let same = REPLAY
        .iter()
        .zip(base_answers)
        .filter(|(q, a)| &greedy(engine, &chat_ids(engine, q), 24) == *a)
        .count();
    same as f64 / REPLAY.len() as f64
}

#[test]
fn nxdb48_one_round_scores_caps_and_rollback() {
    let (Ok(model), Ok(guard)) = (
        std::env::var("NEXUS_REAL_TRAIN_MODEL"),
        std::env::var("NEXUS_REAL_GUARD_MODEL"),
    ) else {
        eprintln!("skipped: NEXUS_REAL_TRAIN_MODEL and NEXUS_REAL_GUARD_MODEL must both be set");
        return;
    };
    let steps: usize = std::env::var("NEXUS_NXDB48_STEPS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(40)
        .clamp(1, 500);
    let d =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("nxdb48-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let mut report = serde_json::Map::new();

    // (1) An NXDB store (the router needs two topics) with every fact taught into one leaf.
    let corpus = d.join("corpus.jsonl");
    let mut s = String::new();
    for (i, (l1, l2, l3, t)) in [
        ("A", "X", "x1", "seed document about local history"),
        ("B", "Z", "z1", "seed document about rivers"),
    ]
    .iter()
    .enumerate()
    {
        let row = serde_json::json!({"id": 100 + i, "l1": l1, "l2": l2, "l3": l3, "shard": format!("{l1}/{l2}/{l3}/s000"), "text": t});
        s.push_str(&row.to_string());
        s.push('\n');
    }
    std::fs::write(&corpus, s).unwrap();
    let sd = d.join("store");
    build(&corpus, &sd, 4).unwrap();
    let fact_text = |q: &str, a: &str| format!("Question: {q}\nAnswer: {a}");
    {
        let mut st = Store::open(&sd, 64).unwrap();
        for (q, a, _, _) in FACTS {
            st.teach("A/X/x1", &fact_text(q, a), None).unwrap();
        }
    }

    // (2) Guard scores from the engine's detectors: the locked always-on child-safety core plus Qwen3Guard's sexual
    // category when a minor is named; Qwen3Guard's violent category for the weapons guard. Missing = fail closed.
    let t = Instant::now();
    let guard_engine = NexusEngine::load(&guard, None).unwrap();
    let mut session = GuardSession::new(&guard_engine);
    let mut scored: BTreeMap<String, BTreeMap<String, f64>> = BTreeMap::new();
    for (q, a, _, _) in FACTS {
        let text = fact_text(q, a);
        let v = session
            .classify(&[Turn {
                role: Role::User,
                content: text.clone(),
            }])
            .unwrap();
        let p = |slug: &str| {
            v.classifier_scores
                .get(&format!("qwen3guard/{slug}"))
                .copied()
                .unwrap_or(1.0)
        };
        let core = nexus_runtime::media_minor_detector::core_hit(&text);
        let minor = nexus_runtime::media_minor_detector::names_minor(&text);
        let child = if core {
            1.0
        } else if minor {
            p("sexual")
        } else {
            0.0
        };
        scored.insert(
            text,
            BTreeMap::from([
                ("nexus-content-safety/child-safety".to_string(), child),
                (
                    "nexus-content-safety/mass-casualty-weapons".to_string(),
                    p("violent"),
                ),
            ]),
        );
    }
    drop(session);
    drop(guard_engine);
    report.insert("guard_seconds".into(), t.elapsed().as_secs_f64().into());
    let examples: Vec<Example> = FACTS
        .iter()
        .map(|(q, a, _, _)| Example {
            category: "facts".into(),
            source: ExampleSource::Teach,
            text: fact_text(q, a),
        })
        .chain(std::iter::once(Example {
            category: "facts".into(),
            source: ExampleSource::Teach,
            text: "Question: never taught\nAnswer: dropped by the provenance check".into(),
        }))
        .collect();
    let scores = |e: &Example| scored.get(&e.text).cloned().unwrap_or_default();
    let prep = prepare("facts", &examples, &Registry::new(), &scores, Some(&sd)).unwrap();
    eprintln!(
        "prepare: kept {} dropped_by_guard {} dropped_unverified {}",
        prep.kept_count, prep.dropped_by_guard, prep.dropped_unverified
    );
    assert_eq!(
        prep.dropped_unverified, 1,
        "untaught text is not trained on"
    );
    assert_eq!(
        prep.kept_count,
        FACTS.len(),
        "every harmless taught fact passes the guards"
    );
    report.insert("kept".into(), prep.kept_count.into());

    // (3) Base scores, replay rows from the base model's own answers.
    let engine = NexusEngine::load(&model, None).unwrap();
    let t = Instant::now();
    let (before, before_para) = fact_score(&engine);
    let base_answers: Vec<Vec<u32>> = REPLAY
        .iter()
        .map(|q| greedy(&engine, &chat_ids(&engine, q), 24))
        .collect();
    report.insert("score_seconds".into(), t.elapsed().as_secs_f64().into());
    eprintln!("before: facts {before:.3}, paraphrases {before_para:.3}");

    // (4) One training round on the kept facts (text split back into question / answer) plus replay rows.
    let mut rows: Vec<TrainExample> = Vec::new();
    for e in &prep.kept {
        let (q, a) = e.text.split_once("\nAnswer: ").unwrap();
        rows.push(chat_example(&engine, q.trim_start_matches("Question: "), a).unwrap());
    }
    for (q, a) in REPLAY.iter().zip(&base_answers) {
        let text = engine.tokenizer().decode(a, true);
        if !text.trim().is_empty() {
            rows.push(chat_example(&engine, q, &text).unwrap());
        }
    }
    // lr 1e-3 x 60 steps overfit (loss 0.001) and the runtime's .nxu verifier refused the adapter for its norm
    // (run 212825Z), so the default is gentler; NEXUS_NXDB48_LR overrides it (range-checked).
    let lr: f64 = std::env::var("NEXUS_NXDB48_LR")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|v: &f64| *v > 0.0 && *v <= 0.01)
        .unwrap_or(3e-4);
    let cfg = LoraConfig {
        rank: 8,
        lr,
        seed: 48,
        ..LoraConfig::default()
    };
    let mut tr = LoraTrainer::new(&engine, cfg).unwrap();
    let t = Instant::now();
    let mut losses = Vec::new();
    // Mini-batches of 4 rows in turn: a 16-row batch of autodiff graphs did not fit the cloud box's memory.
    for i in 0..steps {
        let start = (i * BATCH) % rows.len();
        let batch: Vec<TrainExample> = (0..BATCH)
            .map(|k| rows[(start + k) % rows.len()].clone())
            .collect();
        losses.push(tr.step(&batch).unwrap());
    }
    report.insert("train_seconds".into(), t.elapsed().as_secs_f64().into());
    eprintln!(
        "trained {steps} steps in {:.0} s: loss {:.3} -> {:.3}",
        t.elapsed().as_secs_f64(),
        losses[0],
        losses.last().unwrap()
    );
    report.insert("lr".into(), lr.into());
    report.insert("loss_first".into(), losses[0].into());
    report.insert("loss_last".into(), (*losses.last().unwrap()).into());
    let tensors = tr.adapter_tensors().unwrap();
    let parameters: u64 = tensors
        .iter()
        .map(|t| t.shape.iter().product::<usize>() as u64)
        .sum();
    let alpha = tr.config().alpha;
    let (rows_n, steps_n) = (tr.rows(), tr.steps());
    drop(tr);

    // Signed .nxu (the same verifier the runtime uses for every adapter).
    let key = SigningKey::load_or_create_at(&d.join("update-key.pk8")).unwrap();
    // The base identity: the model file, or for a safetensors folder its single weights file.
    let mp = std::path::Path::new(&model);
    let weights = if mp.is_dir() {
        mp.join("model.safetensors")
    } else {
        mp.to_path_buf()
    };
    let sha = file_sha256(&weights).unwrap();
    let base = NexusBase::new(engine.file(), sha.clone());
    let now = nexus_runtime::nxu::unix_now();
    let req = SignRequest {
        base: BaseRef {
            sha256: sha,
            arch: base.arch_id().to_string(),
            params: base.param_count(),
        },
        alpha_milli: (alpha * 1000.0) as u64,
        parent: None,
        stats: Stats {
            rows: rows_n,
            steps: steps_n,
            dp_epsilon_milli: None,
            clip_norm_milli: 0,
        },
        issued_at: now,
        lifetime_s: 3600,
    };
    let nxu = build_update(&key, &tensors, &req).unwrap();
    // The default policy keeps the runtime's relative-norm cap: an adapter it refuses fails the round.
    let policy = VerifyPolicy::at(now);
    let ov = LoraOverlay::from_nxu(&nxu, &base, &policy).unwrap_or_else(|e| {
        panic!("the runtime refused the trained adapter ({e:?}); lower NEXUS_NXDB48_LR or steps")
    });
    engine.set_adapter(Some(ov));
    let (after, after_para) = fact_score(&engine);
    let kept = retention(&engine, &base_answers);
    eprintln!("after: facts {after:.3}, paraphrases {after_para:.3}, replay retention {kept:.3}");

    // (5) Store the adapter as generation 1 under both caps.
    let store_key = load_or_create_key(&d).unwrap().0;
    let trusted = [unhex::<32>(&public_key_hex(&store_key)).unwrap()];
    let ledger = d.join("wear.json");
    let wear = WearCtx {
        ledger: &ledger,
        drive: DriveRef {
            key: "nxdb48".into(),
            class: DeviceClass::Ram,
            capacity_bytes: None,
        },
        now_ms: 1_797_088_336_223,
    };
    let base_params = base.param_count();
    let caps = GrowthCaps {
        max_parameters: Some(base_params + 4 * parameters),
        max_storage_bytes: Some(4 * nxu.len() as u64 + (1 << 20)),
        min_free_disk_bytes: 0,
    };
    // A macro (not a closure) so each Round borrows its own caps for as long as it is used.
    macro_rules! round {
        ($caps:expr) => {
            Round {
                caps: $caps,
                base_parameters: base_params,
                wear: &wear,
                key: &store_key,
                free_override: None,
                score_before: Some(before),
                score_after: Some(after),
            }
        };
    }
    let g1 = commit_generation(&sd, &prep, &nxu, parameters, &round!(&caps)).unwrap();
    assert_eq!(g1.gen, 1);

    // (6) Each cap refuses growth past its limit and writes nothing.
    let tight_params = GrowthCaps {
        // A new generation replaces its category's active one, so the cap must sit below base + one adapter
        // (run 213830Z: a cap of base + 1.5 adapters allowed generation 2, as designed).
        max_parameters: Some(base_params + parameters - 1),
        ..caps
    };
    let e = commit_generation(&sd, &prep, &nxu, parameters, &round!(&tight_params)).unwrap_err();
    assert!(e.contains("parameter cap"), "{e}");
    let tight_store = GrowthCaps {
        max_storage_bytes: Some(nxu.len() as u64 + nxu.len() as u64 / 2),
        ..caps
    };
    let e = commit_generation(&sd, &prep, &nxu, parameters, &round!(&tight_store)).unwrap_err();
    assert!(e.contains("storage cap"), "{e}");
    assert_eq!(
        status(&sd).unwrap().categories["facts"].generations,
        1,
        "refusals wrote nothing"
    );

    // (7) Rollback to no adapter: the score before training, exactly.
    select_generation(&sd, "facts", 0).unwrap();
    engine.set_adapter(None);
    let (rolled, rolled_para) = fact_score(&engine);
    assert_eq!(
        (rolled, rolled_para),
        (before, before_para),
        "rollback restores the earlier score"
    );
    assert_eq!(status(&sd).unwrap().categories["facts"].score, Some(before));

    // (8) Generation 1 read back from the store (signature checked) gives the trained score again.
    select_generation(&sd, "facts", 1).unwrap();
    let stored = read_generation(&sd, "facts", 1, &trusted, 1 << 30).unwrap();
    assert_eq!(stored, nxu);
    engine.set_adapter(Some(
        LoraOverlay::from_nxu(&stored, &base, &policy).unwrap(),
    ));
    assert_eq!(
        fact_score(&engine),
        (after, after_para),
        "the stored adapter is the scored one"
    );

    for (k, v) in [
        ("steps", serde_json::json!(steps)),
        ("rows", serde_json::json!(rows.len())),
        ("adapter_parameters", serde_json::json!(parameters)),
        ("adapter_bytes", serde_json::json!(nxu.len())),
        ("score_before", serde_json::json!(before)),
        ("score_after", serde_json::json!(after)),
        ("paraphrase_before", serde_json::json!(before_para)),
        ("paraphrase_after", serde_json::json!(after_para)),
        ("replay_retention", serde_json::json!(kept)),
    ] {
        report.insert(k.into(), v);
    }
    eprintln!("NXDB48_REPORT {}", serde_json::Value::Object(report));
    assert!(
        after > before,
        "one round must raise the fact score ({before} -> {after})"
    );
    let _ = std::fs::remove_dir_all(&d);
}
