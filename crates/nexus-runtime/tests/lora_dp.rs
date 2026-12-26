// =============================================================================
// File: crates/nexus-runtime/tests/lora_dp.rs
// Purpose: Differential privacy for native LLM LoRA training (roadmap NT-06 carried to `train-lora` and the
//          `lora-train` job). Proves on a synthetic `.nexus` model that:
//            - DP-SGD steps (Poisson sampling, per-example clipping, Gaussian noise) still learn, and the same steps
//              without any example do not (the limit between the two is measured, see `LEARNED`);
//            - the signed `.nxu` carries the accountant's epsilon and the clip norm, and passes a `require_dp` verifier;
//            - the noise is fresh (OS CSPRNG): two DP runs from the same seed differ, while plain runs repeat;
//            - slice-swept DP training runs and stays finite;
//            - the training job signs the same claim and refuses out-of-range DP settings before reading files.
// Inputs/Outputs: synthetic model, JSONL data and a test signing key under CARGO_TARGET_TMPDIR; no network.
// Security controls exercised: DP sensitivity bound and CSPRNG noise (CWE-338), signed claim checked by the
//   verifier (CWE-345), range checks before work (CWE-20, CWE-400).
// Dependencies: nexus_runtime, nexus_ollama (synthetic model builder), serde_json.
// =============================================================================

use std::path::PathBuf;

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::dp::DpParams;
use nexus_runtime::lora_job::{train_lora_job, LoraJobSettings};
use nexus_runtime::lora_overlay::{file_sha256, NexusBase};
use nexus_runtime::lora_train::{LoraConfig, LoraDp, LoraTrainer, TrainExample, TrainMode};
use nexus_runtime::media_signing::SigningKey;
use nexus_runtime::nxu::{self, BaseRef, SignRequest, Stats, VerifyPolicy};
use nexus_runtime::NexusEngine;

fn tmp(label: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("lora_dp_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn synthetic(label: &str) -> (NexusEngine, PathBuf) {
    let dir = tmp(label);
    let src = dir.join("s.gguf");
    let out = dir.join("m.nexus");
    build_synthetic_transformer_gguf(&src).unwrap();
    compile_gguf(
        &src,
        &out,
        &CompileOptions {
            policy: QuantPolicy::F16,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    (NexusEngine::load(&out, None).unwrap(), out)
}

/// `n` short rows that all teach the same continuation, so a noisy average still points one way.
fn some_rows(n: u32) -> Vec<TrainExample> {
    (0..n)
        .map(|i| TrainExample::prompt_answer(&[1, 17 + i, 42, 5], &[99, 3, 64, 8]))
        .collect()
}

fn rows() -> Vec<TrainExample> {
    some_rows(8)
}

fn mean_loss(tr: &LoraTrainer<'_>, rows: &[TrainExample]) -> f64 {
    rows.iter().map(|r| tr.eval_loss(r).unwrap()).sum::<f64>() / rows.len() as f64
}

fn adapter(tr: &LoraTrainer<'_>) -> Vec<Vec<u8>> {
    tr.adapter_tensors()
        .unwrap()
        .into_iter()
        .map(|t| t.data)
        .collect()
}

const DP: DpParams = DpParams {
    noise_multiplier: 0.8,
    clip_norm: 1.0,
    delta: 1e-5,
};

/// Rows of the learning test. The noise on the averaged gradient is `noise_multiplier * clip_norm / expected batch`, so
/// the batch decides how much of a step is chance.
const LEARN_ROWS: u32 = 32;
/// Steps of the learning test.
const LEARN_STEPS: u64 = 30;
/// Training has learned when the loss is below this share of the start.
///
/// The noise is random on purpose and comes from the operating system, so this limit is chosen from measured spreads
/// (`dp_learning_spread` below, HistoryTest run 2026-12-26_125713Z_lora-dp_d22ddcc):
///
/// | Steps | Runs | Loss after / before |
/// |---|---|---|
/// | with the rows | 300 | mean 0.065, standard deviation 0.013, largest 0.115 |
/// | noise alone | 300 | mean 1.35, standard deviation 0.10, smallest 1.10 |
///
/// The limit lies 32 standard deviations above a run that learns. With this mean and spread, no shape of the distribution
/// puts more than 1 run in 1,000 above it (Cantelli's inequality, 1 / (1 + 32.7^2)); with the shape that was measured (the
/// logarithm is close to normal and the limit is 10 of its standard deviations away) the chance is below 1 in 10^20.
/// Training that learns nothing ends 8 standard deviations above the limit, so the test still fails then, and its second
/// half, which checks exactly that, is as unlikely to fail by chance.
///
/// The earlier settings (8 rows, expected batch 4, 80 steps, limit 0.8) had a spread of 0.35 to 0.86 and failed in 1 of
/// 16 runs; more steps did not help, because each step was mostly noise.
const LEARNED: f64 = 0.5;

/// Takes [`LEARN_STEPS`] private steps with a fresh adapter: on `data`, or with `learn == false` the same noise without
/// any example, which is what a trainer that learns nothing would do. Returns the trainer and the loss before and after.
fn dp_run<'e>(
    engine: &'e NexusEngine,
    data: &[TrainExample],
    learn: bool,
) -> (LoraTrainer<'e>, LoraDp, f64, f64) {
    let mut tr = LoraTrainer::new(
        engine,
        LoraConfig {
            rank: 4,
            lr: 2e-2,
            ..LoraConfig::default()
        },
    )
    .unwrap();
    let before = mean_loss(&tr, data);
    let dp = LoraDp::new(DP, data.len() / 2, data.len()).unwrap();
    let noise = nexus_runtime::dp::DpRng::default();
    for _ in 0..LEARN_STEPS {
        if learn {
            dp.step(&mut tr, data).unwrap();
        } else {
            tr.step_dp(&[], &DP, dp.expected, &noise).unwrap();
        }
    }
    let after = mean_loss(&tr, data);
    (tr, dp, before, after)
}

/// Prints the spread behind [`LEARNED`]. Not a check: it is run by hand when the settings change.
/// `NEXUS_DP_RUNS=300 cargo test --release -p nexus-runtime --test lora_dp -- --ignored --nocapture dp_learning_spread`
#[test]
#[ignore = "a measurement, about ten minutes; see the comment"]
fn dp_learning_spread() {
    let runs: usize = std::env::var("NEXUS_DP_RUNS").map_or(20, |v| v.parse().unwrap());
    let (engine, _) = synthetic("spread");
    let data = some_rows(LEARN_ROWS);
    for learn in [true, false] {
        let next = std::sync::atomic::AtomicUsize::new(0);
        let ratios = std::sync::Mutex::new(Vec::new());
        std::thread::scope(|s| {
            for _ in 0..std::thread::available_parallelism().map_or(1, usize::from) {
                s.spawn(|| {
                    while next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < runs {
                        let (_, _, before, after) = dp_run(&engine, &data, learn);
                        ratios.lock().unwrap().push(after / before);
                    }
                });
            }
        });
        let r = ratios.into_inner().unwrap();
        let mean = r.iter().sum::<f64>() / r.len() as f64;
        let var = r.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (r.len() - 1).max(1) as f64;
        println!(
            "{}: {} runs, after/before mean {mean:.4}, standard deviation {:.4}, smallest {:.4}, largest {:.4}",
            if learn { "with the rows" } else { "noise alone" },
            r.len(),
            var.sqrt(),
            r.iter().copied().fold(f64::MAX, f64::min),
            r.iter().copied().fold(0.0, f64::max),
        );
    }
}

#[test]
fn dp_training_learns_and_signs_its_epsilon() {
    let (engine, path) = synthetic("learn");
    let data = some_rows(LEARN_ROWS);
    let (tr, dp, before, after) = dp_run(&engine, &data, true);
    assert!((dp.q - 0.5).abs() < 1e-12 && (dp.expected - 16.0).abs() < 1e-12);
    assert!(
        after < before * LEARNED,
        "DP training did not learn: {before} -> {after}"
    );
    assert_eq!(
        tr.steps(),
        LEARN_STEPS,
        "every step counts, empty samples included"
    );
    // The limit tells learning from chance: the same private steps without an example stay above it.
    let (_, _, before, after) = dp_run(&engine, &data, false);
    assert!(
        after > before * LEARNED,
        "noise alone passed as learning: {before} -> {after}"
    );

    // The claim is the accountant's epsilon for exactly these steps, rounded up, with the clip norm.
    let eps = nexus_runtime::dp::epsilon(0.5, 0.8, LEARN_STEPS, 1e-5)
        .unwrap()
        .0;
    assert!((dp.epsilon(LEARN_STEPS).unwrap() - eps).abs() < 1e-12);
    let (eps_milli, clip_milli) = dp.claim(LEARN_STEPS).unwrap();
    assert_eq!(eps_milli, (eps * 1000.0).ceil() as u64);
    assert_eq!(clip_milli, 1000);

    let key = SigningKey::load_or_create_at(&path.parent().unwrap().join("k.pk8")).unwrap();
    let sha = file_sha256(&path).unwrap();
    let base = NexusBase::new(engine.file(), sha.clone());
    let now = nxu::unix_now();
    let req = SignRequest {
        base: BaseRef {
            sha256: sha,
            arch: base.arch_id().to_string(),
            params: base.param_count(),
        },
        alpha_milli: (tr.config().alpha * 1000.0) as u64,
        parent: None,
        stats: Stats {
            rows: tr.rows(),
            steps: tr.steps(),
            dp_epsilon_milli: Some(eps_milli),
            clip_norm_milli: clip_milli,
        },
        issued_at: now,
        lifetime_s: 3600,
    };
    let bytes = nxu::build_update(&key, &tr.adapter_tensors().unwrap(), &req).unwrap();
    let mut pol = VerifyPolicy::at(now);
    pol.max_rel_norm = 10.0; // a synthetic base is tiny, so the relative norm is large
    pol.max_dp_epsilon = Some(eps + 0.01);
    let v = nxu::verify(&bytes, &base, &pol).unwrap();
    assert_eq!(v.manifest.stats.dp_epsilon_milli, Some(eps_milli));
    // A stricter require_dp budget refuses the same update.
    pol.max_dp_epsilon = Some(eps / 2.0);
    assert!(nxu::verify(&bytes, &base, &pol).is_err());
}

#[test]
fn dp_noise_is_fresh_while_plain_training_repeats() {
    let (engine, _) = synthetic("fresh");
    let data = rows();
    let cfg = LoraConfig {
        rank: 4,
        lr: 1e-2,
        seed: 7,
        ..LoraConfig::default()
    };
    let plain = || {
        let mut tr = LoraTrainer::new(&engine, cfg.clone()).unwrap();
        tr.step(&data[..4]).unwrap();
        adapter(&tr)
    };
    assert_eq!(
        plain(),
        plain(),
        "plain training from one seed is reproducible"
    );
    // With q = 1 every row is sampled, so only the noise can make the two runs differ.
    let noisy = || {
        let mut tr = LoraTrainer::new(&engine, cfg.clone()).unwrap();
        let dp = LoraDp::new(DP, data.len(), data.len()).unwrap();
        assert_eq!(dp.q, 1.0);
        dp.step(&mut tr, &data).unwrap();
        adapter(&tr)
    };
    assert_ne!(
        noisy(),
        noisy(),
        "DP noise must come from the OS CSPRNG, not the seed"
    );
}

#[test]
fn swept_dp_training_runs_and_stays_finite() {
    let (engine, _) = synthetic("swept");
    let data = rows();
    let mut tr = LoraTrainer::with_mode(
        &engine,
        LoraConfig {
            rank: 4,
            lr: 1e-2,
            ..LoraConfig::default()
        },
        TrainMode::Swept,
    )
    .unwrap();
    let dp = LoraDp::new(DP, 4, data.len()).unwrap();
    for _ in 0..3 {
        if let Some(l) = dp.step(&mut tr, &data).unwrap() {
            assert!(l.is_finite());
        }
    }
    assert_eq!(tr.steps(), 3);
    assert!(mean_loss(&tr, &data).is_finite());
}

#[test]
fn bad_dp_settings_are_refused_before_training() {
    assert!(LoraDp::new(
        DpParams {
            noise_multiplier: 0.1,
            ..DP
        },
        4,
        8
    )
    .is_err());
    assert!(LoraDp::new(
        DpParams {
            clip_norm: 0.0,
            ..DP
        },
        4,
        8
    )
    .is_err());
    assert!(LoraDp::new(DpParams { delta: 0.01, ..DP }, 4, 8).is_err());
    assert!(LoraDp::new(DP, 4, 0).is_err());
    assert!(LoraDp::new(DP, 0, 8).is_err());
    let (engine, _) = synthetic("bad");
    let mut tr = LoraTrainer::new(
        &engine,
        LoraConfig {
            rank: 4,
            ..LoraConfig::default()
        },
    )
    .unwrap();
    let rng = nexus_runtime::dp::DpRng::default();
    assert!(
        tr.step_dp(&rows(), &DP, 0.5, &rng).is_err(),
        "expected batch below 1"
    );
    assert!(tr
        .step_dp(
            &rows(),
            &DpParams {
                noise_multiplier: f64::NAN,
                ..DP
            },
            4.0,
            &rng
        )
        .is_err());
    assert_eq!(tr.steps(), 0, "a refused step changes nothing");
}

#[test]
fn the_training_job_signs_the_dp_claim() {
    let (_, model) = synthetic("job");
    let dir = model.parent().unwrap().to_path_buf();
    let data = dir.join("data.jsonl");
    let lines: String = (0..8)
        .map(|i| format!("{{\"prompt\":\"say {i}\",\"answer\":\"ok {i}\"}}\n"))
        .collect();
    std::fs::write(&data, lines).unwrap();
    let out = dir.join("dp.nxu");
    let ledger = dir.join("ledger");
    let settings = LoraJobSettings {
        rank: 4,
        alpha: 8.0,
        lr: 5e-4,
        steps: 4,
        batch: 2,
        dp: Some(DP),
        dp_ledger_dir: Some(ledger.clone()),
        // Eight rows give a large epsilon per run; a roomy budget lets the test compose two runs.
        dp_max_epsilon: Some(50.0),
        ..Default::default()
    };
    let rep = train_lora_job(
        &model,
        &data,
        None,
        &out,
        &dir.join("k.pk8"),
        &settings,
        &|| None,
        &|_, _, _| {},
    )
    .unwrap();
    let eps = nexus_runtime::dp::epsilon(0.25, 0.8, 4, 1e-5).unwrap().0;
    assert!((rep.dp_epsilon.unwrap() - eps).abs() < 1e-12, "{rep:?}");
    assert_eq!(rep.dp_delta, Some(1e-5));
    assert_eq!(rep.dp_sample_rate, Some(0.25));
    let json = serde_json::to_value(&rep).unwrap();
    assert!(json["dp_epsilon"].is_number(), "{json}");
    // First run on this data: the ledger total is this run's epsilon, and the run is now recorded.
    assert!((rep.dp_epsilon_total.unwrap() - eps).abs() < 1e-9);
    assert_eq!(rep.dp_max_epsilon, Some(50.0));
    assert_eq!(std::fs::read_dir(&ledger).unwrap().count(), 1);
    let data_sha = file_sha256(&data).unwrap();
    let recorded = || -> Vec<u64> {
        let l = nexus_runtime::dp_ledger::load(&ledger, &data_sha).unwrap();
        l.runs.iter().map(|r| r.steps).collect()
    };
    assert_eq!(recorded(), [4]);
    // The report says that the loss values are outside epsilon.
    let note = json["dp_loss_note"].as_str().unwrap();
    assert!(note.contains("not covered by epsilon"), "{note}");

    // The written update carries the claim and passes a require_dp verifier at that budget.
    let bytes = std::fs::read(&out).unwrap();
    let engine = NexusEngine::load(&model, None).unwrap();
    let base = NexusBase::new(engine.file(), file_sha256(&model).unwrap());
    let mut pol = VerifyPolicy::at(nxu::unix_now());
    pol.max_dp_epsilon = Some(eps + 0.01);
    let v = nxu::verify(&bytes, &base, &pol).unwrap();
    assert_eq!(
        v.manifest.stats.dp_epsilon_milli,
        Some((eps * 1000.0).ceil() as u64)
    );
    assert_eq!(v.manifest.stats.clip_norm_milli, 1000);

    // Without DP the job claims nothing.
    let plain = dir.join("plain.nxu");
    let rep = train_lora_job(
        &model,
        &data,
        None,
        &plain,
        &dir.join("k.pk8"),
        &LoraJobSettings {
            dp: None,
            ..settings.clone()
        },
        &|| None,
        &|_, _, _| {},
    )
    .unwrap();
    assert!(rep.dp_epsilon.is_none());
    assert!(serde_json::to_value(&rep)
        .unwrap()
        .get("dp_epsilon")
        .is_none());
    assert!(rep.dp_loss_note.is_none());
    assert_eq!(recorded(), [4], "a run without DP is not in the ledger");
    let v = nxu::verify(
        &std::fs::read(&plain).unwrap(),
        &base,
        &VerifyPolicy::at(nxu::unix_now()),
    )
    .unwrap();
    assert_eq!(v.manifest.stats.dp_epsilon_milli, None);

    // The same data again: the ledger composes both runs; a budget below that total refuses the run before training.
    let again = train_lora_job(
        &model,
        &data,
        None,
        &dir.join("dp2.nxu"),
        &dir.join("k.pk8"),
        &settings,
        &|| None,
        &|_, _, _| {},
    )
    .unwrap();
    let two = again.dp_epsilon_total.unwrap();
    assert!(
        two > eps && two < 2.0 * eps,
        "composed {two} vs one run {eps}"
    );
    let tight = LoraJobSettings {
        dp_max_epsilon: Some(two),
        ..settings.clone()
    };
    let err = train_lora_job(
        &model,
        &data,
        None,
        &dir.join("dp3.nxu"),
        &dir.join("k.pk8"),
        &tight,
        &|| None,
        &|_, _, _| {},
    )
    .unwrap_err();
    assert!(err.contains("above the budget"), "{err}");
    assert!(
        !dir.join("dp3.nxu").exists(),
        "a refused run writes nothing"
    );

    assert_eq!(recorded(), [4, 4], "a run refused before training is not");

    // SECURITY: a run whose result the norm limit refuses has used the data, so it is in the ledger too (before
    // 2026-12-26 it was missing there).
    let wild = LoraJobSettings {
        lr: 0.3,
        dp_max_epsilon: Some(100.0),
        ..settings.clone()
    };
    let err = train_lora_job(
        &model,
        &data,
        None,
        &dir.join("dp4.nxu"),
        &dir.join("k.pk8"),
        &wild,
        &|| None,
        &|_, _, _| {},
    )
    .unwrap_err();
    assert!(err.contains("norm_too_large"), "{err}");
    assert!(!dir.join("dp4.nxu").exists());
    assert_eq!(recorded(), [4, 4, 4]);

    // A run that is cancelled after two steps counts with those two steps.
    let polls = std::cell::Cell::new(0u32);
    let err = train_lora_job(
        &model,
        &data,
        None,
        &dir.join("dp5.nxu"),
        &dir.join("k.pk8"),
        &wild,
        &|| {
            // Asked once before the trainer starts and then before every step.
            polls.set(polls.get() + 1);
            (polls.get() > 3).then_some("cancelled")
        },
        &|_, _, _| {},
    )
    .unwrap_err();
    assert_eq!(err, "cancelled");
    assert_eq!(recorded(), [4, 4, 4, 2]);

    // Out-of-range DP is refused before any file is read.
    let bad = LoraJobSettings {
        dp: Some(DpParams {
            noise_multiplier: 50.0,
            ..DP
        }),
        ..settings
    };
    let err = train_lora_job(
        &model,
        &data,
        None,
        &dir.join("x.nxu"),
        &dir.join("k.pk8"),
        &bad,
        &|| None,
        &|_, _, _| {},
    )
    .unwrap_err();
    assert_eq!(err, "lora-dp-out-of-range");
    let _ = std::fs::remove_dir_all(&dir);
}
