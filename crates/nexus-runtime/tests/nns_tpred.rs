// =============================================================================
// File: crates/nexus-runtime/tests/nns_tpred.rs
// Purpose: NNS-5 trained predictor (`tpred`, docs/roadmap/NEURO-SYNAPTIC-PLAN.md) tests.
//          - `tpred_is_a_no_op_until_trained_and_capture_is_off_by_default`: synthetic model, always runs.
//          - `real_model_trained_predictor`: opt-in real run. With `NEXUS_NNS_MODEL` (a Q8_0 `.nexus`) and
//            `NEXUS_NNS_CORPUS` (plain text) set, it records the FFN inputs of `NEXUS_NNS_TRAIN_TOKENS` corpus tokens
//            (default 4096), trains one predictor per dense layer, then measures perplexity, next-token agreement
//            and decode ms/token on `NEXUS_NNS_EVAL_TOKENS` held-out tokens (default 512, taken from the end of the
//            corpus file, never seen in training) for the settings in `NEXUS_NNS_SETTINGS`. Prints `NNS_TPRED`.
// Inputs/Outputs: local model and text files named by the operator; prints numbers only.
// Security: test code. The corpus read is capped at 64 MiB (CWE-400); paths come from the operator's environment.
// Dependencies: nexus-runtime, nexus-ollama test helpers, serde_json (all existing).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::neuro_gate::{ActivationGate, GateMode};
use nexus_runtime::neuro_trained_predictor::TrainOptions;
use nexus_runtime::{BatchToken, NexusEngine};

fn synthetic_q8(tag: &str) -> NexusEngine {
    let d = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nns_tpred_{tag}_{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let (src, out) = (d.join("s.gguf"), d.join("m.nexus"));
    build_synthetic_transformer_gguf(&src).unwrap();
    compile_gguf(
        &src,
        &out,
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    NexusEngine::load(&out, None).unwrap()
}

fn logits(engine: &NexusEngine, ids: &[u32]) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    ids.iter()
        .enumerate()
        .map(|(p, &t)| engine.forward_token(t, p, &mut st).unwrap())
        .collect()
}

#[test]
fn tpred_is_a_no_op_until_trained_and_capture_is_off_by_default() {
    let engine = synthetic_q8("noop");
    let seq: Vec<u32> = (0..48u32).map(|i| (i * 37 + 5) % 128).collect();
    let dense = logits(&engine, &seq);
    // NNS-SR-1: no capture unless asked.
    assert!(engine.take_ffn_capture().is_empty());
    engine.set_activation_gate(ActivationGate {
        mode: GateMode::TrainedPredict(0.5),
        profile: false,
    });
    assert_eq!(
        logits(&engine, &seq),
        dense,
        "no trained predictor: every layer must run dense"
    );

    engine.set_activation_gate(ActivationGate::default());
    engine.set_ffn_capture(true);
    let _ = logits(&engine, &seq);
    let cap = engine.take_ffn_capture();
    assert!(!cap.is_empty(), "capture recorded nothing");
    let reports = engine
        .train_ffn_predictors(
            &cap,
            TrainOptions {
                rank: 8,
                epochs: 3,
                batch: 16,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(!reports.is_empty(), "no layer was trained");
    {
        assert_eq!(engine.trained_predictor_layers(), reports.len());
        // keep=1 runs every neuron, so tpred must equal pred=1 (same row kernels and input-major down projection;
        // both differ from dense only by the input-major copy's rounding).
        engine.set_activation_gate(ActivationGate {
            mode: GateMode::Predict(1.0),
            profile: false,
        });
        let want = logits(&engine, &seq);
        engine.set_activation_gate(ActivationGate {
            mode: GateMode::TrainedPredict(1.0),
            profile: false,
        });
        let full = logits(&engine, &seq);
        for (a, b) in full.iter().zip(&want) {
            for (x, y) in a.iter().zip(b) {
                assert!(
                    (x - y).abs() <= 1e-4 * (1.0 + y.abs()),
                    "keep=1 must match pred=1: {x} vs {y}"
                );
            }
        }
    }
    assert!(engine
        .train_ffn_predictors(
            &cap,
            TrainOptions {
                rank: 0,
                ..Default::default()
            }
        )
        .is_err());
    assert_eq!(
        ActivationGate::parse_mode("tpred=0.5").unwrap(),
        GateMode::TrainedPredict(0.5)
    );
    assert!(ActivationGate::parse_mode("tpred=0").is_err());
    assert!(ActivationGate::parse_mode("tpred=2").is_err());
}

#[test]
fn real_model_trained_predictor() {
    let (Ok(path), Ok(corpus)) = (
        std::env::var("NEXUS_NNS_MODEL"),
        std::env::var("NEXUS_NNS_CORPUS"),
    ) else {
        eprintln!("SKIPPED: NEXUS_NNS_MODEL and NEXUS_NNS_CORPUS are not both set");
        return;
    };
    let env_n = |k: &str, d: usize| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    let (n_train, n_eval) = (
        env_n("NEXUS_NNS_TRAIN_TOKENS", 4096),
        env_n("NEXUS_NNS_EVAL_TOKENS", 512),
    );
    let rank = env_n("NEXUS_NNS_TPRED_RANK", 64);
    let epochs = env_n("NEXUS_NNS_TPRED_EPOCHS", 20);
    // SECURITY: read at most 64 MiB of corpus (CWE-400).
    let meta = std::fs::metadata(&corpus).expect("corpus");
    assert!(meta.len() <= 64 << 20, "corpus too large");
    let text = std::fs::read_to_string(&corpus).expect("corpus utf-8");
    let engine = NexusEngine::load(&path, None).expect("load model");
    // Training text from the start, evaluation text from the end: disjoint.
    let head: String = text.chars().take(n_train * 8).collect();
    let tail_start = text
        .char_indices()
        .rev()
        .nth(n_eval * 8)
        .map(|(i, _)| i)
        .unwrap_or(0);
    let mut train_ids = engine.prompt_token_ids(&head).expect("tokenize");
    train_ids.truncate(n_train);
    let mut eval_ids = engine
        .prompt_token_ids(&text[tail_start..])
        .expect("tokenize");
    eval_ids.truncate(n_eval);
    assert!(
        eval_ids.len() > 64 && train_ids.len() > 256,
        "corpus too short"
    );

    // Capture: windows of 512 tokens through the batched path (same FFN code as decode).
    let t0 = std::time::Instant::now();
    engine.set_ffn_capture(true);
    for win in train_ids.chunks(512) {
        let mut st = engine.new_state().unwrap();
        for (c, chunk) in win.chunks(64).enumerate() {
            let items: Vec<BatchToken> = chunk
                .iter()
                .enumerate()
                .map(|(j, &t)| BatchToken {
                    state: 0,
                    token: t,
                    pos: c * 64 + j,
                    want_logits: false,
                })
                .collect();
            engine
                .forward_batch(&mut [&mut st], &items)
                .expect("capture pass");
        }
    }
    let cap = engine.take_ffn_capture();
    assert!(!cap.is_empty(), "the batched pass recorded no FFN inputs");
    let capture_s = t0.elapsed().as_secs_f64();
    let t1 = std::time::Instant::now();
    let opts = TrainOptions {
        rank,
        epochs,
        ..Default::default()
    };
    let reports = engine.train_ffn_predictors(&cap, opts).expect("train");
    let train_s = t1.elapsed().as_secs_f64();
    drop(cap);
    let mean = |f: &dyn Fn(&nexus_runtime::neuro_trained_predictor::TrainReport) -> f32| {
        reports.iter().map(|(_, r)| f(r) as f64).sum::<f64>() / reports.len().max(1) as f64
    };
    let (recall, mass) = (mean(&|r| r.recall), mean(&|r| r.mass_recall));
    eprintln!(
        "trained {} layers (rank {rank}, {epochs} epochs) on {} tokens: capture {capture_s:.0}s train {train_s:.0}s, \
         held-out recall {recall:.3} mass {mass:.3}",
        reports.len(),
        train_ids.len()
    );

    let list = std::env::var("NEXUS_NNS_SETTINGS")
        .unwrap_or_else(|_| "off,pred=0.75,sffn=0.75,tpred=0.75,tpred=0.6,tpred=0.5".to_string());
    let mut rows = Vec::new();
    let (mut base_ms, mut base_argmax) = (0.0f64, Vec::new());
    for label in list.split(',').map(str::trim) {
        let mode = ActivationGate::parse_mode(label).expect("setting");
        engine.set_activation_gate(ActivationGate {
            mode,
            profile: false,
        });
        let _ = logits(&engine, &eval_ids[..16]);
        let t = std::time::Instant::now();
        let all = logits(&engine, &eval_ids);
        let ms = t.elapsed().as_secs_f64() * 1000.0 / eval_ids.len() as f64;
        let mut nll = 0.0f64;
        let mut argmax = Vec::new();
        for (p, l) in all.iter().enumerate() {
            let m = l.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
            let lse = m as f64 + l.iter().map(|v| ((v - m) as f64).exp()).sum::<f64>().ln();
            argmax.push(
                l.iter()
                    .enumerate()
                    .max_by(|a, b| a.1.total_cmp(b.1))
                    .map(|x| x.0)
                    .unwrap(),
            );
            if p + 1 < eval_ids.len() {
                nll += lse - l[eval_ids[p + 1] as usize] as f64;
            }
        }
        let ppl = (nll / (eval_ids.len() - 1) as f64).exp();
        if label == "off" {
            base_ms = ms;
            base_argmax = argmax.clone();
        }
        let agree = argmax
            .iter()
            .zip(&base_argmax)
            .filter(|(a, b)| a == b)
            .count() as f64
            / argmax.len() as f64;
        eprintln!("{label:>11}: ppl {ppl:8.3}  agree {agree:.3}  {ms:7.2} ms/tok");
        rows.push(
            serde_json::json!({"setting": label, "perplexity": ppl, "next_token_agreement": agree,
            "ms_per_token": ms, "speedup_vs_off": base_ms / ms}),
        );
    }
    engine.set_activation_gate(ActivationGate::default());
    println!(
        "NNS_TPRED {}",
        serde_json::json!({
            "model": std::path::Path::new(&path).file_name().map(|f| f.to_string_lossy().to_string()),
            "train_tokens": train_ids.len(), "eval_tokens": eval_ids.len(), "rank": rank, "epochs": epochs,
            "capture_s": capture_s, "train_s": train_s, "mean_recall": recall, "mean_mass_recall": mass,
            "layers": reports.iter().map(|(i, r)| serde_json::json!({"layer": i, "recall": r.recall,
                "mass_recall": r.mass_recall, "loss": r.loss})).collect::<Vec<_>>(),
            "rows": rows,
        })
    );
}
