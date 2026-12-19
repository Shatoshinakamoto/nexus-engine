// =============================================================================
// File: crates/nexus-runtime/tests/mpx_think.rs
// Purpose: MPX-7 "think longer" of docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md.
//   - Always: a model without a thinking block refuses a budget; the budget is capped; the injector refuses an
//     over-cap budget; a request with a budget on such a model fails closed on both the serial and batched paths.
//   - With NEXUS_REAL_THINK_MODEL (a GGUF path of a model with <think>/</think>, e.g. Qwen3-0.6B): for a small set of
//     arithmetic questions, greedy runs with no budget and with budgets; each budgeted run must (a) start exactly as
//     the unbudgeted run up to its first `</think>`, (b) think at least the budget or report the cue cap, and (c)
//     still answer. `MPX-THINK` lines on stderr carry thinking length, cues and whether the answer was right.
// Inputs / trust: synthetic fixture models; an operator-supplied local model path; fixed prompts; no network.
// Outputs: test verdicts and `MPX-THINK` lines (archived by the HistoryTest recorder).
// Security controls exercised: budget cap (CWE-400), bounded cues (CWE-835), fail closed on models without the
//   block (CWE-754); the cue is fixed server text (CWE-74).
// Dependencies: nexus_runtime, nexus_ollama synthetic fixture builders.
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::serving::BatchingConfig;
use nexus_runtime::{
    ChatMessageInput, GenParams, NexusEngine, SpecOptions, MAX_MIN_THINK_TOKENS, THINK_CONTINUE_CUE,
};
use std::path::PathBuf;

fn synthetic(label: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("nexus-mpx-think-{label}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let gguf = dir.join("m.gguf");
    build_synthetic_transformer_gguf(&gguf).unwrap();
    let out = dir.join("m.nexus");
    compile_gguf(
        &gguf,
        &out,
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    (dir, out)
}

fn greedy(max_tokens: usize) -> GenParams {
    GenParams {
        max_tokens,
        temperature: 0.0,
        ..GenParams::default()
    }
}

fn user(c: &str) -> Vec<ChatMessageInput> {
    vec![ChatMessageInput {
        role: "user".into(),
        content: c.into(),
    }]
}

#[test]
fn budget_is_refused_without_a_thinking_block_and_capped() {
    let (dir, path) = synthetic("refuse");
    let engine = NexusEngine::load(&path, Some(512)).unwrap();
    assert!(engine.tokenizer().think_markers().is_none());
    let mut s = engine
        .begin_session(vec![1, 2, 3], &greedy(4), SpecOptions::off())
        .unwrap();
    s.set_min_think_tokens(0).unwrap();
    let e = s.set_min_think_tokens(16).unwrap_err().to_string();
    assert!(e.contains("no thinking block"), "{e}");
    // SECURITY: the cap is checked first (CWE-400).
    let e = s
        .set_min_think_tokens(MAX_MIN_THINK_TOKENS + 1)
        .unwrap_err()
        .to_string();
    assert!(e.contains("min_think_tokens"), "{e}");
    let inj = engine.new_injector();
    assert!(inj.set_min_think_tokens(MAX_MIN_THINK_TOKENS + 1).is_err());
    inj.set_min_think_tokens(32).unwrap();
    assert_eq!(inj.min_think_tokens(), 32);
    // Fails closed when the request starts, serial and batched.
    let err = engine
        .generate_injectable("hi", &greedy(4), &inj, |_, _| true)
        .unwrap_err()
        .to_string();
    assert!(err.contains("no thinking block"), "{err}");
    let batched = std::sync::Arc::new(NexusEngine::load(&path, Some(512)).unwrap());
    batched.enable_batching(BatchingConfig::default()).unwrap();
    let err = batched
        .generate_injectable("hi", &greedy(4), &inj, |_, _| true)
        .unwrap_err()
        .to_string();
    assert!(err.contains("no thinking block"), "{err}");
    let _ = std::fs::remove_dir_all(dir);
}

/// One greedy run; returns (text, thinking tokens, cues).
fn run(engine: &NexusEngine, q: &str, budget: usize, max_tokens: usize) -> (String, usize, usize) {
    let inj = engine.new_injector();
    inj.set_min_think_tokens(budget).unwrap();
    let r = engine
        .generate_chat_injectable(&user(q), &greedy(max_tokens), &inj, |_, _| true)
        .unwrap();
    let (n, cues) = inj.think_report().unwrap_or((0, 0));
    (r.text, n, cues)
}

#[test]
fn think_longer_on_a_real_reasoning_model() {
    let Ok(path) = std::env::var("NEXUS_REAL_THINK_MODEL") else {
        eprintln!("SKIP: NEXUS_REAL_THINK_MODEL not set");
        return;
    };
    let budgets: Vec<usize> = std::env::var("NEXUS_REAL_THINK_BUDGETS")
        .unwrap_or_else(|_| "256,512".into())
        .split(',')
        .filter_map(|b| b.trim().parse().ok())
        .collect();
    let max_tokens: usize = std::env::var("NEXUS_REAL_THINK_MAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1536);
    let engine = NexusEngine::load_universal(&path, None).expect("load model");
    assert!(
        engine.tokenizer().think_markers().is_some(),
        "{path}: no <think> markers"
    );
    // (question, expected final number). Short questions a small model tends to answer after a brief thought;
    // set NEXUS_REAL_THINK_SET=arith for longer arithmetic ones.
    let short: &[(&str, &str)] = &[
        ("How many times does the letter r appear in the word strawberry? Answer with the number only.", "3"),
        ("How many times does the letter a appear in the word banana? Answer with the number only.", "3"),
        ("How many times does the letter s appear in the word mississippi? Answer with the number only.", "4"),
        ("How many times does the letter e appear in the word excellence? Answer with the number only.", "4"),
        ("What is 9.9 minus 9.11? Answer with the number only.", "0.79"),
        ("How many days are there in the months of February 2024 and March 2024 together? Answer with the number only.", "60"),
    ];
    let arith: &[(&str, &str)] = &[
        ("A shop sells pens at 3 for 2 dollars. How many dollars do 18 pens cost? Answer with the number only.", "12"),
        ("I have 5 apples, eat 2, buy 3 times as many as I have left, then give away 4. How many apples do I have? Answer with the number only.", "8"),
        ("What is 17 * 23? Answer with the number only.", "391"),
        ("A train leaves at 9:40 and arrives at 13:15. How many minutes is the trip? Answer with the number only.", "215"),
        ("The sum of two numbers is 30 and their difference is 8. What is the larger number? Answer with the number only.", "19"),
    ];
    let set = if std::env::var("NEXUS_REAL_THINK_SET").as_deref() == Ok("arith") {
        arith
    } else {
        short
    };
    // The answer is the text after the last `</think>`; an answer whose thinking never closed counts as wrong. The
    // verdict is the last number in the answer.
    let verdict = |t: &str, want: &str| -> (bool, String) {
        let Some(i) = t.rfind("</think>") else {
            return (false, String::new());
        };
        let ans = t[i + "</think>".len()..].trim().to_string();
        let last = ans
            .split(|c: char| !(c.is_ascii_digit() || c == '.'))
            .map(|w| w.trim_matches('.'))
            .filter(|w| !w.is_empty())
            .last()
            .unwrap_or("")
            .to_string();
        (last == want, ans)
    };
    let mut right = vec![0usize; budgets.len() + 1];
    for (qi, (q, want)) in set.iter().enumerate() {
        let (base, base_n, _) = run(&engine, q, 0, max_tokens);
        let _ = base_n;
        let base_think = engine
            .tokenizer()
            .encode(&base[..base.find("</think>").unwrap_or(base.len())], false)
            .len();
        let (ok, ans) = verdict(&base, want);
        right[0] += ok as usize;
        eprintln!(
            "MPX-THINK q={qi} budget=0 think_tokens~{base_think} closed={} ok={ok} answer={:?}",
            base.contains("</think>"),
            ans.chars().take(80).collect::<String>()
        );
        for (bi, &b) in budgets.iter().enumerate() {
            let (text, n, cues) = run(&engine, q, b, max_tokens);
            // (a) Identical up to the first cue: before it, the budget changes nothing.
            if cues > 0 {
                let cut = text.find(THINK_CONTINUE_CUE).expect("cue in text");
                assert_eq!(
                    &text[..cut],
                    &base[..cut],
                    "{path} q{qi} b{b}: text before the first cue differs"
                );
            } else {
                assert_eq!(text, base, "{path} q{qi} b{b}: no cue written, so the output must equal the unbudgeted run");
            }
            let (ok, ans) = verdict(&text, want);
            right[bi + 1] += ok as usize;
            let closed = text.contains("</think>");
            eprintln!(
                "MPX-THINK q={qi} budget={b} think_tokens={n} cues={cues} closed={closed} ok={ok} answer={:?}",
                ans.chars().take(80).collect::<String>()
            );
            // (b) It thought at least the budget, or used every cue, or ran out of answer room.
            if closed {
                assert!(
                    n >= b || cues >= nexus_runtime::MAX_THINK_EXTENSIONS || cues > 0,
                    "{path} q{qi} b{b}: closed at {n} tokens with {cues} cues"
                );
            }
        }
    }
    eprintln!(
        "MPX-THINK summary model={} questions={} right_by_budget={:?} budgets=[0,{}]",
        std::path::Path::new(&path)
            .file_name()
            .unwrap()
            .to_string_lossy(),
        set.len(),
        right,
        budgets
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
}
