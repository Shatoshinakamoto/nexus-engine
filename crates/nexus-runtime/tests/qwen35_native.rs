//! tests/qwen35_native.rs -- NRT-3: Qwen3.5 (Gated DeltaNet + gated attention) runs natively.
//!
//! Purpose: prove that a real Qwen3.5 GGUF (architecture `qwen35`) loads directly and runs through the native graph:
//! Gated DeltaNet layers with their O(1) recurrent state, gated full-attention layers with partial RoPE, the Qwen3.5
//! pre-tokenizer and the ChatML template. Checks a factual completion, a chat answer, state reset and repeatability,
//! that the nextn (multi-token-prediction) block is left out, and optionally the logits against an independent NumPy
//! reference of the Hugging Face formulas (`NEXUS_QWEN35_REF`, a JSON file the reference script writes).
//! Inputs: `NEXUS_REAL_QWEN35_GGUF` (a Qwen3.5 GGUF, read only); skipped when unset. Optional `NEXUS_QWEN35_REF`.
//! Security: no network, no secrets; the model file is opened read-only through the direct loader, which applies the
//! same tensor and geometry checks as the compiler (CWE-20, CWE-125, CWE-754).

use nexus_ollama::{open_gguf_direct, DirectLoadOptions};
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};

fn engine() -> Option<NexusEngine> {
    let path = std::env::var("NEXUS_REAL_QWEN35_GGUF").ok()?;
    let file = open_gguf_direct(
        std::path::Path::new(&path),
        None,
        &DirectLoadOptions::default(),
    )
    .unwrap();
    Some(NexusEngine::from_direct_file(file, None).unwrap())
}

fn greedy(n: usize) -> GenParams {
    GenParams {
        max_tokens: n,
        temperature: 0.0,
        ..GenParams::default()
    }
}

#[test]
fn qwen35_answers_natively() {
    let Some(engine) = engine() else {
        eprintln!("skipped: NEXUS_REAL_QWEN35_GGUF not set");
        return;
    };
    let m = engine.manifest();
    let kinds: Vec<String> = m.layers.iter().map(|l| format!("{:?}", l.kind)).collect();
    // 0.8B: 24 main blocks (18 Gated DeltaNet, 6 attention, every 4th); the nextn block 24 is left out.
    assert_eq!(m.architecture.num_layers, m.layers.len());
    assert!(
        kinds
            .iter()
            .filter(|k| k.as_str() == "GatedDeltaNet")
            .count()
            >= m.layers.len() / 2,
        "{kinds:?}"
    );
    assert!(m.architecture.variant.attn_output_gate);
    assert!(m.architecture.variant.gated_delta.is_some());

    let t0 = std::time::Instant::now();
    let r = engine
        .generate("The capital of France is", &greedy(8), |_, _| true)
        .unwrap();
    eprintln!(
        "completion: {:?} ({:.1} s)",
        r.text,
        t0.elapsed().as_secs_f64()
    );
    assert!(r.text.contains("Paris"), "{:?}", r.text);

    // Same request twice: same tokens (the recurrent state starts fresh each time).
    let r2 = engine
        .generate("The capital of France is", &greedy(8), |_, _| true)
        .unwrap();
    assert_eq!(r.token_ids, r2.token_ids);

    let msgs = vec![ChatMessageInput {
        role: "user".into(),
        content: "What is 17 + 25? Answer with the number only.".into(),
    }];
    // Larger Qwen3.5 models (35B-A3B) open the reply with a `<think>` block by default; the budget allows for it and
    // the answer is read after `</think>` (the 0.8B model answers directly). Found by the 35B PC run of 2026-12-02.
    let t1 = std::time::Instant::now();
    let c = engine
        .generate_chat(&msgs, &greedy(1024), |_, _| true)
        .unwrap();
    let answer = c.text.rsplit("</think>").next().unwrap_or(&c.text);
    eprintln!(
        "chat: {:?} ({} tokens, {:.1} s)",
        c.text,
        c.token_ids.len(),
        t1.elapsed().as_secs_f64()
    );
    assert!(
        !c.text.contains("<think>") || c.text.contains("</think>"),
        "thinking did not finish: {:?}",
        c.text
    );
    assert!(answer.contains("42"), "{:?}", c.text);
}

#[test]
fn recurrent_state_resets_and_matches_a_fresh_state() {
    let Some(engine) = engine() else {
        eprintln!("skipped: NEXUS_REAL_QWEN35_GGUF not set");
        return;
    };
    let ids = engine
        .prompt_token_ids("Gated delta networks keep a small state.")
        .unwrap();
    let run = |st: &mut nexus_runtime::InferenceState| -> Vec<f32> {
        let mut last = Vec::new();
        for (p, &t) in ids.iter().enumerate() {
            last = engine.forward_token(t, p, st).unwrap();
        }
        last
    };
    let mut st = engine.new_state().unwrap();
    assert!(
        st.ssm_state_bytes() > 0,
        "DeltaNet layers hold a recurrent state"
    );
    let a = run(&mut st);
    st.reset();
    let b = run(&mut st);
    let mut fresh = engine.new_state().unwrap();
    let c = run(&mut fresh);
    assert_eq!(a, b, "reset must clear the conv and delta states");
    assert_eq!(a, c);
    assert!(a.iter().all(|x| x.is_finite()));
}

/// Logits against the independent NumPy reference (`qwen35_ref.py`, Hugging Face formulas, float64), when given.
#[test]
fn logits_match_the_reference() {
    let (Some(engine), Ok(refp)) = (engine(), std::env::var("NEXUS_QWEN35_REF")) else {
        eprintln!("skipped: NEXUS_REAL_QWEN35_GGUF or NEXUS_QWEN35_REF not set");
        return;
    };
    let r: serde_json::Value = serde_json::from_slice(&std::fs::read(refp).unwrap()).unwrap();
    let ids: Vec<u32> = r["ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u32)
        .collect();
    let want: Vec<f32> = r["last_logits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_f64().unwrap() as f32)
        .collect();
    let mut st = engine.new_state().unwrap();
    let mut got = Vec::new();
    for (p, &t) in ids.iter().enumerate() {
        got = engine.forward_token(t, p, &mut st).unwrap();
    }
    assert_eq!(got.len(), want.len());
    let max_abs = got
        .iter()
        .zip(&want)
        .map(|(a, b)| (a - b).abs())
        .fold(0.0f32, f32::max);
    let scale = want.iter().map(|x| x.abs()).fold(0.0f32, f32::max);
    let argmax = |v: &[f32]| {
        v.iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .unwrap()
            .0
    };
    eprintln!(
        "reference: {} tokens, max |diff| {max_abs:.5} (largest logit {scale:.2}), argmax native {} reference {}",
        ids.len(),
        argmax(&got),
        argmax(&want)
    );
    assert_eq!(argmax(&got), argmax(&want));
    assert!(
        max_abs < 0.02 * scale.max(1.0),
        "max |diff| {max_abs} too large"
    );
}
