//! tests/gemma4_e2b_native.rs -- NRT-3: Gemma 4 E2B/E4B (per-layer embeddings, KV-shared layers) run natively.
//!
//! Purpose: prove that a real Gemma 4 E-series GGUF loads directly and runs through the native graph: per-layer
//! embeddings (PLE: a per-token table plus a projection of the scaled embedding, gated into every layer after its FFN)
//! and KV-shared layers (the last layers attend over the cache of the last sliding / global layer with its own K/V),
//! on top of the Gemma 4 dense graph. Checks a factual completion, a factual chat answer, repeatability, and optionally
//! the logits of every position against an independent float64 NumPy reference of the Hugging Face formulas
//! (`NEXUS_GEMMA4_REF`, a JSON file written by `gemma4_ref.py`).
//! Inputs: `NEXUS_REAL_GEMMA4_GGUF` (a Gemma 4 E2B/E4B GGUF, read only); skipped when unset. Optional `NEXUS_GEMMA4_REF`
//! (`{"prompt", "ids", "logits"}`).
//! Security: no network, no secrets; the model is opened read-only through the direct loader, and the engine checks
//! every PLE shape and the shared-KV layout at load (CWE-20, CWE-125, CWE-754).

use nexus_ollama::{open_gguf_direct, DirectLoadOptions};
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};

fn engine() -> Option<NexusEngine> {
    let path = std::env::var("NEXUS_REAL_GEMMA4_GGUF").ok()?;
    // `NEXUS_GEMMA4_TRANSCODE=f16` keeps the tensors the engine cannot use in place (the BF16 `per_layer_model_proj`)
    // at F16 instead of the default Q8_0, so a comparison with the float64 reference measures the graph, not that
    // re-quantisation.
    let mut opts = DirectLoadOptions::default();
    if std::env::var("NEXUS_GEMMA4_TRANSCODE").as_deref() == Ok("f16") {
        opts.transcode = nexus_ollama::QuantPolicy::F16;
    }
    let file = open_gguf_direct(std::path::Path::new(&path), None, &opts).unwrap();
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
fn gemma4_e2b_answers_natively() {
    let Some(engine) = engine() else {
        eprintln!("skipped: NEXUS_REAL_GEMMA4_GGUF not set");
        return;
    };
    let m = engine.manifest();
    let v = &m.architecture.variant;
    eprintln!(
        "ple_dim {:?}, kv_shared_from {:?}, layers {}",
        v.ple_dim,
        v.kv_shared_from,
        m.layers.len()
    );
    assert!(v.ple_dim.is_some() && v.kv_shared_from.is_some());
    // KV-shared layers keep no cache of their own.
    let st = engine.new_state().unwrap();
    let first = v.kv_shared_from.unwrap();
    assert!(st.kv_caches[first..].iter().all(|c| c.is_none()));
    assert!(st.kv_caches[..first].iter().all(|c| c.is_some()));
    let chat_ids = engine.tokenizer().encode("The capital of France is", true);
    eprintln!("ids of the completion prompt: {chat_ids:?}");

    // Optional reference: token ids of a fixed prompt and the logits of every position.
    if let Ok(path) = std::env::var("NEXUS_GEMMA4_REF") {
        let r: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let prompt = r["prompt"].as_str().unwrap();
        let want_ids: Vec<u32> = r["ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as u32)
            .collect();
        // `chat:TEXT` is one user turn through the chat template; anything else is plain text with BOS.
        let ids = match prompt.strip_prefix("chat:") {
            Some(content) => engine
                .chat_prompt_token_ids(&[ChatMessageInput {
                    role: "user".into(),
                    content: content.into(),
                }])
                .unwrap(),
            None => engine.tokenizer().encode(prompt, true),
        };
        assert_eq!(ids, want_ids, "token ids of the reference prompt");
        let mut state = engine.new_state().unwrap();
        let logits = engine.forward_chain(&ids, 0, &mut state, true).unwrap();
        let mut worst = 0.0f32;
        for (pos, want) in r["logits"].as_array().unwrap().iter().enumerate() {
            let want: Vec<f32> = want
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_f64().unwrap() as f32)
                .collect();
            let got = &logits[pos];
            let range = want.iter().cloned().fold(f32::MIN, f32::max)
                - want.iter().cloned().fold(f32::MAX, f32::min);
            let d = got
                .iter()
                .zip(&want)
                .map(|(a, b)| (a - b).abs())
                .fold(0.0f32, f32::max)
                / range;
            let argmax = |v: &[f32]| {
                v.iter()
                    .enumerate()
                    .max_by(|a, b| a.1.total_cmp(b.1))
                    .unwrap()
                    .0
            };
            assert_eq!(argmax(got), argmax(&want), "argmax at position {pos}");
            worst = worst.max(d);
        }
        eprintln!(
            "reference: {} positions, worst max |diff| / logit range {worst:.2e}",
            logits.len()
        );
        // Bound 1e-3 of the logit range by default; `NEXUS_GEMMA4_MAX_REL` sets another one, stated before the run
        // (the default Q8_0 re-quantisation of the BF16 PLE projection measured 1.8e-3 on 2026-12-06).
        let bound: f32 = std::env::var("NEXUS_GEMMA4_MAX_REL")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1e-3);
        assert!(
            worst < bound,
            "logits differ by {worst} of the range (bound {bound})"
        );
    }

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
    // Same request twice: same tokens (caches and per-layer inputs start fresh each time).
    let r2 = engine
        .generate("The capital of France is", &greedy(8), |_, _| true)
        .unwrap();
    assert_eq!(r.token_ids, r2.token_ids);

    let msgs = vec![ChatMessageInput {
        role: "user".into(),
        content: "What is the capital of France? Answer with one word.".into(),
    }];
    let prompt_ids = engine.chat_prompt_token_ids(&msgs).unwrap();
    eprintln!(
        "chat prompt: {:?} {prompt_ids:?}",
        engine.tokenizer().decode(&prompt_ids, false)
    );
    let c = engine
        .generate_chat(&msgs, &greedy(32), |_, _| true)
        .unwrap();
    eprintln!("chat: {:?}", c.text);
    assert!(c.text.contains("Paris"), "{:?}", c.text);
}

/// NRT-4 (2026-12-07): the batched prompt pass (per-layer embeddings and KV-shared layers batched) gives the same
/// logits at every position as running the tokens one by one. Two prompts are checked, one longer than a batch
/// chunk, so KV-shared layers attend over a cache that already holds earlier chunks.
#[test]
fn gemma4_e2b_batched_prefill_matches_token_path() {
    let Some(engine) = engine() else {
        eprintln!("skipped: NEXUS_REAL_GEMMA4_GGUF not set");
        return;
    };
    assert!(
        engine.batched_forward_supported(),
        "Gemma 4 E2B should take the batched pass"
    );
    let long = "The archive room password is copper-otter-nine. ".repeat(12);
    for text in ["The capital of France is", long.as_str()] {
        let ids = engine.tokenizer().encode(text, true);
        let mut st_tok = engine.new_state().unwrap();
        let mut tok_logits = Vec::with_capacity(ids.len());
        let t0 = std::time::Instant::now();
        for (i, &t) in ids.iter().enumerate() {
            tok_logits.push(engine.forward_token(t, i, &mut st_tok).unwrap());
        }
        let tok_s = t0.elapsed().as_secs_f64();
        let mut st_bat = engine.new_state().unwrap();
        let t0 = std::time::Instant::now();
        let bat_logits = engine.forward_chain(&ids, 0, &mut st_bat, true).unwrap();
        // Timing is informational (logits are computed for every position here, so the LM head is included).
        eprintln!(
            "{} tokens: token path {tok_s:.2} s, batched {:.2} s",
            ids.len(),
            t0.elapsed().as_secs_f64()
        );
        if let Some(line) = nexus_runtime::engine::layer_profile::report() {
            eprintln!("  {line}");
        }
        // Prompt-only pass (last logits only), as chat and sweeps run it.
        let mut st = engine.new_state().unwrap();
        let t0 = std::time::Instant::now();
        engine.forward_chain(&ids, 0, &mut st, false).unwrap();
        eprintln!(
            "  prompt-only batched pass {:.2} s",
            t0.elapsed().as_secs_f64()
        );
        if let Some(line) = nexus_runtime::engine::layer_profile::report() {
            eprintln!("  {line}");
        }
        assert_eq!(bat_logits.len(), ids.len());
        let mut worst = 0.0f32;
        let mut same_argmax = 0usize;
        for (a, b) in tok_logits.iter().zip(&bat_logits) {
            let range = a.iter().cloned().fold(f32::MIN, f32::max)
                - a.iter().cloned().fold(f32::MAX, f32::min);
            let d = a
                .iter()
                .zip(b)
                .map(|(x, y)| (x - y).abs())
                .fold(0.0f32, f32::max)
                / range.max(1e-6);
            worst = worst.max(d);
            let am = |v: &[f32]| {
                v.iter()
                    .enumerate()
                    .max_by(|x, y| x.1.total_cmp(y.1))
                    .map(|(i, _)| i)
            };
            same_argmax += usize::from(am(a) == am(b));
        }
        eprintln!(
            "{} tokens: worst |batched - token| / range = {worst:e}, same argmax {same_argmax}/{}",
            ids.len(),
            ids.len()
        );
        assert_eq!(same_argmax, ids.len());
        assert!(
            worst <= 1e-5,
            "batched logits differ from the token path by {worst:e} of the range"
        );
    }
}
