//! tests/gemma3n_native.rs -- PRC-21b: the Gemma 3n text graph (AltUp, Laurel, Gaussian top-k sparsity, per-layer
//! embeddings, KV-shared layers) runs natively.
//!
//! Purpose: prove that a real Gemma 3n GGUF (`general.architecture = gemma3n`) loads directly and computes what Hugging
//! Face's `Gemma3nTextModel` computes. Checks:
//! - the load-time geometry (AltUp copies, sparse layers, KV-shared layers keep no cache);
//! - with `NEXUS_GEMMA3N_REF` (a JSON file written by `gemma3n_ref.py`: Hugging Face's own decoder-layer modules run in
//!   float64 on weights dequantised from the same GGUF): the chat prompt ids equal the Hugging Face tokenizer's, and at
//!   every position of prompt + continuation the argmax and the top-16 logits match;
//! - a factual chat answer and a completion, greedy, repeatable.
//!
//! Inputs: `NEXUS_REAL_GEMMA3N_GGUF` (read only); skipped when unset. `NEXUS_GEMMA3N_DUMP` (optional output path):
//! writes the chat prompt ids and the greedy continuation for the reference script.
//! Security: no network, no secrets; the model is opened read-only through the direct loader, and the engine checks
//! every AltUp / Laurel / PLE shape and the shared-KV layout at load (CWE-20, CWE-125, CWE-754).

use nexus_ollama::{open_gguf_direct, DirectLoadOptions};
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};

const QUESTION: &str = "What is the capital of France? Answer in one short sentence.";

fn engine() -> Option<NexusEngine> {
    let path = std::env::var("NEXUS_REAL_GEMMA3N_GGUF").ok()?;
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

fn argmax(v: &[f32]) -> usize {
    v.iter()
        .enumerate()
        .max_by(|a, b| a.1.total_cmp(b.1))
        .unwrap()
        .0
}

#[test]
fn gemma3n_matches_reference_and_answers() {
    let Some(engine) = engine() else {
        eprintln!("skipped: NEXUS_REAL_GEMMA3N_GGUF not set");
        return;
    };
    let m = engine.manifest();
    let v = &m.architecture.variant;
    let alt = v.altup.clone().expect("gemma3n AltUp spec");
    eprintln!(
        "layers {}, AltUp copies {}, sparse layers {}, ple_dim {:?}, kv_shared_from {:?}, window {:?}/{:?}",
        m.layers.len(),
        alt.inputs,
        alt.sparsity.iter().flatten().count(),
        v.ple_dim,
        v.kv_shared_from,
        v.sliding_window,
        v.sliding_window_pattern
    );
    assert_eq!(alt.inputs, 4);
    assert!(
        !engine.batched_forward_supported(),
        "AltUp runs on the token path"
    );
    let st = engine.new_state().unwrap();
    let first = v.kv_shared_from.expect("KV-shared layers");
    assert!(st.kv_caches[first..].iter().all(|c| c.is_none()));
    assert!(st.kv_caches[..first].iter().all(|c| c.is_some()));

    let msgs = vec![ChatMessageInput {
        role: "user".into(),
        content: QUESTION.into(),
    }];
    let prompt_ids = engine.chat_prompt_token_ids(&msgs).unwrap();
    eprintln!(
        "chat prompt {:?}",
        engine.tokenizer().decode(&prompt_ids, false)
    );

    // `NEXUS_GEMMA3N_REF` may name several reference files, comma-separated: a chat one (`n_prompt` = length of the
    // chat prompt inside `ids`) and plain-text ones (`text`: ids = BOS + the text, e.g. one longer than the 512-token
    // sliding window so the windowed and KV-shared sliding layers are exercised).
    for path in std::env::var("NEXUS_GEMMA3N_REF")
        .unwrap_or_default()
        .split(',')
        .filter(|p| !p.is_empty())
    {
        let r: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let ids: Vec<u32> = r["ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_u64().unwrap() as u32)
            .collect();
        match r["text"].as_str() {
            Some(text) => assert_eq!(
                engine.tokenizer().encode(text, true),
                ids,
                "text ids differ from the Hugging Face tokenizer"
            ),
            None => {
                let n_prompt = r["n_prompt"].as_u64().unwrap() as usize;
                assert_eq!(
                    &ids[..n_prompt],
                    &prompt_ids[..],
                    "chat prompt ids differ from the Hugging Face tokenizer"
                );
            }
        }
        let mut state = engine.new_state().unwrap();
        let t0 = std::time::Instant::now();
        let logits = engine.forward_chain(&ids, 0, &mut state, true).unwrap();
        eprintln!(
            "{} positions in {:.1} s",
            ids.len(),
            t0.elapsed().as_secs_f64()
        );
        let tops = r["pos_top_ids"].as_array().unwrap();
        let topv = r["pos_top_logits"].as_array().unwrap();
        let margins = r["margin"].as_array().unwrap();
        let (mut worst, mut same) = (0f64, 0usize);
        for pos in 0..ids.len() {
            let want_ids: Vec<usize> = tops[pos]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_u64().unwrap() as usize)
                .collect();
            let want_v: Vec<f64> = topv[pos]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_f64().unwrap())
                .collect();
            let got = &logits[pos];
            if argmax(got) == want_ids[0] {
                same += 1;
            } else {
                eprintln!(
                    "position {pos}: argmax {} vs reference {} (reference margin {})",
                    argmax(got),
                    want_ids[0],
                    margins[pos]
                );
            }
            for (i, &id) in want_ids.iter().enumerate() {
                worst = worst.max((got[id] as f64 - want_v[i]).abs());
            }
        }
        let last = r["last_logits"].as_array().unwrap();
        let last_d = last
            .iter()
            .enumerate()
            .map(|(i, x)| (logits[ids.len() - 1][i] as f64 - x.as_f64().unwrap()).abs())
            .fold(0f64, f64::max);
        eprintln!(
            "reference: same argmax {same}/{}; worst top-16 |diff| {worst:.3e}; last position all-vocab |diff| {last_d:.3e} (logits soft-capped at 30)",
            ids.len()
        );
        assert_eq!(same, ids.len(), "argmax differs from the float64 reference");
        // Bound stated before the run: 2e-2 absolute on soft-capped logits (|logit| <= 30), i.e. < 1e-3 of the range,
        // the same relative bar as the Gemma 4 check; f32 accumulation over 30 layers of 4 AltUp copies.
        let bound: f64 = std::env::var("NEXUS_GEMMA3N_MAX_ABS")
            .ok()
            .and_then(|x| x.parse().ok())
            .unwrap_or(2e-2);
        assert!(
            worst < bound && last_d < bound,
            "logits differ by {worst} / {last_d} (bound {bound})"
        );
    }

    let t0 = std::time::Instant::now();
    let c = engine
        .generate_chat(&msgs, &greedy(24), |_, _| true)
        .unwrap();
    eprintln!(
        "chat: {:?} ({} tokens, {:.1} s)",
        c.text,
        c.token_ids.len(),
        t0.elapsed().as_secs_f64()
    );
    assert!(c.text.contains("Paris"), "{:?}", c.text);
    let c2 = engine
        .generate_chat(&msgs, &greedy(24), |_, _| true)
        .unwrap();
    assert_eq!(c.token_ids, c2.token_ids, "same request, same tokens");
    if let Ok(out) = std::env::var("NEXUS_GEMMA3N_DUMP") {
        let j = serde_json::json!({ "question": QUESTION, "prompt_ids": prompt_ids, "generated": c.token_ids });
        std::fs::write(out, serde_json::to_vec(&j).unwrap()).unwrap();
    }
}
