//! tests/lfm2_native.rs -- NRT-3: LFM2 (gated short convolutions + grouped-query attention) runs natively.
//!
//! Purpose: prove that a real LFM2 GGUF (architecture `lfm2`) loads directly and runs through the native graph:
//! short-conv layers with their `L - 1` token conv window, attention layers with per-head Q/K RMS norms and NeoX RoPE,
//! the final norm (stored as `token_embd_norm`), the Llama-3-style pre-tokenizer and the ChatML template. Checks a
//! factual completion, a factual chat answer, repeatability, and optionally the token ids and logits against an independent
//! NumPy reference of the Hugging Face formulas (`NEXUS_LFM2_REF`, a JSON file written by `lfm2_ref.py`).
//! Inputs: `NEXUS_REAL_LFM2_GGUF` (an LFM2 GGUF, read only); skipped when unset. Optional `NEXUS_LFM2_REF`.
//! Security: no network, no secrets; the model is opened read-only through the direct loader, which applies the same
//! tensor and geometry checks as the compiler, and the engine checks every short-conv shape (CWE-20, CWE-125, CWE-754).

use nexus_ollama::{open_gguf_direct, DirectLoadOptions};
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};

fn engine() -> Option<NexusEngine> {
    let path = std::env::var("NEXUS_REAL_LFM2_GGUF").ok()?;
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
fn lfm2_answers_natively() {
    let Some(engine) = engine() else {
        eprintln!("skipped: NEXUS_REAL_LFM2_GGUF not set");
        return;
    };
    let m = engine.manifest();
    let kinds: Vec<String> = m.layers.iter().map(|l| format!("{:?}", l.kind)).collect();
    eprintln!("layers: {kinds:?}");
    assert!(
        kinds.iter().any(|k| k == "ShortConv") && kinds.iter().any(|k| k == "AttentionMlp"),
        "{kinds:?}"
    );

    // Optional: the native tokenizer against Hugging Face's own `tokenizers` implementation of the model's
    // `tokenizer.json` (`NEXUS_LFM2_TOKENIZER_JSON`), on texts that exercise the pre-tokenizer split.
    if let Ok(tj) = std::env::var("NEXUS_LFM2_TOKENIZER_JSON") {
        let hf = tokenizers::Tokenizer::from_file(tj).unwrap();
        for text in [
            "The capital of France is",
            "What is 17 + 25? Answer with the number only.",
            "Numbers 1234567 and 3.14159, CAPS and MixedCase, it's we'll they'd.\n\n  Tabs\tand  spaces   end.",
            "Unicode: café, naïve, 東京, Привет, emoji 🚀🙂 and symbols <>[]{}~|@#$%^&*",
        ] {
            let want: Vec<u32> = hf.encode(text, false).unwrap().get_ids().to_vec();
            let got = engine.tokenizer().encode(text, false);
            assert_eq!(got, want, "token ids of {text:?}");
        }
        eprintln!("tokenizer: 4 texts match Hugging Face tokenizers");
    }
    let chat_ids = engine.tokenizer().encode("The capital of France is", true);
    eprintln!("ids of the completion prompt: {chat_ids:?}");

    // Optional reference: token ids of a fixed prompt and the logits of every position.
    if let Ok(path) = std::env::var("NEXUS_LFM2_REF") {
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
        assert!(worst < 1e-3, "logits differ by {worst} of the range");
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
    // Same request twice: same tokens (the conv window starts empty each time).
    let r2 = engine
        .generate("The capital of France is", &greedy(8), |_, _| true)
        .unwrap();
    assert_eq!(r.token_ids, r2.token_ids);

    // A factual chat question: the 350M model gets "17 + 25" wrong ("28") in the float64 reference too, so arithmetic
    // would test the model, not the runtime (found 2026-12-05; the reference run is archived).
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
