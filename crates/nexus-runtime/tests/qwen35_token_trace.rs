//! tests/qwen35_token_trace.rs -- NRT-3 diagnostic: a per-token trace of a greedy Qwen3.5 chat answer.
//!
//! Purpose: find out where a suspicious token comes from (the 35B-A3B PC run of 2026-12-02 wrote "42.cw" before
//! `</think>`). The test runs the chat prompt greedily, one `forward_token` at a time, and writes for every generated
//! position the five highest logits and the margin between the first two. A tiny margin means a near tie that
//! quantisation can flip; a wide margin on a nonsense token points at the runtime. The JSON also holds every prompt
//! and answer token id, so another engine can be fed exactly the same ids for comparison.
//! Inputs: `NEXUS_REAL_QWEN35_GGUF` (a Qwen3.5 GGUF, read only) and `NEXUS_QWEN35_TRACE_OUT` (the JSON file to write);
//! skipped unless both are set. Optional `NEXUS_QWEN35_TRACE_MAX` (answer tokens, default 400, at most 4096) and
//! `NEXUS_QWEN35_TRACE_PROMPT` (the user message; default the 17 + 25 question of the PC run).
//! Output: the JSON file only; the test never fails on the model's answer, it fails only on a load or I/O error.
//! Security: no network, no secrets; the model is opened read-only through the direct loader with its tensor and
//! geometry checks (CWE-20, CWE-125); the token budget is capped (CWE-400); the output path is the caller's choice
//! in a test run, written once, not read back.

use nexus_ollama::{open_gguf_direct, DirectLoadOptions};
use nexus_runtime::{ChatMessageInput, NexusEngine};

/// The `k` highest logits as (token id, logit), highest first. NaN logits sort last (`total_cmp`).
fn top_k(logits: &[f32], k: usize) -> Vec<(u32, f32)> {
    let mut idx: Vec<u32> = (0..logits.len() as u32).collect();
    idx.sort_by(|a, b| logits[*b as usize].total_cmp(&logits[*a as usize]));
    idx.into_iter()
        .take(k)
        .map(|i| (i, logits[i as usize]))
        .collect()
}

#[test]
fn qwen35_greedy_chat_trace() {
    let (Ok(path), Ok(out)) = (
        std::env::var("NEXUS_REAL_QWEN35_GGUF"),
        std::env::var("NEXUS_QWEN35_TRACE_OUT"),
    ) else {
        eprintln!("skipped: NEXUS_REAL_QWEN35_GGUF or NEXUS_QWEN35_TRACE_OUT not set");
        return;
    };
    // SECURITY: bounded budget, whatever the environment says (CWE-400).
    let max: usize = std::env::var("NEXUS_QWEN35_TRACE_MAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(400)
        .clamp(1, 4096);
    let prompt = std::env::var("NEXUS_QWEN35_TRACE_PROMPT")
        .unwrap_or_else(|_| "What is 17 + 25? Answer with the number only.".into());

    let file = open_gguf_direct(
        std::path::Path::new(&path),
        None,
        &DirectLoadOptions::default(),
    )
    .unwrap();
    let engine = NexusEngine::from_direct_file(file, None).unwrap();
    let tok = engine.tokenizer();
    let msgs = vec![ChatMessageInput {
        role: "user".into(),
        content: prompt.clone(),
    }];
    let prompt_ids = engine.chat_prompt_token_ids(&msgs).unwrap();

    let t0 = std::time::Instant::now();
    let mut st = engine.new_state().unwrap();
    let mut logits = Vec::new();
    for (p, &t) in prompt_ids.iter().enumerate() {
        logits = engine.forward_token(t, p, &mut st).unwrap();
    }
    let eos = tok.eos_token_id();
    let mut steps = Vec::new();
    let mut answer: Vec<u32> = Vec::new();
    for i in 0..max {
        let top = top_k(&logits, 5);
        let (next, l0) = top[0];
        let margin = l0 - top[1].1;
        steps.push(serde_json::json!({
            "step": i,
            "position": prompt_ids.len() + i,
            "chosen": next,
            "text": tok.decode_token(next),
            "margin": margin,
            "top5": top.iter().map(|(id, l)| serde_json::json!({"id": id, "text": tok.decode_token(*id), "logit": l})).collect::<Vec<_>>(),
        }));
        answer.push(next);
        if Some(next) == eos || tok.is_stop_token(next) {
            break;
        }
        logits = engine
            .forward_token(next, prompt_ids.len() + i, &mut st)
            .unwrap();
    }
    let secs = t0.elapsed().as_secs_f64();
    let text = tok.decode(&answer, false);
    eprintln!(
        "trace: {} answer tokens in {secs:.1} s: {text:?}",
        answer.len()
    );
    // The ten narrowest decisions, for a quick look in the log.
    let mut narrow: Vec<&serde_json::Value> = steps.iter().collect();
    narrow.sort_by(|a, b| {
        a["margin"]
            .as_f64()
            .unwrap()
            .total_cmp(&b["margin"].as_f64().unwrap())
    });
    for s in narrow.iter().take(10) {
        eprintln!(
            "narrow: step {} chose {:?} margin {:.4}",
            s["step"],
            s["text"],
            s["margin"].as_f64().unwrap()
        );
    }
    let doc = serde_json::json!({
        "model": std::path::Path::new(&path).file_name().map(|f| f.to_string_lossy().to_string()),
        "prompt": prompt,
        "prompt_ids": prompt_ids,
        "answer_ids": answer,
        "answer_text": text,
        "seconds": secs,
        "steps": steps,
    });
    std::fs::write(&out, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
}
