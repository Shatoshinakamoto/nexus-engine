// =============================================================================
// @security NIST SP 800-53 SI-10, OWASP ASVS L2 V5.1, CWE-20, CWE-754.
// File: crates/nexus-runtime/tests/rerank_real.rs
// Scope: PRC-14 / NRT-2 (cross-encoder rerankers: BERT, Jina v2 ALiBi, ModernBERT), docs/roadmap/NATIVE-RUNTIME-PLAN.md.
// Purpose: On a real cross-encoder GGUF, prove that the native encoder (crates/nexus-runtime/src/encoder_bert.rs)
//          and `NexusEngine::rerank_pair` score query/document pairs:
//            - the model loads directly as a reranker (encoder spec with a classification head, pooling "rank");
//            - each query's relevant document scores highest;
//            - embeddings are refused (a reranker is not an embedding model);
//            - when a reference JSON is given (`NEXUS_RERANK_REF`, written by `rerank_ref.py` from the Hugging Face
//              model in float64 and archived with the run): same pair token ids and logits within a bound.
//          Skipped when `NEXUS_REAL_RERANK_GGUF` is not set.
// Inputs: `NEXUS_REAL_RERANK_GGUF`, optional `NEXUS_RERANK_REF`, `NEXUS_RERANK_MAX_ABS` (default 1e-3),
//         `NEXUS_RERANK_IDS` (`0` skips the token-id check, for a reference made with another tokenizer).
// Trust boundaries: model and reference are local files opened read-only.
// Dependencies: nexus_runtime, nexus_ollama, serde_json.
// =============================================================================

use nexus_ollama::{open_direct, DirectLoadOptions};
use nexus_runtime::NexusEngine;

fn engine() -> Option<NexusEngine> {
    let path = std::env::var("NEXUS_REAL_RERANK_GGUF").ok()?;
    let file = open_direct(std::path::Path::new(&path), &DirectLoadOptions::default()).unwrap();
    Some(NexusEngine::from_direct_file(file, None).unwrap())
}

#[test]
fn cross_encoder_reranks_natively() {
    let Some(engine) = engine() else {
        eprintln!("skipped: NEXUS_REAL_RERANK_GGUF not set");
        return;
    };
    let arch = &engine.manifest().architecture;
    let enc = arch
        .variant
        .encoder
        .clone()
        .expect("encoder spec in the manifest");
    assert!(engine.is_reranker(), "classification head expected");
    assert_eq!(engine.embedding_spec().unwrap().pooling, "rank");
    eprintln!(
        "family {} layers {} hidden {} head {:?}",
        enc.family, enc.layers, enc.hidden, enc.rank_head
    );

    let docs = [
        "Paris is the capital and largest city of France.",
        "The mitochondria is the powerhouse of the cell.",
        "Bananas are rich in potassium, which helps muscles work.",
    ];
    let queries = [
        ("What is the capital of France?", 0),
        ("What part of a cell makes energy?", 1),
        ("Which fruit has a lot of potassium?", 2),
    ];
    for (q, want) in queries {
        let t0 = std::time::Instant::now();
        let scores: Vec<f32> = docs
            .iter()
            .map(|d| engine.rerank_pair(q, d).unwrap().0[0])
            .collect();
        eprintln!("{q:?} ({:.2} s) -> {scores:?}", t0.elapsed().as_secs_f64());
        let best = scores
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .unwrap()
            .0;
        assert_eq!(best, want, "{q}: {scores:?}");
    }
    assert!(
        engine.embed_text("hello").is_err(),
        "a reranker must not embed"
    );

    let Ok(path) = std::env::var("NEXUS_RERANK_REF") else {
        eprintln!("reference comparison skipped: NEXUS_RERANK_REF not set");
        return;
    };
    let r: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let check_ids = std::env::var("NEXUS_RERANK_IDS")
        .map(|v| v != "0")
        .unwrap_or(true);
    let max_abs = std::env::var("NEXUS_RERANK_MAX_ABS")
        .ok()
        .and_then(|v| v.parse::<f32>().ok())
        .unwrap_or(1e-3);
    let mut worst = 0.0f32;
    let mut order_ok = 0usize;
    let pairs = r["pairs"].as_array().unwrap();
    let mut got_all = Vec::new();
    for (i, p) in pairs.iter().enumerate() {
        let (q, d) = (p[0].as_str().unwrap(), p[1].as_str().unwrap());
        let want_ids: Vec<u64> = r["ids"][i]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap())
            .collect();
        let want = r["logits"][i][0].as_f64().unwrap() as f32;
        let (got, n, truncated) = engine.rerank_pair(q, d).unwrap();
        assert!(!truncated);
        if check_ids {
            let tok = engine.tokenizer();
            let sep = tok.eos_token_id().unwrap();
            let mut ids: Vec<u64> = vec![u64::from(tok.bos_token_id().unwrap())];
            ids.extend(tok.encode(q, false).into_iter().map(u64::from));
            ids.push(u64::from(sep));
            if enc.rank_head.as_ref().unwrap().double_sep {
                ids.push(u64::from(sep));
            }
            ids.extend(tok.encode(d, false).into_iter().map(u64::from));
            ids.push(u64::from(sep));
            assert_eq!(ids, want_ids, "pair {i} token ids ({q:?} / {d:?})");
            assert_eq!(n, want_ids.len());
        }
        let diff = (got[0] - want).abs();
        eprintln!(
            "ref {i}: {n} tokens (ref {}), logit {:.6} vs {:.6}, |diff| {diff:.6}",
            want_ids.len(),
            got[0],
            want
        );
        worst = worst.max(diff);
        got_all.push((got[0], want));
    }
    // Ranking agreement over every pair of pairs (how often both put the same one higher).
    let mut total = 0usize;
    for a in 0..got_all.len() {
        for b in a + 1..got_all.len() {
            total += 1;
            if (got_all[a].0 > got_all[b].0) == (got_all[a].1 > got_all[b].1) {
                order_ok += 1;
            }
        }
    }
    eprintln!("reference: {} pairs, max |logit diff| {worst:.6} (bound {max_abs}), order agreement {order_ok}/{total}", pairs.len());
    assert!(
        worst < max_abs,
        "max |logit diff| {worst} over bound {max_abs}"
    );
}
