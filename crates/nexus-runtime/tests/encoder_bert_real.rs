// =============================================================================
// @security NIST SP 800-53 SI-10, OWASP ASVS L2 V5.1, CWE-20, CWE-754.
// File: crates/nexus-runtime/tests/encoder_bert_real.rs
// Scope: plan stage NRT-2b (BERT-family embedding models, docs/roadmap/NATIVE-RUNTIME-PLAN.md).
// Purpose: On a real `nomic-bert` or `bert` GGUF embedding model, prove that the native encoder
//          (crates/nexus-runtime/src/encoder_bert.rs) and WordPiece tokenizer embed text:
//            - the model loads directly as an embedding model with an encoder spec and no decoder layers;
//            - token ids and vectors match an independent float64 NumPy reference (`NEXUS_BERT_REF`, a JSON file
//              written by `bert_ref.py`, archived with the run);
//            - retrieval works: each query ranks its own document first (nomic `search_query:` prefixes);
//            - the model refuses to chat.
//          Skipped when `NEXUS_REAL_BERT_GGUF` is not set.
// Inputs: `NEXUS_REAL_BERT_GGUF` (model GGUF), optional `NEXUS_BERT_REF` (reference JSON).
// Trust boundaries: model and reference are local files opened read-only.
// Dependencies: nexus_runtime, nexus_ollama, serde_json.
// =============================================================================

use nexus_ollama::{open_direct, DirectLoadOptions};
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};

fn engine() -> Option<NexusEngine> {
    let path = std::env::var("NEXUS_REAL_BERT_GGUF").ok()?;
    let file = open_direct(std::path::Path::new(&path), &DirectLoadOptions::default()).unwrap();
    Some(NexusEngine::from_direct_file(file, None).unwrap())
}

fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

#[test]
fn bert_encoder_embeds_natively() {
    let Some(engine) = engine() else {
        eprintln!("skipped: NEXUS_REAL_BERT_GGUF not set");
        return;
    };
    let arch = &engine.manifest().architecture;
    let enc = arch
        .variant
        .encoder
        .clone()
        .expect("encoder spec in the manifest");
    assert_eq!(arch.num_layers, 0, "no decoder layers");
    assert!(engine.embedding_spec().is_some_and(|s| !s.causal));
    eprintln!(
        "family {} layers {} hidden {} pooling {}",
        enc.family,
        enc.layers,
        enc.hidden,
        engine.embedding_spec().unwrap().pooling
    );

    // Retrieval: each query's own document scores highest (nomic task prefixes; plain BERT ignores them).
    let docs = [
        "search_document: Paris is the capital and largest city of France.",
        "search_document: The mitochondria is the powerhouse of the cell.",
        "search_document: Bananas are rich in potassium, which helps muscles work.",
    ];
    let queries = [
        ("search_query: What is the capital of France?", 0),
        ("search_query: What part of a cell makes energy?", 1),
        ("search_query: Which fruit has a lot of potassium?", 2),
    ];
    let dv: Vec<Vec<f32>> = docs
        .iter()
        .map(|d| engine.embed_text(d).unwrap().0)
        .collect();
    for (q, want) in queries {
        let t0 = std::time::Instant::now();
        let (qv, n, truncated) = engine.embed_text(q).unwrap();
        assert!(!truncated);
        let scores: Vec<f32> = dv.iter().map(|d| dot(&qv, d)).collect();
        eprintln!(
            "{q:?} ({n} tokens, {:.2} s) -> {scores:?}",
            t0.elapsed().as_secs_f64()
        );
        let best = scores
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .unwrap()
            .0;
        assert_eq!(best, want, "{q}: {scores:?}");
        assert!((dot(&qv, &qv) - 1.0).abs() < 1e-4, "unit length");
    }

    // A generative request is refused, not answered with garbage.
    let chat = engine.generate_chat(
        &[ChatMessageInput {
            role: "user".into(),
            content: "hi".into(),
        }],
        &GenParams {
            max_tokens: 4,
            ..GenParams::default()
        },
        |_, _| true,
    );
    assert!(chat.is_err());

    // Independent float64 reference, when given: same token ids, near-identical vectors.
    let Ok(path) = std::env::var("NEXUS_BERT_REF") else {
        eprintln!("reference comparison skipped: NEXUS_BERT_REF not set");
        return;
    };
    let r: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let texts = r["texts"].as_array().unwrap();
    let mut worst = 1.0f32;
    let mut max_abs = 0.0f32;
    for (i, t) in texts.iter().enumerate() {
        let text = t.as_str().unwrap();
        let want_ids: Vec<u32> = r["ids"][i]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as u32)
            .collect();
        let tok = engine.tokenizer();
        let mut ids = tok.encode(text, true);
        ids.extend(tok.eos_token_id());
        assert_eq!(ids, want_ids, "token ids of {text:?}");
        let want: Vec<f32> = r["vecs"][i]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_f64().unwrap() as f32)
            .collect();
        let (got, n, _) = engine.embed_text(text).unwrap();
        assert_eq!(n, want_ids.len());
        let cos = dot(&got, &want);
        let d = got
            .iter()
            .zip(&want)
            .map(|(a, b)| (a - b).abs())
            .fold(0.0f32, f32::max);
        eprintln!("ref {i}: {} tokens, cosine {cos:.7}, max |diff| {d:.6}", n);
        worst = worst.min(cos);
        max_abs = max_abs.max(d);
    }
    eprintln!(
        "reference: {} texts, worst cosine {worst:.7}, max |diff| {max_abs:.6}",
        texts.len()
    );
    // Defaults suit an F16/F32 model against a reference of the same weights; a quantised file (Q8_0) against the
    // full-precision Hugging Face weights passes its own bounds in `NEXUS_BERT_MIN_COS` / `NEXUS_BERT_MAX_ABS`.
    let bound = |k: &str, d: f32| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse::<f32>().ok())
            .unwrap_or(d)
    };
    let (min_cos, max_diff) = (
        bound("NEXUS_BERT_MIN_COS", 0.9999),
        bound("NEXUS_BERT_MAX_ABS", 1e-3),
    );
    assert!(worst > min_cos, "worst cosine {worst} (bound {min_cos})");
    assert!(
        max_abs < max_diff,
        "max |diff| {max_abs} (bound {max_diff})"
    );
}

/// NFL-7: an ONNX export writes the same tokens as the safetensors folder it was made from. `NEXUS_NFL7_ONNX_DIR` holds
/// `model.onnx` and `NEXUS_NFL7_REF_DIR` holds `model.safetensors`, each beside its config and tokenizer.
#[test]
fn onnx_export_matches_its_safetensors_folder() {
    let (Ok(onnx), Ok(reference)) = (
        std::env::var("NEXUS_NFL7_ONNX_DIR"),
        std::env::var("NEXUS_NFL7_REF_DIR"),
    ) else {
        eprintln!("skipped: NEXUS_NFL7_ONNX_DIR or NEXUS_NFL7_REF_DIR not set");
        return;
    };
    let [a, b] = [onnx, reference].map(|dir| NexusEngine::load(&dir, None).unwrap());
    assert_eq!(a.manifest().source.format, "onnx-direct");
    let ask = |e: &NexusEngine, text: &str| {
        let p = GenParams {
            max_tokens: 24,
            temperature: 0.0,
            ..GenParams::default()
        };
        e.generate(text, &p, |_, _| true).unwrap()
    };
    for text in ["The capital of France is", "def add(a, b):", "x"] {
        let (x, y) = (ask(&a, text), ask(&b, text));
        eprintln!("NFL7 onnx: {:?}", x.text);
        assert_eq!(x.token_ids, y.token_ids, "{text}");
    }
}
