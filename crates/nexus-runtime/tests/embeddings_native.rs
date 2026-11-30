// =============================================================================
// File: crates/nexus-runtime/tests/embeddings_native.rs
// Scope: plan stage NRT-2 (real embedding models, docs/roadmap/NATIVE-RUNTIME-PLAN.md).
// Purpose: Checks the native embedding path: a chat model refuses `embed_text`
//          (always run, synthetic model); with `NEXUS_REAL_EMBED_DIR` naming a
//          folder that holds `embeddinggemma.nexus` and `qwen3-embedding.nexus`,
//          the real models give deterministic unit vectors of their documented
//          width, related sentences score higher than unrelated ones, long
//          inputs are truncated to the exactly computed length and say so, and
//          chat on an embedding model is refused.
// Security controls exercised: CWE-754 (no garbage chat from an embedding
//          model, no zero vector), CWE-400 (input length bound).
// Dependencies: nexus_runtime, nexus_ollama (synthetic fixture).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};
use std::path::PathBuf;

#[test]
fn chat_model_is_not_an_embedding_model() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("embed_syn_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("s.gguf"), dir.join("m.nexus"));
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
    let engine = NexusEngine::load(&out, None).unwrap();
    assert!(engine.embedding_spec().is_none());
    assert!(engine.embed_text("hello").is_err());
    let _ = std::fs::remove_dir_all(dir);
}

fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

/// Real models; without `NEXUS_REAL_EMBED_DIR` the test returns early and says so (a skip, not a pass).
#[test]
fn real_embedding_models_give_meaningful_unit_vectors() {
    let Some(dir) = std::env::var_os("NEXUS_REAL_EMBED_DIR").map(PathBuf::from) else {
        eprintln!("SKIPPED: NEXUS_REAL_EMBED_DIR is not set");
        return;
    };
    for (name, dim, pooling, causal) in [
        ("embeddinggemma", 768, "mean", false),
        ("qwen3-embedding", 1024, "last", true),
    ] {
        let engine = NexusEngine::load(dir.join(format!("{name}.nexus")), None).unwrap();
        let spec = engine.embedding_spec().expect("embedding spec").clone();
        assert_eq!(
            (spec.pooling.as_str(), spec.causal),
            (pooling, causal),
            "{name}"
        );
        assert_eq!(engine.embedding_dim(), dim, "{name}");
        let (a, n, cut) = engine.embed_text("The cat sat on the mat.").unwrap();
        let (a2, _, _) = engine.embed_text("The cat sat on the mat.").unwrap();
        assert_eq!(a, a2, "{name}: deterministic");
        assert!(!cut && n > 3);
        assert_eq!(a.len(), dim);
        assert!((dot(&a, &a) - 1.0).abs() < 1e-4, "{name}: unit length");
        let (b, _, _) = engine.embed_text("A kitten is resting on a rug.").unwrap();
        let (c, _, _) = engine
            .embed_text("Stock markets fell sharply today.")
            .unwrap();
        assert!(
            dot(&a, &b) > dot(&a, &c) + 0.1,
            "{name}: related {} vs unrelated {}",
            dot(&a, &b),
            dot(&a, &c)
        );
        // Longer than the exactly computed length: truncated, flagged, still a unit vector.
        let long = "word ".repeat(spec.max_tokens.min(4096) + 50);
        let (v, used, cut) = engine.embed_text(&long).unwrap();
        assert!(cut && used <= spec.max_tokens.min(4096), "{name}: {used}");
        assert!((dot(&v, &v) - 1.0).abs() < 1e-4);
        let msgs = [ChatMessageInput {
            role: "user".into(),
            content: "hi".into(),
        }];
        let err = engine
            .generate_chat(&msgs, &GenParams::default(), |_, _| true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("embedding model"), "{err}");
    }
}
