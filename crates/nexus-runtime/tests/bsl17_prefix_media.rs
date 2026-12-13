// =============================================================================
// File: crates/nexus-runtime/tests/bsl17_prefix_media.rs
// Scope: BSL-17 (Basalt plan, docs/roadmap/BASALT-OPTIMIZATIONS-PLAN.md): prefix-cache reuse for prompts with
//        pictures (`NEXUS_PREFIX_MEDIA=1`, `src/prefix_media.rs`).
// Purpose: on a deterministic synthetic model, with picture rows fed as embedding spans:
//            - same picture, new question: the picture's KV rows are reused and the logits after prefill are
//              bit-identical to an uncached engine;
//            - changed last picture: only the rows before that picture are reused (never part of a picture);
//            - a different picture at the same place reuses nothing past the text before it;
//            - the switch off keeps the old behaviour (no reuse for picture prompts).
// Trust boundaries: model files are built here; picture rows are synthetic.
// Security controls exercised: CWE-345 / CWE-200 (a picture is matched by content, never by placeholder ids),
//          CWE-664 (a reused prefix never ends inside a picture).
// Dependencies: nexus_runtime, nexus_ollama (synthetic fixtures).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{GenParams, ImageSpan, NexusEngine, SpecOptions};
use std::path::PathBuf;

fn synthetic_model(label: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("bsl17_{label}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("s.gguf");
    let out = dir.join("m.nexus");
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
    out
}

/// Deterministic picture rows (a small LCG), `n` rows of width `hs`.
fn picture(n: usize, hs: usize, seed: u64) -> Vec<Vec<f32>> {
    let mut x = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    (0..n)
        .map(|_| {
            (0..hs)
                .map(|_| {
                    x = x
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    ((x >> 40) as f32 / (1u64 << 24) as f32 - 0.5) * 0.2
                })
                .collect()
        })
        .collect()
}

/// Prompt: 21 text ids, picture A at 21..47 (26 rows), 9 text ids, picture B at 56..76 (20 rows), then `question`.
fn prompt(question: &[u32]) -> Vec<u32> {
    let mut p: Vec<u32> = (0..21).map(|i| 10 + i % 50).collect();
    p.extend(std::iter::repeat_n(5u32, 26));
    p.extend((0..9).map(|i| 30 + i));
    p.extend(std::iter::repeat_n(5u32, 20));
    p.extend_from_slice(question);
    p
}

fn spans(hs: usize, seed_a: u64, seed_b: u64) -> Vec<ImageSpan> {
    vec![
        ImageSpan {
            start: 21,
            embeds: picture(26, hs, seed_a),
            grid: None,
            deepstack: Vec::new(),
        },
        ImageSpan {
            start: 56,
            embeds: picture(20, hs, seed_b),
            grid: None,
            deepstack: Vec::new(),
        },
    ]
}

/// Logits after prefill and the prefix-cache reuse counter delta.
fn prefill(engine: &NexusEngine, ids: Vec<u32>, sp: Vec<ImageSpan>) -> (Vec<f32>, u64) {
    let before = engine.prefix_cache_stats().reused_tokens;
    let mut s = engine
        .begin_session_with_images(ids, sp, &GenParams::default(), SpecOptions::off())
        .unwrap();
    s.prefill(usize::MAX).unwrap();
    (
        s.current_logits().to_vec(),
        engine.prefix_cache_stats().reused_tokens - before,
    )
}

#[test]
fn media_prefix_reuses_whole_pictures_only_and_keeps_logits() {
    let path = synthetic_model("reuse");
    let cached = NexusEngine::load(&path, None).unwrap();
    let plain = NexusEngine::load(&path, None).unwrap();
    cached.enable_prefix_cache(8, 4096);
    let hs = cached.manifest().architecture.hidden_size;
    let qa = [40u32, 41, 42, 43, 44, 45];
    let qb = [50u32, 51, 52, 53, 54, 55, 56];

    // Switch off: picture prompts are not cached (the old behaviour).
    std::env::remove_var("NEXUS_PREFIX_MEDIA");
    let (_, r0) = prefill(&cached, prompt(&qa), spans(hs, 1, 2));
    let (_, r1) = prefill(&cached, prompt(&qa), spans(hs, 1, 2));
    assert_eq!((r0, r1), (0, 0));

    std::env::set_var("NEXUS_PREFIX_MEDIA", "1");
    // First request: cold, stored under its media key.
    let (l1, r) = prefill(&cached, prompt(&qa), spans(hs, 1, 2));
    assert_eq!(r, 0);
    assert_eq!(l1, prefill(&plain, prompt(&qa), spans(hs, 1, 2)).0);

    // Same pictures, new question: everything up to the question (76 rows, both pictures) is reused.
    let (l2, r) = prefill(&cached, prompt(&qb), spans(hs, 1, 2));
    assert_eq!(r, 76, "both pictures reused");
    assert_eq!(
        l2,
        prefill(&plain, prompt(&qb), spans(hs, 1, 2)).0,
        "bit-identical logits"
    );

    // Last picture changed: only rows before it (56) are reused, never part of it.
    let (l3, r) = prefill(&cached, prompt(&qa), spans(hs, 1, 9));
    assert_eq!(r, 56, "reuse stops at the changed picture");
    assert_eq!(l3, prefill(&plain, prompt(&qa), spans(hs, 1, 9)).0);

    // First picture changed: only the text before it (21) is reused.
    let (l4, r) = prefill(&cached, prompt(&qa), spans(hs, 7, 2));
    assert_eq!(r, 21);
    assert_eq!(l4, prefill(&plain, prompt(&qa), spans(hs, 7, 2)).0);
    std::env::remove_var("NEXUS_PREFIX_MEDIA");
}
