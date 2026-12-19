//! tests/batched_mla_moe.rs -- NRT-4: batched prefill for DeepSeek (MLA + DeepSeek MoE) and sparse-MoE models.
//!
//! Purpose: prove that the batched forward pass (each weight matrix, and each selected expert, read once for a whole
//! chunk of prompt tokens) gives BIT-IDENTICAL logits to running the same tokens one at a time through
//! `forward_token`, on synthetic DeepSeek-V2 (plain `q_proj`, softmax routing) and DeepSeek-V3 (low-rank queries,
//! sigmoid group-limited routing with a selection bias) models, on a packed MoE GGUF loaded directly (Q8_0, zero-copy),
//! across two prefill chunks, with several sequences in one batch, and through the slice lattice (`forward_chain`).
//! It also checks that expert-mass trimming still gives the token-by-token result, and that the real DeepSeek-V2-Lite
//! cut agrees when `NEXUS_REAL_DEEPSEEK_MODEL` names one.
//! Inputs: synthetic GGUFs written under CARGO_TARGET_TMPDIR; optionally the model file named above (read only).
//! Security: no network, no secrets; temp files only under CARGO_TARGET_TMPDIR. Exercises the batch validation
//! (state index, token range) that guards the new path (CWE-20, CWE-125).

use nexus_ollama::{
    build_synthetic_deepseek2_gguf, build_synthetic_packed_moe_gguf, compile_gguf,
    open_gguf_direct, CompileOptions, DirectLoadOptions, QuantPolicy,
};
use nexus_runtime::{BatchToken, NexusEngine};
use std::path::PathBuf;

fn tmp(label: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("batched_mla_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The synthetic DeepSeek model (V2 shape, or V3 with `v3`), compiled with `policy`.
fn deepseek(label: &str, v3: bool, policy: QuantPolicy) -> NexusEngine {
    let d = tmp(label);
    let src = d.join("s.gguf");
    let out = d.join("m.nexus");
    build_synthetic_deepseek2_gguf(&src, v3).unwrap();
    compile_gguf(
        &src,
        &out,
        &CompileOptions {
            policy,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    NexusEngine::load(&out, None).unwrap()
}

/// Token-by-token reference: `forward_token` for every position.
fn serial(engine: &NexusEngine, ids: &[u32]) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    ids.iter()
        .enumerate()
        .map(|(p, &t)| engine.forward_token(t, p, &mut st).unwrap())
        .collect()
}

/// The batched path: `forward_chain` with every logit, in chunks of `chunk` tokens.
fn chained(engine: &NexusEngine, ids: &[u32], chunk: usize) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    let mut out = Vec::new();
    for (c, part) in ids.chunks(chunk).enumerate() {
        out.extend(
            engine
                .forward_chain(part, c * chunk, &mut st, true)
                .unwrap(),
        );
    }
    out
}

const IDS: [u32; 20] = [
    1, 17, 42, 5, 99, 3, 64, 8, 120, 33, 71, 12, 7, 88, 101, 2, 45, 63, 19, 110,
];

#[test]
fn deepseek_batched_prefill_is_bit_identical() {
    for v3 in [false, true] {
        for policy in [QuantPolicy::F16, QuantPolicy::Q8_0] {
            let engine = deepseek(&format!("bi{}{policy:?}", u8::from(v3)), v3, policy);
            assert!(
                engine.batched_forward_supported(),
                "v3={v3}: DeepSeek must take the batched path"
            );
            let want = serial(&engine, &IDS);
            // One chunk, and two chunks (the second attends over the first chunk's cache).
            for chunk in [IDS.len(), 7] {
                let got = chained(&engine, &IDS, chunk);
                assert_eq!(
                    got, want,
                    "v3={v3} {policy:?} chunk {chunk}: batched logits differ"
                );
            }
        }
    }
}

#[test]
fn several_sequences_in_one_deepseek_batch() {
    let engine = deepseek("multi", true, QuantPolicy::F16);
    let a = &IDS[..9];
    let b = &IDS[9..];
    let (wa, wb) = (serial(&engine, a), serial(&engine, b));
    let mut sa = engine.new_state().unwrap();
    let mut sb = engine.new_state().unwrap();
    // Interleaved items of two sequences; each sequence's items stay in position order.
    let mut items = Vec::new();
    for i in 0..a.len().max(b.len()) {
        if i < a.len() {
            items.push(BatchToken {
                state: 0,
                token: a[i],
                pos: i,
                want_logits: true,
            });
        }
        if i < b.len() {
            items.push(BatchToken {
                state: 1,
                token: b[i],
                pos: i,
                want_logits: true,
            });
        }
    }
    let out = engine
        .forward_batch(&mut [&mut sa, &mut sb], &items)
        .unwrap();
    let (mut ga, mut gb) = (Vec::new(), Vec::new());
    for (it, l) in items.iter().zip(out) {
        if it.state == 0 {
            ga.push(l.unwrap())
        } else {
            gb.push(l.unwrap())
        }
    }
    assert_eq!(ga, wa);
    assert_eq!(gb, wb);
    // SECURITY: a batch naming a state it was not given, or a token outside the vocabulary, is refused (CWE-125).
    let bad = [
        BatchToken {
            state: 2,
            token: 1,
            pos: 0,
            want_logits: true,
        },
        items[0],
    ];
    assert!(engine.forward_batch(&mut [&mut sa, &mut sb], &bad).is_err());
    let bad = [
        BatchToken {
            state: 0,
            token: u32::MAX,
            pos: 0,
            want_logits: true,
        },
        items[0],
    ];
    assert!(engine.forward_batch(&mut [&mut sa, &mut sb], &bad).is_err());
}

#[test]
fn packed_moe_loaded_directly_batches_bit_identically() {
    let d = tmp("packed");
    let src = d.join("moe.gguf");
    build_synthetic_packed_moe_gguf(&src).unwrap();
    let file = open_gguf_direct(&src, None, &DirectLoadOptions::default()).unwrap();
    let engine = NexusEngine::from_direct_file(file, None).unwrap();
    assert!(
        engine.batched_forward_supported(),
        "a plain MoE model must take the batched path"
    );
    let ids = &IDS[..12];
    assert_eq!(chained(&engine, ids, ids.len()), serial(&engine, ids));
}

#[test]
fn expert_mass_trim_still_matches_token_by_token() {
    // With expert-mass trimming (NNS-3) the batched MoE block runs each item through the token-by-token block
    // (RCR-3); MLA attention stays batched. The result must still equal `forward_token` exactly.
    let engine = deepseek("fallback", true, QuantPolicy::F16);
    engine.set_expert_mass(Some(0.5)).unwrap();
    assert!(engine.batched_forward_supported());
    assert_eq!(chained(&engine, &IDS[..6], 6), serial(&engine, &IDS[..6]));
    engine.set_expert_mass(None).unwrap();
}

/// The real DeepSeek-Coder-V2-Lite cut (one dense and one MoE block): batched equals token by token, bit for bit.
#[test]
fn real_deepseek_batched_prefill_is_bit_identical() {
    let Ok(path) = std::env::var("NEXUS_REAL_DEEPSEEK_MODEL") else {
        eprintln!("skipped: NEXUS_REAL_DEEPSEEK_MODEL not set");
        return;
    };
    let engine = NexusEngine::load(&path, None).unwrap();
    assert!(engine.batched_forward_supported());
    let ids = engine
        .prompt_token_ids("def fibonacci(n):\n    \"\"\"Return the n-th Fibonacci number.\"\"\"")
        .unwrap();
    let t0 = std::time::Instant::now();
    let want = serial(&engine, &ids);
    let t_serial = t0.elapsed();
    let t0 = std::time::Instant::now();
    let got = chained(&engine, &ids, ids.len());
    let t_batch = t0.elapsed();
    eprintln!(
        "real DeepSeek cut: {} tokens, token by token {:.2} s, batched {:.2} s ({:.1}x)",
        ids.len(),
        t_serial.as_secs_f64(),
        t_batch.as_secs_f64(),
        t_serial.as_secs_f64() / t_batch.as_secs_f64().max(1e-9)
    );
    assert_eq!(got, want);
}

/// Prefill speed on a whole DeepSeek model (`NEXUS_REAL_DEEPSEEK_FULL`, e.g. DeepSeek-Coder-V2-Lite): the time to
/// the first logits for a ~100-token prompt, token by token versus batched. Only the last logits are computed, as in
/// real prefill. The two must agree bit for bit.
#[test]
fn real_deepseek_prefill_speed() {
    let Ok(path) = std::env::var("NEXUS_REAL_DEEPSEEK_FULL") else {
        eprintln!("skipped: NEXUS_REAL_DEEPSEEK_FULL not set");
        return;
    };
    let engine = NexusEngine::load(&path, None).unwrap();
    assert!(engine.batched_forward_supported());
    let text = "Write a Python function that parses a CSV file of orders (id, customer, amount, date), groups the \
                orders by customer, and returns the three customers with the highest total amount in the last \
                thirty days. Explain each step briefly and handle malformed rows by skipping them with a warning.";
    let ids = engine.prompt_token_ids(text).unwrap();
    // Warm the page cache and the kv_b_proj cache so both runs read the same memory.
    let _ = serial(&engine, &ids[..2]);
    let t0 = std::time::Instant::now();
    let mut st = engine.new_state().unwrap();
    let mut want = Vec::new();
    for (p, &t) in ids.iter().enumerate() {
        want = engine.forward_token(t, p, &mut st).unwrap();
    }
    let t_serial = t0.elapsed().as_secs_f64();
    let t0 = std::time::Instant::now();
    let mut st = engine.new_state().unwrap();
    let got = engine
        .forward_chain(&ids, 0, &mut st, false)
        .unwrap()
        .pop()
        .unwrap();
    let t_batch = t0.elapsed().as_secs_f64();
    eprintln!(
        "real DeepSeek prefill: {} tokens, token by token {t_serial:.2} s ({:.3} s/token), batched {t_batch:.2} s \
         ({:.3} s/token), speed-up {:.1}x",
        ids.len(),
        t_serial / ids.len() as f64,
        t_batch / ids.len() as f64,
        t_serial / t_batch.max(1e-9)
    );
    assert_eq!(
        got, want,
        "batched prefill must give the token-by-token logits"
    );
}
