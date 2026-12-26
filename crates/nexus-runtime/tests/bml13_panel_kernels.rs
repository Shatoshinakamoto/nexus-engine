// =============================================================================
// File: crates/nexus-runtime/tests/bml13_panel_kernels.rs
// Purpose: BML-13 with `NEXUS_PANEL_KERNELS=1`: the engine lays the inputs of a batched product out once and runs the
//          panel kernels of `nexus-ternary-kernels` on them. The switch may only change the speed, so
//          1. the batched product of every weight matrix equals the product of each input alone, bit for bit, for
//             every number of inputs up to 20 and two large ones, on one and on several threads;
//          2. the products of the formats with a panel kernel really used it (counter), so test 1 is about them;
//          3. a prompt read in blocks gives the logits of the same prompt read one token at a time.
// Inputs/Outputs: a small dense GGUF with random Q4_K, Q5_K, Q6_K and Q8_0 matrices, written to the build's own temp
//          folder and removed afterwards. No network.
// Trust boundaries: the file goes through the same loader and size checks as a downloaded one.
// Security controls exercised: equal bits for every batch size mean that an answer does not depend on which other
//          requests share the batch (NIST SC-4, information in shared resources).
// Dependencies: `nexus_ollama` (file builder, loader), `nexus_runtime`.
// Why its own file: the switches are read once per process, and Cargo runs every integration test file as its own
//          process.
// =============================================================================

use nexus_ollama::{
    build_synthetic_lowbit_gguf, open_gguf_direct, DirectLoadOptions, GgmlType, NexusFile,
    NexusTensorDtype,
};
use nexus_runtime::{
    matvec_tensor, matvec_tensor_batch, panel_matvec_count, BatchToken, NexusEngine,
};
use nexus_ternary_kernels::fast_kernels::features_ok;
use std::path::Path;
use std::sync::Once;

/// Threads of the matvec pool in this process, so the tests mean the same on every machine.
const THREADS: usize = 4;

/// The switches, set before anything reads them. K-quants stay as stored; the Q3_K tensors of the file are copied to
/// Q8_0, so that one file holds all four formats that have a panel kernel.
fn setup() {
    static ENV: Once = Once::new();
    ENV.call_once(|| {
        std::env::set_var("NEXUS_PANEL_KERNELS", "1");
        std::env::set_var("NEXUS_KQUANT_NATIVE", "1");
        std::env::set_var("NEXUS_LOWBIT_NATIVE", "0");
        std::env::set_var("NEXUS_MATVEC_THREADS", THREADS.to_string());
    });
}

/// Opens a small random model whose main format is Q5_K; `label` names the temp file of the test.
fn open(label: &str) -> NexusFile {
    setup();
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let path = dir.join(format!("bml13_{label}_{}.gguf", std::process::id()));
    build_synthetic_lowbit_gguf(&path, GgmlType::Q5_K).unwrap();
    let file = open_gguf_direct(&path, None, &DirectLoadOptions::default()).unwrap();
    // The mapping keeps the data on Unix; elsewhere the file may still be in use and stays in the build's temp folder.
    let _ = std::fs::remove_file(&path);
    file
}

/// Activations between -1 and 1 that differ for every input (xorshift, so a failure is reproducible).
fn inputs(n: usize, cols: usize) -> Vec<Vec<f32>> {
    let mut s = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        (s >> 40) as f32 / (1u64 << 23) as f32 - 1.0
    };
    (0..n)
        .map(|_| (0..cols).map(|_| next()).collect())
        .collect()
}

fn bits(v: &[f32]) -> Vec<u32> {
    v.iter().map(|x| x.to_bits()).collect()
}

#[test]
fn batched_products_have_the_bits_of_single_ones() {
    let file = open("products");
    let mut seen = Vec::new();
    for t in &file.manifest().tensors {
        // One matrix per format is enough: layer 0 and the output head have all of them.
        if t.shape.len() != 2 || t.name.starts_with("blk.1.") {
            continue;
        }
        let (rows, cols) = (t.shape[0], t.shape[1]);
        let xs_own = inputs(64, cols);
        let single: Vec<Vec<u32>> = xs_own
            .iter()
            .map(|x| {
                let mut out = vec![0.0; rows];
                matvec_tensor(&file, &t.name, x, &mut out).unwrap();
                bits(&out)
            })
            .collect();
        for n in (2..=20).chain([33, 64]) {
            let xs: Vec<&[f32]> = xs_own[..n].iter().map(|x| x.as_slice()).collect();
            for threads in [1, THREADS] {
                let mut outs = vec![vec![0.0; rows]; n];
                let before = panel_matvec_count();
                matvec_tensor_batch(&file, &t.name, &xs, &mut outs, threads).unwrap();
                for (i, out) in outs.iter().enumerate() {
                    assert_eq!(
                        bits(out),
                        single[i],
                        "{} ({}), input {i} of {n}, {threads} threads",
                        t.name,
                        t.dtype.as_str()
                    );
                }
                // Another test of this file can only add to the counter, and only when the kernels are in use.
                let used = panel_matvec_count() > before;
                let expected = match t.dtype {
                    NexusTensorDtype::Q4_K | NexusTensorDtype::Q5_K | NexusTensorDtype::Q6_K => {
                        true
                    }
                    // Q8_0 keeps its present kernel for groups of 7 and 8.
                    NexusTensorDtype::Q8_0 => n <= 6,
                    _ => false,
                };
                if expected && features_ok() {
                    assert!(
                        used,
                        "{} ({}) with {n} inputs did not use a panel kernel",
                        t.name,
                        t.dtype.as_str()
                    );
                }
            }
        }
        seen.push(t.dtype);
    }
    for kind in [
        NexusTensorDtype::Q4_K,
        NexusTensorDtype::Q5_K,
        NexusTensorDtype::Q6_K,
        NexusTensorDtype::Q8_0,
    ] {
        assert!(seen.contains(&kind), "no {} matrix", kind.as_str());
    }
}

#[test]
fn a_prompt_in_blocks_gives_the_logits_of_one_token_at_a_time() {
    let engine = NexusEngine::from_direct_file(open("prompt"), None).unwrap();
    let vocab = engine.manifest().architecture.vocab_size as u32;
    let prompt: Vec<u32> = (0..41u32).map(|i| (i * 37 + 5) % vocab).collect();

    let mut state = engine.new_state().unwrap();
    let alone: Vec<Vec<u32>> = prompt
        .iter()
        .enumerate()
        .map(|(pos, &token)| bits(&engine.forward_token(token, pos, &mut state).unwrap()))
        .collect();

    // Blocks of several sizes: full panels, uneven panels and a single token at the end.
    for block in [2usize, 5, 8, 13, 40] {
        let mut state = engine.new_state().unwrap();
        let before = panel_matvec_count();
        let mut got = Vec::new();
        for (b, tokens) in prompt.chunks(block).enumerate() {
            let items: Vec<BatchToken> = tokens
                .iter()
                .enumerate()
                .map(|(k, &token)| BatchToken {
                    state: 0,
                    token,
                    pos: b * block + k,
                    want_logits: true,
                })
                .collect();
            for row in engine.forward_batch(&mut [&mut state], &items).unwrap() {
                got.push(bits(&row.expect("logits were asked for")));
            }
        }
        assert_eq!(got, alone, "blocks of {block}");
        if features_ok() {
            assert!(
                panel_matvec_count() > before,
                "blocks of {block}: no panel kernel"
            );
        }
    }
}
