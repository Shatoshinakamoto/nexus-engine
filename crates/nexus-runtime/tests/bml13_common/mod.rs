// =============================================================================
// File: crates/nexus-runtime/tests/bml13_common/mod.rs
// Purpose: BML-13. The checks that both opt-in kernel families must pass in the engine; used by
//          `bml13_panel_kernels.rs` (`NEXUS_PANEL_KERNELS=1`) and `bml13_int16_kernels.rs` (`NEXUS_CPU_KERNELS=int16`).
//          1. A product does not depend on how it is run: alone, in a batch of any size, in a group of matrices that
//             share the input, on one or several threads. Same bits every time.
//          2. The products of the formats with a panel kernel really used it (counter), so check 1 is about them.
//          3. A prompt read in blocks gives the logits of the same prompt read one token at a time.
//          4. The products are compared with the default kernels: the caller says how far apart they may be.
// Inputs/Outputs: a small dense GGUF with random Q4_K, Q5_K, Q6_K and Q8_0 matrices, written to the build's own temp
//          folder and removed afterwards. No network.
// Trust boundaries: the file goes through the same loader and size checks as a downloaded one.
// Security controls exercised: equal bits for every batch size mean that an answer does not depend on which other
//          requests share the batch (NIST SC-4, information in shared resources).
// Dependencies: `nexus_ollama` (file builder, loader), `nexus_runtime`, `nexus_ternary_kernels` (default kernels).
// Why two test files: the switches are read once per process, and Cargo runs every integration test file as its own
//          process.
// =============================================================================

use nexus_ollama::{
    build_synthetic_lowbit_gguf, open_gguf_direct, DirectLoadOptions, GgmlType, NexusFile,
    NexusTensorDtype,
};
use nexus_runtime::{
    matvec_tensor_batch, matvec_tensor_group_threads, matvec_tensor_threads, panel_matvec_count,
    BatchToken, NexusEngine,
};
use nexus_ternary_kernels::fast_kernels::{features_ok, q8_with_mode, CpuKernelMode};
use nexus_ternary_kernels::kquant::{matvec_q4_k, matvec_q5_k, matvec_q6_k};
use std::path::Path;

/// Threads of the matvec pool in this process, so the tests mean the same on every machine.
pub const THREADS: usize = 4;

/// Formats that have a panel kernel.
const FORMATS: [NexusTensorDtype; 4] = [
    NexusTensorDtype::Q4_K,
    NexusTensorDtype::Q5_K,
    NexusTensorDtype::Q6_K,
    NexusTensorDtype::Q8_0,
];

/// Switches that both test files need: K-quants stay as stored and the Q3_K tensors of the file are copied to Q8_0, so
/// one file holds all four formats. Call it before anything else, from inside a `Once`.
pub fn common_switches() {
    std::env::set_var("NEXUS_KQUANT_NATIVE", "1");
    std::env::set_var("NEXUS_LOWBIT_NATIVE", "0");
    std::env::set_var("NEXUS_MATVEC_THREADS", THREADS.to_string());
}

/// Opens a small random model whose main format is Q5_K; `label` names the temp file of the test.
fn open(label: &str) -> NexusFile {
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

/// The weight matrices of layer 0 and the output head; together they have all formats.
fn matrices(file: &NexusFile) -> Vec<(String, NexusTensorDtype, usize, usize)> {
    file.manifest()
        .tensors
        .iter()
        .filter(|t| t.shape.len() == 2 && !t.name.starts_with("blk.1."))
        .map(|t| (t.name.clone(), t.dtype, t.shape[0], t.shape[1]))
        .collect()
}

/// One product on `threads` threads.
fn product(file: &NexusFile, name: &str, rows: usize, x: &[f32], threads: usize) -> Vec<f32> {
    let mut out = vec![f32::MAX; rows];
    matvec_tensor_threads(file, name, x, &mut out, threads).unwrap();
    out
}

/// Runs `work` and tells whether a panel was used meanwhile. Another test of the same file can only add to the counter,
/// and only when the panel kernels are in use, so `false` is reliable.
fn used_a_panel(work: impl FnOnce()) -> bool {
    let before = panel_matvec_count();
    work();
    panel_matvec_count() > before
}

/// Check 1 and 2 for batches. `served(format, inputs)` says for which products a panel must have been used.
pub fn batched_products_have_the_bits_of_single_ones(
    served: impl Fn(NexusTensorDtype, usize) -> bool,
) {
    let file = open("batches");
    let mut seen = Vec::new();
    for (name, dtype, rows, cols) in matrices(&file) {
        let xs_own = inputs(64, cols);
        let mut single: Vec<Vec<u32>> = Vec::new();
        let used = used_a_panel(|| {
            single = xs_own
                .iter()
                .map(|x| bits(&product(&file, &name, rows, x, 1)))
                .collect();
        });
        assert!(
            used || !features_ok() || !served(dtype, 1),
            "{name} ({}) alone did not use a panel kernel",
            dtype.as_str()
        );
        for (x, want) in xs_own.iter().zip(&single) {
            assert_eq!(&bits(&product(&file, &name, rows, x, THREADS)), want);
        }
        for n in (1..=20).chain([33, 64]) {
            let xs: Vec<&[f32]> = xs_own[..n].iter().map(|x| x.as_slice()).collect();
            for threads in [1, THREADS] {
                let mut outs = vec![vec![f32::MAX; rows]; n];
                let used = used_a_panel(|| {
                    matvec_tensor_batch(&file, &name, &xs, &mut outs, threads).unwrap()
                });
                for (i, out) in outs.iter().enumerate() {
                    assert_eq!(
                        bits(out),
                        single[i],
                        "{name} ({}), input {i} of {n}, {threads} threads",
                        dtype.as_str()
                    );
                }
                assert!(
                    used || !features_ok() || !served(dtype, n),
                    "{name} ({}) with {n} inputs did not use a panel kernel",
                    dtype.as_str()
                );
            }
        }
        seen.push(dtype);
    }
    for kind in FORMATS {
        assert!(seen.contains(&kind), "no {} matrix", kind.as_str());
    }
}

/// Check 1 for groups: every pair of matrices with inputs of the same width, whatever their formats.
pub fn grouped_products_have_the_bits_of_single_ones() {
    let file = open("groups");
    let all = matrices(&file);
    let mut mixed = 0;
    for (i, (a, da, rows_a, cols)) in all.iter().enumerate() {
        let x = &inputs(1, *cols)[0];
        for (b, db, rows_b, cols_b) in &all[i + 1..] {
            if cols_b != cols {
                continue;
            }
            let (mut out_a, mut out_b) = (vec![f32::MAX; *rows_a], vec![f32::MAX; *rows_b]);
            let ran = matvec_tensor_group_threads(
                &file,
                &[a, b],
                x,
                &mut [&mut out_a, &mut out_b],
                THREADS,
                0,
            )
            .unwrap();
            assert!(ran, "{a} and {b} did not run as a group");
            assert_eq!(bits(&out_a), bits(&product(&file, a, *rows_a, x, 1)));
            assert_eq!(bits(&out_b), bits(&product(&file, b, *rows_b, x, 1)));
            mixed += usize::from(da != db);
        }
    }
    assert!(mixed > 0, "no group with two formats");
}

/// Check 4: `compare(format, product, default)` for one input and every matrix. `default` comes from the kernels that
/// run without the switches.
pub fn against_the_default_kernels(compare: impl Fn(NexusTensorDtype, &[f32], &[f32])) {
    if !features_ok() {
        return; // the switches have no effect here
    }
    let file = open("default");
    for (name, dtype, rows, cols) in matrices(&file) {
        let entry = file.tensor_entry(&name).unwrap();
        let data = file.tensor_bytes(entry).unwrap();
        let x = &inputs(1, cols)[0];
        let mut want = vec![0.0f32; rows];
        match dtype {
            NexusTensorDtype::Q4_K => matvec_q4_k(rows, cols, data, x, &mut want),
            NexusTensorDtype::Q5_K => matvec_q5_k(rows, cols, data, x, &mut want),
            NexusTensorDtype::Q6_K => matvec_q6_k(rows, cols, data, x, &mut want),
            NexusTensorDtype::Q8_0 => {
                q8_with_mode(CpuKernelMode::Exact, rows, cols, data, x, &mut want).unwrap()
            }
            _ => continue,
        }
        .unwrap();
        compare(dtype, &product(&file, &name, rows, x, THREADS), &want);
    }
}

/// Check 3: blocks of several sizes give full panels, uneven panels and a single token at the end.
pub fn a_prompt_in_blocks_gives_the_logits_of_one_token_at_a_time() {
    let engine = NexusEngine::from_direct_file(open("prompt"), None).unwrap();
    let vocab = engine.manifest().architecture.vocab_size as u32;
    let prompt: Vec<u32> = (0..41u32).map(|i| (i * 37 + 5) % vocab).collect();

    let mut state = engine.new_state().unwrap();
    let alone: Vec<Vec<u32>> = prompt
        .iter()
        .enumerate()
        .map(|(pos, &token)| bits(&engine.forward_token(token, pos, &mut state).unwrap()))
        .collect();

    for block in [2usize, 5, 8, 13, 40] {
        let mut state = engine.new_state().unwrap();
        let mut got = Vec::new();
        let used = used_a_panel(|| {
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
        });
        assert_eq!(got, alone, "blocks of {block}");
        assert!(
            used || !features_ok(),
            "blocks of {block}: no panel kernel was used"
        );
    }
}
