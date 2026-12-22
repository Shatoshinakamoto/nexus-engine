//! @security NIST SP 800-53 SI-10 / SI-7, OWASP ASVS L2 V5.1, CWE-20, CWE-125.
//! tests/bml1_lowbit_native.rs -- BML-1: a REAL low-bit GGUF (Q2_K, Q3_K or IQ*) loaded with its low-bit tensors kept
//! in place, against a Q8_0 transcode and an F16 transcode of the same file.
//!
//! Purpose: with `NEXUS_LOWBIT_MODEL` = a GGUF holding low-bit tensors,
//!   1. the model loads with them in place (`LowBit` dtypes in the manifest) and generates;
//!   2. its logits are compared with an F16 transcode of the same file (every weight decoded exactly, then rounded to
//!      f16: the closest reference we can hold in RAM) and with the Q8_0 transcode (which re-quantizes every weight
//!      to 8 bits); in-place must agree with F16 on every argmax and be at least as close to it as Q8_0;
//!   3. the server's own options without a switch give the same tensors as the in-place load for a file that its
//!      publisher labels `Q2_K`, and the same tensors as the Q8_0 copy for every other label;
//!   4. load time, prefill and decode speed and the bytes of tensor data each load holds are printed.
//!
//! Without the variable the test is skipped (the always-on tests are `bml1_lowbit_matvec.rs` for the kernels and
//! `bml1_default_q2k.rs` for the default).
//! `NEXUS_LOWBIT_SKIP_F16=1` skips the F16 load (large models). Security: no network; files are opened read-only
//! through the direct loader; the switches are set and cleared inside this single test function.

use nexus_ollama::{open_gguf_direct, DirectLoadOptions, GgufFile, QuantPolicy};
use nexus_runtime::direct_load::DirectLoadSettings;
use nexus_runtime::NexusEngine;
use std::time::Instant;

struct Run {
    label: &'static str,
    load_s: f64,
    prefill_s: f64,
    decode_tok_s: f64,
    tensor_bytes: u64,
    logits: Vec<Vec<f32>>,
    greedy: Vec<u32>,
    counts: std::collections::BTreeMap<String, usize>,
    /// `(name, storage type, bytes)` of every tensor, as [`server_tensors`] lists them.
    tensors: Vec<(String, &'static str, u64)>,
}

fn argmax(v: &[f32]) -> u32 {
    v.iter()
        .enumerate()
        .max_by(|a, b| a.1.total_cmp(b.1))
        .unwrap()
        .0 as u32
}

fn run(
    path: &str,
    label: &'static str,
    policy: QuantPolicy,
    native: bool,
    ids: &[u32],
    gen: usize,
) -> Run {
    // Both switches together: the low-bit tensors AND the K-quant tensors of a mixed file stay in place.
    if native {
        std::env::set_var("NEXUS_LOWBIT_NATIVE", "1");
        std::env::set_var("NEXUS_KQUANT_NATIVE", "1");
    } else {
        std::env::remove_var("NEXUS_LOWBIT_NATIVE");
        std::env::remove_var("NEXUS_KQUANT_NATIVE");
    }
    let t = Instant::now();
    let opts = DirectLoadOptions {
        transcode: policy,
        ..DirectLoadOptions::default()
    };
    let file = open_gguf_direct(std::path::Path::new(path), None, &opts).unwrap();
    let engine = NexusEngine::from_direct_file(file, None).unwrap();
    let load_s = t.elapsed().as_secs_f64();
    std::env::remove_var("NEXUS_LOWBIT_NATIVE");
    std::env::remove_var("NEXUS_KQUANT_NATIVE");
    let mut counts = std::collections::BTreeMap::new();
    let mut tensor_bytes = 0u64;
    let mut tensors = Vec::new();
    for e in &engine.manifest().tensors {
        *counts.entry(e.dtype.as_str().to_string()).or_insert(0) += 1;
        tensor_bytes = tensor_bytes.saturating_add(e.byte_len);
        tensors.push((e.name.clone(), e.dtype.as_str(), e.byte_len));
    }
    let mut st = engine.new_state().unwrap();
    let t = Instant::now();
    let logits: Vec<Vec<f32>> = ids
        .iter()
        .enumerate()
        .map(|(p, &tok)| engine.forward_token(tok, p, &mut st).unwrap())
        .collect();
    let prefill_s = t.elapsed().as_secs_f64();
    let mut next = argmax(logits.last().unwrap());
    let mut greedy = Vec::with_capacity(gen);
    let t = Instant::now();
    for i in 0..gen {
        greedy.push(next);
        let l = engine.forward_token(next, ids.len() + i, &mut st).unwrap();
        next = argmax(&l);
    }
    let decode_tok_s = gen as f64 / t.elapsed().as_secs_f64();
    eprintln!(
        "{label}: load {load_s:.1} s, tensor data {:.0} MiB, prefill {} tok {prefill_s:.2} s, decode {decode_tok_s:.2} tok/s, dtypes {counts:?}",
        tensor_bytes as f64 / 1048576.0,
        ids.len()
    );
    Run {
        label,
        load_s,
        prefill_s,
        decode_tok_s,
        tensor_bytes,
        logits,
        greedy,
        counts,
        tensors,
    }
}

/// `(name, storage type, bytes)` of every tensor the server holds for `path` when no switch is set.
fn server_tensors(path: &str) -> Vec<(String, &'static str, u64)> {
    let opts = DirectLoadSettings::default().options();
    let file = open_gguf_direct(std::path::Path::new(path), None, &opts).unwrap();
    let tensors = &file.manifest().tensors;
    tensors
        .iter()
        .map(|t| (t.name.clone(), t.dtype.as_str(), t.byte_len))
        .collect()
}

/// True when the publisher's label says that the file is a `Q2_K` one: `general.file_type` 10 (`Q2_K`) or 21
/// (`Q2_K_S`) in llama.cpp's list. The loader never reads this label, it counts the weights, so the two are independent.
fn labelled_q2k(path: &str) -> bool {
    let gguf = GgufFile::open(path).unwrap();
    let label = gguf.get_meta("general.file_type").and_then(|v| v.as_u64());
    matches!(label, Some(10 | 21))
}

/// Worst per-position max|diff| / logit range, and the number of positions whose argmax agrees.
fn compare(a: &Run, b: &Run) -> (f32, usize) {
    let mut worst = 0.0f32;
    let mut agree = 0;
    for (x, y) in a.logits.iter().zip(&b.logits) {
        let range =
            y.iter().cloned().fold(f32::MIN, f32::max) - y.iter().cloned().fold(f32::MAX, f32::min);
        let d = x
            .iter()
            .zip(y)
            .map(|(p, q)| (p - q).abs())
            .fold(0.0f32, f32::max)
            / range;
        worst = worst.max(d);
        agree += usize::from(argmax(x) == argmax(y));
    }
    eprintln!(
        "{} vs {}: worst max|diff|/range {worst:.2e}, argmax {agree}/{}, greedy tokens equal: {}",
        a.label,
        b.label,
        a.logits.len(),
        a.greedy == b.greedy
    );
    (worst, agree)
}

#[test]
fn real_lowbit_model_runs_in_place() {
    let Ok(path) = std::env::var("NEXUS_LOWBIT_MODEL") else {
        eprintln!("skipped: NEXUS_LOWBIT_MODEL not set");
        return;
    };
    let gen: usize = std::env::var("NEXUS_LOWBIT_GEN")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(32);
    let prompt = "def fibonacci(n):\n    \"\"\"Return the n-th Fibonacci number.\"\"\"\n";
    let ids = {
        let file = open_gguf_direct(
            std::path::Path::new(&path),
            None,
            &DirectLoadOptions::default(),
        )
        .unwrap();
        NexusEngine::from_direct_file(file, None)
            .unwrap()
            .prompt_token_ids(prompt)
            .unwrap()
    };
    let native = run(
        &path,
        "in-place low-bit",
        QuantPolicy::Q8_0,
        true,
        &ids,
        gen,
    );
    let lowbit: usize = native
        .counts
        .iter()
        .filter(|(k, _)| {
            matches!(
                k.as_str(),
                "Q2_K"
                    | "Q3_K"
                    | "IQ1_S"
                    | "IQ1_M"
                    | "IQ2_XXS"
                    | "IQ2_XS"
                    | "IQ2_S"
                    | "IQ3_XXS"
                    | "IQ3_S"
                    | "IQ4_XS"
            )
        })
        .map(|(_, v)| *v)
        .sum();
    assert!(
        lowbit > 0,
        "no low-bit tensor stayed in place: {:?}",
        native.counts
    );
    let q8 = run(&path, "Q8_0 transcode", QuantPolicy::Q8_0, false, &ids, gen);
    assert!(
        native.tensor_bytes < q8.tensor_bytes,
        "in place must hold fewer bytes than the Q8_0 copy"
    );
    // What the server does without a switch: the in-place load for a Q2_K file on a CPU with AVX2, else the copy.
    let in_place = labelled_q2k(&path) && nexus_ternary_kernels::mount_probe::avx2_trusted();
    let expected = if in_place { &native } else { &q8 };
    let served = server_tensors(&path);
    eprintln!("without a switch the server uses: {}", expected.label);
    assert_eq!(served, expected.tensors, "the server's default");
    let (_, agree_q8) = compare(&native, &q8);
    assert!(
        agree_q8 + 2 >= ids.len(),
        "in-place and Q8_0 disagree on too many positions"
    );
    if std::env::var("NEXUS_LOWBIT_SKIP_F16").as_deref() != Ok("1") {
        let f16 = run(
            &path,
            "F16 transcode (reference)",
            QuantPolicy::F16,
            false,
            &ids,
            gen,
        );
        let (worst_native, agree_native) = compare(&native, &f16);
        let (worst_q8, _) = compare(&q8, &f16);
        eprintln!(
            "closeness to the F16 reference: in-place {worst_native:.2e} vs Q8_0 {worst_q8:.2e}"
        );
        assert_eq!(
            agree_native,
            ids.len(),
            "in-place argmax must agree with F16 at every position"
        );
        assert!(
            worst_native <= worst_q8 * 1.05 + 1e-6,
            "in-place should be at least as close to F16 as Q8_0"
        );
    }
    eprintln!(
        "speed: in-place decode {:.2} tok/s vs Q8_0 {:.2} tok/s ({:.2}x); load {:.1} s vs {:.1} s; prefill {:.2} s vs {:.2} s; tensor data {:.0} vs {:.0} MiB ({:.2}x smaller)",
        native.decode_tok_s,
        q8.decode_tok_s,
        native.decode_tok_s / q8.decode_tok_s,
        native.load_s,
        q8.load_s,
        native.prefill_s,
        q8.prefill_s,
        native.tensor_bytes as f64 / 1048576.0,
        q8.tensor_bytes as f64 / 1048576.0,
        q8.tensor_bytes as f64 / native.tensor_bytes as f64
    );
}
