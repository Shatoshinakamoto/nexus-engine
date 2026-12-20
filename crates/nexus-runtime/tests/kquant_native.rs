//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-125.
//! tests/kquant_native.rs -- NFL-2 (opt-in, `NEXUS_KQUANT_NATIVE=1`): GGUF Q4_K / Q6_K / BF16 tensors kept in place and
//! run on the native kernels instead of being transcoded to Q8_0 at load.
//!
//! Purpose:
//!   1. (always) the kernels' block decoders equal `nexus_ollama::dequantize` (the load-time dequantiser the
//!      transcode path uses) bit for bit on random blocks, so "native" computes the same weights;
//!   2. (with `NEXUS_KQUANT_MODEL` = a GGUF holding K-quant tensors) the model loads with them in place; with every
//!      other tensor widened to F16 on both sides, its logits match a full F16 transcode (exact weights rounded to
//!      f16) closely and agree on every argmax; it is compared with the default Q8_0 transcode, and load time,
//!      prefill and decode speed are printed for each.
//!
//! `NEXUS_KQUANT_SKIP_F16=1` skips the F16 load (a 7B model at F16 does not fit a 15 GB machine).
//! Security: no network; models are opened read-only through the direct loader; the switch is set and cleared inside
//! this single test function (no other test in this binary reads it).

use nexus_ollama::{dequantize, open_gguf_direct, DirectLoadOptions, GgmlType, QuantPolicy};
use nexus_runtime::NexusEngine;
use nexus_ternary_kernels::kquant as kq;
use std::time::Instant;

fn xorshift(n: usize, seed: u64) -> Vec<u8> {
    let mut s = seed | 1;
    (0..n)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s >> 24) as u8
        })
        .collect()
}

#[test]
fn block_decoders_equal_the_load_time_dequantiser() {
    for seed in 1..40u64 {
        let mut b4 = xorshift(kq::Q4_K_BLOCK_BYTES, seed);
        // Finite, moderate f16 scales (any bit pattern is decoded identically, but NaN != NaN in the compare).
        b4[0..2].copy_from_slice(&(0x2000u16 + seed as u16 * 0x0101).to_le_bytes());
        b4[2..4].copy_from_slice(&(0x1800u16 + seed as u16 * 0x0103).to_le_bytes());
        let mut y = [0.0f32; kq::QK_K];
        kq::dequant_block_q4_k(b4.as_slice().try_into().unwrap(), &mut y);
        let want = dequantize(GgmlType::Q4_K, &b4, kq::QK_K).unwrap();
        assert!(
            y.iter().zip(&want).all(|(a, b)| a.to_bits() == b.to_bits()),
            "Q4_K seed {seed}"
        );

        let mut b6 = xorshift(kq::Q6_K_BLOCK_BYTES, seed + 100);
        b6[208..210].copy_from_slice(&(0x2000u16 + seed as u16 * 0x0101).to_le_bytes());
        kq::dequant_block_q6_k(b6.as_slice().try_into().unwrap(), &mut y);
        let want = dequantize(GgmlType::Q6_K, &b6, kq::QK_K).unwrap();
        assert!(
            y.iter().zip(&want).all(|(a, b)| a.to_bits() == b.to_bits()),
            "Q6_K seed {seed}"
        );

        let mut b5 = xorshift(kq::Q5_K_BLOCK_BYTES, seed + 300);
        b5[0..2].copy_from_slice(&(0x2000u16 + seed as u16 * 0x0101).to_le_bytes());
        b5[2..4].copy_from_slice(&(0x1800u16 + seed as u16 * 0x0103).to_le_bytes());
        kq::dequant_block_q5_k(b5.as_slice().try_into().unwrap(), &mut y);
        let want = dequantize(GgmlType::Q5_K, &b5, kq::QK_K).unwrap();
        assert!(
            y.iter().zip(&want).all(|(a, b)| a.to_bits() == b.to_bits()),
            "Q5_K seed {seed}"
        );

        let bf: Vec<u8> = xorshift(64, seed + 200)
            .chunks(2)
            .flat_map(|c| [c[0], c[1] & 0x3f])
            .collect();
        let want = dequantize(GgmlType::BF16, &bf, 32).unwrap();
        for (i, c) in bf.chunks(2).enumerate() {
            assert_eq!(
                kq::bf16_to_f32(u16::from_le_bytes([c[0], c[1]])).to_bits(),
                want[i].to_bits(),
                "BF16"
            );
        }
    }
}

struct Run {
    label: &'static str,
    load_s: f64,
    prefill_s: f64,
    decode_tok_s: f64,
    logits: Vec<Vec<f32>>,
    greedy: Vec<u32>,
    counts: std::collections::BTreeMap<String, usize>,
}

fn run(
    path: &str,
    label: &'static str,
    policy: QuantPolicy,
    native: bool,
    ids: &[u32],
    gen: usize,
) -> Run {
    if native {
        std::env::set_var("NEXUS_KQUANT_NATIVE", "1");
    } else {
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
    std::env::remove_var("NEXUS_KQUANT_NATIVE");
    let mut counts = std::collections::BTreeMap::new();
    for e in &engine.manifest().tensors {
        *counts.entry(e.dtype.as_str().to_string()).or_insert(0) += 1;
    }
    // Prefill: one token at a time, every position's logits kept (the comparison needs them all).
    let mut st = engine.new_state().unwrap();
    let t = Instant::now();
    let logits: Vec<Vec<f32>> = ids
        .iter()
        .enumerate()
        .map(|(p, &tok)| engine.forward_token(tok, p, &mut st).unwrap())
        .collect();
    let prefill_s = t.elapsed().as_secs_f64();
    // Greedy decode.
    let argmax = |v: &[f32]| {
        v.iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .unwrap()
            .0 as u32
    };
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
        "{label}: load {load_s:.1} s, prefill {} tok {prefill_s:.2} s, decode {decode_tok_s:.2} tok/s, dtypes {counts:?}",
        ids.len()
    );
    Run {
        label,
        load_s,
        prefill_s,
        decode_tok_s,
        logits,
        greedy,
        counts,
    }
}

fn compare(a: &Run, b: &Run) -> (f32, usize) {
    let argmax = |v: &[f32]| {
        v.iter()
            .enumerate()
            .max_by(|x, y| x.1.total_cmp(y.1))
            .unwrap()
            .0
    };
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
fn real_kquant_model_runs_in_place() {
    let Ok(path) = std::env::var("NEXUS_KQUANT_MODEL") else {
        eprintln!("skipped: NEXUS_KQUANT_MODEL not set");
        return;
    };
    let gen: usize = std::env::var("NEXUS_KQUANT_GEN")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(16);
    // Tokenise with a default load (the tokenizer does not depend on tensor dtypes).
    let prompt = "The capital of France is Paris. The largest planet in the solar system is";
    let ids = {
        let opts = DirectLoadOptions::default();
        let file = open_gguf_direct(std::path::Path::new(&path), None, &opts).unwrap();
        NexusEngine::from_direct_file(file, None)
            .unwrap()
            .prompt_token_ids(prompt)
            .unwrap()
    };
    let native = run(&path, "native K-quant", QuantPolicy::Q8_0, true, &ids, gen);
    let kq_tensors: usize = ["Q4_K", "Q5_K", "Q6_K", "BF16"]
        .iter()
        .map(|k| native.counts.get(*k).copied().unwrap_or(0))
        .sum();
    assert!(
        kq_tensors > 0,
        "no tensor stayed in place: {:?}",
        native.counts
    );
    let q8 = run(
        &path,
        "Q8_0 transcode (default)",
        QuantPolicy::Q8_0,
        false,
        &ids,
        gen,
    );
    assert!(
        !q8.counts.contains_key("Q4_K"),
        "default load must still transcode"
    );
    let (_, agree_q8) = compare(&native, &q8);
    assert!(
        agree_q8 + 2 >= ids.len(),
        "native and Q8_0 disagree on too many positions"
    );
    if std::env::var("NEXUS_KQUANT_SKIP_F16").as_deref() != Ok("1") {
        // Like for like: both loads widen every non-K-quant tensor (Q5_0, ...) to F16; the only difference left is
        // that F16 rounds each exact K-quant weight to f16 while native keeps it exact.
        let native_f16 = run(
            &path,
            "native K-quant, rest F16",
            QuantPolicy::F16,
            true,
            &ids,
            gen,
        );
        let f16 = run(&path, "F16 transcode", QuantPolicy::F16, false, &ids, gen);
        let (worst, agree) = compare(&native_f16, &f16);
        assert!(worst < 5e-3, "native vs F16 transcode {worst:.2e}");
        assert_eq!(agree, ids.len(), "argmax must agree at every position");
        drop((native_f16, f16));
    }
    eprintln!(
        "speed: native decode {:.2} tok/s vs Q8_0 {:.2} tok/s ({:.2}x); load {:.1} s vs {:.1} s; prefill {:.2} s vs {:.2} s",
        native.decode_tok_s,
        q8.decode_tok_s,
        native.decode_tok_s / q8.decode_tok_s,
        native.load_s,
        q8.load_s,
        native.prefill_s,
        q8.prefill_s
    );
}
