// =============================================================================
// File: crates/nexus-runtime/tests/real_merge_quant.rs
// Purpose: REAL-RUN tests for workstream W3 of docs/qa/real-run-test-plan.md
//          (quantize, LoRA-merge equivalence, fidelity gate, reproducibility).
//          TEST TOOLING: not shipped, not read by product code.
// Inputs:  Real checkpoints fetched by scripts/real/fetch_models.py under
//          $NEXUS_REAL_MODELS (default ~/.cache/nexus-real-models). When the
//          model folder is absent a test prints "SKIPPED: <reason>" and
//          passes vacuously; the run record must show the skip (never count a
//          skip as a pass).
// Outputs: One JSON line per measurement on stdout ("RR-W3 {...}") so the
//          HistoryTest recorder can archive the numbers.
// Trust boundary: model files are untrusted bytes read through the product's
//          own safe readers; the temp directory is private to the process.
// Security controls: no network, no unsafe, no unpickling (CWE-502); outputs
//          go to a std::env::temp_dir() sub-folder removed on success
//          (CWE-377 avoided by a process-id + name path under a fresh dir).
// Dependencies: nexus-ollama (compiler under test), nexus-runtime (adapters,
//          fidelity gate, QA gate), serde_json (already a runtime dependency).
// =============================================================================

use std::path::PathBuf;

use nexus_ollama::{
    compile_auto_format, CompileOptions, NexusFile, OutputContainerFormat, QuantPolicy,
    SafetensorsModel,
};

/// Folder holding the pinned real models (outside the Git work tree).
fn models_root() -> PathBuf {
    if let Ok(p) = std::env::var("NEXUS_REAL_MODELS") {
        return PathBuf::from(p);
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".cache/nexus-real-models")
}

/// Returns the SmolLM2 instruct checkpoint or prints a SKIPPED line.
fn smollm2_instruct() -> Option<PathBuf> {
    let p = models_root().join("smollm2-135m-instruct/model.safetensors");
    if p.exists() {
        Some(p)
    } else {
        println!(
            "SKIPPED: {} not present (run scripts/real/fetch_models.py)",
            p.display()
        );
        None
    }
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rr_w3_{}_{}", name, std::process::id()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d
}

fn cosine_and_rel_mse(a: &[f32], b: &[f32]) -> (f64, f64) {
    let (mut dot, mut na, mut nb, mut se) = (0f64, 0f64, 0f64, 0f64);
    for (x, y) in a.iter().zip(b) {
        let (x, y) = (*x as f64, *y as f64);
        dot += x * y;
        na += x * x;
        nb += y * y;
        se += (x - y) * (x - y);
    }
    let cos = if na == 0.0 && nb == 0.0 {
        1.0
    } else {
        dot / (na.sqrt() * nb.sqrt() + 1e-30)
    };
    (cos, se / (na + 1e-30))
}

/// Maps a canonical `.nexus` tensor name back to the HF safetensors name.
fn hf_name(n: &str) -> String {
    match n {
        "token_embd.weight" => "model.embed_tokens.weight".to_string(),
        "output_norm.weight" => "model.norm.weight".to_string(),
        _ => {
            let n = n
                .replace(".attn.", ".self_attn.")
                .replace("attn_norm", "input_layernorm")
                .replace("ffn_norm", "post_attention_layernorm");
            format!("model.{n}")
        }
    }
}

fn sha256_file(p: &std::path::Path) -> String {
    use sha2::{Digest, Sha256};
    let mut f = std::fs::File::open(p).unwrap();
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h).unwrap();
    format!("{:x}", h.finalize())
}

fn compile(src: &std::path::Path, out: &std::path::Path, policy: QuantPolicy) {
    let opts = CompileOptions {
        policy,
        group_size: 128,
        verify_digest: false,
    };
    compile_auto_format(
        src.to_str().unwrap(),
        None,
        out,
        &opts,
        OutputContainerFormat::NexusV1,
    )
    .expect("compile");
}

/// Mean per-tensor cosine over every 2-D weight tensor, source vs compiled.
fn quant_fidelity(policy: QuantPolicy, label: &str) -> (f64, f64, f64, usize) {
    let src = smollm2_instruct().unwrap();
    let dir = scratch(label);
    let out = dir.join("m.nexus");
    compile(&src, &out, policy);
    let st = SafetensorsModel::open(&src).unwrap();
    let nx = NexusFile::open(&out).unwrap();
    let names: Vec<String> = nx
        .manifest()
        .tensors
        .iter()
        .map(|t| t.name.clone())
        .collect();
    let (mut sum_cos, mut worst, mut sum_mse, mut n) = (0f64, 1f64, 0f64, 0usize);
    for name in &names {
        let hf = hf_name(name);
        let info = st
            .tensor_info(&hf)
            .unwrap_or_else(|| panic!("no source tensor for {name} ({hf})"));
        if info.shape.len() != 2 {
            continue;
        }
        let a = st.read_tensor_f32(&hf).unwrap();
        let b = nx.read_tensor_f32(name).unwrap();
        assert_eq!(a.len(), b.len(), "{name}: element count changed");
        let (c, m) = cosine_and_rel_mse(&a, &b);
        sum_cos += c;
        sum_mse += m;
        worst = worst.min(c);
        n += 1;
    }
    assert!(n > 0, "no 2-D tensors were compared: the mapping is wrong");
    let size = std::fs::metadata(&out).unwrap().len();
    println!(
        "RR-W3 {{\"policy\":\"{label}\",\"tensors\":{n},\"mean_cosine\":{:.6},\"worst_cosine\":{:.6},\"mean_rel_mse\":{:.3e},\"bytes\":{size}}}",
        sum_cos / n as f64, worst, sum_mse / n as f64
    );
    let _ = std::fs::remove_dir_all(&dir);
    (sum_cos / n as f64, worst, sum_mse / n as f64, n)
}

// RR-W3-010: q8_0 of a real model stays within the registry threshold (0.999).
#[test]
fn rr_w3_010_q8_0_meets_registry_threshold() {
    if smollm2_instruct().is_none() {
        return;
    }
    let (mean, _worst, _mse, n) = quant_fidelity(QuantPolicy::Q8_0, "q8_0");
    assert!(n > 100, "expected many 2-D tensors, got {n}");
    let v = nexus_runtime::fidelity_gate::evaluate("q8_0", Some(mean), None).unwrap();
    assert!(v.committable(), "q8_0 held by the gate: {v:?}");
}

// RR-W3-011: q4_0 meets its registry threshold (0.98).
#[test]
fn rr_w3_011_q4_0_meets_registry_threshold() {
    if smollm2_instruct().is_none() {
        return;
    }
    let (mean, _w, _m, _n) = quant_fidelity(QuantPolicy::Q4_0, "q4_0");
    let v = nexus_runtime::fidelity_gate::evaluate("q4_0", Some(mean), None).unwrap();
    assert!(v.committable(), "q4_0 held by the gate: {v:?}");
}

// RR-W3-012: f16 is near-lossless.
#[test]
fn rr_w3_012_f16_near_lossless() {
    if smollm2_instruct().is_none() {
        return;
    }
    let (mean, worst, _m, _n) = quant_fidelity(QuantPolicy::F16, "f16");
    assert!(
        mean > 0.99999 && worst > 0.9999,
        "mean {mean} worst {worst}"
    );
}

// RR-W3-013: ternary-hybrid is measured against its own threshold (0.98). The
// outcome (pass or hold) is recorded; the gate verdict must agree with the number.
#[test]
fn rr_w3_013_ternary_hybrid_verdict_matches_measurement() {
    if smollm2_instruct().is_none() {
        return;
    }
    let (mean, _w, _m, _n) = quant_fidelity(QuantPolicy::TernaryHybrid, "ternary-hybrid");
    let v = nexus_runtime::fidelity_gate::evaluate("ternary-hybrid", Some(mean), None).unwrap();
    println!(
        "RR-W3 {{\"gate\":\"ternary-hybrid\",\"verdict\":\"{}\",\"measured\":{mean:.6}}}",
        v.verdict
    );
    assert_eq!(
        v.committable(),
        mean >= 0.98,
        "gate disagrees with the number: {v:?}"
    );
}

// RR-W3-020: QA-11-style reproducibility: two compiles of the same model with the
// same policy are bitwise identical.
#[test]
fn rr_w3_020_quantization_is_bitwise_reproducible() {
    let Some(src) = smollm2_instruct() else {
        return;
    };
    for (policy, label) in [(QuantPolicy::Q8_0, "q8_0"), (QuantPolicy::Q4_0, "q4_0")] {
        let dir = scratch(&format!("repro_{label}"));
        let (a, b) = (dir.join("a.nexus"), dir.join("b.nexus"));
        compile(&src, &a, policy);
        compile(&src, &b, policy);
        let (ha, hb) = (sha256_file(&a), sha256_file(&b));
        println!(
            "RR-W3 {{\"repro\":\"{label}\",\"sha256\":\"{ha}\",\"equal\":{}}}",
            ha == hb
        );
        assert_eq!(ha, hb, "{label}: quantization is not reproducible");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// RR-W3-030: a LoRA merged into a real base weight equals the runtime adapter
// path: (W + s*B*A) x == W x + apply_lora_delta(x), on a real q_proj tensor.
#[test]
fn rr_w3_030_lora_merge_equals_runtime_adapter() {
    let Some(src) = smollm2_instruct() else {
        return;
    };
    let st = SafetensorsModel::open(&src).unwrap();
    let name = "model.layers.0.self_attn.q_proj.weight";
    let w = st.read_tensor_f32(name).unwrap();
    let (out_dim, in_dim, rank, scale) = (576usize, 576usize, 8usize, 2.0f32);
    assert_eq!(w.len(), out_dim * in_dim);
    // Deterministic pseudo-random adapter and input (splitmix64; test data only).
    let mut s = 0x9E3779B97F4A7C15u64;
    let mut rnd = || {
        s = s.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^= z >> 31;
        ((z >> 40) as f32 / (1u64 << 24) as f32) - 0.5
    };
    let a: Vec<f32> = (0..rank * in_dim).map(|_| rnd() * 0.1).collect();
    let b: Vec<f32> = (0..out_dim * rank).map(|_| rnd() * 0.1).collect();
    let x: Vec<f32> = (0..in_dim).map(|_| rnd()).collect();
    // Merged weight W' = W + scale * B A (f64 accumulate).
    let mut wm = w.clone();
    for o in 0..out_dim {
        for i in 0..in_dim {
            let mut acc = 0f64;
            for r in 0..rank {
                acc += b[o * rank + r] as f64 * a[r * in_dim + i] as f64;
            }
            wm[o * in_dim + i] += scale * acc as f32;
        }
    }
    let matvec = |m: &[f32]| -> Vec<f32> {
        (0..out_dim)
            .map(|o| {
                (0..in_dim)
                    .map(|i| m[o * in_dim + i] as f64 * x[i] as f64)
                    .sum::<f64>() as f32
            })
            .collect()
    };
    let merged = matvec(&wm);
    let base = matvec(&w);
    let delta = nexus_runtime::adapters::apply_lora_delta(&x, &a, &b, in_dim, out_dim, rank, scale)
        .unwrap();
    let mut max_abs = 0f32;
    for o in 0..out_dim {
        max_abs = max_abs.max((merged[o] - (base[o] + delta[o])).abs());
    }
    println!("RR-W3 {{\"lora_equivalence_max_abs_diff\":{max_abs:.3e}}}");
    assert!(
        max_abs < 1e-3,
        "merged vs runtime adapter differ by {max_abs}"
    );
    // A wrong scale must be detected (the test can fail).
    let wrong =
        nexus_runtime::adapters::apply_lora_delta(&x, &a, &b, in_dim, out_dim, rank, scale * 1.01)
            .unwrap();
    let diff = (0..out_dim)
        .map(|o| (merged[o] - (base[o] + wrong[o])).abs())
        .fold(0f32, f32::max);
    assert!(
        diff > max_abs * 10.0,
        "equivalence check is not sensitive to a 1% scale error"
    );
}

// RR-W3-040: a deliberately corrupted quantization must FAIL the fidelity gate.
#[test]
fn rr_w3_040_corrupted_output_fails_gate() {
    let Some(src) = smollm2_instruct() else {
        return;
    };
    let st = SafetensorsModel::open(&src).unwrap();
    let a = st
        .read_tensor_f32("model.layers.3.mlp.down_proj.weight")
        .unwrap();
    // Corrupt: shuffle sign of every 3rd element (simulates a bad merge/convert).
    let b: Vec<f32> = a
        .iter()
        .enumerate()
        .map(|(i, v)| if i % 3 == 0 { -v } else { *v })
        .collect();
    let (cos, _) = cosine_and_rel_mse(&a, &b);
    println!("RR-W3 {{\"corrupted_cosine\":{cos:.4}}}");
    for p in ["q8_0", "q4_0", "ternary-hybrid", "ternary-all"] {
        let v = nexus_runtime::fidelity_gate::evaluate(p, Some(cos), None).unwrap();
        assert!(
            !v.committable(),
            "{p}: corrupted output (cos {cos}) was committable: {v:?}"
        );
    }
    // Missing measurement must hold, never pass.
    let v = nexus_runtime::fidelity_gate::evaluate("q8_0", None, None).unwrap();
    assert!(!v.committable(), "missing fidelity must not pass: {v:?}");
}
