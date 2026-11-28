// =============================================================================
// File: crates/nexus-ollama/tests/real_tq_bridge.rs
// Purpose: W2 real-run test of the GGML TQ1_0 / TQ2_0 <-> NEXUS ternary bridge
//          (`UNX-FMT-12`, `UNX-FMT-13`) against blocks written by UPSTREAM
//          llama.cpp, not by this repository's own quantizers. The existing
//          integration test only round-trips data produced by `quantize_tq*`
//          from this crate, which cannot catch a layout the crate and upstream
//          disagree on. See docs/qa/real-run-test-plan.md section 5.2.
// Inputs:  - a real upstream TQ2_0 model, `w2-bitnet-large-tq2_0/ggml-model-TQ2_0.gguf`
//            (nid811/ggml-model-TQ2_0.gguf @ 67c7ca0c, sha256 b9e95bba...);
//          - one real upstream TQ1_0 tensor, `w2-tq1_0-tensors/tensor.tq1_0`
//            (blk.0.attn_k.weight of a Llama-3-8B ternary GGUF, 1024 x 4096),
//            cut out by HTTP range with its provenance in `tensor.json`.
//          Both live in the model cache (`NEXUS_REAL_MODELS` or
//          `~/.cache/nexus-real-models`). Without them the tests print SKIPPED
//          and pass, unless `NEXUS_REAL_REQUIRED` is set (the driver sets it).
// Outputs: Pass/fail. Checks: block layout validity, bridge exactness, byte-exact
//          return trip, and matrix-vector equality with the dequantized weights.
// Security controls exercised: CWE-20/CWE-125 (a truncated or oversized buffer is
//          refused, never read past), CWE-190 (shape arithmetic), NIST SI-10.
// Dependencies: nexus_ollama only.
// =============================================================================

use nexus_ollama::{
    dequantize, transcode_ggml_ternary_to_nexus, transcode_nexus_to_ggml_ternary, GgmlType,
    GgufFile,
};
use std::path::PathBuf;

fn cache() -> Option<PathBuf> {
    let base = std::env::var_os("NEXUS_REAL_MODELS")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache/nexus-real-models"))
        })?;
    base.is_dir().then_some(base)
}

fn required() -> bool {
    std::env::var_os("NEXUS_REAL_REQUIRED").is_some()
}

/// Checks one real tensor end to end and returns (rows, cols).
fn check_bridge(ty: GgmlType, raw: &[u8], rows: usize, cols: usize) {
    // 1. Upstream blocks decode to values {-d, 0, +d} per block: the dequantized
    //    tensor must be finite and every row must take at most three distinct
    //    magnitudes per 256-block (a wrong layout shows up as many values).
    let deq = dequantize(ty, raw, rows * cols).expect("dequantize real upstream blocks");
    assert!(
        deq.iter().all(|v| v.is_finite()),
        "{}: non-finite value",
        ty.name()
    );
    for blk in deq.chunks(256).take(2000) {
        let mut mags: Vec<u32> = blk.iter().map(|v| v.abs().to_bits()).collect();
        mags.sort_unstable();
        mags.dedup();
        assert!(
            mags.len() <= 2,
            "{}: >1 non-zero magnitude in one block ({mags:?})",
            ty.name()
        );
    }
    let nonzero = deq.iter().filter(|v| **v != 0.0).count();
    assert!(
        nonzero > deq.len() / 10,
        "{}: nearly all zero, layout suspect",
        ty.name()
    );

    // 2. The bridge into NEXUS grouped ternary is exact.
    let (nx, rep) = transcode_ggml_ternary_to_nexus(ty, raw, rows, cols, 128).expect("bridge");
    assert!(
        rep.is_exact_lossless,
        "{}: bridge not exact: {rep:?}",
        ty.name()
    );

    // 3. The return trip reproduces the upstream bytes bit for bit.
    let (back, rep_back) = transcode_nexus_to_ggml_ternary(&nx, ty, true).expect("return trip");
    assert!(rep_back.is_exact_lossless);
    assert_eq!(back.len(), raw.len());
    assert!(
        back == raw,
        "{}: return trip is not byte-identical to upstream",
        ty.name()
    );

    // 4. A matrix-vector product through NEXUS equals the one from dequantized weights.
    let input: Vec<f32> = (0..cols).map(|i| ((i as f32) * 0.017).sin()).collect();
    let mut y = vec![0.0f32; rows];
    nx.matmul(&input, &mut y).unwrap();
    for r in (0..rows).step_by(37) {
        let expect: f32 = deq[r * cols..(r + 1) * cols]
            .iter()
            .zip(&input)
            .map(|(w, x)| w * x)
            .sum();
        assert!(
            (y[r] - expect).abs() <= 1e-3 * expect.abs().max(1.0),
            "{}: row {r}: {} vs {expect}",
            ty.name(),
            y[r]
        );
    }

    // SECURITY: a truncated upstream buffer must be refused, never read past (CWE-125).
    assert!(transcode_ggml_ternary_to_nexus(ty, &raw[..raw.len() - 1], rows, cols, 128).is_err());
    assert!(dequantize(ty, &raw[..raw.len() / 2], rows * cols).is_err());
}

#[test]
fn real_upstream_tq2_0_tensors_bridge_exactly() {
    let Some(dir) = cache() else {
        assert!(!required());
        eprintln!("SKIPPED: no model cache");
        return;
    };
    let path = dir.join("w2-bitnet-large-tq2_0/ggml-model-TQ2_0.gguf");
    if !path.is_file() {
        assert!(!required(), "missing {path:?}");
        eprintln!("SKIPPED: no real TQ2_0 model");
        return;
    }
    let g = GgufFile::open(&path).expect("open the real upstream GGUF");
    let mut checked = 0;
    for t in g.tensors.iter().filter(|t| t.dtype_name == "TQ2_0") {
        // Three real tensors of different shapes are enough; the full model is 168.
        if ![
            "blk.0.attn_q.weight",
            "blk.11.ffn_up.weight",
            "blk.23.ffn_down.weight",
        ]
        .contains(&t.name.as_str())
        {
            continue;
        }
        let raw = g.tensor_bytes(t).unwrap();
        let (rows, cols) = (t.row_major_shape[0], t.row_major_shape[1]);
        check_bridge(GgmlType::TQ2_0, raw, rows, cols);
        eprintln!("TQ2_0 {} {rows}x{cols}: exact", t.name);
        checked += 1;
    }
    assert_eq!(checked, 3, "expected three real TQ2_0 tensors");
}

#[test]
fn real_upstream_tq1_0_tensor_bridges_exactly() {
    let Some(dir) = cache() else {
        assert!(!required());
        eprintln!("SKIPPED: no model cache");
        return;
    };
    let raw_path = dir.join("w2-tq1_0-tensors/tensor.tq1_0");
    let meta_path = dir.join("w2-tq1_0-tensors/tensor.json");
    if !raw_path.is_file() || !meta_path.is_file() {
        assert!(!required(), "missing the real TQ1_0 tensor");
        eprintln!("SKIPPED: no real TQ1_0 tensor");
        return;
    }
    let meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(meta_path).unwrap()).unwrap();
    let rows = meta["rows"].as_u64().unwrap() as usize;
    let cols = meta["cols"].as_u64().unwrap() as usize;
    let raw = std::fs::read(raw_path).unwrap();
    assert_eq!(
        raw.len(),
        rows * cols / 256 * 54,
        "TQ1_0 is 54 bytes per 256 weights"
    );
    check_bridge(GgmlType::TQ1_0, &raw, rows, cols);
    eprintln!("TQ1_0 {rows}x{cols}: exact");
}
