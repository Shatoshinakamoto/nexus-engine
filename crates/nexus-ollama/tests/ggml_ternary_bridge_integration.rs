// =============================================================================
// File: crates/nexus-ollama/tests/ggml_ternary_bridge_integration.rs
// Security: NIST SP 800-53 SI-10, OWASP ASVS L2 V5.1, CWE-20, CWE-125, CWE-190.
// Purpose: Integration tests for `UNX-FMT-12` encoding registry and `UNX-FMT-13`
//          lossless GGML `TQ1_0`/`TQ2_0` <-> NEXUS `GroupedTernaryMatrix` bridge.
// =============================================================================

use nexus_ollama::{
    dequantize, describe_encoding, quantize_tq1_0, quantize_tq2_0, transcode_ggml_ternary_to_nexus,
    transcode_nexus_to_ggml_ternary, EncodingSizeClass, GgmlType,
};

#[test]
fn tq1_0_and_tq2_0_bridge_executes_identical_matvec_as_dequantized_ggml() {
    let rows = 4usize;
    let cols = 256usize;
    let mut weights = vec![0.0f32; rows * cols];
    for r in 0..rows {
        let scale = (r as f32 + 1.0) * 0.25;
        for c in 0..cols {
            let trit = ((r * 19 + c * 11 + 2) % 3) as i32 - 1;
            weights[r * cols + c] = (trit as f32) * scale;
        }
    }
    let input: Vec<f32> = (0..cols).map(|i| ((i as f32) * 0.13).sin()).collect();

    for ty in [GgmlType::TQ1_0, GgmlType::TQ2_0] {
        let raw = match ty {
            GgmlType::TQ1_0 => quantize_tq1_0(&weights).unwrap(),
            GgmlType::TQ2_0 => quantize_tq2_0(&weights).unwrap(),
            _ => unreachable!(),
        };
        let deq = dequantize(ty, &raw, rows * cols).unwrap();
        let (nx, rep) = transcode_ggml_ternary_to_nexus(ty, &raw, rows, cols, 128).unwrap();
        assert!(rep.is_exact_lossless);

        let mut y_nx = vec![0.0f32; rows];
        nx.matmul(&input, &mut y_nx).unwrap();
        for (r, &actual) in y_nx.iter().enumerate() {
            let expected: f32 = deq[r * cols..(r + 1) * cols]
                .iter()
                .zip(&input)
                .map(|(w, x)| w * x)
                .sum();
            assert!(
                (actual - expected).abs() < 1e-4,
                "{}: row {r} matvec mismatch {actual} vs {expected}",
                ty.name()
            );
        }

        let (back, rep_back) = transcode_nexus_to_ggml_ternary(&nx, ty, true).unwrap();
        assert!(rep_back.is_exact_lossless);
        assert_eq!(back, raw);
    }
}

#[test]
fn encoding_size_classes_cover_ggml_nexus_and_foreign_codecs() {
    assert_eq!(
        describe_encoding("TQ1_0").size_class,
        EncodingSizeClass::SmallSub2Bit
    );
    assert_eq!(
        describe_encoding("Q4_K").size_class,
        EncodingSizeClass::Small4Bit
    );
    assert_eq!(
        describe_encoding("Q6_K").size_class,
        EncodingSizeClass::Balanced5To6Bit
    );
    assert_eq!(
        describe_encoding("Q8_0").size_class,
        EncodingSizeClass::Large8Bit
    );
    assert_eq!(
        describe_encoding("BF16").size_class,
        EncodingSizeClass::Full16Bit
    );
    assert_eq!(
        describe_encoding("F32").size_class,
        EncodingSizeClass::Full32BitPlus
    );
    assert_eq!(
        describe_encoding("awq:gemm-4bit").size_class,
        EncodingSizeClass::PassthroughForeign
    );
}
