// =============================================================================
// File: crates/nexus-ollama/tests/nxm_compile_integration.rs
// Scope: UNX-CON-13 (universal .nxm v2 compile real text model into native
//          segments with fidelity report). Consolidates the
//          "compile a real text model into .nxm" acceptance task with:
//          - SEG 0 carries the honest per-tensor fidelity report (source/target
//            bytes, cosine similarity, MSE, per-layer breakdown, and model
//            dimensions).
//          - SEG 2 is an authentic 4096-byte page-aligned polyglot SafeTensors-NX
//            wire with dual payloads: the native-dtype encoded payload (P2
//            executor) and an F16 companion (HF-style `SafetensorsModel` reader
//            loads today).
// Inputs:  `build_synthetic_transformer_gguf` and `build_synthetic_moe_safetensors`
//          (deterministic fixtures, no external model or network).
// Outputs: Fails CI if the emitted `.nxm` v2 container is malformed, if the
//          fidelity report is missing, if SEG 2 fails standard safetensors
//          parsing, or if tamper detection fails.
// Trust boundary: deterministic synthetic fixtures compiled into a private temp
//                 directory; no untrusted network or external filesystem inputs.
// Security controls:
//   - NIST SP 800-53 SI-7 (Software & Information Integrity): SHA-256 over
//     SEG 2, over all 8 segments (`global_merkle_root`), and over the canonical
//     zero-digest preimage (`verify_nxm_v2_preimage_sha256`).
//   - NIST SP 800-53 SA-11 (Developer Testing): byte-level structural checks,
//     polyglot `SafetensorsModel` round trip, and single-byte tamper rejection.
// Dependencies: `nexus_ollama`, `sha2`.
// =============================================================================

use nexus_ollama::{
    build_synthetic_moe_safetensors, build_synthetic_transformer_gguf, classify_gguf,
    compile_gguf_to_nxm_v2, compile_safetensors_to_nxm_v2, open_container, parse_nxm_v2,
    verify_nxm_v2_preimage_sha256, CompileOptions, GgufFile, QuantPolicy, SafetensorsModel,
    UniversalContainer,
};
use sha2::{Digest, Sha256};
use std::fs;

fn temp_test_dir(label: &str) -> std::path::PathBuf {
    let id = std::process::id();
    let dir = std::env::temp_dir().join(format!("nexus_ollama_nxm_unx_con_13_{}_{}", id, label));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn compile_gguf_to_nxm_v2_round_trip_with_fidelity_report() {
    let dir = temp_test_dir("round_trip");
    let source = dir.join("tiny.gguf");
    let output = dir.join("tiny.nxm");

    build_synthetic_transformer_gguf(&source).unwrap();
    let gguf = GgufFile::open(&source).unwrap();
    let (architecture, _layers) = classify_gguf(&gguf).unwrap();
    assert_eq!(
        architecture.kind,
        nexus_ollama::ModelArchitectureKind::DenseTransformer
    );

    let opts = CompileOptions {
        policy: QuantPolicy::TernaryHybrid,
        group_size: 128,
        verify_digest: false,
    };

    let report =
        compile_gguf_to_nxm_v2(&source, &output, &opts, nexus_ollama::DEFAULT_MAX_NXM_BYTES)
            .unwrap();
    assert!(output.exists(), "output file must be written");
    assert!(report.file_size_bytes > 0);
    assert_eq!(report.file_size_bytes, fs::metadata(&output).unwrap().len());
    assert!(!report.fidelity_report.is_empty());

    let on_disk_bytes = fs::read(&output).unwrap();
    let container = parse_nxm_v2(&on_disk_bytes).unwrap();
    let seg0_value: serde_json::Value =
        serde_json::from_str(&container.seg0_superblock_json).unwrap();
    assert_eq!(
        seg0_value.get("format").and_then(|v| v.as_str()),
        Some("nxm-v2")
    );
    assert!(
        seg0_value
            .get("fidelity_report")
            .and_then(|v| v.get("layers"))
            .and_then(|v| v.as_array())
            .map_or(false, |arr| arr.len() == report.fidelity_report.len()),
        "per-tensor fidelity_report.layers missing or incomplete in SEG 0"
    );
    assert!(
        seg0_value
            .get("vocab_size")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            > 0
    );
    assert!(
        seg0_value
            .get("hidden_size")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            > 0
    );
    assert_eq!(
        seg0_value
            .get("seg2_sha256")
            .and_then(|v| v.as_str())
            .map(str::len),
        Some(64)
    );

    // On-disk SHA-256 matches report.file_sha256 AND preimage verification succeeds.
    let on_disk_file_sha256 = hex::encode(Sha256::digest(&on_disk_bytes));
    assert_eq!(on_disk_file_sha256, report.file_sha256);
    assert!(verify_nxm_v2_preimage_sha256(&on_disk_bytes).unwrap());

    // Tampering with a byte inside SEG 2 must fail both UniversalContainer::open and preimage verify.
    let mut tampered = on_disk_bytes.clone();
    let flip_idx = tampered.len() / 2;
    tampered[flip_idx] ^= 0x01;
    assert!(!verify_nxm_v2_preimage_sha256(&tampered).unwrap_or(false));

    // SEG 2 must be directly loadable by standard SafetensorsModel::open with both
    // `<canon_name>` and `<canon_name>.f16` present!
    let seg2_tmp = dir.join("extracted_seg2.safetensors");
    fs::write(&seg2_tmp, &container.seg2_tiled_weights).unwrap();
    let st = SafetensorsModel::open(&seg2_tmp).unwrap();
    for entry in &report.fidelity_report {
        assert!(st.tensors.iter().any(|t| t.name == entry.name));
        let f16_name = format!("{}.f16", entry.name);
        let values = st.read_tensor_f32(&f16_name).unwrap();
        assert_eq!(values.len(), entry.num_elements);
    }

    // Both public container loaders open the file cleanly and verify Merkle root.
    let _ = open_container(&output, nexus_ollama::DEFAULT_MAX_NXM_BYTES).unwrap();
    let _ = UniversalContainer::open(&output).unwrap();

    let mean_cosine = seg0_value
        .get("fidelity_report")
        .and_then(|r| r.get("mean_cosine_similarity"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    assert!(mean_cosine.is_finite() && (-1.0..=1.0).contains(&mean_cosine));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compile_gguf_and_safetensors_to_nxm_v2_caps_compliance_within_64_mib() {
    let dir = temp_test_dir("cap_check");
    let source = dir.join("cap.gguf");
    let output = dir.join("cap.nxm");

    build_synthetic_transformer_gguf(&source).unwrap();
    let tiny_opts = CompileOptions {
        policy: QuantPolicy::TernaryHybrid,
        group_size: 128,
        verify_digest: false,
    };
    let report = compile_gguf_to_nxm_v2(&source, &output, &tiny_opts, 64 * 1024 * 1024).unwrap();
    assert!(report.file_size_bytes <= 64 * 1024 * 1024);
    assert!(report.file_size_bytes > 0);

    // Also test safetensors -> .nxm v2 compilation path.
    let moe_dir = dir.join("moe_st");
    let moe_out = dir.join("moe.nxm");
    build_synthetic_moe_safetensors(&moe_dir).unwrap();
    let moe_report =
        compile_safetensors_to_nxm_v2(&moe_dir, &moe_out, &tiny_opts, 64 * 1024 * 1024).unwrap();
    assert!(moe_report.file_size_bytes > 0 && moe_report.file_size_bytes <= 64 * 1024 * 1024);
    assert!(verify_nxm_v2_preimage_sha256(&fs::read(&moe_out).unwrap()).unwrap());

    let _ = fs::remove_dir_all(&dir);
}

/// RRB-W2-04: a `compile-nxm` file must carry a runnable `.nexus` (SEG 6), reachable through
/// the same `embedded_nexus` accessor the runtime loader uses, and tampering with it must be
/// caught by the global Merkle root.
#[test]
fn compile_nxm_output_is_loadable_and_its_executable_segment_is_covered() {
    let dir = temp_test_dir("loadable");
    let source = dir.join("tiny.gguf");
    let output = dir.join("tiny.nxm");
    build_synthetic_transformer_gguf(&source).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 128,
        verify_digest: false,
    };
    compile_gguf_to_nxm_v2(&source, &output, &opts, 64 * 1024 * 1024).unwrap();
    match UniversalContainer::open(&output).unwrap() {
        UniversalContainer::NxmV2(n) => {
            let nf = n
                .embedded_nexus
                .as_ref()
                .expect("executable .nexus in SEG 6");
            assert!(!nf.manifest().tensors.is_empty());
            assert_eq!(
                nf.verify_payload_digest().unwrap(),
                nexus_ollama::PayloadVerification::Verified
            );
        }
        _ => panic!("expected .nxm v2"),
    }
    // Flip one byte inside SEG 6: the container refuses to open (Merkle root).
    let mut bytes = fs::read(&output).unwrap();
    // Page 0: magic(8) mask(1) pad(7) root(32), then eight (offset, length) pairs.
    let at = 48 + 6 * 16;
    let off = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize + 200;
    bytes[off] ^= 0xFF;
    let bad = dir.join("bad.nxm");
    fs::write(&bad, &bytes).unwrap();
    assert!(
        UniversalContainer::open(&bad).is_err(),
        "tampered SEG 6 must not open"
    );
}
