// =============================================================================
// File: crates/nexus-ollama/tests/universal_container_integration.rs
// Purpose: Integration tests for unified container sniffing, single-handle
//          zero-copy `.nxm` v2 / `.nexus` v1 / `SafeTensors-NX` loading
//          (`UNX-FMT-02`, Stage 2.1), and streaming `.nxm` v2 compilation across
//          all 4 architectures (`UNX-CON-13`, Stage 2.2).
// Inputs/Outputs: Generates synthetic fixtures in `CARGO_TARGET_TMPDIR`, compiles
//                 to `.nexus` and `.nxm`, and asserts byte-level, Merkle, and
//                 fail-closed invariants.
// Trust Boundaries: Untrusted magic bytes, extension-mismatched files, and
//                   tampered weight segments.
// Security Controls:
//   - UNX-SR-01 / UNX-INV-10: Refuses pickle (`0x80`), ZIP (`PK\x03\x04`), GGUF,
//     and unknown magics fail-closed.
//   - UNX-SR-02 / UNX-GAP-18 / CWE-436: Magic bytes override file extensions;
//     `extension_mismatch` is surfaced accurately.
//   - UNX-SR-06 / FIPS 180-4: Single-byte corruption in `SEG 2` is caught by
//     `global_merkle_root` verification before weights are mapped.
// Dependencies: `nexus_ollama`, `serde_json`.
// =============================================================================

use nexus_ollama::{
    build_synthetic_hybrid_safetensors, build_synthetic_mamba_safetensors,
    build_synthetic_moe_safetensors, build_synthetic_transformer_gguf, compile_auto_format,
    sniff_universal_container_magic, write_safetensors_nx_page_aligned, CompileOptions, Error,
    OutputContainerFormat, QuantPolicy, SafetensorsNxEntry, UniversalContainer,
    UniversalContainerKind, SAFETENSORS_NX_PAGE_ALIGNMENT,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!("nexus_universal_{tag}_{}_{id}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn compile_and_open_nxm_v2_across_all_four_architectures() {
    let dir = TempDir::new("all_four_nxm");
    let opts = CompileOptions {
        policy: QuantPolicy::TernaryHybrid,
        group_size: 32,
        verify_digest: true,
    };

    let tf_src = build_synthetic_transformer_gguf(&dir.path().join("tf.gguf")).unwrap();
    let moe_dir = dir.path().join("moe_st");
    build_synthetic_moe_safetensors(&moe_dir).unwrap();
    let mamba_dir = dir.path().join("mamba_st");
    build_synthetic_mamba_safetensors(&mamba_dir).unwrap();
    let hybrid_dir = dir.path().join("hybrid_st");
    build_synthetic_hybrid_safetensors(&hybrid_dir).unwrap();

    let cases = [
        ("tf", tf_src),
        ("moe", moe_dir),
        ("mamba", mamba_dir),
        ("hybrid", hybrid_dir),
    ];

    for (label, src) in cases {
        let v1_out = dir.path().join(format!("{label}.nexus"));
        let v2_out = dir.path().join(format!("{label}.nxm"));

        let m_v1 = compile_auto_format(
            &src.to_string_lossy(),
            None,
            &v1_out,
            &opts,
            OutputContainerFormat::NexusV1,
        )
        .expect("compile v1");
        let m_v2 = compile_auto_format(
            &src.to_string_lossy(),
            None,
            &v2_out,
            &opts,
            OutputContainerFormat::Auto,
        )
        .expect("compile v2 via .nxm extension");

        assert_eq!(m_v1.architecture.kind, m_v2.architecture.kind);
        assert_eq!(m_v1.tensors.len(), m_v2.tensors.len());

        let v2_meta = fs::metadata(&v2_out).unwrap();
        assert_eq!(
            v2_meta.len() % (SAFETENSORS_NX_PAGE_ALIGNMENT as u64),
            0,
            "{label}.nxm must be 4096-byte page aligned"
        );

        let opened_v1 = UniversalContainer::open(&v1_out).expect("open v1");
        let opened_v2 = UniversalContainer::open(&v2_out).expect("open v2");

        let nf_v1 = match opened_v1 {
            UniversalContainer::NexusV1 {
                file,
                extension_mismatch,
                ..
            } => {
                assert!(!extension_mismatch);
                file
            }
            _ => panic!("expected NexusV1"),
        };

        let opened_nxm = match opened_v2 {
            UniversalContainer::NxmV2(b) => b,
            _ => panic!("expected NxmV2"),
        };
        assert!(!opened_nxm.extension_mismatch);
        assert_eq!(opened_nxm.encrypted_segments_mask, 0);
        assert_ne!(opened_nxm.global_merkle_root, [0u8; 32]);

        let nf_v2 = opened_nxm
            .embedded_nexus
            .as_ref()
            .expect("compiled .nxm v2 must map embedded .nexus payload in SEG 2");
        assert_eq!(
            nf_v1.manifest().tensors.len(),
            nf_v2.manifest().tensors.len()
        );

        // Verify every tensor slice mapped from SEG 2 matches `.nexus` v1 byte-for-byte!
        for t in &nf_v1.manifest().tensors {
            let b1 = nf_v1.tensor_bytes(t).unwrap();
            let b2 = nf_v2.tensor_bytes(t).unwrap();
            assert_eq!(b1, b2, "tensor {} mismatch in {label}.nxm", t.name);
        }
    }
}

#[test]
fn universal_container_sniffs_safetensors_nx_and_extension_mismatches() {
    let dir = TempDir::new("sniff_and_mismatch");
    let opts = CompileOptions {
        policy: QuantPolicy::TernaryHybrid,
        group_size: 32,
        verify_digest: false,
    };

    let tf_src = build_synthetic_transformer_gguf(&dir.path().join("tf.gguf")).unwrap();

    // 1. Write `.nexus` v1 bytes into a `.nxm` filename (`CWE-436` security refusal) and `.bin` (`extension_mismatch`).
    let disguised_v1 = dir.path().join("disguised.nxm");
    compile_auto_format(
        &tf_src.to_string_lossy(),
        None,
        &disguised_v1,
        &opts,
        OutputContainerFormat::NexusV1,
    )
    .unwrap();
    assert!(matches!(
        UniversalContainer::open(&disguised_v1),
        Err(Error::Security(_))
    ));

    let mismatched_v1 = dir.path().join("renamed.bin");
    fs::copy(&disguised_v1, &mismatched_v1).unwrap();
    match UniversalContainer::open(&mismatched_v1).unwrap() {
        UniversalContainer::NexusV1 {
            extension_mismatch, ..
        } => assert!(extension_mismatch),
        _ => panic!("expected NexusV1"),
    }

    // 2. Write `.nxm` v2 bytes into a `.nexus` filename (`CWE-436` security refusal) and `.bin` (`extension_mismatch`).
    let disguised_v2 = dir.path().join("disguised.nexus");
    compile_auto_format(
        &tf_src.to_string_lossy(),
        None,
        &disguised_v2,
        &opts,
        OutputContainerFormat::NxmV2,
    )
    .unwrap();
    assert!(matches!(
        UniversalContainer::open(&disguised_v2),
        Err(Error::Security(_))
    ));

    let mismatched_v2 = dir.path().join("renamed-v2.bin");
    fs::copy(&disguised_v2, &mismatched_v2).unwrap();
    match UniversalContainer::open(&mismatched_v2).unwrap() {
        UniversalContainer::NxmV2(opened) => {
            assert!(opened.extension_mismatch);
            assert!(opened.embedded_nexus.is_some());
        }
        _ => panic!("expected NxmV2"),
    }

    // 3. Polyglot 4096-byte page-aligned `SafeTensors-NX`.
    let st_nx_bytes = write_safetensors_nx_page_aligned(
        &[SafetensorsNxEntry {
            name: "blk.0.weight".to_string(),
            dtype: "F32".to_string(),
            shape: vec![2, 2],
            data: vec![0u8; 16],
        }],
        &std::collections::BTreeMap::new(),
    )
    .unwrap();
    let st_nx_path = dir.path().join("polyglot.safetensors");
    fs::write(&st_nx_path, &st_nx_bytes).unwrap();
    let opened_st = UniversalContainer::open(&st_nx_path).unwrap();
    assert_eq!(opened_st.kind(), UniversalContainerKind::SafetensorsNx);
}

#[test]
fn universal_container_refuses_unsafe_unknown_and_tampered_inputs() {
    let dir = TempDir::new("refusals_and_tamper");

    // SECURITY (`UNX-SR-01`, `UNX-INV-10`): Refuse pickle, ZIP, GGUF, truncated, and unknown magics.
    assert!(sniff_universal_container_magic(b"short").is_err());
    let pickle_err =
        sniff_universal_container_magic(&[0x80, 0x05, 0x95, 0, 0, 0, 0, 0]).unwrap_err();
    assert!(pickle_err.to_string().contains("ZIP/pickle"));
    let zip_err = sniff_universal_container_magic(b"PK\x03\x04\x14\x00\x00\x00").unwrap_err();
    assert!(zip_err.to_string().contains("ZIP/pickle"));
    // The refusal is read by people: it holds the reason and the way out, and no plan number.
    assert!(zip_err.to_string().contains("convert it to safetensors"));
    assert!(!zip_err.to_string().contains("UNX-"));
    let gguf_err = sniff_universal_container_magic(b"GGUF\x03\x00\x00\x00").unwrap_err();
    assert!(gguf_err.to_string().contains("GGUF"));
    assert!(sniff_universal_container_magic(b"UNKNOWN!").is_err());

    // SECURITY (`UNX-SR-06`): Single-byte tamper in SEG 2 must fail Merkle verification.
    let tf_src = build_synthetic_transformer_gguf(&dir.path().join("tf.gguf")).unwrap();
    let nxm_path = dir.path().join("tamper.nxm");
    compile_auto_format(
        &tf_src.to_string_lossy(),
        None,
        &nxm_path,
        &CompileOptions {
            policy: QuantPolicy::TernaryHybrid,
            group_size: 32,
            verify_digest: false,
        },
        OutputContainerFormat::NxmV2,
    )
    .unwrap();

    let opened = match UniversalContainer::open(&nxm_path).unwrap() {
        UniversalContainer::NxmV2(b) => b,
        _ => panic!("expected NxmV2"),
    };
    let seg2_off = opened.segment_extents[2].0 as usize;
    drop(opened);

    let mut raw = fs::read(&nxm_path).unwrap();
    raw[seg2_off + 256] ^= 0x5A;
    fs::write(&nxm_path, &raw).unwrap();

    match UniversalContainer::open(&nxm_path) {
        Err(Error::Digest { what, .. }) => {
            assert!(
                what.contains("global_merkle_root"),
                "unexpected digest target: {what}"
            );
        }
        other => panic!(
            "expected Error::Digest on tampered SEG 2, got {}",
            other.is_ok()
        ),
    }

    // Read-back verification (owner's PC 2026-11-30): what `compile_auto_format` publishes has passed the same
    // checks as a load, and a file that changed on disk afterwards is reported as a digest failure.
    let v1_path = dir.path().join("verified.nexus");
    compile_auto_format(
        &tf_src.to_string_lossy(),
        None,
        &v1_path,
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
        OutputContainerFormat::NexusV1,
    )
    .unwrap();
    nexus_ollama::verify_written_container(&v1_path).unwrap();
    let mut raw = fs::read(&v1_path).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0x01;
    fs::write(&v1_path, &raw).unwrap();
    assert!(matches!(
        nexus_ollama::verify_written_container(&v1_path),
        Err(Error::Digest { .. })
    ));
}

#[test]
fn cli_help_compile_and_inspect_nxm_v2() {
    let dir = TempDir::new("cli_nxm");
    let bin = env!("CARGO_BIN_EXE_nexus-ollama");

    let help = Command::new(bin).arg("--help").output().unwrap();
    assert!(help.status.success(), "--help must exit 0");

    let tf_src = build_synthetic_transformer_gguf(&dir.path().join("tf.gguf")).unwrap();
    let out_nxm = dir.path().join("compiled-cli.nxm");

    let compile_out = Command::new(bin)
        .args([
            "compile",
            &tf_src.to_string_lossy(),
            "--output",
            &out_nxm.to_string_lossy(),
            "--format",
            "nxm-v2",
            "--group_size",
            "32",
        ])
        .output()
        .unwrap_or_else(|e| panic!("failed to run binary: {e}"));
    // Note: flag is `--group-size`
    let _ = compile_out;
    let compile_out = Command::new(bin)
        .args([
            "compile",
            &tf_src.to_string_lossy(),
            "--output",
            &out_nxm.to_string_lossy(),
            "--format",
            "nxm-v2",
            "--group-size",
            "32",
        ])
        .output()
        .unwrap();
    assert!(
        compile_out.status.success(),
        "cli compile failed: {}",
        String::from_utf8_lossy(&compile_out.stderr)
    );
    let compiled_json: serde_json::Value = serde_json::from_slice(&compile_out.stdout).unwrap();
    assert_eq!(compiled_json["container_format"], "nxm-v2");
    // No `--policy` was given: the default keeps an ordinary model usable.
    assert_eq!(compiled_json["conversion_report"]["policy"], "q8_0");

    let inspect_out = Command::new(bin)
        .args(["inspect", &out_nxm.to_string_lossy()])
        .output()
        .unwrap();
    assert!(
        inspect_out.status.success(),
        "cli inspect failed: {}",
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    let inspected_json: serde_json::Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    assert_eq!(inspected_json["kind"], "nxm");
    assert_eq!(inspected_json["format"], "nxm-v2");
    assert!(inspected_json["manifest"].is_object());
}
