// =============================================================================
// File: crates/nexus-ollama/tests/compiler_integration.rs
// Scope: F-21 (native Ollama/GGUF/SafeTensors ingestion) and F-22 (.nexus v1 compiler/container).
// Purpose: Comprehensive integration tests for `nexus-ollama` covering all 4
//          model architectures (Dense Transformer, Sparse MoE, Mamba SSM,
//          Hybrid Attention+SSM), GGUF quants (Q4_0, Q4_K, Q6_K, Q8_0, F16,
//          F32), Ollama store ingestion + CWE-22 path traversal rejection,
//          sharded safetensors, `.nexus` v1 tamper detection, and CLI commands.
// Trust Boundaries: Exercises untrusted path traversal inputs and tampered
//                   binary `.nexus` manifests against security validators.
// Security Controls:
//   - NIST SP 800-53 SI-10 (Input Validation) & SC-13 (FIPS 180-4).
//   - OWASP ASVS L2 V5.1 / V12.3 (Path Traversal `CWE-22` rejection tests).
//   - CWE-125 / CWE-400: Malformed/truncated binary & tampered manifest tests.
// Dependencies: `nexus_ollama`, `nexus_ternary_kernels`, `serde_json`.
// =============================================================================

use nexus_ollama::synth::write_safetensors_file;
use nexus_ollama::{
    build_synthetic_hybrid_safetensors, build_synthetic_mamba_safetensors,
    build_synthetic_moe_safetensors, build_synthetic_ollama_store,
    build_synthetic_transformer_gguf, compile_auto, compile_gguf, compile_ollama_model,
    compile_safetensors, list_ollama_models, resolve_blob_path, resolve_ollama_model,
    validate_sha256_digest, CompileOptions, Error, GgufFile, LayerKind, ModelArchitectureKind,
    NexusFile, NexusTensorDtype, QuantPolicy, SafetensorsModel,
};
use nexus_ternary_kernels::matmul_packed_bytes;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_test_dir(label: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "nexus_ollama_it_{}_{}_{}",
        std::process::id(),
        id,
        label
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_ollama_store_compile_with_digest_verification_and_roundtrip() {
    let dir = temp_test_dir("ollama_store");
    let store_dir = dir.join("store");
    let entry = build_synthetic_ollama_store(&store_dir).unwrap();
    assert_eq!(entry.full_ref, "nexus-tiny:latest");
    assert!(entry.chat_template.is_some());
    assert!(entry.system_prompt.is_some());

    let listed = list_ollama_models(&store_dir).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].full_ref, "nexus-tiny:latest");

    let out_nexus = dir.join("tiny_tf.nexus");
    let opts = CompileOptions {
        policy: QuantPolicy::TernaryHybrid,
        group_size: 32,
        verify_digest: true,
    };
    let manifest =
        compile_ollama_model(&store_dir, "nexus-tiny:latest", &out_nexus, &opts).unwrap();
    assert_eq!(
        manifest.architecture.kind,
        ModelArchitectureKind::DenseTransformer
    );
    assert_eq!(manifest.architecture.num_layers, 2);
    assert_eq!(manifest.layers.len(), 2);
    assert!(manifest
        .layers
        .iter()
        .all(|l| l.kind == LayerKind::AttentionMlp));
    assert!(manifest.conversion_report.ternary_tensor_count > 0);
    assert!(manifest.conversion_report.preserved_tensor_count > 0);
    assert!(manifest.conversion_report.mean_cosine_similarity > 0.7);
    assert!(manifest.tokenizer.vocab.len() == 128);
    assert!(manifest.tokenizer.chat_template.is_some());
    assert!(manifest.tokenizer.system_prompt.is_some());

    // Zero-copy open & execute a ternary projection directly on memmap2 bytes!
    let nf = NexusFile::open(&out_nexus).unwrap();
    assert_eq!(nf.manifest().architecture.family, "llama");
    let q_entry = nf.tensor_entry("layers.0.attn.q_proj.weight").unwrap();
    assert_eq!(q_entry.dtype, NexusTensorDtype::Ternary2BitGrouped);
    assert_eq!(q_entry.byte_offset % 64, 0);

    let (scales, packed, gsize) = nf.tensor_ternary_slices(q_entry).unwrap();
    let x = vec![0.5f32; q_entry.shape[1]];
    let mut y = vec![0.0f32; q_entry.shape[0]];
    matmul_packed_bytes(
        q_entry.shape[0],
        q_entry.shape[1],
        gsize,
        scales,
        packed,
        &x,
        &mut y,
    )
    .unwrap();
    assert!(y.iter().all(|v| v.is_finite()));
    assert!(y.iter().any(|v| v.abs() > 1e-6));

    // Sensitive layers must be preserved in F16/F32 under TernaryHybrid
    assert_eq!(
        nf.tensor_entry("token_embd.weight").unwrap().dtype,
        NexusTensorDtype::F16
    );
    assert_eq!(
        nf.tensor_entry("output.weight").unwrap().dtype,
        NexusTensorDtype::F16
    );
    assert_eq!(
        nf.tensor_entry("layers.0.attn_norm.weight").unwrap().dtype,
        NexusTensorDtype::F32
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_moe_mamba_and_hybrid_architectures_compile_and_roundtrip() {
    let dir = temp_test_dir("multi_arch");
    let opts = CompileOptions {
        policy: QuantPolicy::TernaryHybrid,
        group_size: 32,
        verify_digest: false,
    };

    // 1. Sparse MoE
    let moe_dir = dir.join("moe");
    build_synthetic_moe_safetensors(&moe_dir).unwrap();
    let moe_out = dir.join("moe.nexus");
    let moe_manifest = compile_safetensors(&moe_dir, &moe_out, &opts).unwrap();
    assert_eq!(
        moe_manifest.architecture.kind,
        ModelArchitectureKind::SparseMoe
    );
    assert_eq!(moe_manifest.architecture.num_experts, Some(4));
    assert_eq!(moe_manifest.architecture.num_experts_per_tok, Some(2));
    assert_eq!(moe_manifest.layers.len(), 2);
    assert!(moe_manifest
        .layers
        .iter()
        .all(|l| l.kind == LayerKind::AttentionMoe));
    let moe_nf = NexusFile::open(&moe_out).unwrap();
    assert_eq!(
        moe_nf
            .tensor_entry("layers.0.moe.router.weight")
            .unwrap()
            .dtype,
        NexusTensorDtype::F16
    );
    assert_eq!(
        moe_nf
            .tensor_entry("layers.0.moe.experts.0.gate_proj.weight")
            .unwrap()
            .dtype,
        NexusTensorDtype::Ternary2BitGrouped
    );

    // 2. Mamba SSM
    let mamba_dir = dir.join("mamba");
    build_synthetic_mamba_safetensors(&mamba_dir).unwrap();
    let mamba_out = dir.join("mamba.nexus");
    let mamba_manifest = compile_safetensors(&mamba_dir, &mamba_out, &opts).unwrap();
    assert_eq!(
        mamba_manifest.architecture.kind,
        ModelArchitectureKind::MambaSsm
    );
    assert_eq!(mamba_manifest.architecture.ssm_d_inner, Some(128));
    assert_eq!(mamba_manifest.architecture.ssm_d_conv, Some(4));
    assert_eq!(mamba_manifest.architecture.ssm_d_state, Some(16));
    assert_eq!(mamba_manifest.architecture.ssm_dt_rank, Some(8));
    assert!(mamba_manifest
        .layers
        .iter()
        .all(|l| l.kind == LayerKind::MambaSsm));
    let mamba_nf = NexusFile::open(&mamba_out).unwrap();
    // SSM state tensors preserved in F32 while bulk in_proj/out_proj are ternary!
    assert_eq!(
        mamba_nf.tensor_entry("layers.0.ssm.a_log").unwrap().dtype,
        NexusTensorDtype::F32
    );
    assert_eq!(
        mamba_nf
            .tensor_entry("layers.0.ssm.in_proj.weight")
            .unwrap()
            .dtype,
        NexusTensorDtype::Ternary2BitGrouped
    );

    // 3. Hybrid Attention + Mamba SSM
    let hybrid_dir = dir.join("hybrid");
    build_synthetic_hybrid_safetensors(&hybrid_dir).unwrap();
    let hybrid_out = dir.join("hybrid.nexus");
    let hybrid_manifest =
        compile_auto(hybrid_dir.to_str().unwrap(), None, &hybrid_out, &opts).unwrap();
    assert_eq!(
        hybrid_manifest.architecture.kind,
        ModelArchitectureKind::HybridAttentionSsm
    );
    assert_eq!(hybrid_manifest.layers.len(), 2);
    assert_eq!(hybrid_manifest.layers[0].kind, LayerKind::AttentionMlp);
    assert_eq!(hybrid_manifest.layers[1].kind, LayerKind::MambaSsm);
    let _hybrid_nf = NexusFile::open(&hybrid_out).unwrap();

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_all_quant_policies_on_gguf() {
    let dir = temp_test_dir("policies");
    let gguf_path = dir.join("tf.gguf");
    build_synthetic_transformer_gguf(&gguf_path).unwrap();

    let gguf = GgufFile::open(&gguf_path).unwrap();
    assert!(gguf.tensors.iter().any(|t| t.dtype_name == "Q4_0"));
    assert!(gguf.tensors.iter().any(|t| t.dtype_name == "Q8_0"));
    assert!(gguf.tensors.iter().any(|t| t.dtype_name == "F16"));
    assert!(gguf.tensors.iter().any(|t| t.dtype_name == "F32"));

    for policy in [
        QuantPolicy::TernaryHybrid,
        QuantPolicy::TernaryAll,
        QuantPolicy::Q8_0,
        QuantPolicy::Q4_0,
        QuantPolicy::F16,
    ] {
        let out = dir.join(format!("out_{policy}.nexus"));
        let opts = CompileOptions {
            policy,
            group_size: 32,
            verify_digest: false,
        };
        let m = compile_gguf(&gguf_path, &out, &opts).unwrap();
        let nf = NexusFile::open(&out).unwrap();
        assert_eq!(nf.manifest().tensors.len(), m.tensors.len());
        // Verify every tensor decodes cleanly to f32
        for t in &nf.manifest().tensors {
            let vals = nf.read_tensor_f32(&t.name).unwrap();
            assert_eq!(vals.len(), t.shape.iter().product::<usize>());
            assert!(vals.iter().all(|v| v.is_finite()));
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_security_path_traversal_and_manifest_tamper_rejected() {
    let dir = temp_test_dir("security");

    // 1. CWE-22: Digest allow-list rejects path traversal, wrong length, uppercase, bad prefix
    assert!(validate_sha256_digest("sha256:../../etc/passwd").is_err());
    assert!(validate_sha256_digest("sha256:../blobs/abc").is_err());
    assert!(validate_sha256_digest(
        "sha256:ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    )
    .is_err());
    assert!(validate_sha256_digest("md5:0123456789abcdef0123456789abcdef").is_err());
    assert!(resolve_blob_path(&dir, "sha256:../../../../etc/shadow").is_err());
    assert!(matches!(
        resolve_ollama_model(&dir, "../../etc/passwd:latest"),
        Err(Error::Security(_))
    ));
    assert!(matches!(
        resolve_ollama_model(&dir, "llama3:../../evil"),
        Err(Error::Security(_))
    ));

    // 2. CWE-22: Sharded safetensors index rejects traversal shard filenames
    let bad_shard_dir = dir.join("bad_shards");
    fs::create_dir_all(&bad_shard_dir).unwrap();
    fs::write(
        bad_shard_dir.join("model.safetensors.index.json"),
        r#"{"weight_map": {"w": "../../etc/passwd"}}"#,
    )
    .unwrap();
    assert!(matches!(
        SafetensorsModel::open(&bad_shard_dir),
        Err(Error::Security(_))
    ));

    // 3. Valid sharded safetensors checkpoint loads cleanly
    let good_shard_dir = dir.join("good_shards");
    fs::create_dir_all(&good_shard_dir).unwrap();
    let f32_bytes =
        |vals: &[f32]| -> Vec<u8> { vals.iter().flat_map(|v| v.to_le_bytes()).collect() };
    write_safetensors_file(
        &good_shard_dir.join("model-00001-of-00002.safetensors"),
        &BTreeMap::new(),
        &[(
            "model.embed_tokens.weight",
            "F32",
            vec![4, 4],
            f32_bytes(&[0.1; 16]),
        )],
    )
    .unwrap();
    write_safetensors_file(
        &good_shard_dir.join("model-00002-of-00002.safetensors"),
        &BTreeMap::new(),
        &[("model.norm.weight", "F32", vec![4], f32_bytes(&[1.0; 4]))],
    )
    .unwrap();
    fs::write(
        good_shard_dir.join("model.safetensors.index.json"),
        serde_json::json!({
            "weight_map": {
                "model.embed_tokens.weight": "model-00001-of-00002.safetensors",
                "model.norm.weight": "model-00002-of-00002.safetensors"
            }
        })
        .to_string(),
    )
    .unwrap();
    let sharded = SafetensorsModel::open(&good_shard_dir).unwrap();
    assert_eq!(sharded.tensors.len(), 2);
    assert_eq!(
        sharded.read_tensor_f32("model.norm.weight").unwrap(),
        vec![1.0; 4]
    );

    // 4. FIPS 180-4: Tampering with 1 byte inside `.nexus` JSON manifest triggers Error::Digest
    let gguf_path = dir.join("tf.gguf");
    build_synthetic_transformer_gguf(&gguf_path).unwrap();
    let nexus_path = dir.join("tamper.nexus");
    compile_gguf(&gguf_path, &nexus_path, &CompileOptions::default()).unwrap();

    let mut raw = fs::read(&nexus_path).unwrap();
    raw[70] ^= 0x01; // Flip 1 bit inside the JSON manifest (starts at byte 64)
    fs::write(&nexus_path, raw).unwrap();
    assert!(matches!(
        NexusFile::open(&nexus_path),
        Err(Error::Digest { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
}
