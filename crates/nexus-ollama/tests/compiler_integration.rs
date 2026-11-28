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
    build_synthetic_moe_safetensors, build_synthetic_ollama_store, build_synthetic_packed_moe_gguf,
    build_synthetic_transformer_gguf, compile_auto, compile_gguf, compile_ollama_model,
    compile_safetensors, list_ollama_models, resolve_blob_path, resolve_ollama_model,
    validate_sha256_digest, CompileOptions, Error, GgufFile, LayerKind, ModelArchitectureKind,
    NexusFile, NexusTensorDtype, QuantPolicy, SafetensorsModel,
};
use nexus_ternary_kernels::matmul_packed_bytes;
use sha2::{Digest, Sha256};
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
fn packed_gguf_experts_compile_as_independent_expert_matrices() {
    let dir = temp_test_dir("packed_gguf_experts");
    let source = dir.join("packed.gguf");
    let output = dir.join("packed.nexus");
    build_synthetic_packed_moe_gguf(&source).unwrap();
    let gguf = GgufFile::open(&source).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::F16,
        group_size: 32,
        verify_digest: false,
    };
    let manifest = compile_gguf(&source, &output, &opts).unwrap();
    assert_eq!(manifest.architecture.kind, ModelArchitectureKind::SparseMoe);
    let nf = NexusFile::open(&output).unwrap();
    for layer in &manifest.layers {
        assert_eq!(layer.num_experts, Some(3));
        assert!(layer.tensors.contains_key("q_norm"));
        assert!(layer.tensors.contains_key("k_norm"));
        for (source_role, role, rows, cols) in [
            ("ffn_gate_exps", "gate_proj", 128, 64),
            ("ffn_up_exps", "up_proj", 128, 64),
            ("ffn_down_exps", "down_proj", 64, 128),
        ] {
            let source_name = format!("blk.{}.{source_role}.weight", layer.index);
            let data = gguf.read_tensor_f32(&source_name).unwrap();
            for expert in 0..3 {
                let role_key = format!("expert.{expert}.{role}");
                let name = layer.tensors.get(&role_key).unwrap();
                let entry = nf.tensor_entry(name).unwrap();
                assert_eq!(entry.shape, vec![rows, cols]);
                let actual = nf.read_tensor_f32(name).unwrap();
                let begin = expert * rows * cols;
                let expected = &data[begin..begin + rows * cols];
                assert!(actual
                    .iter()
                    .zip(expected)
                    .all(|(a, b)| (a - b).abs() < 1e-3));
            }
            assert!(nf.tensor_entry(&source_name).is_none());
        }
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn packed_gguf_rejects_inconsistent_expert_counts_and_duplicate_roles() {
    use nexus_ollama::{classify_gguf, gguf::GgufValue};
    let dir = temp_test_dir("packed_bad_metadata");
    let source = dir.join("packed.gguf");
    build_synthetic_packed_moe_gguf(&source).unwrap();
    let mut gguf = GgufFile::open(&source).unwrap();
    gguf.metadata
        .insert("llama.expert_count".into(), GgufValue::U32(4));
    assert!(classify_gguf(&gguf)
        .unwrap_err()
        .to_string()
        .contains("expert count mismatch"));
    gguf.metadata.remove("llama.expert_count");
    let position = gguf
        .tensors
        .iter()
        .position(|t| t.name == "blk.0.ffn_up_exps.weight")
        .unwrap();
    gguf.tensors[position].row_major_shape[0] = 2;
    assert!(classify_gguf(&gguf)
        .unwrap_err()
        .to_string()
        .contains("inconsistent packed expert counts"));
    gguf.tensors[position].row_major_shape[0] = 3;
    let mut duplicate = gguf.tensors[position].clone();
    duplicate.name = "model.layers.0.mlp.experts.0.up_proj.weight".into();
    gguf.tensors.push(duplicate);
    assert!(classify_gguf(&gguf)
        .unwrap_err()
        .to_string()
        .contains("duplicate expert tensor role"));
    drop(gguf);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn ollama_inspection_includes_source_shapes_and_mapped_layer_roles() {
    let dir = temp_test_dir("inspect_ollama_layout");
    let store_dir = dir.join("store");
    let entry = build_synthetic_ollama_store(&store_dir).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-ollama"))
        .arg("inspect")
        .arg(&entry.full_ref)
        .arg("--models-dir")
        .arg(&store_dir)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["kind"], "ollama_model");
    assert_eq!(result["tensor_listing_truncated"], false);
    let tensors = result["tensors"].as_array().unwrap();
    let q_proj = tensors
        .iter()
        .find(|t| t["name"] == "blk.0.attn_q.weight")
        .unwrap();
    assert_eq!(q_proj["row_major_shape"], serde_json::json!([64, 64]));
    assert_eq!(
        result["layers"][0]["tensors"]["q_proj"],
        "layers.0.attn.q_proj.weight"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn legacy_tokenizer_metadata_deserializes_without_new_fields() {
    let tokenizer: nexus_ollama::NexusTokenizer = serde_json::from_value(serde_json::json!({
        "kind": "gpt2", "vocab": ["<unk>"]
    }))
    .unwrap();
    assert_eq!(tokenizer.pre_tokenizer, None);
    assert_eq!(tokenizer.add_space_prefix, None);
    assert_eq!(tokenizer.chat_renderer, None);
    assert!(tokenizer.stop_sequences.is_empty());
}

#[test]
fn ollama_config_renderer_is_preserved_in_compiled_manifest() {
    let dir = temp_test_dir("ollama_renderer");
    let store_dir = dir.join("store");
    let entry = build_synthetic_ollama_store(&store_dir).unwrap();
    assert_eq!(entry.chat_renderer, None);

    let config = br#"{"renderer":"qwen3-coder","parser":"qwen3-coder"}"#;
    let digest = hex::encode(Sha256::digest(config));
    fs::write(
        store_dir.join("blobs").join(format!("sha256-{digest}")),
        config,
    )
    .unwrap();
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&entry.manifest_path).unwrap()).unwrap();
    manifest["config"] = serde_json::json!({
        "mediaType": "application/vnd.docker.container.image.v1+json",
        "digest": format!("sha256:{digest}"),
        "size": config.len()
    });
    fs::write(&entry.manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    let resolved = resolve_ollama_model(&store_dir, "nexus-tiny:latest").unwrap();
    assert_eq!(resolved.chat_renderer.as_deref(), Some("qwen3-coder"));
    let out = dir.join("model.nexus");
    let compiled = compile_ollama_model(
        &store_dir,
        "nexus-tiny:latest",
        &out,
        &CompileOptions::default(),
    )
    .unwrap();
    assert_eq!(
        compiled.tokenizer.chat_renderer.as_deref(),
        Some("qwen3-coder")
    );
    assert_eq!(
        NexusFile::open(&out)
            .unwrap()
            .manifest()
            .tokenizer
            .chat_renderer
            .as_deref(),
        Some("qwen3-coder")
    );

    // A different renderer or a missing config is never guessed by model name.
    let unknown = br#"{"renderer":"some-other-renderer"}"#;
    fs::write(
        store_dir.join("blobs").join(format!("sha256-{digest}")),
        unknown,
    )
    .unwrap();
    assert_eq!(
        resolve_ollama_model(&store_dir, "nexus-tiny:latest")
            .unwrap()
            .chat_renderer,
        None
    );
    manifest["config"]["digest"] = serde_json::json!("sha256:../../escape");
    fs::write(&entry.manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    assert!(resolve_ollama_model(&store_dir, "nexus-tiny:latest").is_err());
    let _ = fs::remove_dir_all(dir);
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
    assert_eq!(manifest.tokenizer.pre_tokenizer.as_deref(), Some("default"));
    assert_eq!(manifest.tokenizer.add_space_prefix, Some(false));
    assert!(manifest.tokenizer.chat_template.is_some());
    assert!(manifest.tokenizer.system_prompt.is_some());
    assert_eq!(
        manifest.tokenizer.stop_sequences,
        vec!["<|synthetic_end|>", "<|synthetic_turn|>"]
    );

    // Zero-copy open & execute a ternary projection directly on memmap2 bytes!
    let nf = NexusFile::open(&out_nexus).unwrap();
    assert_eq!(nf.manifest().architecture.family, "llama");
    assert_eq!(
        nf.manifest().tokenizer.pre_tokenizer.as_deref(),
        Some("default")
    );
    assert_eq!(nf.manifest().tokenizer.add_space_prefix, Some(false));
    assert_eq!(
        nf.manifest().tokenizer.stop_sequences,
        manifest.tokenizer.stop_sequences
    );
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
fn duplicate_tensor_names_and_canonical_collisions_fail_closed() {
    use nexus_ollama::nexus_format::NexusPayloadStaging;
    let dir = temp_test_dir("duplicate_tensors");
    let shard_dir = dir.join("shards");
    fs::create_dir_all(&shard_dir).unwrap();
    for name in ["a.safetensors", "b.safetensors"] {
        write_safetensors_file(
            &shard_dir.join(name),
            &BTreeMap::new(),
            &[("w", "F32", vec![1], 1.0f32.to_le_bytes().to_vec())],
        )
        .unwrap();
    }
    let err = SafetensorsModel::open(&shard_dir)
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("duplicate safetensors name"), "{err}");

    let source = dir.join("alias.safetensors");
    let raw: Vec<u8> = [1.0f32; 4].iter().flat_map(|v| v.to_le_bytes()).collect();
    write_safetensors_file(
        &source,
        &BTreeMap::new(),
        &[
            ("model.embed_tokens.weight", "F32", vec![2, 2], raw.clone()),
            ("token_embd.weight", "F32", vec![2, 2], raw),
        ],
    )
    .unwrap();
    let target = dir.join("alias.nexus");
    let err = compile_safetensors(&source, &target, &CompileOptions::default())
        .unwrap_err()
        .to_string();
    assert!(err.contains("duplicate canonical tensor name"), "{err}");
    assert!(!target.exists());
    assert!(!target.with_extension("nexus.payload.tmp").exists());

    let source = dir.join("source.gguf");
    let valid = dir.join("valid.nexus");
    let malformed = dir.join("duplicate.nexus");
    build_synthetic_transformer_gguf(&source).unwrap();
    compile_gguf(&source, &valid, &CompileOptions::default()).unwrap();
    let nf = NexusFile::open(&valid).unwrap();
    let mut manifest = nf.manifest().clone();
    let mut stage = NexusPayloadStaging::create(&malformed).unwrap();
    for t in &manifest.tensors {
        stage
            .push_tensor(
                t.name.clone(),
                t.shape.clone(),
                t.dtype,
                nf.tensor_bytes(t).unwrap(),
                t.group_size,
                t.scales_byte_len,
            )
            .unwrap();
    }
    manifest.tensors.push(manifest.tensors[0].clone());
    stage.finalize(&malformed, &manifest).unwrap();
    assert!(NexusFile::open(&malformed)
        .err()
        .unwrap()
        .to_string()
        .contains("duplicate .nexus tensor name"));
    drop(nf);
    let _ = fs::remove_dir_all(dir);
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

    // 5. B3: Input/Output alias must be rejected without truncating the input file
    let orig_len = fs::metadata(&gguf_path).unwrap().len();
    assert!(matches!(
        compile_gguf(&gguf_path, &gguf_path, &CompileOptions::default()),
        Err(Error::Security(_))
    ));
    assert_eq!(fs::metadata(&gguf_path).unwrap().len(), orig_len);

    // 6. B7: Overlapping safetensors data_offsets must be rejected
    let overlap_path = dir.join("overlap.safetensors");
    let overlap_hdr = serde_json::json!({
        "a": { "dtype": "F32", "shape": [4], "data_offsets": [0, 16] },
        "b": { "dtype": "F32", "shape": [4], "data_offsets": [8, 24] }
    })
    .to_string();
    let mut overlap_bytes = Vec::new();
    overlap_bytes.extend_from_slice(&(overlap_hdr.len() as u64).to_le_bytes());
    overlap_bytes.extend_from_slice(overlap_hdr.as_bytes());
    overlap_bytes.resize(8 + overlap_hdr.len() + 24, 0u8);
    fs::write(&overlap_path, overlap_bytes).unwrap();
    assert!(SafetensorsModel::open(&overlap_path).is_err());

    let _ = fs::remove_dir_all(&dir);
}

/// RRB-W2-08 / RRB-W2-09: the manifest records a payload SHA-256, a flipped weight byte
/// is caught by `verify_payload_digest`, and bytes after the payload are refused at open.
#[test]
fn payload_digest_detects_flipped_weights_and_trailing_bytes_are_refused() {
    use nexus_ollama::nexus_format::PayloadVerification;
    use nexus_ollama::NexusFile;
    let dir = temp_test_dir("payload_digest");
    let gguf = dir.join("t.gguf");
    build_synthetic_transformer_gguf(&gguf).unwrap();
    let out = dir.join("t.nexus");
    compile_gguf(&gguf, &out, &CompileOptions::default()).unwrap();

    let good = NexusFile::open(&out).unwrap();
    assert!(good.manifest().payload_sha256.is_some());
    assert_eq!(
        good.verify_payload_digest().unwrap(),
        PayloadVerification::Verified
    );
    let payload_at = good.header().payload_offset as usize;
    drop(good);

    // A flipped payload byte still opens (zero-copy), but the digest check fails closed.
    let mut bytes = fs::read(&out).unwrap();
    bytes[payload_at + 10] ^= 0xFF;
    let flipped = dir.join("flipped.nexus");
    fs::write(&flipped, &bytes).unwrap();
    let f = NexusFile::open(&flipped).unwrap();
    assert!(f.verify_payload_digest().is_err());
    drop(f);

    // Trailing bytes are refused at open.
    let mut bytes = fs::read(&out).unwrap();
    bytes.extend_from_slice(&[0u8; 64]);
    let trailing = dir.join("trailing.nexus");
    fs::write(&trailing, &bytes).unwrap();
    let err = NexusFile::open(&trailing)
        .err()
        .expect("trailing bytes refused")
        .to_string();
    assert!(err.contains("trailing"), "{err}");
}
