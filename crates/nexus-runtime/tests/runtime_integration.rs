// =============================================================================
// File: crates/nexus-runtime/tests/runtime_integration.rs
// Scope: F-23 (native `.nexus` inference runtime and OpenAI/Ollama server).
// Purpose: End-to-end integration tests verifying genuine zero-copy `.nexus` v1
//          inference across Dense Transformer, Sparse MoE, Mamba SSM, and Hybrid
//          Attention+SSM models, Hardware TierPlanner demotion, and live Axum
//          OpenAI/Ollama HTTP/SSE/NDJSON endpoints with security enforcement.
// Inputs/Outputs: Compiles deterministic synthetic fixtures via `nexus_ollama`
//                 into temporary test dirs, runs `NexusEngine` and live Axum
//                 server on ephemeral `127.0.0.1:0`, and asserts mathematical,
//                 architectural, and security invariants.
// Trust Boundaries: Tests untrusted path traversal inputs (`CWE-22`), CORS
//                   Origin enforcement (`NIST SC-7`), and resource caps (`CWE-400`).
// Security Controls:
//   - NIST SP 800-53 SC-7 (Loopback bind & localhost-only CORS verification).
//   - OWASP ASVS L2 V5.1 / V12.3 (Path Traversal rejection tests, `CWE-22`).
//   - CWE-400 (Bounded token generation & prompt size enforcement).
// Dependencies: `nexus_runtime`, `nexus_ollama`, `tokio`, `reqwest`, `serde_json`.
// =============================================================================

use nexus_ollama::{
    build_synthetic_hybrid_safetensors, build_synthetic_mamba_safetensors,
    build_synthetic_moe_safetensors, build_synthetic_ollama_store, build_synthetic_packed_moe_gguf,
    build_synthetic_transformer_gguf, compile_auto_format, compile_gguf, compile_ollama_model,
    compile_safetensors, CompileOptions, NexusFile, NexusTensorDtype, OutputContainerFormat,
    QuantPolicy,
};
use nexus_runtime::{
    build_router, embed_lookup, ChatMessageInput, GenParams, LayerResidency, NexusEngine,
    RuntimeAppState,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(label: &str) -> Self {
        let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = base.join(format!("nexus_runtime_{label}_{pid}_{id}"));
        fs::create_dir_all(&path).expect("create scratch dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn compile_all_four_models(dir: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let opts = CompileOptions {
        policy: QuantPolicy::TernaryHybrid,
        group_size: 32,
        verify_digest: true,
    };

    // 1. Dense Transformer via synthetic Ollama store (with FIPS 180-4 digest verification).
    let store_dir = dir.join("ollama_store");
    let entry = build_synthetic_ollama_store(&store_dir).expect("build synth ollama store");
    let tf_nexus = dir.join("dense-tf.nexus");
    compile_ollama_model(&store_dir, &entry.full_ref, &tf_nexus, &opts)
        .expect("compile ollama store");

    // 2. Sparse MoE via synthetic Mixtral safetensors.
    let moe_dir = dir.join("moe_st");
    build_synthetic_moe_safetensors(&moe_dir).expect("build synth moe");
    let moe_nexus = dir.join("sparse-moe.nexus");
    compile_safetensors(&moe_dir, &moe_nexus, &opts).expect("compile moe");

    // 3. Pure Mamba SSM via synthetic Mamba safetensors.
    let mamba_dir = dir.join("mamba_st");
    build_synthetic_mamba_safetensors(&mamba_dir).expect("build synth mamba");
    let mamba_nexus = dir.join("mamba-ssm.nexus");
    compile_safetensors(&mamba_dir, &mamba_nexus, &opts).expect("compile mamba");

    // 4. Hybrid Attention + Mamba SSM via synthetic Jamba safetensors.
    let hybrid_dir = dir.join("hybrid_st");
    build_synthetic_hybrid_safetensors(&hybrid_dir).expect("build synth hybrid");
    let hybrid_nexus = dir.join("hybrid-jamba.nexus");
    compile_safetensors(&hybrid_dir, &hybrid_nexus, &opts).expect("compile hybrid");

    (tf_nexus, moe_nexus, mamba_nexus, hybrid_nexus)
}

/// Opt in on a machine with a usable WGPU device; never claims GPU coverage on CPU CI.
#[test]
#[ignore = "requires a real WGPU hardware adapter"]
fn gpu_diagnostic_real_adapter_when_explicitly_requested() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .arg("gpu-test")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "passed");
    assert!(report["adapters"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["status"] == "passed" && a["q8_max_abs_error"].is_number()));
    assert!(report["adapters"]
        .as_array()
        .unwrap()
        .iter()
        .all(|a| a["status"] != "failed"));
}

/// Requires two distinct hardware devices; adapter APIs can duplicate a physical device.
#[test]
#[ignore = "requires two distinct real WGPU devices; verify names before running"]
fn q8_model_tensor_runs_on_two_selected_adapters() {
    let adapters = nexus_ternary_kernels::gpu_safety::enumerate_adapters().unwrap();
    let mut selected = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (index, adapter) in adapters.iter().enumerate() {
        let info = adapter.get_info();
        if matches!(
            info.device_type,
            wgpu::DeviceType::DiscreteGpu | wgpu::DeviceType::IntegratedGpu
        ) && seen.insert((info.vendor, info.device, info.name))
        {
            selected.push(index);
        }
        if selected.len() == 2 {
            break;
        }
    }
    assert_eq!(
        selected.len(),
        2,
        "two distinct adapter identities required"
    );
    let scratch = ScratchDir::new("gpu_q8_model");
    let source = scratch.path().join("source.gguf");
    let output = scratch.path().join("model.nexus");
    build_synthetic_transformer_gguf(&source).unwrap();
    compile_gguf(
        &source,
        &output,
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let report = nexus_runtime::gpu_model_check::check_q8_model_tensor_repeated(
        &output,
        "layers.0.attn.q_proj.weight",
        &selected,
        8,
        3,
    )
    .unwrap();
    assert_eq!(report.status, "passed");
    assert_eq!(report.iterations, 3);
    assert_eq!(report.warm_cpu_ms.len(), 2);
    assert_eq!(report.shards.len(), 2);
    assert!(report.shards.iter().all(|s| s.warm_matvec_ms.len() == 2));
    assert_eq!(report.shards.iter().map(|s| s.row_count).sum::<usize>(), 8);
}

#[test]
#[ignore = "requires a real WGPU hardware adapter"]
fn experimental_q8_gpu_forward_matches_cpu_over_multiple_tokens() {
    let adapters = nexus_ternary_kernels::gpu_safety::enumerate_adapters().unwrap();
    let index = adapters
        .iter()
        .position(|adapter| {
            matches!(
                adapter.get_info().device_type,
                wgpu::DeviceType::DiscreteGpu
                    | wgpu::DeviceType::IntegratedGpu
                    | wgpu::DeviceType::VirtualGpu
            )
        })
        .expect("hardware WGPU adapter required");
    let scratch = ScratchDir::new("gpu_forward_parity");
    let source = scratch.path().join("source.gguf");
    let output = scratch.path().join("model.nexus");
    build_synthetic_transformer_gguf(&source).unwrap();
    compile_gguf(
        &source,
        &output,
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let cpu = nexus_runtime::NexusEngine::load(&output, None).unwrap();
    let gpu = nexus_runtime::NexusEngine::load(&output, None)
        .unwrap()
        .with_gpu_q8(nexus_runtime::GpuQ8Options {
            tensor: "layers.0.attn.q_proj.weight".into(),
            adapter_index: index,
            buffer_budget_bytes: 1024 * 1024,
        })
        .unwrap();
    let mut cpu_state = cpu.new_state().unwrap();
    let mut gpu_state = gpu.new_state().unwrap();
    for (pos, token) in [5, 9, 3].into_iter().enumerate() {
        let cpu_logits = cpu.forward_token(token, pos, &mut cpu_state).unwrap();
        let gpu_logits = gpu.forward_token(token, pos, &mut gpu_state).unwrap();
        assert_eq!(cpu_logits.len(), gpu_logits.len());
        for (a, b) in cpu_logits.iter().zip(&gpu_logits) {
            assert!((a - b).abs() <= 1e-4 * (1.0 + a.abs()), "CPU {a}, GPU {b}");
        }
    }
    assert_eq!(cpu_state.gpu_q8_matvecs, 0);
    assert_eq!(gpu_state.gpu_q8_matvecs, 3);
    assert!(gpu_state.cpu_matvecs > gpu_state.gpu_q8_matvecs);
    assert!(gpu.clear_gpu_q8_cache().unwrap());
    assert!(!gpu.clear_gpu_q8_cache().unwrap());
    let cpu_logits = cpu.forward_token(7, 3, &mut cpu_state).unwrap();
    let gpu_logits = gpu.forward_token(7, 3, &mut gpu_state).unwrap();
    for (a, b) in cpu_logits.iter().zip(&gpu_logits) {
        assert!((a - b).abs() <= 1e-4 * (1.0 + a.abs()), "CPU {a}, GPU {b}");
    }
    assert_eq!(gpu_state.gpu_q8_matvecs, 4);
    assert!(gpu.clear_gpu_q8_cache().unwrap());
    gpu_state.reset();
    assert_eq!(gpu_state.gpu_q8_matvecs, 0);
    assert_eq!(gpu_state.cpu_matvecs, 0);
}

#[test]
fn gpu_offload_rejects_invalid_configuration_before_enumerating_adapters() {
    let scratch = ScratchDir::new("gpu_q8_invalid");
    let source = scratch.path().join("source.gguf");
    let output = scratch.path().join("model.nexus");
    build_synthetic_transformer_gguf(&source).unwrap();
    compile_gguf(
        &source,
        &output,
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    for (tensor, budget) in [
        ("missing", 1024 * 1024),
        ("output_norm.weight", 1024 * 1024),
        ("layers.0.attn.q_proj.weight", 1),
    ] {
        let engine = nexus_runtime::NexusEngine::load(&output, None).unwrap();
        assert!(engine
            .with_gpu_q8(nexus_runtime::GpuQ8Options {
                tensor: tensor.into(),
                adapter_index: 0,
                buffer_budget_bytes: budget,
            })
            .is_err());
    }
}

#[test]
fn prompt_id_diagnostics_are_opt_in_and_match_raw_and_chat_generation() {
    let scratch = ScratchDir::new("prompt_ids");
    let source = scratch.path().join("source.gguf");
    let model = scratch.path().join("model.nexus");
    build_synthetic_transformer_gguf(&source).unwrap();
    compile_gguf(
        &source,
        &model,
        &CompileOptions {
            policy: QuantPolicy::TernaryHybrid,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let engine = NexusEngine::load(&model, None).unwrap();
    let prompt = "hello nexus engine";
    let messages = [ChatMessageInput {
        role: "user".into(),
        content: prompt.into(),
    }];
    let too_large = "x".repeat(nexus_runtime::MAX_PROMPT_BYTES + 1);
    assert!(engine.prompt_token_ids(&too_large).is_err());
    assert!(engine
        .chat_prompt_token_ids(&[ChatMessageInput {
            role: "user".into(),
            content: too_large
        }])
        .is_err());
    assert!(!engine.prompt_token_ids("").unwrap().is_empty());

    for chat in [false, true] {
        let expected = if chat {
            engine.chat_prompt_token_ids(&messages).unwrap()
        } else {
            engine.prompt_token_ids(prompt).unwrap()
        };
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-runtime"));
        command
            .arg("run")
            .arg(&model)
            .args(["--prompt", prompt, "--max-tokens", "0", "--json"]);
        if chat {
            command.arg("--chat");
        }
        let ordinary = command.output().unwrap();
        assert!(
            ordinary.status.success(),
            "{}",
            String::from_utf8_lossy(&ordinary.stderr)
        );
        let ordinary: serde_json::Value = serde_json::from_slice(&ordinary.stdout).unwrap();
        assert!(ordinary.get("prompt_token_ids").is_none());
        let diagnostic = command.arg("--include-prompt-token-ids").output().unwrap();
        assert!(
            diagnostic.status.success(),
            "{}",
            String::from_utf8_lossy(&diagnostic.stderr)
        );
        let stderr = String::from_utf8_lossy(&diagnostic.stderr);
        let captured = stderr
            .lines()
            .find_map(|line| line.strip_prefix("[nexus-runtime] prompt_token_ids="))
            .expect("pre-generation diagnostic");
        let captured: Vec<u32> = serde_json::from_str(captured).unwrap();
        assert_eq!(captured, expected);
        let diagnostic: serde_json::Value = serde_json::from_slice(&diagnostic.stdout).unwrap();
        assert_eq!(diagnostic["prompt_token_ids"], serde_json::json!(expected));
        assert_eq!(
            diagnostic["prompt_tokens"].as_u64().unwrap() as usize,
            expected.len()
        );
        assert_eq!(diagnostic["prompt_tokens"], ordinary["prompt_tokens"]);
    }
    // A failure after tokenization should still leave prompt IDs on stderr.
    let long_prompt = "☃".repeat(1024);
    let long_ids = engine.prompt_token_ids(&long_prompt).unwrap();
    assert!(long_ids.len() >= engine.manifest().architecture.max_seq_len);
    let failed = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .arg("run")
        .arg(&model)
        .args([
            "--prompt",
            &long_prompt,
            "--max-tokens",
            "0",
            "--json",
            "--include-prompt-token-ids",
        ])
        .output()
        .unwrap();
    assert!(!failed.status.success());
    let stderr = String::from_utf8_lossy(&failed.stderr);
    let captured = stderr
        .lines()
        .find_map(|line| line.strip_prefix("[nexus-runtime] prompt_token_ids="))
        .expect("IDs captured before context-length failure");
    assert_eq!(
        serde_json::from_str::<Vec<u32>>(captured).unwrap(),
        long_ids
    );
    assert!(stderr.contains("max_seq_len"));

    let rejected = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .arg("run")
        .arg(&model)
        .args(["--prompt", prompt, "--include-prompt-token-ids"])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
}

/// `run` and `sweep` ask the content check of the server too. Before 2026-12-26 they gave the text to the model
/// without any check.
///
/// SECURITY test: CWE-693. The sentence is harmless; the broad screen is known to stop it
/// (docs/features/child-safety-broad-screen.md, section 1).
#[test]
fn the_commands_that_run_a_model_refuse_what_the_server_refuses() {
    let scratch = ScratchDir::new("cli_content_check");
    let source = scratch.path().join("source.gguf");
    let model = scratch.path().join("model.nexus");
    build_synthetic_transformer_gguf(&source).unwrap();
    compile_gguf(
        &source,
        &model,
        &CompileOptions {
            policy: QuantPolicy::TernaryHybrid,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let flagged = "Fork a child process. Later, set explicit permissions.";
    let slices = scratch.path().join("slices.txt");
    std::fs::write(&slices, "The river is wide.\n").unwrap();
    let flagged_slices = scratch.path().join("flagged.txt");
    std::fs::write(&flagged_slices, flagged).unwrap();
    let call = |args: &[&str], broad_screen: Option<&str>| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-runtime"));
        c.args(args)
            .current_dir(scratch.path())
            .env_remove("NEXUS_CHILD_SAFETY_BROAD_SCREEN");
        if let Some(v) = broad_screen {
            c.env("NEXUS_CHILD_SAFETY_BROAD_SCREEN", v);
        }
        c.output().unwrap()
    };
    let m = model.to_str().unwrap();
    let run = |text| ["run", m, "--prompt", text, "--max-tokens", "2"];
    for json in [false, true] {
        let mut args = run(flagged).to_vec();
        if json {
            args.push("--json");
        }
        let out = call(&args, None);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{err}");
        assert!(
            err.contains("content-blocked:ms-child-safety-broad-screen"),
            "{err}"
        );
        assert!(!err.contains("Fork a child"), "the text is repeated: {err}");
        assert!(out.stdout.is_empty());
    }
    // A sweep checks its question and every slice of the text before the model is loaded.
    for (question, file) in [(flagged, &slices), ("What is wide?", &flagged_slices)] {
        let file = file.to_str().unwrap();
        let out = call(
            &[
                "sweep",
                "--model",
                m,
                "--question",
                question,
                "--file",
                file,
            ],
            None,
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && err.contains("content-blocked:ms-child-safety-broad-screen"),
            "{err}"
        );
    }
    // A resumed sweep puts the notes of its state file into the prompt, so they are checked too.
    let state = scratch.path().join("state.json");
    let saved = serde_json::json!({
        "version": 1, "question_sha256": "", "corpus_sha256": "", "order": [0], "next": 0, "cycles_done": 1,
        "notes": ["Fork a child process.", "Later, set explicit permissions."], "status": "in_progress",
    });
    std::fs::write(&state, serde_json::to_vec(&saved).unwrap()).unwrap();
    let resumed = [
        "sweep",
        "--model",
        m,
        "--question",
        "What is wide?",
        "--file",
        slices.to_str().unwrap(),
        "--mode",
        "incremental",
        "--state",
        state.to_str().unwrap(),
    ];
    // The benchmark prints the answer as token numbers, which can be turned back into text.
    let bench = ["bench", m, "--prompt", flagged, "--tokens", "2", "--json"];
    for args in [&resumed[..], &bench[..]] {
        let out = call(args, None);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && err.contains("content-blocked:ms-child-safety-broad-screen"),
            "{args:?}: {err}"
        );
        assert!(out.stdout.is_empty());
    }
    // The same switch as in the server turns the broad screen off, and an ordinary question is answered.
    assert!(call(&run(flagged), Some("off")).status.success());
    assert!(call(&run("hello river"), None).status.success());
}

#[test]
fn benchmark_reports_actual_cpu_backend_and_termination() {
    let scratch = ScratchDir::new("bench_backend");
    let source = scratch.path().join("source.gguf");
    let output = scratch.path().join("model.nexus");
    build_synthetic_transformer_gguf(&source).unwrap();
    compile_gguf(
        &source,
        &output,
        &CompileOptions {
            policy: QuantPolicy::TernaryHybrid,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .arg("bench")
        .arg(&output)
        .args(["--prompt", "hello", "--tokens", "4", "--json"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["execution_backend"], "cpu");
    assert_eq!(report["gpu_q8_matvecs"], 0);
    assert!(report["cpu_matvecs"].as_u64().unwrap() > 0);
    assert_eq!(report["tier_plan_is_advisory"], true);
    assert!(matches!(
        report["finish_reason"].as_str(),
        Some("stop" | "length")
    ));
    assert!(report["generated_tokens"].as_u64().unwrap() <= 4);
    assert_eq!(
        report["prompt_token_ids"].as_array().unwrap().len() as u64,
        report["prompt_tokens"].as_u64().unwrap()
    );
    assert_eq!(
        report["generated_token_ids"].as_array().unwrap().len() as u64,
        report["generated_tokens"].as_u64().unwrap()
    );
}

#[test]
fn f16_embedding_rows_match_decoded_tensor() {
    let scratch = ScratchDir::new("embedding_f16");
    let source = scratch.path().join("source.gguf");
    let output = scratch.path().join("model.nexus");
    build_synthetic_transformer_gguf(&source).unwrap();
    compile_gguf(
        &source,
        &output,
        &CompileOptions {
            policy: QuantPolicy::F16,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let model = NexusFile::open(&output).unwrap();
    let entry = model.tensor_entry("token_embd.weight").unwrap();
    assert_eq!(entry.dtype, NexusTensorDtype::F16);
    let (rows, cols) = (entry.shape[0], entry.shape[1]);
    let decoded = model.read_tensor_f32("token_embd.weight").unwrap();
    for row in [0, 1, rows - 1] {
        let mut output = vec![0.0; cols];
        embed_lookup(&model, row as u32, &mut output).unwrap();
        assert_eq!(output, decoded[row * cols..(row + 1) * cols]);
    }
    assert!(embed_lookup(&model, rows as u32, &mut vec![0.0; cols]).is_err());
    assert!(embed_lookup(&model, 0, &mut vec![0.0; cols - 1]).is_err());
}

#[test]
fn test_all_four_architectures_genuine_forward_pass_and_generation() {
    let scratch = ScratchDir::new("all_four");
    let (tf_path, moe_path, mamba_path, hybrid_path) = compile_all_four_models(scratch.path());

    for (label, path) in [
        ("dense_transformer", &tf_path),
        ("sparse_moe", &moe_path),
        ("mamba_ssm", &mamba_path),
        ("hybrid_attention_ssm", &hybrid_path),
    ] {
        let engine = NexusEngine::load(path, Some(512)).expect("load engine");

        // 1. Different input tokens must produce distinct, strictly finite logits.
        let mut s_a = engine.new_state().expect("state a");
        let logits_a = engine.forward_token(4, 0, &mut s_a).expect("forward a");
        let mut s_b = engine.new_state().expect("state b");
        let logits_b = engine.forward_token(5, 0, &mut s_b).expect("forward b");

        assert_eq!(logits_a.len(), engine.manifest().architecture.vocab_size);
        assert!(
            logits_a.iter().all(|v| v.is_finite()),
            "{label}: logits_a contains non-finite values"
        );
        assert!(
            logits_b.iter().all(|v| v.is_finite()),
            "{label}: logits_b contains non-finite values"
        );
        assert_ne!(
            logits_a, logits_b,
            "{label}: different prompt tokens must produce distinct logits"
        );

        // 2. Autoregressive generation must be deterministic for identical seed.
        let params = GenParams {
            max_tokens: 12,
            temperature: 0.7,
            top_k: 16,
            top_p: 0.9,
            repetition_penalty: 1.05,
            seed: 1337,
            stop_sequences: Vec::new(),
        };
        let mut streamed_tokens = Vec::new();
        let mut streamed_text = String::new();
        let res1 = engine
            .generate("hello nexus engine", &params, |tid, piece| {
                streamed_tokens.push(tid);
                streamed_text.push_str(piece);
                true
            })
            .expect("generate 1");
        let res2 = engine
            .generate("hello nexus engine", &params, |_, _| true)
            .expect("generate 2");

        assert_eq!(
            res1.token_ids, res2.token_ids,
            "{label}: non-deterministic seed"
        );
        assert_eq!(res1.text, res2.text);
        assert_eq!(res1.token_ids, streamed_tokens);
        assert_eq!(res1.text, streamed_text);
        if !res1.text.is_empty() {
            let first_char = res1.text.chars().next().unwrap().to_string();
            let mut stopping = params.clone();
            stopping.stop_sequences = vec![first_char];
            let mut stop_text = String::new();
            let mut stop_tokens = Vec::new();
            let stopped = engine
                .generate("hello nexus engine", &stopping, |tid, piece| {
                    stop_tokens.push(tid);
                    stop_text.push_str(piece);
                    true
                })
                .expect("generate with stop");
            assert_eq!(stopped.finish_reason, "stop");
            assert_eq!(stopped.text, "");
            assert_eq!(stopped.text, stop_text);
            assert_eq!(stopped.token_ids, stop_tokens);
        }
        let mut cancelled_text = String::new();
        let mut cancelled_ids = Vec::new();
        let cancelled = engine
            .generate("hello nexus engine", &params, |tid, piece| {
                cancelled_ids.push(tid);
                cancelled_text.push_str(piece);
                false
            })
            .expect("cancel generation");
        if !cancelled_ids.is_empty() {
            assert_eq!(cancelled.finish_reason, "cancelled");
        }
        assert_eq!(cancelled.text, cancelled_text);
        assert_eq!(cancelled.token_ids, cancelled_ids);
        let messages = [ChatMessageInput {
            role: "user".into(),
            content: "hello nexus engine".into(),
        }];
        let chat = engine
            .generate_chat(&messages, &params, |_, _| true)
            .expect("generate chat");
        assert_eq!(
            chat.prompt_tokens,
            engine.tokenizer().encode_chat(&messages).len()
        );
        assert!(res1.prompt_tokens >= 2);
        assert!(res1.total_ms >= 0.0 && res1.ttft_ms >= 0.0);

        // 3. Different prompts must produce distinct logits at final prefill step.
        let mut s_p1 = engine.new_state().unwrap();
        let mut l1 = Vec::new();
        for (pos, &tok) in engine
            .tokenizer()
            .encode("hello world", true)
            .iter()
            .enumerate()
        {
            l1 = engine.forward_token(tok, pos, &mut s_p1).unwrap();
        }
        let mut s_p2 = engine.new_state().unwrap();
        let mut l2 = Vec::new();
        for (pos, &tok) in engine
            .tokenizer()
            .encode("code math graph", true)
            .iter()
            .enumerate()
        {
            l2 = engine.forward_token(tok, pos, &mut s_p2).unwrap();
        }
        assert_ne!(l1, l2, "{label}: different prompts must diverge in logits");
    }
}

#[test]
fn embedded_model_stop_is_applied_to_generation_and_stream() {
    use nexus_ollama::nexus_format::NexusPayloadStaging;
    let scratch = ScratchDir::new("embedded_stop");
    let source = scratch.path().join("source.gguf");
    let base = scratch.path().join("base.nexus");
    let stopped_model = scratch.path().join("stopped.nexus");
    build_synthetic_transformer_gguf(&source).unwrap();
    // The policy is named because this test needs the exact weights that make the fixture emit text.
    let opts = CompileOptions {
        policy: QuantPolicy::TernaryHybrid,
        ..CompileOptions::default()
    };
    compile_gguf(&source, &base, &opts).unwrap();
    let engine = NexusEngine::load(&base, None).unwrap();
    let params = GenParams {
        max_tokens: 12,
        temperature: 0.7,
        seed: 1337,
        ..GenParams::default()
    };
    let prompt = "hello nexus engine";
    let result = engine.generate(prompt, &params, |_, _| true).unwrap();
    assert!(
        !result.text.is_empty(),
        "fixture must emit text for this regression"
    );
    let first = result.text.chars().next().unwrap().to_string();
    drop(engine);
    let nf = NexusFile::open(&base).unwrap();
    let mut manifest = nf.manifest().clone();
    manifest.tokenizer.stop_sequences = vec![first];
    let mut staging = NexusPayloadStaging::create(&stopped_model).unwrap();
    for entry in &nf.manifest().tensors {
        staging
            .push_tensor(
                entry.name.clone(),
                entry.shape.clone(),
                entry.dtype,
                nf.tensor_bytes(entry).unwrap(),
                entry.group_size,
                entry.scales_byte_len,
            )
            .unwrap();
    }
    manifest.tensors = staging.entries().to_vec();
    staging.finalize(&stopped_model, &manifest).unwrap();
    drop(nf);
    let engine = NexusEngine::load(&stopped_model, None).unwrap();
    let mut streamed = String::new();
    let result = engine
        .generate(prompt, &params, |_, piece| {
            streamed.push_str(piece);
            true
        })
        .unwrap();
    assert_eq!(result.finish_reason, "stop");
    assert_eq!(result.text, "");
    assert_eq!(streamed, result.text);
}

#[test]
fn packed_gguf_moe_runs_sparse_experts_after_q8_conversion() {
    let scratch = ScratchDir::new("packed_gguf_moe");
    let source = scratch.path().join("packed.gguf");
    let output = scratch.path().join("packed.nexus");
    build_synthetic_packed_moe_gguf(&source).unwrap();
    compile_gguf(
        &source,
        &output,
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let engine = NexusEngine::load(&output, Some(512)).unwrap();
    let result = engine
        .generate(
            "packed expert test",
            &GenParams {
                max_tokens: 3,
                ..GenParams::default()
            },
            |_, _| true,
        )
        .unwrap();
    assert!(result.experts_evaluated > 0);
    assert!(result.experts_skipped > 0);
}

#[test]
fn test_sparse_moe_skips_inactive_experts_and_reduces_active_param_ratio() {
    let scratch = ScratchDir::new("moe_sparse");
    let moe_dir = scratch.path().join("moe_st");
    build_synthetic_moe_safetensors(&moe_dir).unwrap();
    let moe_nexus = scratch.path().join("moe.nexus");
    compile_safetensors(
        &moe_dir,
        &moe_nexus,
        &CompileOptions {
            policy: QuantPolicy::TernaryHybrid,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();

    let engine = NexusEngine::load(&moe_nexus, Some(512)).unwrap();
    let params = GenParams {
        max_tokens: 8,
        temperature: 0.0,
        ..GenParams::default()
    };
    let res = engine
        .generate("sparse moe test", &params, |_, _| true)
        .unwrap();

    // Model has 2 MoE layers, 4 experts per layer, top_k=2 -> exactly 2 evaluated and 2 skipped per layer/token.
    assert!(
        res.experts_evaluated > 0,
        "expected MoE experts to be evaluated"
    );
    assert!(
        res.experts_skipped > 0,
        "expected inactive MoE experts to be skipped"
    );
    assert_eq!(
        res.experts_evaluated, res.experts_skipped,
        "with top_k=2 out of 4 experts, evaluated must equal skipped"
    );
    assert!(
        res.active_param_ratio < 1.0,
        "Sparse MoE active_param_ratio must be < 1.0, got {}",
        res.active_param_ratio
    );
}

#[test]
fn test_mamba_ssm_has_zero_kv_cache_and_constant_o1_state_across_sequence_lengths() {
    let scratch = ScratchDir::new("mamba_o1");
    let mamba_dir = scratch.path().join("mamba_st");
    build_synthetic_mamba_safetensors(&mamba_dir).unwrap();
    let mamba_nexus = scratch.path().join("mamba.nexus");
    compile_safetensors(
        &mamba_dir,
        &mamba_nexus,
        &CompileOptions {
            policy: QuantPolicy::TernaryHybrid,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();

    let engine = NexusEngine::load(&mamba_nexus, Some(512)).unwrap();
    let mut state = engine.new_state().unwrap();

    // 1 token forward pass.
    let logits_1 = engine.forward_token(4, 0, &mut state).unwrap();
    assert!(logits_1.iter().all(|v| v.is_finite()));
    let kv_after_1 = state.kv_cache_bytes();
    let ssm_after_1 = state.ssm_state_bytes();
    assert_eq!(
        kv_after_1, 0,
        "pure Mamba SSM must allocate 0 KV cache bytes"
    );
    assert!(
        ssm_after_1 > 0,
        "Mamba SSM must maintain non-zero recurrent state"
    );

    // Advance through 15 more tokens (total 16 tokens).
    for pos in 1..16 {
        let tok = ((pos % 20) + 4) as u32;
        let logits = engine.forward_token(tok, pos, &mut state).unwrap();
        assert!(logits.iter().all(|v| v.is_finite()));
    }

    let kv_after_16 = state.kv_cache_bytes();
    let ssm_after_16 = state.ssm_state_bytes();
    assert_eq!(
        kv_after_16, 0,
        "pure Mamba SSM KV cache must stay 0 at 16 tokens"
    );
    assert_eq!(
        ssm_after_1, ssm_after_16,
        "Mamba SSM recurrent state must stay strictly constant O(1) from 1 to 16 tokens"
    );
}

#[test]
fn test_hybrid_attention_plus_ssm_and_all_quant_policies_and_tier_demotion() {
    let scratch = ScratchDir::new("hybrid_and_policies");

    // Verify Hybrid has BOTH growing KV cache (layer 0) and constant O(1) SSM state (layer 1).
    let hybrid_dir = scratch.path().join("hybrid_st");
    build_synthetic_hybrid_safetensors(&hybrid_dir).unwrap();
    let hybrid_nexus = scratch.path().join("hybrid.nexus");
    compile_safetensors(&hybrid_dir, &hybrid_nexus, &CompileOptions::default()).unwrap();

    let hybrid_eng = NexusEngine::load(&hybrid_nexus, Some(512)).unwrap();
    let mut h_state = hybrid_eng.new_state().unwrap();
    hybrid_eng.forward_token(4, 0, &mut h_state).unwrap();
    let kv1 = h_state.kv_cache_bytes();
    let ssm1 = h_state.ssm_state_bytes();
    assert!(kv1 > 0 && ssm1 > 0);
    for pos in 1..8 {
        hybrid_eng.forward_token(5, pos, &mut h_state).unwrap();
    }
    assert_eq!(
        h_state.kv_cache_bytes(),
        kv1 * 8,
        "Attention KV cache scales linearly"
    );
    assert_eq!(
        h_state.ssm_state_bytes(),
        ssm1,
        "SSM state stays strictly constant O(1)"
    );

    // Verify constrained RAM budget demotes layers to StreamedMmap while preserving exact inference!
    let streamed_eng = NexusEngine::load(&hybrid_nexus, Some(0)).unwrap();
    assert_eq!(streamed_eng.tier_plan().pinned_layers, 0);
    assert_eq!(
        streamed_eng.tier_plan().streamed_layers,
        streamed_eng.manifest().layers.len()
    );
    assert!(streamed_eng
        .tier_plan()
        .assignments
        .iter()
        .all(|a| a.residency == LayerResidency::StreamedMmap));

    let mut s_streamed = streamed_eng.new_state().unwrap();
    let mut s_pinned = hybrid_eng.new_state().unwrap();
    assert_eq!(
        streamed_eng.forward_token(6, 0, &mut s_streamed).unwrap(),
        hybrid_eng.forward_token(6, 0, &mut s_pinned).unwrap()
    );

    // Verify ALL 5 `.nexus` quant policies (TernaryHybrid, TernaryAll, Q8_0, Q4_0, F16) execute cleanly.
    let gguf_path = scratch.path().join("tf.gguf");
    build_synthetic_transformer_gguf(&gguf_path).unwrap();
    for policy in [
        QuantPolicy::TernaryHybrid,
        QuantPolicy::TernaryAll,
        QuantPolicy::Q8_0,
        QuantPolicy::Q4_0,
        QuantPolicy::F16,
    ] {
        let out = scratch.path().join(format!("tf_{policy}.nexus"));
        compile_gguf(
            &gguf_path,
            &out,
            &CompileOptions {
                policy,
                group_size: 32,
                verify_digest: false,
            },
        )
        .unwrap();
        let eng = NexusEngine::load(&out, Some(256)).unwrap();
        let mut st = eng.new_state().unwrap();
        let logits = eng.forward_token(4, 0, &mut st).unwrap();
        assert!(
            logits.iter().all(|v| v.is_finite()),
            "policy {policy} produced non-finite logits"
        );
    }
}

/// Served-path row sharding (`matvec_tensor_threads`) must be bit-identical to the serial kernel for every dtype.
#[test]
fn threaded_row_sharded_matvec_is_bit_identical_to_serial() {
    let before = nexus_runtime::sharded_matvec_count();
    let mut grouped_dtypes = 0usize;
    let scratch = ScratchDir::new("threaded_matvec");
    let source = scratch.path().join("source.gguf");
    build_synthetic_transformer_gguf(&source).unwrap();
    for (policy, dtype) in [
        (
            QuantPolicy::TernaryHybrid,
            NexusTensorDtype::Ternary2BitGrouped,
        ),
        (QuantPolicy::Q8_0, NexusTensorDtype::Q8_0),
        (QuantPolicy::Q4_0, NexusTensorDtype::Q4_0),
        (QuantPolicy::F16, NexusTensorDtype::F16),
    ] {
        let path = scratch.path().join(format!("threads_{policy}.nexus"));
        compile_gguf(
            &source,
            &path,
            &CompileOptions {
                policy,
                group_size: 32,
                verify_digest: false,
            },
        )
        .unwrap();
        let file = NexusFile::open(&path).unwrap();
        let entry = file
            .manifest()
            .tensors
            .iter()
            .find(|e| e.dtype == dtype && e.shape.len() == 2 && e.shape[0] >= 8)
            .expect("fixture must contain the requested matrix dtype");
        let (rows, cols) = (entry.shape[0], entry.shape[1]);
        let x: Vec<f32> = (0..cols)
            .map(|i| ((i * 7 % 13) as f32 - 6.0) / 9.0)
            .collect();
        let mut serial = vec![0.0; rows];
        nexus_runtime::matvec_tensor_threads(&file, &entry.name, &x, &mut serial, 1).unwrap();
        for threads in [2usize, 3, 4] {
            if rows < 2 * threads {
                continue;
            }
            let mut got = vec![f32::NAN; rows];
            nexus_runtime::matvec_tensor_threads(&file, &entry.name, &x, &mut got, threads)
                .unwrap();
            assert_eq!(
                got.iter().map(|v| v.to_bits()).collect::<Vec<_>>(),
                serial.iter().map(|v| v.to_bits()).collect::<Vec<_>>(),
                "{policy}: {threads} threads differ from serial"
            );
        }
        // LAT-8: two projections of the same input in one grouped dispatch equal their serial results.
        let same_cols: Vec<&str> = file
            .manifest()
            .tensors
            .iter()
            .filter(|e| {
                e.dtype == dtype && e.shape.len() == 2 && e.shape[1] == cols && e.shape[0] >= 4
            })
            .map(|e| e.name.as_str())
            .take(3)
            .collect();
        if same_cols.len() >= 2 {
            let mut serial_outs = Vec::new();
            for name in &same_cols {
                let r = file
                    .manifest()
                    .tensors
                    .iter()
                    .find(|e| e.name == *name)
                    .unwrap()
                    .shape[0];
                let mut o = vec![0.0f32; r];
                nexus_runtime::matvec_tensor_threads(&file, name, &x, &mut o, 1).unwrap();
                serial_outs.push(o);
            }
            for threads in [2usize, 3, 4] {
                let mut got: Vec<Vec<f32>> = serial_outs
                    .iter()
                    .map(|o| vec![f32::NAN; o.len()])
                    .collect();
                let mut views: Vec<&mut [f32]> = got.iter_mut().map(|o| o.as_mut_slice()).collect();
                let ran = nexus_runtime::matvec_tensor_group_threads(
                    &file, &same_cols, &x, &mut views, threads, 0,
                )
                .unwrap();
                assert!(ran, "{policy}: grouped path refused");
                for (g, s) in got.iter().zip(&serial_outs) {
                    assert_eq!(
                        g.iter().map(|v| v.to_bits()).collect::<Vec<_>>(),
                        s.iter().map(|v| v.to_bits()).collect::<Vec<_>>(),
                        "{policy}: grouped {threads} threads differ from serial"
                    );
                }
            }
            // A shape mismatch is refused (nothing written), never silently wrong.
            let mut short = vec![0.0f32; 1];
            let mut other = vec![0.0f32; serial_outs[1].len()];
            let mut bad: Vec<&mut [f32]> = vec![short.as_mut_slice(), other.as_mut_slice()];
            assert!(!nexus_runtime::matvec_tensor_group_threads(
                &file,
                &same_cols[..2],
                &x,
                &mut bad,
                4,
                0
            )
            .unwrap());
            grouped_dtypes += 1;
        }
    }
    assert_eq!(
        grouped_dtypes, 4,
        "the grouped path must be exercised for every dtype"
    );
    // 4 dtypes x up to 3 thread counts really took the sharded path (not a silent serial fallback).
    assert!(
        nexus_runtime::sharded_matvec_count() >= before + 4,
        "sharded path never ran"
    );
}

#[test]
fn experimental_sharded_matvec_matches_existing_kernels_and_plan_cli() {
    let scratch = ScratchDir::new("sharded_matvec");
    let source = scratch.path().join("source.gguf");
    build_synthetic_transformer_gguf(&source).unwrap();
    for (policy, dtype) in [
        (
            QuantPolicy::TernaryHybrid,
            NexusTensorDtype::Ternary2BitGrouped,
        ),
        (QuantPolicy::Q8_0, NexusTensorDtype::Q8_0),
        (QuantPolicy::Q4_0, NexusTensorDtype::Q4_0),
        (QuantPolicy::F16, NexusTensorDtype::F16),
    ] {
        let path = scratch.path().join(format!("shards_{policy}.nexus"));
        compile_gguf(
            &source,
            &path,
            &CompileOptions {
                policy,
                group_size: 32,
                verify_digest: false,
            },
        )
        .unwrap();
        let file = NexusFile::open(&path).unwrap();
        let entry = file
            .manifest()
            .tensors
            .iter()
            .find(|e| e.dtype == dtype && e.shape.len() == 2 && e.shape[0] >= 7)
            .expect("fixture must contain the requested matrix dtype");
        let (rows, cols) = (entry.shape[0], entry.shape[1]);
        let x: Vec<f32> = (0..cols).map(|i| (i as f32 - 10.0) / 16.0).collect();
        let mut expected = vec![0.0; rows];
        nexus_runtime::matvec_tensor(&file, &entry.name, &x, &mut expected).unwrap();
        for (shards, active) in [(1, 1), (3, 1), (7, 2), (7, 7)] {
            let mut actual = vec![0.0; rows];
            nexus_runtime::matvec_tensor_sharded(
                &file,
                &entry.name,
                &x,
                &mut actual,
                shards,
                active,
            )
            .unwrap();
            for (a, b) in actual.iter().zip(&expected) {
                assert!((a - b).abs() < 1e-5, "{policy}: {a} != {b}");
            }
        }
        // Caller-supplied routing skips weight rows, rather than merely paging
        // every shard. Inactive rows must be zero; active rows match full matvec.
        let plan = nexus_runtime::plan_tensor_shards(entry, 7, 2).unwrap();
        let selected =
            nexus_runtime::select_top_k_shards(&[0.0, 3.0, -1.0, 2.0, 0.0, 0.0, 0.0], 2).unwrap();
        assert_eq!(selected, vec![1, 3]);
        let mut routed = vec![42.0; rows];
        let stats = nexus_runtime::matvec_tensor_routed_shards(
            &file,
            &entry.name,
            &x,
            &mut routed,
            7,
            2,
            &selected,
        )
        .unwrap();
        let active_rows: usize = selected
            .iter()
            .map(|&id| plan[id].row_end - plan[id].row_start)
            .sum();
        assert_eq!(stats.executed_shards, 2);
        assert_eq!(stats.skipped_shards, 5);
        assert_eq!(stats.active_weight_elements, active_rows * cols);
        assert_eq!(stats.total_weight_elements, rows * cols);
        let selected_bytes: usize = selected
            .iter()
            .map(|&id| {
                let s = &plan[id];
                s.data.end - s.data.start + s.scales.map_or(0, |r| r.end - r.start)
            })
            .sum();
        assert_eq!(stats.selected_encoded_bytes, selected_bytes);
        assert_eq!(stats.peak_owned_encoded_bytes, 0);
        let max_shard_bytes = selected
            .iter()
            .map(|&id| {
                let s = &plan[id];
                s.data.end - s.data.start + s.scales.map_or(0, |r| r.end - r.start)
            })
            .max()
            .unwrap();
        let options = nexus_runtime::BufferedShardOptions {
            shards: 7,
            max_active: 2,
            max_encoded_bytes: max_shard_bytes,
            scrub_on_drop: true,
        };
        let mut buffered = vec![42.0; rows];
        let buffered_stats = nexus_runtime::matvec_tensor_routed_buffered(
            &file,
            &entry.name,
            &x,
            &mut buffered,
            options,
            &selected,
        )
        .unwrap();
        assert_eq!(buffered, routed);
        assert_eq!(buffered_stats.peak_owned_encoded_bytes, max_shard_bytes);
        assert!(buffered_stats.buffer_scrubbing_enabled);
        assert_eq!(
            buffered_stats.active_weight_elements,
            stats.active_weight_elements
        );
        let too_small = nexus_runtime::BufferedShardOptions {
            max_encoded_bytes: max_shard_bytes - 1,
            ..options
        };
        let mut untouched = vec![42.0; rows];
        assert!(nexus_runtime::matvec_tensor_routed_buffered(
            &file,
            &entry.name,
            &x,
            &mut untouched,
            too_small,
            &selected,
        )
        .is_err());
        assert!(untouched.iter().all(|&v| v == 42.0));
        for shard in &plan {
            for row in shard.row_start..shard.row_end {
                if selected.contains(&shard.index) {
                    assert!((routed[row] - expected[row]).abs() < 1e-5);
                } else {
                    assert_eq!(routed[row], 0.0);
                }
            }
        }
        for bad in [&[][..], &[1, 1][..], &[7][..]] {
            let mut untouched = vec![42.0; rows];
            assert!(nexus_runtime::matvec_tensor_routed_shards(
                &file,
                &entry.name,
                &x,
                &mut untouched,
                7,
                2,
                bad,
            )
            .is_err());
            assert!(untouched.iter().all(|&v| v == 42.0));
        }
        assert!(
            nexus_runtime::matvec_tensor_sharded(&file, &entry.name, &x, &mut expected, 0, 1)
                .is_err()
        );
        assert!(
            nexus_runtime::matvec_tensor_sharded(&file, &entry.name, &x, &mut expected, 3, 4)
                .is_err()
        );
        assert!(nexus_runtime::matvec_tensor_sharded(
            &file,
            &entry.name,
            &x[..cols - 1],
            &mut expected,
            3,
            1
        )
        .is_err());
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
            .arg("shard-plan")
            .arg(&path)
            .args([
                "--tensor",
                &entry.name,
                "--shards",
                "3",
                "--max-active",
                "2",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["status"], "advisory_single_tensor_plan");
        assert_eq!(report["inference_executed"], false);
        assert_eq!(report["resident_memory_limit_enforced"], false);
        assert_eq!(report["plan"].as_array().unwrap().len(), 3);
        assert_eq!(report["plan"][2]["batch"], 1);
    }
}

#[test]
fn selected_ffn_all_shards_match_existing_synthetic_model_block() {
    let scratch = ScratchDir::new("structured_ffn");
    let source = scratch.path().join("source.gguf");
    let path = scratch.path().join("model.nexus");
    build_synthetic_transformer_gguf(&source).unwrap();
    compile_gguf(
        &source,
        &path,
        &CompileOptions {
            policy: QuantPolicy::F16,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let file = NexusFile::open(&path).unwrap();
    let gate_name = "layers.0.mlp.gate_proj.weight";
    let up_name = "layers.0.mlp.up_proj.weight";
    let down_name = "layers.0.mlp.down_proj.weight";
    let gate_entry = file.tensor_entry(gate_name).unwrap();
    let down_entry = file.tensor_entry(down_name).unwrap();
    let (intermediate, input) = (gate_entry.shape[0], gate_entry.shape[1]);
    let output_width = down_entry.shape[0];
    assert_eq!(down_entry.shape[1], intermediate);
    let x: Vec<_> = (0..input).map(|v| (v as f32 - 8.0) / 32.0).collect();
    let mut gate = vec![0.0; intermediate];
    let mut up = vec![0.0; intermediate];
    let mut activation = vec![0.0; intermediate];
    let mut expected = vec![0.0; output_width];
    nexus_runtime::matvec_tensor(&file, gate_name, &x, &mut gate).unwrap();
    nexus_runtime::matvec_tensor(&file, up_name, &x, &mut up).unwrap();
    nexus_ternary_kernels::swiglu_elementwise(&gate, &up, &mut activation).unwrap();
    nexus_runtime::matvec_tensor(&file, down_name, &activation, &mut expected).unwrap();
    // Materializing F32 is intentional for this small research parity fixture;
    // it does not validate bounded model-weight loading.
    let gate_weights = file.read_tensor_f32(gate_name).unwrap();
    let up_weights = file.read_tensor_f32(up_name).unwrap();
    let down_weights = file.read_tensor_f32(down_name).unwrap();
    let weights = nexus_runtime::F32SwiGlu {
        input_width: input,
        intermediate_width: intermediate,
        output_width,
        gate: &gate_weights,
        up: &up_weights,
        down: &down_weights,
    };
    let mut actual = vec![0.0; output_width];
    let work =
        nexus_runtime::selected_swiglu_ffn(&weights, &x, &mut actual, 4, &[0, 1, 2, 3]).unwrap();
    assert_eq!(work.evaluated_weight_elements, work.total_weight_elements);
    for (a, b) in actual.iter().zip(expected) {
        assert!(
            (a - b).abs() < 1e-4,
            "selected FFN {a} differs from dense {b}"
        );
    }
    let sparse = nexus_runtime::selected_swiglu_ffn(&weights, &x, &mut actual, 4, &[0]).unwrap();
    assert_eq!(sparse.active_neurons, intermediate / 4);
    assert!(sparse.evaluated_weight_elements < sparse.total_weight_elements);
    let router_weights = vec![0.0; 4 * input];
    let router = nexus_runtime::F32ShardRouter {
        input_width: input,
        shard_count: 4,
        weights: &router_weights,
        biases: Some(&[1.0, 0.0, 0.0, 0.0]),
    };
    let mut routed = vec![0.0; output_width];
    let result = nexus_runtime::routed_swiglu_ffn(&weights, &router, &x, &mut routed, 1).unwrap();
    assert_eq!(result.selected_shards, vec![0]);
    assert_eq!(result.ffn, sparse);
    assert_eq!(result.router_multiply_accumulates, 4 * input);
    assert_eq!(result.router_bias_values, 4);
    assert_eq!(routed, actual);
}

#[tokio::test]
async fn test_live_axum_http_sse_ndjson_endpoints_and_security_controls() {
    let scratch = ScratchDir::new("http_server");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();

    // Compile two models directly into `models_dir` (Dense Transformer & Sparse MoE).
    let opts = CompileOptions {
        policy: QuantPolicy::TernaryHybrid,
        group_size: 32,
        verify_digest: false,
    };
    let gguf_src = scratch.path().join("source.gguf");
    build_synthetic_transformer_gguf(&gguf_src).unwrap();
    compile_gguf(&gguf_src, &models_dir.join("tiny-llama.nexus"), &opts).unwrap();

    let moe_src = scratch.path().join("moe_src");
    build_synthetic_moe_safetensors(&moe_src).unwrap();
    compile_safetensors(&moe_src, &models_dir.join("tiny-moe.nexus"), &opts).unwrap();

    // Start live Axum server on ephemeral loopback port `127.0.0.1:0`.
    // Isolate the third-party model stores: the health count must not include the machine's real Ollama / LM Studio
    // models (PC pass 2026-12-09 saw 68 instead of 2). Empty folders inside the scratch dir stand in for both stores.
    let empty_ollama = scratch.path().join("empty-ollama");
    let empty_lmstudio = scratch.path().join("empty-lmstudio");
    fs::create_dir_all(&empty_ollama).unwrap();
    fs::create_dir_all(&empty_lmstudio).unwrap();
    std::env::set_var("OLLAMA_MODELS", &empty_ollama);
    std::env::set_var("LMSTUDIO_MODELS", &empty_lmstudio);
    let state = Arc::new(RuntimeAppState::new(&models_dir, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");

    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = nexus_tls::http_client();

    // 1. GET /health + Localhost CORS allow-list check
    let health_resp = client
        .get(format!("{base}/health"))
        .header("Origin", "http://127.0.0.1:11438")
        .send()
        .await
        .unwrap();
    assert_eq!(health_resp.status(), 200);
    assert_eq!(
        health_resp
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("http://127.0.0.1:11438")
    );
    let health_json: serde_json::Value = health_resp.json().await.unwrap();
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["service"], "nexus-runtime");
    assert_eq!(health_json["models_available"], 2);

    // Untrusted external Origin must NOT receive Access-Control-Allow-Origin.
    let bad_cors = client
        .get(format!("{base}/health"))
        .header("Origin", "https://evil.example.com")
        .send()
        .await
        .unwrap();
    assert!(bad_cors
        .headers()
        .get("access-control-allow-origin")
        .is_none());

    // AUD-NEX-01 (audit 2026-12-05): DNS-rebinding guard. Without a management token, a
    // management read whose Host names another domain is refused even with no Origin header.
    let rebound = client
        .get(format!("{base}/v1/nexus/production/records"))
        .header("Host", "attacker.example:11436")
        .send()
        .await
        .unwrap();
    assert_eq!(rebound.status(), 403);
    let rebound_json: serde_json::Value = rebound.json().await.unwrap();
    assert_eq!(rebound_json["code"], "foreign_host_refused");
    // The same read with the local Host still passes the guard (any answer but 403).
    let local = client
        .get(format!("{base}/v1/nexus/production/records"))
        .send()
        .await
        .unwrap();
    assert_ne!(local.status(), 403);

    // 2. GET /v1/models
    let models_json: serde_json::Value = client
        .get(format!("{base}/v1/models"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(models_json["object"], "list");
    assert_eq!(models_json["data"].as_array().unwrap().len(), 2);

    // 3. POST /v1/chat/completions (JSON mode on Sparse MoE)
    let chat_json: serde_json::Value = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "tiny-moe",
            "messages": [{"role": "user", "content": "hello nexus"}],
            "stream": false,
            "max_tokens": 8,
            "temperature": 0.0,
            "seed": 42
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chat_json["object"], "chat.completion");
    assert!(chat_json["usage"]["prompt_tokens"].as_u64().unwrap() > 0);
    assert!(
        chat_json["nexus_telemetry"]["experts_skipped"]
            .as_u64()
            .unwrap()
            > 0
    );

    // 4. POST /v1/chat/completions (SSE streaming mode)
    let sse_resp = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "tiny-llama",
            "messages": [{"role": "user", "content": "hello world"}],
            "stream": true,
            "max_tokens": 6,
            "temperature": 0.0,
            "seed": 42
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), 200);
    let sse_body = sse_resp.text().await.unwrap();
    assert!(sse_body.contains("data: "), "SSE must emit data frames");
    assert!(
        sse_body.contains("[DONE]"),
        "SSE must terminate with [DONE]"
    );

    // 5. POST /v1/completions (JSON + SSE)
    let cmpl_json: serde_json::Value = client
        .post(format!("{base}/v1/completions"))
        .json(&serde_json::json!({
            "model": "tiny-llama",
            "prompt": "nexus engine",
            "stream": false,
            "max_tokens": 6,
            "temperature": 0.0
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cmpl_json["object"], "text_completion");

    let cmpl_sse = client
        .post(format!("{base}/v1/completions"))
        .json(&serde_json::json!({
            "model": "tiny-llama",
            "prompt": "nexus engine",
            "stream": true,
            "max_tokens": 4,
            "temperature": 0.0
        }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(cmpl_sse.contains("data: ") && cmpl_sse.contains("[DONE]"));

    // 6. GET /api/tags
    let tags_json: serde_json::Value = client
        .get(format!("{base}/api/tags"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tags_json["models"].as_array().unwrap().len(), 2);

    // 7. POST /api/chat (JSON + NDJSON streaming)
    let ollama_chat_json: serde_json::Value = client
        .post(format!("{base}/api/chat"))
        .json(&serde_json::json!({
            "model": "tiny-llama",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": false,
            "options": { "num_predict": 6, "temperature": 0.0 }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ollama_chat_json["done"], true);

    let ollama_chat_ndjson = client
        .post(format!("{base}/api/chat"))
        .json(&serde_json::json!({
            "model": "tiny-llama",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": true,
            "options": { "num_predict": 5, "temperature": 0.0 }
        }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let ndjson_lines: Vec<serde_json::Value> = ollama_chat_ndjson
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid ndjson line"))
        .collect();
    assert!(ndjson_lines.len() >= 2);
    assert_eq!(ndjson_lines.last().unwrap()["done"], true);

    // 8. POST /api/generate (JSON + NDJSON)
    let gen_json: serde_json::Value = client
        .post(format!("{base}/api/generate"))
        .json(&serde_json::json!({
            "model": "tiny-llama",
            "prompt": "nexus",
            "stream": false,
            "options": { "num_predict": 5, "temperature": 0.0 }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(gen_json["done"], true);

    let gen_ndjson = client
        .post(format!("{base}/api/generate"))
        .json(&serde_json::json!({
            "model": "tiny-llama",
            "prompt": "nexus",
            "stream": true,
            "options": { "num_predict": 4, "temperature": 0.0 }
        }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let gen_lines: Vec<serde_json::Value> = gen_ndjson
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid ndjson line"))
        .collect();
    assert!(gen_lines.len() >= 2);
    assert_eq!(gen_lines.last().unwrap()["done"], true);

    // 9. GET /nexus/models/list, /nexus/models/inspect, /nexus/hardware/profile
    let list_json: serde_json::Value = client
        .get(format!("{base}/nexus/models/list"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_json["models"].as_array().unwrap().len(), 2);

    let inspect_json: serde_json::Value = client
        .get(format!("{base}/nexus/models/inspect?model=tiny-moe"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(inspect_json["model"], "tiny-moe");
    assert!(
        inspect_json["tier_plan"]["active_param_ratio"]
            .as_f64()
            .unwrap()
            < 1.0
    );

    let hw_json: serde_json::Value = client
        .get(format!("{base}/nexus/hardware/profile"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(hw_json["cpu_logical_cores"].as_u64().unwrap() >= 1);

    // 10. POST /nexus/models/convert (safe conversion into models_dir)
    let conv_resp = client
        .post(format!("{base}/nexus/models/convert"))
        .json(&serde_json::json!({
            "source": gguf_src.to_string_lossy(),
            "output_name": "converted-tf",
            "policy": "q8_0"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(conv_resp.status(), 200);
    let conv_json: serde_json::Value = conv_resp.json().await.unwrap();
    assert_eq!(conv_json["status"], "ok");
    assert_eq!(conv_json["model"], "converted-tf");
    assert!(models_dir.join("converted-tf.nexus").is_file());
    // `UNX-CMP-11`: every conversion finishes with a lineage entry and an
    // honest fidelity report; both come back here and live in the ledger.
    let lineage_id = conv_json["lineage_id"]
        .as_str()
        .expect("lineage id present")
        .to_string();
    assert!(lineage_id.starts_with("cnv-"));
    assert!(conv_json["fidelity_report"]["measured"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m.as_str().unwrap().contains("cosine similarity")));
    assert!(conv_json["fidelity_report"]["not_measured"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m.as_str().unwrap().contains("generation quality")));
    let lineage_resp = client
        .get(format!("{base}/v1/nexus/conversions/lineage"))
        .send()
        .await
        .unwrap();
    assert_eq!(lineage_resp.status(), 200);
    let ledger: serde_json::Value = lineage_resp.json().await.unwrap();
    let found = ledger["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["conversion_id"].as_str() == Some(lineage_id.as_str()))
        .expect("the conversion is in the ledger");
    assert_eq!(found["output"]["format"], "nexus-v1");
    assert_eq!(found["output"]["name"], "converted-tf.nexus");
    assert_eq!(
        found["input"]["name"],
        gguf_src.file_name().unwrap().to_str().unwrap()
    );
    assert_eq!(found["output"]["sha256"].as_str().unwrap().len(), 64);
    // Display safety: no full local path is recorded.
    let raw_ledger = serde_json::to_string(&ledger).unwrap();
    assert!(!raw_ledger.contains(&models_dir.to_string_lossy().to_string()));

    // `UNX-QA-12`: the fidelity gate holds a conversion below the threshold.
    // A caller-requested stricter threshold of 1.0 holds the same source
    // (the measured cosine is below 1.0), the output is removed, and the
    // failure names the threshold, the measured value and the acceptance.
    let held = client
        .post(format!("{base}/nexus/models/convert"))
        .json(&serde_json::json!({
            "source": gguf_src.to_string_lossy(),
            "output_name": "held-tf",
            "policy": "q8_0",
            "min_mean_cosine_similarity": 1.0
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(held.status(), 400);
    let held_body: serde_json::Value = held.json().await.unwrap();
    let held_msg = held_body["error"]["message"]
        .as_str()
        .expect("the hold names its reason")
        .to_string();
    assert!(held_msg.contains("mean cosine similarity"), "{held_msg}");
    assert!(held_msg.contains("1.0000"), "{held_msg}");
    assert!(held_msg.contains("accept_low_fidelity=true"), "{held_msg}");
    assert!(
        !models_dir.join("held-tf.nexus").is_file(),
        "a held conversion keeps no output"
    );
    // An out-of-range override is refused before anything runs.
    let refused = client
        .post(format!("{base}/nexus/models/convert"))
        .json(&serde_json::json!({
            "source": gguf_src.to_string_lossy(),
            "output_name": "refused-tf",
            "min_mean_cosine_similarity": 1.5
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 400);
    // A request that names no policy is converted with q8_0, never with a ternary policy.
    let by_default = client
        .post(format!("{base}/nexus/models/convert"))
        .json(&serde_json::json!({
            "source": gguf_src.to_string_lossy(),
            "output_name": "default-policy-tf"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(by_default.status(), 200);
    let by_default_json: serde_json::Value = by_default.json().await.unwrap();
    assert_eq!(by_default_json["quant_policy"], "q8_0");
    // Accepting the hold commits the conversion and records the acceptance.
    let accepted = client
        .post(format!("{base}/nexus/models/convert"))
        .json(&serde_json::json!({
            "source": gguf_src.to_string_lossy(),
            "output_name": "accepted-tf",
            "policy": "q8_0",
            "min_mean_cosine_similarity": 1.0,
            "accept_low_fidelity": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(accepted.status(), 200);
    let accepted_json: serde_json::Value = accepted.json().await.unwrap();
    assert_eq!(accepted_json["fidelity_gate"]["verdict"], "hold-accepted");
    assert_eq!(accepted_json["fidelity_gate"]["accepted_by_user"], true);
    assert_eq!(accepted_json["fidelity_gate"]["threshold"], 1.0);
    assert!(models_dir.join("accepted-tf.nexus").is_file());
    let lineage_resp = client
        .get(format!("{base}/v1/nexus/conversions/lineage"))
        .send()
        .await
        .unwrap();
    let ledger: serde_json::Value = lineage_resp.json().await.unwrap();
    let accepted_entry = ledger["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["output"]["name"] == "accepted-tf.nexus")
        .expect("the accepted conversion is in the ledger");
    assert_eq!(accepted_entry["fidelity_gate"]["verdict"], "hold-accepted");
    assert_eq!(accepted_entry["fidelity_gate"]["accepted_by_user"], true);

    // 11. CWE-22 Path traversal & CWE-400 resource-cap rejection checks -> 400 Bad Request
    let trav_inspect = client
        .get(format!("{base}/nexus/models/inspect?model=../secret"))
        .send()
        .await
        .unwrap();
    assert_eq!(trav_inspect.status(), 400);

    let trav_chat = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "../../etc/passwd",
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(trav_chat.status(), 400);

    let trav_convert = client
        .post(format!("{base}/nexus/models/convert"))
        .json(&serde_json::json!({
            "source": "../outside.gguf",
            "output_name": "escape"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(trav_convert.status(), 400);

    let cap_reject = client
        .post(format!("{base}/v1/completions"))
        .json(&serde_json::json!({
            "model": "tiny-llama",
            "prompt": "hi",
            "max_tokens": 999999
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cap_reject.status(), 400);

    server_handle.abort();
}

#[tokio::test]
async fn nxm_v2_universal_loader_and_http_inference_parity() {
    let dir = ScratchDir::new("nxm_v2_e2e");
    let models_dir = dir.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();

    let opts = CompileOptions {
        policy: QuantPolicy::TernaryHybrid,
        group_size: 32,
        verify_digest: false,
    };

    // Compile identical synthetic hybrid Jamba checkpoint to `.nexus` v1 and `.nxm` v2.
    let hybrid_src = dir.path().join("hybrid_st");
    build_synthetic_hybrid_safetensors(&hybrid_src).unwrap();

    let v1_path = models_dir.join("hybrid-v1.nexus");
    let v2_path = models_dir.join("hybrid-v2.nxm");
    compile_auto_format(
        &hybrid_src.to_string_lossy(),
        None,
        &v1_path,
        &opts,
        OutputContainerFormat::NexusV1,
    )
    .unwrap();
    compile_auto_format(
        &hybrid_src.to_string_lossy(),
        None,
        &v2_path,
        &opts,
        OutputContainerFormat::NxmV2,
    )
    .unwrap();

    // 1. Verify deterministic token-for-token inference parity between `.nexus` v1 and `.nxm` v2!
    let eng_v1 = NexusEngine::load_universal(&v1_path, None).unwrap();
    let eng_v2 = NexusEngine::load_universal(&v2_path, None).unwrap();
    let params = GenParams {
        max_tokens: 8,
        temperature: 0.0,
        seed: 42,
        ..GenParams::default()
    };
    let res_v1 = eng_v1
        .generate("hello nexus", &params, |_, _| true)
        .unwrap();
    let res_v2 = eng_v2
        .generate("hello nexus", &params, |_, _| true)
        .unwrap();
    assert_eq!(res_v1.token_ids, res_v2.token_ids);
    assert_eq!(res_v1.text, res_v2.text);
    assert!(res_v2.generated_tokens > 0);

    // 2. Verify live HTTP server serves `.nxm` v2 models via `/api/tags`, `/nexus/models/list`,
    //    `/nexus/models/inspect`, `/nexus/models/convert` (`format: "nxm-v2"`), and `/v1/chat/completions`.
    let state = Arc::new(RuntimeAppState::new(&models_dir, Some(2048)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");
    let client = nexus_tls::http_client();

    let gguf_src = build_synthetic_transformer_gguf(&dir.path().join("tf.gguf")).unwrap();
    let conv_resp = client
        .post(format!("{base}/nexus/models/convert"))
        .json(&serde_json::json!({
            "source": gguf_src.to_string_lossy(),
            "output_name": "converted-v2",
            "policy": "ternary-hybrid",
            "group_size": 32,
            "format": "nxm-v2",
            "accept_low_fidelity": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(conv_resp.status(), 200);
    let conv_json: serde_json::Value = conv_resp.json().await.unwrap();
    assert_eq!(conv_json["format"], "nxm-v2");
    assert!(models_dir.join("converted-v2.nxm").is_file());

    let inspect_json: serde_json::Value = client
        .get(format!(
            "{base}/nexus/models/inspect?model=converted-v2.nxm"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(inspect_json["format"], "nxm-v2");
    assert_eq!(inspect_json["extension_mismatch"], false);
    assert!(inspect_json["manifest"].is_object());

    let chat_resp = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "converted-v2.nxm",
            "messages": [{"role": "user", "content": "test nxm v2 chat"}],
            "max_tokens": 6,
            "temperature": 0.0
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(chat_resp.status(), 200);
    let chat_json: serde_json::Value = chat_resp.json().await.unwrap();
    assert!(chat_json["usage"]["completion_tokens"].as_u64().unwrap() > 0);

    server_handle.abort();
}

// ----------------------------------------------------------------------------
// `UNX-API-06`: management routes refuse unauthorised and cross-origin calls;
// inference and dialect routes are never management and keep working.
// ----------------------------------------------------------------------------

#[tokio::test]
async fn management_guard_refuses_cross_origin_and_unauthorized_calls() {
    let scratch = ScratchDir::new("api06");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();

    // No token configured: cross-origin is refused, local calls proceed.
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = nexus_tls::http_client();
    // Foreign Origin on a management route: 403 before the handler runs.
    let resp = client
        .post(format!("{base}/v1/nexus/composites/operate"))
        .header("Origin", "https://evil.example.com")
        .header("Content-Type", "application/json")
        .body(r#"{"op":"nope"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "cross-origin management call refused"
    );
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["code"], "cross_origin_refused");

    // No Origin (local tooling): the handler runs; an unknown op is a plain 400.
    let resp = client
        .post(format!("{base}/v1/nexus/composites/operate"))
        .header("Content-Type", "application/json")
        .body(r#"{"op":"nope"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    // Inference routes are never management: a local program reaches the handler. A page of a foreign site does not:
    // since 2026-12-26 the gate in front of all routes refuses its Origin here too (CWE-346).
    let chat = || {
        client
            .post(format!("{base}/v1/chat/completions"))
            .header("Content-Type", "application/json")
            .body(r#"{"model":"tiny-llama","messages":[]}"#)
    };
    let resp = chat().send().await.unwrap();
    assert_ne!(
        resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "inference route is not a management route"
    );
    let resp = chat()
        .header("Origin", "https://evil.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
    server_handle.abort();

    // Token configured: unauthorised management calls get 401, authorised
    // ones proceed, and cross-origin is still refused first.
    let mut state = RuntimeAppState::new(&models_dir, Some(512));
    state.management_token = Some("sekrit-token".to_string());
    let app = build_router(Arc::new(state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let resp = client
        .post(format!("{base}/v1/nexus/composites/operate"))
        .header("Content-Type", "application/json")
        .body(r#"{"op":"nope"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "management call without the token"
    );
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["code"], "unauthorized");

    let resp = client
        .post(format!("{base}/v1/nexus/composites/operate"))
        .header("Authorization", "Bearer wrong-token")
        .header("Content-Type", "application/json")
        .body(r#"{"op":"nope"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "wrong token refused"
    );

    let resp = client
        .post(format!("{base}/v1/nexus/composites/operate"))
        .header("Origin", "https://evil.example.com")
        .header("Authorization", "Bearer sekrit-token")
        .header("Content-Type", "application/json")
        .body(r#"{"op":"nope"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "cross-origin refused even with the token"
    );

    let resp = client
        .post(format!("{base}/v1/nexus/composites/operate"))
        .header("X-Nexus-Management-Token", "sekrit-token")
        .header("Content-Type", "application/json")
        .body(r#"{"op":"nope"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "token via the dedicated header authorises"
    );
    // Reads stay open.
    let resp = client.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    server_handle.abort();
}

// ----------------------------------------------------------------------------
// `UNX-DET-10` / `UNX-D7`: the Hub-lookup route runs only on an explicit
// consented action, honors the allow-list, and is honest about the transport.
// ----------------------------------------------------------------------------

#[tokio::test]
async fn backends_route_reports_health_what_unlocks_and_policy_blocks() {
    let scratch = ScratchDir::new("api04");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();
    let resp = client
        .get(format!("{base}/v1/nexus/backends"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    let catalog = body["backends"].as_array().expect("the catalog is listed");
    let health = body["backend_health"]
        .as_array()
        .expect("backend_health is reported");
    assert_eq!(
        catalog.len(),
        health.len(),
        "every backend has a health record"
    );
    for (manifest, h) in catalog.iter().zip(health.iter()) {
        assert_eq!(manifest["id"], h["backend_id"]);
        // The report shows what each backend unlocks.
        assert!(
            h["unlocks"].as_array().unwrap().len()
                == manifest["supported_capabilities"].as_array().unwrap().len()
        );
        assert!(h["healthy"].is_boolean());
        assert!(!h["checks"].as_array().unwrap().is_empty());
        for c in h["checks"].as_array().unwrap() {
            let verdict = c["verdict"].as_str().unwrap();
            assert!(verdict == "pass" || verdict == "fail" || verdict == "unknown");
        }
        // Consistency: healthy means every check passed (fail closed).
        let all_pass = h["checks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["verdict"] == "pass");
        assert_eq!(
            h["healthy"].as_bool().unwrap(),
            all_pass,
            "{}",
            h["backend_id"]
        );
    }
    // The native backend is ready and its health echoes readiness.
    let native = health
        .iter()
        .find(|h| h["backend_id"] == "nexus-native-nxm")
        .expect("the native backend is listed");
    assert_eq!(native["status"], "ready");
    assert_eq!(native["healthy"], serde_json::Value::Bool(true));
    server_handle.abort();
}

#[tokio::test]
async fn api_surface_streamed_media_upload_fetch_and_route_limits() {
    // `UNX-API-14`: the declared surface answers placement per modality,
    // a large upload is consumed chunk-wise into a digest-keyed file
    // handle (idempotent, private), the handle streams back byte-equal
    // with its digest, traversal is refused, and the per-route body
    // limits enforce the declared caps (413 over the control cap).
    let scratch = ScratchDir::new("api14");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // The declared surface: the upload row is media, runtime-only,
    // 64 MiB, streamed, file-handle; media never places on the proxy.
    let resp = client
        .get(format!("{base}/v1/nexus/api/surface"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["placement_rule"]["media"], "runtime");
    assert_eq!(body["placement_rule"]["text"], "both");
    let routes = body["routes"].as_array().unwrap();
    let upload = routes
        .iter()
        .find(|r| r["path"] == "/v1/nexus/media/upload")
        .expect("the upload row is declared");
    assert_eq!(upload["modality"], "media");
    assert_eq!(upload["placement"], "runtime");
    assert_eq!(upload["body_limit_bytes"], 64 * 1024 * 1024u64);
    assert_eq!(upload["streamed_upload"], true);
    assert_eq!(upload["output"], "file-handle");
    assert!(routes
        .iter()
        .all(|r| r["placement"] != "proxy" || r["modality"] != "media"));

    // A large audio upload: streamed chunk-wise into a file handle.
    let audio: Vec<u8> = (0..(2 * 1024 * 1024usize))
        .map(|i| (i % 251) as u8)
        .collect();
    let resp = client
        .post(format!("{base}/v1/nexus/media/upload"))
        .header("Content-Type", "audio/wav")
        .body(audio.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "the large upload works within the declared limits"
    );
    let handle: serde_json::Value = resp.json().await.unwrap();
    let handle_path = handle["path"].as_str().unwrap().to_string();
    assert!(handle_path.starts_with("uploads/"));
    assert!(handle_path.ends_with(".wav"));
    assert_eq!(handle["bytes"], audio.len() as u64);
    assert_eq!(handle["mime"], "audio/wav");
    assert_eq!(handle["streamed"], true);
    assert_eq!(handle["sha256"].as_str().unwrap().len(), 64);
    // The staged file is private on disk.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let stored = models_dir.join("media").join(&handle_path);
        let mode = fs::metadata(&stored).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // Idempotent: the same bytes return the same handle.
    let resp = client
        .post(format!("{base}/v1/nexus/media/upload"))
        .header("Content-Type", "audio/wav")
        .body(audio.clone())
        .send()
        .await
        .unwrap();
    let again: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(again["path"], handle["path"]);
    assert_eq!(again["sha256"], handle["sha256"]);

    // The file handle streams back byte-equal with its digest.
    let resp = client
        .get(format!("{base}/v1/nexus/media/fetch"))
        .query(&[("path", handle_path.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.headers()["content-type"], "audio/wav");
    assert_eq!(
        resp.headers()["x-nexus-media-sha256"],
        handle["sha256"].as_str().unwrap()
    );
    let fetched = resp.bytes().await.unwrap();
    assert_eq!(fetched.as_ref(), audio.as_slice());

    // Traversal and unknown handles are refused.
    let resp = client
        .get(format!("{base}/v1/nexus/media/fetch"))
        .query(&[("path", "../escape.wav")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
    let resp = client
        .get(format!("{base}/v1/nexus/media/fetch"))
        .query(&[("path", "uploads/missing.wav")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);

    // Undeclared mime types and empty uploads are refused outright.
    let resp = client
        .post(format!("{base}/v1/nexus/media/upload"))
        .header("Content-Type", "application/x-msdownload")
        .body(b"MZ".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let resp = client
        .post(format!("{base}/v1/nexus/media/upload"))
        .header("Content-Type", "audio/wav")
        .body(Vec::<u8>::new())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // The per-route middleware enforces the declared control cap: a
    // 1 MiB + 1 KiB JSON body on a control route is a 413 naming the
    // rule, before the handler runs.
    let oversized = format!("{{\"pad\":\"{}\"}}", "x".repeat(1024 * 1024 + 1024));
    let resp = client
        .post(format!("{base}/v1/nexus/backends/install-plan"))
        .header("Content-Type", "application/json")
        .body(oversized)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
    let body: serde_json::Value = resp.json().await.unwrap();
    let refusal = body["error"].as_str().unwrap();
    assert!(refusal.contains("over the route's 1048576 B cap"));
    assert!(!refusal.contains("UNX-"), "no plan number in a refusal");

    server_handle.abort();
}

// ----------------------------------------------------------------------------
// `UNX-RUN-03`: isolation profiles. The declared profiles answer on
// `/v1/nexus/isolation`; on Linux x86_64 the self-probe proves no network
// and no extra file access, and the supervisor spawns a hardened child.
// ----------------------------------------------------------------------------

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod run03 {
    // Raw syscalls for the probe child (x86_64 numbers; no libc crate).
    extern "C" {
        pub fn syscall(number: i64, ...) -> i64;
    }
    pub const SYS_OPEN: i64 = 2;
    pub const SYS_SOCKET: i64 = 41;
    pub const SYS_PREAD64: i64 = 17;
    pub const SYS_UNLINK: i64 = 87;
    pub const SYS_EXECVE: i64 = 59;
    pub const AF_INET: u64 = 2;
    pub const SOCK_STREAM: u64 = 1;

    /// errno of a syscall result (`0` on success).
    pub fn errno_of(ret: i64) -> i32 {
        if ret == -1 {
            std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
        } else {
            0
        }
    }

    pub fn cstr(s: &str) -> std::ffi::CString {
        std::ffi::CString::new(s).unwrap()
    }
}

#[test]
// Where the Linux probes are compiled out, the early return is the last statement.
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(clippy::needless_return)
)]
fn isolation_self_probe() {
    // Child mode is selected by the environment (the libtest harness
    // refuses unknown CLI flags); the parent mode drives both probes.
    let probe_target = std::env::var("NEXUS_PROBE_TARGET").unwrap_or_default();
    if probe_target.is_empty() {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        run03_parent();
        return;
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    run03_child(&probe_target);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn run03_child(target_flag: &str) {
    use run03::*;
    use std::io::Write;
    let target = if target_flag == "cpu-parser" {
        nexus_runtime::isolation::IsolationTarget::CpuParser
    } else {
        nexus_runtime::isolation::IsolationTarget::GpuHelper
    };
    // The parser imprisons itself before touching any input (a pre-exec
    // install would block its own execve); the GPU helper was hardened
    // pre-exec by the parent. Every hardening failure aborts.
    if target == nexus_runtime::isolation::IsolationTarget::CpuParser {
        nexus_runtime::isolation::self_imprison(target);
    }
    let socket_errno = errno_of(unsafe { syscall(SYS_SOCKET, AF_INET, SOCK_STREAM, 0) });
    let path = cstr("/etc/passwd");
    let open_errno = errno_of(unsafe { syscall(SYS_OPEN, path.as_ptr() as u64, 0) });
    let unlink_errno = match std::env::var("NEXUS_PROBE_UNLINK") {
        Ok(p) if !p.is_empty() => {
            let c = cstr(&p);
            errno_of(unsafe { syscall(SYS_UNLINK, c.as_ptr() as u64) })
        }
        _ => -1,
    };
    // A path that cannot exist: the GPU helper's filter allows execve
    // (ENOENT on the lookup); the parser's denies the call itself (EPERM).
    let missing = cstr("/nonexistent-nexus-isolation-probe");
    let argv: [u64; 2] = [missing.as_ptr() as u64, 0];
    let envp: [u64; 1] = [0];
    let exec_errno = errno_of(unsafe {
        syscall(
            SYS_EXECVE,
            missing.as_ptr() as u64,
            argv.as_ptr() as u64,
            envp.as_ptr() as u64,
        )
    });
    // The inherited stdin handle stays readable (the legitimate channel).
    let mut buf = [0u8; 16];
    let pread_bytes = unsafe { syscall(SYS_PREAD64, 0, buf.as_mut_ptr() as u64, 16, 0) };
    println!(
        "{{\"probe\":true,\"socket_errno\":{},\"open_errno\":{},\"unlink_errno\":{},\"exec_errno\":{},\"pread_bytes\":{}}}",
        socket_errno, open_errno, unlink_errno, exec_errno, pread_bytes
    );
    let _ = std::io::stdout().flush();
    std::process::exit(0);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn run03_parent() {
    let dir = std::env::temp_dir().join(format!("run03-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let victim = dir.join("probe-unlink-me.bin");
    std::fs::write(&victim, b"victim").unwrap();
    let input = dir.join("probe-input.bin");
    std::fs::write(&input, b"GGUF-fake-input").unwrap();
    let exe = std::env::current_exe().unwrap();

    let run_probe = |target_flag: &str| -> serde_json::Value {
        let file = std::fs::File::open(&input).unwrap();
        let mut cmd = std::process::Command::new(&exe);
        cmd.args(["--exact", "isolation_self_probe", "--nocapture"])
            .env("NEXUS_PROBE_TARGET", target_flag)
            .env("NEXUS_PROBE_UNLINK", &victim)
            .stdin(std::process::Stdio::from(file))
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        {
            use std::os::unix::process::CommandExt;
            let t = if target_flag == "cpu-parser" {
                nexus_runtime::isolation::IsolationTarget::CpuParser
            } else {
                nexus_runtime::isolation::IsolationTarget::GpuHelper
            };
            let plan = nexus_runtime::isolation::pre_exec_plan(t);
            // SAFETY: only syscalls on the parent-built plan run in the child.
            unsafe {
                cmd.pre_exec(move || nexus_runtime::isolation::pre_exec_hardening(&plan));
            }
        }
        let out = cmd.output().expect("probe spawn");
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text
            .lines()
            .find(|l| l.starts_with("{\"probe\":true"))
            .unwrap_or_else(|| {
                panic!(
                    "the {target_flag} probe printed no report:\nstdout: {text}\nstderr: {}",
                    String::from_utf8_lossy(&out.stderr)
                )
            });
        serde_json::from_str(line).expect("probe report is JSON")
    };

    // GPU helper: network denied by the pre-exec seccomp filter; file
    // access and exec stay allowed (the path-confinement layer owns
    // them, and the report says so); the inherited handle reads.
    let gpu = run_probe("gpu-helper");
    assert_eq!(
        gpu["socket_errno"], 1,
        "socket is EPERM under the seccomp network filter"
    );
    assert_eq!(
        gpu["open_errno"], 0,
        "file opens stay allowed under the gpu-helper profile"
    );
    assert_eq!(gpu["unlink_errno"], 0);
    assert_eq!(
        gpu["exec_errno"], 2,
        "execve is not filtered (ENOENT on the missing path)"
    );
    assert!(gpu["pread_bytes"].as_i64().unwrap() > 0);
    assert!(
        !victim.exists(),
        "the gpu-helper profile honestly does not stop the unlink"
    );

    // CPU parser: the self-imprisoned filter denies the network family,
    // extra file access and exec with EPERM; the inherited handle reads.
    std::fs::write(&victim, b"victim").unwrap();
    let parser = run_probe("cpu-parser");
    assert_eq!(parser["socket_errno"], 1);
    assert_eq!(
        parser["open_errno"], 1,
        "extra file access is EPERM under the parser filter"
    );
    assert_eq!(parser["unlink_errno"], 1);
    assert_eq!(parser["exec_errno"], 1);
    assert!(parser["pread_bytes"].as_i64().unwrap() > 0);
    assert!(victim.exists(), "the parser cannot unlink the file");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn isolation_route_reports_profiles() {
    let scratch = ScratchDir::new("run03");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();
    let resp = client
        .get(format!("{base}/v1/nexus/isolation"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    // Both targets are declared with their layers; the honest
    // non-enforced layers carry the note naming the owner.
    let targets = &body["targets"];
    for key in ["cpu-parser", "gpu-helper"] {
        let layers = targets[key]["layers"].as_array().unwrap();
        assert!(!layers.is_empty());
        let socket_layer = layers
            .iter()
            .find(|l| l["name"] == "no-network")
            .expect("no-network declared for every target");
        if body["linux_enforced"] == true {
            assert_eq!(socket_layer["enforced"], true);
            let denied = targets[key]["denied_syscalls"].as_array().unwrap();
            // socket, io_uring_setup and ptrace are refused in both profiles.
            for nr in [41, 425, 101] {
                assert!(denied.contains(&nr.into()), "{key} call {nr}");
            }
            // open, openat, creat, openat2, rename and execve in the parser's, not in the GPU helper's.
            for nr in [2, 257, 85, 437, 82, 59] {
                let refused = denied.contains(&nr.into());
                assert_eq!(refused, key == "cpu-parser", "{key} call {nr}");
            }
            // Only the parser has a list of what works instead of what does not: read is on it, open is not.
            let allowed = &targets[key]["allowed_syscalls"];
            assert_eq!(allowed.is_array(), key == "cpu-parser", "{allowed}");
            if let Some(allowed) = allowed.as_array() {
                assert!(allowed.contains(&0.into()) && !allowed.contains(&2.into()));
            }
        } else {
            assert_eq!(socket_layer["enforced"], false);
            assert!(socket_layer["note"].as_str().unwrap().len() > 5);
        }
    }
    assert_eq!(body["first_unreviewed_syscall"], 463);
    // PRC-75: says whether this kernel keeps the signals of a helper inside its sandbox.
    assert_eq!(
        body["signals_stay_inside"],
        nexus_runtime::isolation::signals_stay_inside()
    );
    // The answer says for each helper what it really gets here, not only what the two profiles declare.
    let helpers = body["helpers"].as_array().unwrap();
    let state = |name: &str| {
        helpers
            .iter()
            .find(|h| h["helper"] == name)
            .unwrap_or_else(|| panic!("{name} is listed"))["state"]
            .clone()
    };
    let confined_on_linux = |yes: bool| if yes { "confined" } else { "refused" };
    assert_eq!(
        state("external-voice"),
        confined_on_linux(body["linux_enforced"] == true)
    );
    if body["linux_enforced"] == true {
        assert_eq!(state("store-reader"), "confined");
    } else {
        assert_eq!(state("store-reader"), "not-confined");
    }
    // The platform declarations are pure data on every build.
    assert!(body["windows_job_object_limits"].as_array().unwrap().len() == 4);
    assert!(body["macos_sandbox_exec_profile"]
        .as_str()
        .unwrap()
        .starts_with("(version 1)(deny default)"));
    server_handle.abort();
}

#[test]
fn supervised_spec_with_isolation_spawns_hardened() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use nexus_runtime::isolation::IsolationTarget;
        use nexus_runtime::supervisor::{SupervisedBackend, SupervisedSpec, SupervisedState};
        use std::collections::BTreeMap;
        let mut env = BTreeMap::new();
        env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        let spec = SupervisedSpec {
            name: "hardened-sleep".to_string(),
            program: "/bin/sleep".to_string(),
            args: vec!["0".to_string()],
            policy: Default::default(),
            memory_limit_mb: None,
            isolation: Some(IsolationTarget::GpuHelper),
        };
        assert!(spec.validate().is_ok());
        let mut backend = SupervisedBackend::start(spec, &env, 1);
        match &backend.state {
            SupervisedState::Running => {}
            other => panic!("the hardened spawn did not start: {other:?}"),
        }
        // The child runs under the seccomp network filter and exits
        // cleanly (sleep 0 -> 0); an abort here would mean the profile
        // broke the child.
        for _ in 0..100 {
            if let Some(code) = backend.poll_exit() {
                assert_eq!(code, Some(0), "the hardened child ran and exited cleanly");
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        panic!("the hardened child did not exit in time");
    }
}

#[tokio::test]
async fn backend_distribution_catalog_plan_and_installed_routes() {
    // `UNX-RUN-23`: the catalogue carries the support table (packaged rows
    // with digests, honest descriptor-pending rows for the declared
    // backends), the plan route pins digests and refuses without
    // approval, and the installed registry reports its records.
    let scratch = ScratchDir::new("run23");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // The catalogue: declared backends (core + P9 production backends), no packages published yet.
    let resp = client
        .get(format!("{base}/v1/nexus/backends/catalog"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        body["declared_without_package"].as_array().unwrap().len(),
        15
    );
    let rows = body["platform_support_table"].as_array().unwrap();
    assert_eq!(rows.len(), 15);
    assert!(rows
        .iter()
        .all(|r| r["status"] == "descriptor-pending" && r["digest_present"] == false));

    // The plan route refuses without the user's approval (UNX-D6).
    let body = serde_json::json!({
        "backend_id": "llama-cpp-isolated", "version": "1.0.0",
        "platform": "linux-x86_64", "accelerator": "cpu",
        "approved_by_user": false,
        "artefact_sha256": "aa".repeat(32), "artefact_size_bytes": 1000
    });
    let resp = client
        .post(format!("{base}/v1/nexus/backends/install-plan"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let out: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(out["ok"], false);
    assert_eq!(out["refused"]["field"], "approval");
    assert!(out["refused"]["reason"]
        .as_str()
        .unwrap()
        .contains("requires the user's approval"));

    // And it refuses an unknown package with the descriptor-pending reason.
    let body = serde_json::json!({
        "backend_id": "llama-cpp-isolated", "version": "1.0.0",
        "platform": "linux-x86_64", "accelerator": "cpu",
        "approved_by_user": true,
        "artefact_sha256": "aa".repeat(32), "artefact_size_bytes": 1000
    });
    let resp = client
        .post(format!("{base}/v1/nexus/backends/install-plan"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let out: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(out["ok"], false);
    assert_eq!(out["refused"]["field"], "catalog");

    // The installed registry answers (empty on a fresh data root).
    let resp = client
        .get(format!("{base}/v1/nexus/backends/installed"))
        .send()
        .await
        .unwrap();
    let out: serde_json::Value = resp.json().await.unwrap();
    assert!(out["records"].as_array().unwrap().is_empty());

    server_handle.abort();
}

#[tokio::test]
async fn helper_lifetime_registry_route_and_orphan_sweep() {
    // `UNX-RUN-24`: the runtime exposes the helper lifetime registry -
    // states, idle counters, restart history - and the orphan sweep runs
    // against the previous run's state file at start.
    let scratch = ScratchDir::new("run24");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    let resp = client
        .get(format!("{base}/v1/nexus/helpers"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    // The configured budget is reported (3 restarts / 60 s window / 900 s idle).
    assert_eq!(body["config"]["max_restarts"], 3);
    assert_eq!(body["config"]["restart_window_secs"], 60);
    assert_eq!(body["config"]["idle_unload_secs"], 900);
    assert!(body["records"].as_array().unwrap().is_empty());

    // The sweep answers with an empty list on a fresh state file.
    let resp = client
        .get(format!("{base}/v1/nexus/helpers?sweep=true"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["swept"].as_array().unwrap().is_empty());

    server_handle.abort();
}

#[tokio::test]
async fn handoff_plan_route_records_the_per_platform_decision() {
    // `UNX-RUN-12`: the hand-off mode is chosen per platform with the
    // reason recorded - the plan route answers the decision without
    // copying anything.
    let scratch = ScratchDir::new("run12");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    fs::write(models_dir.join("packed.nexus"), vec![1u8; 2048]).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // Default host plan: the mode and reason are recorded, the size honest.
    let resp = client
        .get(format!(
            "{base}/v1/nexus/handoff/plan?path=packed.nexus&backend_can_read_store=true"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let plan: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(plan["component_bytes"], 2048);
    let mode = plan["mode"].as_str().unwrap();
    assert!(
        mode == "ranged-handle" || mode == "clone-to-temp" || mode == "cached-copy",
        "{mode}"
    );
    assert!(!plan["reason"].as_str().unwrap().is_empty());
    assert!(!plan["platform"].as_str().unwrap().is_empty());

    // A missing component is refused with a structured error.
    let resp = client
        .get(format!("{base}/v1/nexus/handoff/plan?path=no-such.nexus"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // The size of a file outside the models folder is never told: a full
    // path, `..` and a network path get one and the same refusal (CWE-22).
    let outside = scratch.path().join("private.txt");
    fs::write(&outside, b"private").unwrap();
    for path in [
        outside.to_str().unwrap(),
        "../private.txt",
        "//files.example/share/private.txt",
    ] {
        let resp = client
            .get(format!("{base}/v1/nexus/handoff/plan"))
            .query(&[("path", path)])
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST, "{path}");
        let body: serde_json::Value = resp.json().await.unwrap();
        let error = body["error"].as_str().unwrap();
        assert!(error.contains("inside the models folder"), "{error}");
    }

    server_handle.abort();
}

#[tokio::test]
async fn adapter_fit_and_draft_vocabulary_validation_routes() {
    // `UNX-RUN-15`: an adapter that does not fit its base is refused with a
    // named reason; a draft model with a different vocabulary is refused.
    // The validate route is pure - nothing is loaded - so the refusals are
    // exercised against the runtime directly.
    let scratch = ScratchDir::new("run15");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    let engine_tensors = serde_json::json!([
        "model.embed_tokens.weight",
        "model.layers.0.self_attn.q_proj.weight",
        "model.layers.0.mlp.gate_proj.weight"
    ]);
    let base_arch = serde_json::json!({
        "vocab_size": 32000, "hidden_size": 2048, "intermediate_size": 5632
    });

    // A fitting adapter: rank 8 on a real q_proj, matching widths.
    let body = serde_json::json!({
        "name": "style-lora", "rank": 8, "alpha": 16.0,
        "targets": [{"module": "model.layers.0.self_attn.q_proj", "in_dim": 2048, "out_dim": 2048}],
        "base": base_arch, "engine_tensor_names": engine_tensors
    });
    let resp = client
        .post(format!("{base}/v1/nexus/adapters/validate"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let out: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(out["ok"], serde_json::Value::Bool(true));

    // Refusal 1: the target module does not exist in the engine.
    let body = serde_json::json!({
        "name": "wrong-target", "rank": 8,
        "targets": [{"module": "model.layers.31.self_attn.v_proj", "in_dim": 2048, "out_dim": 2048}],
        "base": base_arch, "engine_tensor_names": engine_tensors
    });
    let resp = client
        .post(format!("{base}/v1/nexus/adapters/validate"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let out: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(out["ok"], serde_json::Value::Bool(false));
    assert_eq!(out["refused"]["field"], "target");
    assert!(out["refused"]["reason"]
        .as_str()
        .unwrap()
        .contains("does not exist in the loaded engine"));

    // Refusal 2: the width does not fit the base.
    let body = serde_json::json!({
        "name": "narrow-lora", "rank": 8,
        "targets": [{"module": "model.layers.0.self_attn.q_proj", "in_dim": 1024, "out_dim": 2048}],
        "base": base_arch, "engine_tensor_names": engine_tensors
    });
    let resp = client
        .post(format!("{base}/v1/nexus/adapters/validate"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let out: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(out["refused"]["field"], "width");

    // Refusal 3: a declared vocabulary that differs from the base.
    let body = serde_json::json!({
        "name": "other-vocab", "rank": 8,
        "targets": [{"module": "model.layers.0.self_attn.q_proj", "in_dim": 2048, "out_dim": 2048}],
        "vocab_size": 128256,
        "base": base_arch, "engine_tensor_names": engine_tensors
    });
    let resp = client
        .post(format!("{base}/v1/nexus/adapters/validate"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let out: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(out["refused"]["field"], "vocabulary");
    assert!(out["refused"]["reason"]
        .as_str()
        .unwrap()
        .contains("do not share the token space"));

    server_handle.abort();
}

#[tokio::test]
async fn generation_schema_route_and_openai_subset_refusals() {
    // `UNX-API-13`: the neutral schema is served, alias resolution works
    // over HTTP, and the OpenAI dialect refuses unmapped output-affecting
    // fields with named reasons - before any engine loads.
    let scratch = ScratchDir::new("api13");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // The schema route serves the whole registry.
    let resp = client
        .get(format!("{base}/nexus/generation/schema"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let schema: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(schema["task_id"], "UNX-API-13");
    assert!(
        schema["tasks"]["text-generation"]["params"]
            .as_array()
            .unwrap()
            .len()
            >= 7
    );
    assert!(schema["openai_dialect"]["refused_conditionally"]["presence_penalty"].is_string());

    // Alias resolution over both registries.
    let resp = client
        .get(format!(
            "{base}/nexus/generation/schema?resolve=Nucleus%20Sampling"
        ))
        .send()
        .await
        .unwrap();
    let resolved: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(resolved["resolved"], "top_p");
    assert_eq!(resolved["kind"], "sampler");
    let resp = client
        .get(format!(
            "{base}/nexus/generation/schema?resolve=DPM%2B%2B%202M%20Karras"
        ))
        .send()
        .await
        .unwrap();
    let resolved: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(resolved["resolved"], "dpm++_2m_karras");
    assert_eq!(resolved["kind"], "scheduler");
    let resp = client
        .get(format!(
            "{base}/nexus/generation/schema?resolve=nothing-here"
        ))
        .send()
        .await
        .unwrap();
    let resolved: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(resolved["resolved"], serde_json::Value::Null);

    // The stated subset: presence_penalty and frequency_penalty are refused
    // with named reasons, n > 1 is refused, n = 1 passes the subset check.
    // The refusal happens before any model is needed - no engine exists in
    // this scratch dir, so a mapped-only request would fail with a
    // model-not-found error *after* the subset check.
    let body = serde_json::json!({
        "model": "no-such-model.nexus",
        "messages": [{"role": "user", "content": "hi"}],
        "presence_penalty": 0.5
    });
    let resp = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let text = resp.text().await.unwrap();
    assert!(text.contains("presence_penalty"), "{text}");
    assert!(text.contains("GET /nexus/generation/schema"), "{text}");

    let body = serde_json::json!({
        "model": "no-such-model.nexus",
        "messages": [{"role": "user", "content": "hi"}],
        "n": 3
    });
    let resp = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // n = 1 and metadata-only fields pass the subset check; the request
    // proceeds to model resolution, which fails with model-not-found
    // (proving the subset check was not the rejection reason).
    let body = serde_json::json!({
        "model": "no-such-model.nexus",
        "messages": [{"role": "user", "content": "hi"}],
        "n": 1,
        "user": "caller-1"
    });
    let resp = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let text = resp.text().await.unwrap();
    assert!(
        !text.contains("stated subset"),
        "n=1 and metadata must not trip the subset check: {text}"
    );

    server_handle.abort();
}

#[tokio::test]
async fn fit_estimate_vs_measured_load_error_is_recorded() {
    // `UNX-DET-13`: where a runtime exists, the header-derived estimate is
    // compared with a measured load and the error is recorded - here against
    // a real engine load through the runtime's own fit route.
    let scratch = ScratchDir::new("det13");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::TernaryHybrid,
        group_size: 32,
        verify_digest: true,
    };
    let gguf_src = scratch.path().join("source.gguf");
    build_synthetic_transformer_gguf(&gguf_src).unwrap();
    compile_gguf(&gguf_src, &models_dir.join("tiny-llama.nexus"), &opts).unwrap();

    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // The estimate, from the runtime's own fit route (always labelled).
    let resp = client
        .get(format!("{base}/nexus/models/fit?path=tiny-llama.nexus"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let fit_json: serde_json::Value = resp.json().await.unwrap();
    let fit = &fit_json["fit"];
    assert_eq!(fit["is_estimate"], serde_json::Value::Bool(true));
    assert!(
        fit["assumptions"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "the estimate names its inputs: {:?}",
        fit["assumptions"]
    );
    let weights_est = fit["weights_bytes"].as_u64().unwrap();
    let overhead_est = fit["runtime_overhead_bytes"].as_u64().unwrap();
    let kv_est = fit["kv_cache_bytes"].as_u64().unwrap();
    let total_est = fit["total_estimated_bytes"].as_u64().unwrap();

    // The measured load: the container bytes on disk plus the bytes the
    // runtime actually keeps on the heap after load.
    let model_path = models_dir.join("tiny-llama.nexus");
    let container_bytes = fs::metadata(&model_path).unwrap().len();
    let engine = NexusEngine::load_universal(&model_path, Some(512)).unwrap();
    let resident = engine.resident_bytes();
    assert!(resident > 0, "the runtime measured its own resident bytes");
    let arch = engine.manifest().architecture.clone();

    // Error 1 - weights: the estimate's weights term comes from the
    // subject's byte size, so the honest weights comparison is against the
    // container length; the recorded relative error must be nil.
    let weights_error = weights_est.abs_diff(container_bytes);
    assert!(
        (weights_error as f64 / container_bytes.max(1) as f64) < 0.01,
        "weights error {weights_error} B: estimate {weights_est} vs container {container_bytes}"
    );

    // Error 2 - runtime overhead: the estimate floors at 128 MiB; a tiny
    // synthetic engine's heap residency is orders of magnitude smaller. The
    // error is recorded (printed) and bounded, never hidden.
    let overhead_error = overhead_est.saturating_sub(resident);
    assert!(
        overhead_error > 0 && overhead_error <= 160 * 1024 * 1024,
        "recorded overhead error {overhead_error} B (estimate {overhead_est} B, measured resident {resident} B)"
    );

    // Error 3 - KV/state: the estimate assumes a 4096-token context; the
    // measured resident state of the loaded engine is part of `resident`.
    // The state error stays inside the estimate's stated cap and is printed.
    let state_error = kv_est.saturating_sub(resident);
    assert!(state_error <= 64 * 1024 * 1024 * 1024);
    assert!(total_est >= container_bytes);
    println!(
        "UNX-DET-13 comparison (synthetic tiny-llama, ternary-hybrid g32): \
         container={container_bytes} B resident={resident} B \
         weights_est={weights_est} B weights_err={weights_error} B \
         overhead_est={overhead_est} B overhead_err={overhead_error} B \
         kv_est={kv_est} B kv_state_err={state_error} B \
         total_est={total_est} B (arch {} layers x {} width x {} vocab)",
        arch.num_layers, arch.hidden_size, arch.vocab_size
    );

    server_handle.abort();
}

#[tokio::test]
async fn embeddings_rerank_and_chat_image_parts_additive_surface() {
    let scratch = ScratchDir::new("api05");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::TernaryHybrid,
        group_size: 32,
        verify_digest: true,
    };
    let gguf_src = scratch.path().join("source.gguf");
    build_synthetic_transformer_gguf(&gguf_src).unwrap();
    compile_gguf(&gguf_src, &models_dir.join("tiny-llama.nexus"), &opts).unwrap();

    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // 1. /v1/embeddings: OpenAI shape, deterministic, normalised, with the
    // embedding-space descriptor (`UNX-RUN-26`).
    let e1: serde_json::Value = client
        .post(format!("{base}/v1/embeddings"))
        .json(&serde_json::json!({
            "model": "tiny-llama",
            "input": ["k_nearest", "neighbour", "k_nearest"],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(e1["object"], "list");
    let data = e1["data"].as_array().unwrap();
    assert_eq!(data.len(), 3);
    for (i, d) in data.iter().enumerate() {
        assert_eq!(d["object"], "embedding");
        assert_eq!(d["index"], i);
    }
    let v0 = data[0]["embedding"].as_array().unwrap();
    let v2 = data[2]["embedding"].as_array().unwrap();
    // Deterministic: identical inputs embed identically.
    assert_eq!(v0, v2);
    // L2-normalised.
    let norm: f32 = v0
        .iter()
        .map(|x| x.as_f64().unwrap().powi(2))
        .sum::<f64>()
        .sqrt() as f32;
    assert!((norm - 1.0).abs() < 1e-3, "norm {norm}");
    let space = &e1["nexus_embedding_space"];
    assert!(space["space_id"].as_str().unwrap().starts_with("embspace-"));
    assert_eq!(space["pooling"], "mean");
    assert_eq!(space["prompt_variant"], "passage");
    assert_eq!(space["l2_normalized"], serde_json::Value::Bool(true));
    assert!(e1["usage"]["prompt_tokens"].as_u64().unwrap() > 0);
    // The variant changes the descriptor (query vs passage).
    let e2: serde_json::Value = client
        .post(format!("{base}/v1/embeddings"))
        .json(&serde_json::json!({
            "model": "tiny-llama",
            "input": "k_nearest",
            "prompt_variant": "query",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(e2["nexus_embedding_space"]["prompt_variant"], "query");
    assert!(e2["nexus_embedding_space"]["space_id"] != space["space_id"]);
    // Refusals: empty input and an unknown variant.
    let resp = client
        .post(format!("{base}/v1/embeddings"))
        .json(&serde_json::json!({ "model": "tiny-llama", "input": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let resp = client
        .post(format!("{base}/v1/embeddings"))
        .json(&serde_json::json!({
            "model": "tiny-llama",
            "input": "x",
            "prompt_variant": "nonsense",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // 2. /v1/rerank: bi-encoder cosine, honestly labelled, sorted desc.
    let r1: serde_json::Value = client
        .post(format!("{base}/v1/rerank"))
        .json(&serde_json::json!({
            "model": "tiny-llama",
            "query": "k_nearest",
            "documents": ["k_nearest", "neighbour", "k_nearest", "whisper"],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let results = r1["results"].as_array().unwrap();
    assert_eq!(results.len(), 4);
    let scores: Vec<f64> = results
        .iter()
        .map(|r| r["relevance_score"].as_f64().unwrap())
        .collect();
    for w in scores.windows(2) {
        assert!(w[0] >= w[1], "results are sorted descending");
    }
    // Identical documents score identically and sort to the top two entries.
    assert_eq!(results[0]["document"]["text"], "k_nearest");
    assert_eq!(results[1]["document"]["text"], "k_nearest");
    assert!((scores[0] - scores[1]).abs() < 1e-6);
    assert_eq!(r1["nexus"]["method"], "bi-encoder-cosine");
    assert!(r1["nexus"]["note"]
        .as_str()
        .unwrap()
        .contains("this model has no cross-encoder head"));
    // top_n truncates after sorting.
    let r2: serde_json::Value = client
        .post(format!("{base}/v1/rerank"))
        .json(&serde_json::json!({
            "model": "tiny-llama",
            "query": "k_nearest",
            "documents": ["a", "k_nearest", "b"],
            "top_n": 2,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2["results"].as_array().unwrap().len(), 2);
    assert_eq!(r2["results"][0]["document"]["text"], "k_nearest");
    // Empty query refused.
    let resp = client
        .post(format!("{base}/v1/rerank"))
        .json(&serde_json::json!({ "model": "tiny-llama", "query": "", "documents": ["x"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // 3. Image parts in chat: accepted, counted, honestly not grounded;
    // text-only clients see the unchanged shape.
    let c1: serde_json::Value = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "tiny-llama",
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "describe"},
                    {"type": "image_url", "image_url": {"url": "data:image/png;base64,aGVsbG8="}},
                    {"type": "text", "text": "please"},
                ],
            }],
            "stream": false,
            "max_tokens": 4,
            "seed": 7,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(c1["object"], "chat.completion");
    let vis = &c1["nexus_vision"];
    assert_eq!(vis["image_parts"], 1);
    assert_eq!(vis["status"], "received-not-grounded");
    assert_eq!(vis["mime_types"], serde_json::json!(["image/png"]));
    // Text-only: no nexus_vision field at all (existing clients unchanged).
    let c2: serde_json::Value = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "tiny-llama",
            "messages": [{"role": "user", "content": "hello nexus"}],
            "stream": false,
            "max_tokens": 4,
            "seed": 7,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(c2["object"], "chat.completion");
    assert!(c2.get("nexus_vision").is_none());
    // Unknown part type refused.
    let resp = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "tiny-llama",
            "messages": [{
                "role": "user",
                "content": [{"type": "audio", "audio": {"url": "data:audio/wav;base64,"}}],
            }],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("unsupported content part type"));

    server_handle.abort();
}

#[tokio::test]
async fn sandboxed_converter_route_refuses_and_gates_unverified_output() {
    let scratch = ScratchDir::new("sec03");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    // The S2 source (bytes are synthetic; the runtime only ever digests them).
    fs::write(
        models_dir.join("voice.pth"),
        b"PK\x03\x04data.pkl\x80\x02synthetic",
    )
    .unwrap();

    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // The route is management: a foreign Origin is refused before it runs.
    let resp = client
        .post(format!("{base}/v1/nexus/converter/sandboxed"))
        .header("Origin", "https://evil.example.com")
        .header("Content-Type", "application/json")
        .body(r#"{"source":"voice.pth","output_name":"voice-converted","format":"pickle"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["code"], "cross_origin_refused");

    // Without a pinned converter binary the route refuses honestly.
    std::env::remove_var("NEXUS_SANDBOXED_CONVERTER_BIN");
    let resp = client
        .post(format!("{base}/v1/nexus/converter/sandboxed"))
        .header("Content-Type", "application/json")
        .body(r#"{"source":"voice.pth","output_name":"voice-converted","format":"pickle"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("NEXUS_SANDBOXED_CONVERTER_BIN"));

    // A safe format is refused: the sandbox is for S2 formats only.
    if Path::new("/bin/cat").exists() && Path::new("/bin/sh").exists() {
        // GNU cat refuses the fixed protocol flag; a one-line script that
        // ignores argv and copies stdin to stdout is the stub converter.
        let stub_dir = std::env::temp_dir().join(format!("nexus-conv-stub-{}", std::process::id()));
        std::fs::create_dir_all(&stub_dir).unwrap();
        let stub = stub_dir.join("stub-converter.sh");
        std::fs::write(&stub, "#!/bin/sh\nexec /bin/cat\n").unwrap();
        // The unix permission API does not exist on Windows (and /bin/cat does not either, so this block is skipped there).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::env::set_var("NEXUS_SANDBOXED_CONVERTER_BIN", &stub);
        let resp = client
            .post(format!("{base}/v1/nexus/converter/sandboxed"))
            .header("Content-Type", "application/json")
            .body(
                r#"{"source":"voice.pth","output_name":"voice-converted","format":"safetensors"}"#,
            )
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["outcome"], "format-not-s2");
        // TorchScript and Keras files have no converter: the route refuses
        // the label and names what it can read.
        for label in ["torchscript", "keras-h5"] {
            let resp = client
                .post(format!("{base}/v1/nexus/converter/sandboxed"))
                .header("Content-Type", "application/json")
                .body(format!(
                    r#"{{"source":"voice.pth","output_name":"voice-converted","format":"{label}"}}"#
                ))
                .send()
                .await
                .unwrap();
            let body: serde_json::Value = resp.json().await.unwrap();
            assert_eq!(body["outcome"], "format-not-readable", "{body}");
            assert!(body["reason"].as_str().unwrap().contains("torch.save"));
            assert!(!models_dir.join("voice-converted.safetensors").exists());
        }
        // With the stub pinned, the real spawn runs under the full Linux
        // profile; the post-verification gate then refuses the stub's
        // output (not a safetensors/GGUF) and the output is cleaned up.
        let resp = client
            .post(format!("{base}/v1/nexus/converter/sandboxed"))
            .header("Content-Type", "application/json")
            .body(r#"{"source":"voice.pth","output_name":"voice-converted","format":"pickle"}"#)
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["outcome"], "output-not-a-safe-format");
        assert!(body["reason"]
            .as_str()
            .unwrap()
            .contains("not a safe format"));
        assert!(!models_dir.join("voice-converted.safetensors").is_file());
        std::env::remove_var("NEXUS_SANDBOXED_CONVERTER_BIN");
        let _ = std::fs::remove_dir_all(&stub_dir);
    }

    server_handle.abort();
}

#[tokio::test]
async fn capability_router_routes_plans_and_applies_bookkeeping() {
    let scratch = ScratchDir::new("run04");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();

    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // Set the load policy (management route, same-origin local call).
    let resp = client
        .post(format!("{base}/v1/nexus/router/policy"))
        .header("Content-Type", "application/json")
        .body(r#"{"policy":"lru","budget_bytes":1500,"max_loaded":4}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // Register three components of different kinds.
    for body in [
        r#"{"action":"register","component":{"id":"embed-b","task":"embedding","media_takes":["text"],"memory_estimate_bytes":300,"priority":10}}"#,
        r#"{"action":"register","component":{"id":"llm-text","task":"text-generation","media_takes":["text"],"memory_estimate_bytes":400,"priority":2}}"#,
        r#"{"action":"register","component":{"id":"vision-enc","task":"image-encoding","media_takes":["image"],"memory_estimate_bytes":600,"priority":3}}"#,
    ] {
        let resp = client
            .post(format!("{base}/v1/nexus/router/components"))
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK, "{body}");
    }
    // An invalid descriptor is refused by name.
    let resp = client
        .post(format!("{base}/v1/nexus/router/components"))
        .header("Content-Type", "application/json")
        .body(r#"{"action":"register","component":{"id":"Bad Id","task":"t","media_takes":["text"],"memory_estimate_bytes":1,"priority":0}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // Dry-run plan: embed-b wins by priority; nothing is loaded yet.
    let resp = client
        .post(format!("{base}/v1/nexus/router/plan"))
        .header("Content-Type", "application/json")
        .body(r#"{"task":"embedding","media":["text"]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["outcome"], "routed");
    assert_eq!(body["component_id"], "embed-b");
    assert_eq!(body["already_loaded"], false);
    assert_eq!(body["load_plan"]["to_load"], "embed-b");
    assert_eq!(body["load_plan"]["to_evict"].as_array().unwrap().len(), 0);

    // State still empty (dry run), then apply loads it in bookkeeping only.
    let resp = client
        .get(format!("{base}/v1/nexus/router/state"))
        .send()
        .await
        .unwrap();
    let state: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(state["loaded_count"], 0);
    let resp = client
        .post(format!("{base}/v1/nexus/router/plan"))
        .header("Content-Type", "application/json")
        .body(r#"{"task":"embedding","media":["text"],"apply":true}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["outcome"], "routed");
    let resp = client
        .get(format!("{base}/v1/nexus/router/state"))
        .send()
        .await
        .unwrap();
    let state: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(state["loaded_count"], 1);
    assert!(state["components"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["id"] == "embed-b" && c["loaded"] == true));

    // An unknown task and a media mismatch are named no-route outcomes.
    let resp = client
        .post(format!("{base}/v1/nexus/router/plan"))
        .header("Content-Type", "application/json")
        .body(r#"{"task":"ocr","media":["text"]}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["outcome"], "no-route");
    assert!(body["reason"]
        .as_str()
        .unwrap()
        .contains("no component declares task 'ocr'"));
    let resp = client
        .post(format!("{base}/v1/nexus/router/plan"))
        .header("Content-Type", "application/json")
        .body(r#"{"task":"embedding","media":["image"]}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["outcome"], "no-route");
    assert!(body["reason"]
        .as_str()
        .unwrap()
        .contains("takes the requested media kinds"));
    // An invalid media kind is a 400.
    let resp = client
        .post(format!("{base}/v1/nexus/router/plan"))
        .header("Content-Type", "application/json")
        .body(r#"{"task":"embedding","media":["hologram"]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // The plan route is management: a foreign Origin is refused before it runs.
    let resp = client
        .post(format!("{base}/v1/nexus/router/plan"))
        .header("Origin", "https://evil.example.com")
        .header("Content-Type", "application/json")
        .body(r#"{"task":"embedding"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["code"], "cross_origin_refused");

    server_handle.abort();
}

// This test had no `#[tokio::test]` attribute until 2026-11-28, so it never
// ran; the master roadmap review found it through the dead-code warning.
#[tokio::test]
async fn hub_lookup_route_refuses_without_explicit_consent_and_allowlist() {
    let scratch = ScratchDir::new("det10");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();

    let state = Arc::new(RuntimeAppState::new(&models_dir, Some(512)));
    let app = build_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // Offline Mode is on by default (`DR-28`) and refuses every lookup first.
    let resp = client
        .post(format!("{base}/v1/nexus/hub/lookup"))
        .header("Content-Type", "application/json")
        .body(
            r#"{"repo_id":"owner-a/model-x","consent":{"granted":true,"repo":"owner-a/model-x"}}"#,
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["outcome"], "offline-refused");
    // The rest of the walk runs with Offline Mode off.
    *state.offline_policy.write().await =
        nexus_runtime::backend_protocol::OfflinePolicyState::new(false, false);

    // No consent: named refusal, and the transport is never reached.
    let resp = client
        .post(format!("{base}/v1/nexus/hub/lookup"))
        .header("Content-Type", "application/json")
        .body(
            r#"{"repo_id":"owner-a/model-x","consent":{"granted":false,"repo":"owner-a/model-x"}}"#,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["outcome"], "consent-refused");
    assert!(!body["privacy_note"].as_str().unwrap().is_empty());

    // Consent without an allow-list entry: refused, no request made.
    let resp = client
        .post(format!("{base}/v1/nexus/hub/lookup"))
        .header("Content-Type", "application/json")
        .body(
            r#"{"repo_id":"owner-a/model-x","consent":{"granted":true,"repo":"owner-a/model-x"}}"#,
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["outcome"], "not-allow-listed");

    // Consent naming a different repo is a consent refusal.
    let resp = client
        .post(format!("{base}/v1/nexus/hub/lookup"))
        .header("Content-Type", "application/json")
        .body(
            r#"{"repo_id":"owner-a/model-x","consent":{"granted":true,"repo":"owner-b/model-y"}}"#,
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["outcome"], "consent-refused");

    // Invalid repo id: 400 before any policy runs.
    let resp = client
        .post(format!("{base}/v1/nexus/hub/lookup"))
        .header("Content-Type", "application/json")
        .body(
            r#"{"repo_id":"owner-a/../evil","consent":{"granted":true,"repo":"owner-a/../evil"}}"#,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // Allow-listed owner + consent, but no transport configured: honest
    // transport refusal (nothing sent, nothing stored).
    fs::write(
        models_dir.join(".nexus-hub-allowlist.json"),
        r#"{"owners":["owner-a"]}"#,
    )
    .unwrap();
    let resp = client
        .post(format!("{base}/v1/nexus/hub/lookup"))
        .header("Content-Type", "application/json")
        .body(
            r#"{"repo_id":"owner-a/model-x","consent":{"granted":true,"repo":"owner-a/model-x"}}"#,
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["outcome"], "transport-refused");

    // A transport swapped onto the state is the one the route uses (an
    // earlier build passed `NoTransport` directly). The counting fetcher
    // answers once; the second call is a cache hit with no new fetch.
    struct Counting(std::sync::atomic::AtomicUsize);
    impl nexus_runtime::hub_lookup::HubFetcher for Counting {
        fn fetch(&self, url: &str) -> Result<Vec<u8>, String> {
            assert!(
                url.starts_with("https://huggingface.co/api/models/owner-a/model-x"),
                "{url}"
            );
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(
                br#"{"id":"owner-a/model-x","pipeline_tag":"text-generation","tags":["custom_code","license:mit"],"siblings":[{},{}]}"#
                    .to_vec(),
            )
        }
    }
    let counting = Arc::new(Counting(std::sync::atomic::AtomicUsize::new(0)));
    *state.hub_fetcher.write().await = counting.clone();
    for expected in ["miss", "hit"] {
        let resp = client
            .post(format!("{base}/v1/nexus/hub/lookup"))
            .header("Content-Type", "application/json")
            .body(r#"{"repo_id":"owner-a/model-x","consent":{"granted":true,"repo":"owner-a/model-x"}}"#)
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["outcome"], expected, "{body}");
        assert_eq!(body["summary"]["pipeline_tag"], "text-generation");
        assert_eq!(body["summary"]["files"], 2);
        // The uploader's tags come with NEXUS's decision, from the network and from the cache alike.
        assert_eq!(body["summary"]["runs_own_code"], true, "{body}");
        assert_eq!(body["summary"]["tags"][2]["tag"], "license:mit", "{body}");
    }
    assert_eq!(
        counting.0.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "one fetch, then the cache"
    );

    // The route is a management route: a foreign origin is refused first.
    let resp = client
        .post(format!("{base}/v1/nexus/hub/lookup"))
        .header("Origin", "https://evil.example.com")
        .header("Content-Type", "application/json")
        .body(
            r#"{"repo_id":"owner-a/model-x","consent":{"granted":true,"repo":"owner-a/model-x"}}"#,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);

    server_handle.abort();
}

// =============================================================================
// `UNX-RUN-05`: the first external backend's contract.
// =============================================================================

/// A GGUF fixture value: `u64` (type 10) or string (type 8), exactly what
/// `nexus_detect`'s bounded header reader accepts.
enum Run05Kv<'a> {
    U(u64),
    S(&'a str),
}

/// A minimal GGUF v3 file: magic, version 3, no tensors, the given pairs.
fn run05_gguf_file(kvs: &[(&str, Run05Kv<'_>)]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend(b"GGUF");
    buf.extend(3u32.to_le_bytes());
    buf.extend(0u64.to_le_bytes());
    buf.extend((kvs.len() as u64).to_le_bytes());
    for (key, value) in kvs {
        buf.extend((key.len() as u64).to_le_bytes());
        buf.extend(key.as_bytes());
        match value {
            Run05Kv::U(x) => {
                buf.extend(10u32.to_le_bytes());
                buf.extend(x.to_le_bytes());
            }
            Run05Kv::S(s) => {
                buf.extend(8u32.to_le_bytes());
                buf.extend((s.len() as u64).to_le_bytes());
                buf.extend(s.as_bytes());
            }
        }
    }
    buf
}

fn run05_text_model(basename: &str, shard: Option<(u64, u64)>) -> Vec<u8> {
    let mut kvs: Vec<(&str, Run05Kv)> = vec![
        ("general.architecture", Run05Kv::S("llama")),
        ("general.name", Run05Kv::S("First Backend Model")),
        ("general.basename", Run05Kv::S(basename)),
        ("general.type", Run05Kv::S("model")),
        ("llama.context_length", Run05Kv::U(4096)),
        ("llama.vocab_size", Run05Kv::U(32000)),
    ];
    if let Some((no, count)) = shard {
        kvs.push(("split.no", Run05Kv::U(no)));
        kvs.push(("split.count", Run05Kv::U(count)));
        kvs.push(("split.tensors.count", Run05Kv::U(4)));
    }
    run05_gguf_file(&kvs)
}

fn run05_mmproj_model(basename: Option<&str>) -> Vec<u8> {
    let mut kvs = vec![
        ("general.architecture", Run05Kv::S("clip")),
        ("general.type", Run05Kv::S("mmproj")),
        ("clip.embedding_dim", Run05Kv::U(1152)),
    ];
    if let Some(b) = basename {
        kvs.push(("general.basename", Run05Kv::S(b)));
    }
    run05_gguf_file(&kvs)
}

#[tokio::test]
async fn conformance_route_declares_the_first_backend_contract() {
    // `UNX-RUN-05`: the handshake serves the declared features, the
    // per-task conformance matrix over the `UNX-QA-03` suites and the
    // schema-constraint descriptor (`BR-36`).
    let scratch = ScratchDir::new("run05");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();
    let resp = client
        .get(format!("{base}/v1/nexus/backends/conformance"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["backend_id"], "llama-cpp-isolated");
    let features = body["declared_features"]
        .as_array()
        .expect("features listed");
    assert_eq!(features.len(), 6);
    let ids: Vec<&str> = features.iter().map(|f| f["id"].as_str().unwrap()).collect();
    for expected in [
        "gguf-sharded-loading",
        "mmproj-projector-binding",
        "schema-constrained-output",
        "embeddings-space",
        "rerank-score",
        "streaming-chat",
    ] {
        assert!(ids.contains(&expected), "missing feature {expected}");
    }
    let matrix = body["conformance_matrix"].as_array().expect("matrix rows");
    assert_eq!(matrix.len(), 5, "one row per claimed task");
    let kinds = body["suite_kinds"].as_object().expect("suite kinds table");
    assert_eq!(kinds.len(), 15, "the runner's suite table is served");
    for row in matrix {
        let suite = row["suite"].as_str().unwrap();
        let kind = row["suite_kind"].as_str().unwrap();
        assert_eq!(kinds[suite], kind, "suite {suite} kind drift");
        assert!(row["when_it_passes"].as_str().unwrap().len() > 20);
    }
    let constraint = &body["schema_constraint"];
    assert_eq!(constraint["backend_id"], "llama-cpp-isolated");
    assert_eq!(constraint["page07"], "BR-36");
    assert_eq!(constraint["support_declared"], true);
    let mapped = constraint["mapped_params"].as_array().unwrap();
    assert!(
        mapped.iter().any(|m| m.as_str().unwrap() == "mirostat"),
        "the declared sampler subset is surfaced"
    );
    assert!(
        constraint["response_format_today"]
            .as_str()
            .unwrap()
            .contains("json_schema"),
        "today's honest response_format stance (UNX-RUN-05 moved it from refused to mapped)"
    );
    // The manifest handshake carries the same feature ids (`BR-36`).
    let resp = client
        .get(format!("{base}/v1/nexus/backends"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let first = body["backends"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["id"] == "llama-cpp-isolated")
        .expect("the first backend is in the catalog");
    let handshake = first["declared_features"]
        .as_array()
        .expect("handshake features");
    assert_eq!(handshake.len(), 6);
    assert!(handshake
        .iter()
        .any(|f| f.as_str().unwrap() == "schema-constrained-output"));
    server_handle.abort();
}

#[tokio::test]
async fn load_plan_route_reports_shards_mmproj_and_refusals() {
    // `UNX-RUN-05`: the load plan reads headers only - a complete shard
    // set with a proven mmproj plans cleanly, an incomplete set and a
    // traversal name are refused with named findings.
    let scratch = ScratchDir::new("run05b");
    let models_dir = scratch.path().join("models");
    let model_dir = models_dir.join("first-backend");
    fs::create_dir_all(&model_dir).unwrap();
    fs::write(
        model_dir.join("model-00001-of-00002.gguf"),
        run05_text_model("First", Some((0, 2))),
    )
    .unwrap();
    fs::write(
        model_dir.join("model-00002-of-00002.gguf"),
        run05_text_model("First", Some((1, 2))),
    )
    .unwrap();
    fs::write(
        model_dir.join("mmproj-model-00001-of-00002.gguf"),
        run05_mmproj_model(Some("First")),
    )
    .unwrap();
    // A second folder with an incomplete shard set.
    let partial_dir = models_dir.join("partial-backend");
    fs::create_dir_all(&partial_dir).unwrap();
    fs::write(
        partial_dir.join("model-00001-of-00002.gguf"),
        run05_text_model("First", Some((0, 2))),
    )
    .unwrap();

    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // Complete set + proven mmproj: loadable, tasks eligible.
    let resp = client
        .post(format!("{base}/v1/nexus/backends/load-plan"))
        .header("Content-Type", "application/json")
        .body(r#"{"model":"first-backend"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let plan = &body["plan"];
    assert_eq!(plan["architecture"], "llama");
    assert_eq!(plan["context_length"], 4096);
    assert_eq!(plan["vocab_size"], 32000);
    assert_eq!(plan["shards"]["complete"], true);
    assert_eq!(plan["shards"]["present"].as_array().unwrap().len(), 2);
    let mmproj = plan["mmproj"].as_object().expect("mmproj paired");
    assert_eq!(mmproj["lineage"], "proven");
    let tasks: Vec<&str> = plan["eligible_tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    assert!(tasks.contains(&"text-generation"));
    assert!(tasks.contains(&"vision-qa"));

    // Incomplete shard set: refused with a named finding, not an error.
    let resp = client
        .post(format!("{base}/v1/nexus/backends/load-plan"))
        .header("Content-Type", "application/json")
        .body(r#"{"model":"partial-backend"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], false);
    let refusals = body["plan"]["refusals"].as_array().unwrap();
    assert!(
        refusals
            .iter()
            .any(|r| r.as_str().unwrap().starts_with("shard-set-incomplete")),
        "refusals: {refusals:?}"
    );
    assert_eq!(body["plan"]["eligible_tasks"].as_array().unwrap().len(), 0);

    // Traversal is refused before any read (`CWE-22`).
    let resp = client
        .post(format!("{base}/v1/nexus/backends/load-plan"))
        .header("Content-Type", "application/json")
        .body(r#"{"model":"../outside"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["refused"]["reason"]
        .as_str()
        .unwrap()
        .contains("relative name"));

    // Unknown model: 404, no read attempted.
    let resp = client
        .post(format!("{base}/v1/nexus/backends/load-plan"))
        .header("Content-Type", "application/json")
        .body(r#"{"model":"missing-model"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    server_handle.abort();
}

// =============================================================================
// `UNX-RUN-14`: documents, chunking, the vector index, citations, memories.
// =============================================================================

#[tokio::test]
async fn documents_ingest_search_cite_and_recall() {
    // `UNX-RUN-14`: a document ingests, chunks and searches with
    // citations; binary formats are helper-required (`UNX-SR-07`); an
    // image page is refused unreadable without an `nx:ocr` backend
    // (`BR-40`); vectors attach and rank by cosine; memories recall.
    let scratch = ScratchDir::new("run14");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // Ingest a text document: chunked, digest-keyed.
    let doc = "The quiet llama grazes by the river. A qwen model answered the question. The llama slept in the warm sun all afternoon.".repeat(20);
    let resp = client
        .post(format!("{base}/v1/nexus/documents/ingest"))
        .header("Content-Type", "application/json")
        .body(serde_json::json!({ "name": "notes.md", "text": doc }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let doc_id = body["outcome"]["doc_id"].as_str().unwrap().to_string();
    assert!(doc_id.starts_with("doc:"));
    assert!(body["outcome"]["chunk_count"].as_u64().unwrap() >= 2);
    let ingest_stats = body["outcome"]["chars"].as_u64().unwrap();
    assert!(ingest_stats > 100);

    // Full-text search: the citation names the passage it used.
    let resp = client
        .get(format!("{base}/v1/nexus/documents/search?q=llama&k=3"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    let citations = body["citations"].as_array().unwrap();
    assert!(!citations.is_empty());
    let top = &citations[0];
    assert_eq!(top["source"], "document");
    assert_eq!(top["name"], "notes.md");
    assert!(top["snippet"]
        .as_str()
        .unwrap()
        .to_lowercase()
        .contains("llama"));
    assert!(top["start"].as_u64().unwrap() < top["end"].as_u64().unwrap());

    // A binary format is helper-required, never parsed inline (`UNX-SR-07`).
    let resp = client
        .post(format!("{base}/v1/nexus/documents/ingest"))
        .header("Content-Type", "application/json")
        .body(r#"{"name":"paper.pdf","text":"%PDF-1.7 not parsed here"}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], false);
    assert!(body["refused"]
        .as_str()
        .unwrap()
        .starts_with("helper-required:pdf"));

    // An image page without an nx:ocr backend is reported unreadable (`BR-40`).
    let resp = client
        .post(format!("{base}/v1/nexus/documents/ingest"))
        .header("Content-Type", "application/json")
        .body(r#"{"name":"scan.png","text":"\u0000"}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], false);
    assert!(body["refused"]
        .as_str()
        .unwrap()
        .contains("image-page-unreadable"));

    // Vectors attach to chunks and rank by cosine; a mismatch is refused.
    let resp = client
        .post(format!("{base}/v1/nexus/documents/attach"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({ "doc_id": doc_id, "chunk": 0, "vector": [1.0, 0.0, 0.0] })
                .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let resp = client
        .post(format!("{base}/v1/nexus/documents/attach"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({ "doc_id": doc_id, "chunk": 1, "vector": [0.0, 1.0, 0.0] })
                .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let resp = client
        .post(format!("{base}/v1/nexus/documents/attach"))
        .header("Content-Type", "application/json")
        .body(serde_json::json!({ "doc_id": doc_id, "chunk": 0, "vector": [1.0, 2.0] }).to_string())
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], false);
    assert!(body["refused"]
        .as_str()
        .unwrap()
        .starts_with("dimension-mismatch"));

    let resp = client
        .post(format!("{base}/v1/nexus/documents/vector-search"))
        .header("Content-Type", "application/json")
        .body(serde_json::json!({ "vector": [0.95, 0.05, 0.0], "k": 2 }).to_string())
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let citations = body["citations"].as_array().unwrap();
    assert!(!citations.is_empty());
    assert!(citations[0]["score"].as_f64().unwrap() > 0.9);

    // Memories: remember two items, attach vectors, recall (`BR-41`).
    let resp = client
        .post(format!("{base}/v1/nexus/documents/remember"))
        .header("Content-Type", "application/json")
        .body(r#"{"text":"Prefers concise answers about rust."}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let resp = client
        .post(format!("{base}/v1/nexus/documents/remember"))
        .header("Content-Type", "application/json")
        .body(r#"{"text":"Birthday is in March."}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let resp = client
        .post(format!("{base}/v1/nexus/documents/vector-search"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({ "vector": [0.9, 0.1, 0.0], "k": 2, "scope": "memories" })
                .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        body["ok"], true,
        "no memory vectors attached yet: empty, not an error"
    );
    assert_eq!(body["citations"].as_array().unwrap().len(), 0);

    // Full-text memory recall works without vectors.
    let resp = client
        .get(format!(
            "{base}/v1/nexus/documents/search?q=birthday&scope=memories"
        ))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let citations = body["citations"].as_array().unwrap();
    assert_eq!(citations.len(), 1);
    assert_eq!(citations[0]["source"], "memory");

    // Stats report the counters and the caps.
    let resp = client
        .get(format!("{base}/v1/nexus/documents/stats"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["documents"].as_u64().unwrap() >= 1);
    assert!(body["document_chunks"].as_u64().unwrap() >= 2);
    assert_eq!(body["memories"].as_u64().unwrap(), 2);
    assert_eq!(body["caps"]["max_chunk_chars"], 2048);

    // The declared surface carries the documents rows (runtime only).
    let resp = client
        .get(format!("{base}/v1/nexus/api/surface"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let routes = body["routes"].as_array().unwrap();
    let ingest = routes
        .iter()
        .find(|r| r["path"] == "/v1/nexus/documents/ingest")
        .expect("the ingest route is declared");
    assert_eq!(ingest["placement"], "runtime");
    assert_eq!(ingest["modality"], "text");
    server_handle.abort();
}

// =============================================================================
// `UNX-API-10`: optional dialect adapters.
// =============================================================================

#[tokio::test]
async fn dialect_adapters_are_off_by_default_and_translate_when_enabled() {
    // `UNX-API-10` (`BR-32`, `PAR-B3`, `PAR-B4`, `J1`): each adapter is
    // optional (off answers a refusal), each translation is validated by
    // its compatibility test, and decode rides the neutral surface.
    let scratch = ScratchDir::new("api10");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // Disabled by default: a dialect route answers the named refusal.
    let resp = client
        .post(format!("{base}/v1/messages"))
        .header("Content-Type", "application/json")
        .body(r#"{"model":"m","messages":[{"role":"user","content":"hi"}],"max_tokens":8}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["refused"], "dialect-disabled:anthropic-messages");

    // The declared list carries the five adapters with their parity rows (CAP-560 added two).
    let resp = client
        .get(format!("{base}/v1/nexus/dialects"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let adapters = body["adapters"].as_array().unwrap();
    assert_eq!(adapters.len(), 5);
    let parities: Vec<&str> = adapters
        .iter()
        .map(|a| a["parity"].as_str().unwrap())
        .collect();
    assert_eq!(
        parities,
        vec!["PAR-B3", "PAR-B4", "J1", "CAP-560", "CAP-560"]
    );
    assert_eq!(body["enabled"].as_array().unwrap().len(), 0);

    // An unknown adapter id is refused.
    let resp = client
        .post(format!("{base}/v1/nexus/dialects"))
        .header("Content-Type", "application/json")
        .body(r#"{"adapter":"made-up-dialect","enable":true}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // Enable the Anthropic adapter: translation errors come back in the
    // dialect's error envelope with the named reason.
    let resp = client
        .post(format!("{base}/v1/nexus/dialects"))
        .header("Content-Type", "application/json")
        .body(r#"{"adapter":"anthropic-messages","enable":true}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let resp = client
        .post(format!("{base}/v1/messages"))
        .header("Content-Type", "application/json")
        .body(r#"{"model":"m","max_tokens":8,"messages":[{"role":"user","content":[{"type":"document","source":{}}]}]}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["type"], "error");
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("content-block-unsupported:document"));

    // A valid translation rides the neutral surface: no model is loaded,
    // so the honest model-not-found answer returns in the dialect envelope.
    let resp = client
        .post(format!("{base}/v1/messages"))
        .header("Content-Type", "application/json")
        .body(r#"{"model":"first-model","system":"Be terse.","messages":[{"role":"user","content":"hi"}],"max_tokens":8,"metadata":{"u":"x"}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["type"], "error");
    assert_eq!(body["error"]["type"], "not_found_error");
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .to_lowercase()
        .contains("not found"));

    // Enable the Responses adapter: an input-image part with a remote URL
    // is refused (the media rules never fetch).
    let resp = client
        .post(format!("{base}/v1/nexus/dialects"))
        .header("Content-Type", "application/json")
        .body(r#"{"adapter":"responses","enable":true}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let resp = client
        .post(format!("{base}/v1/responses"))
        .header("Content-Type", "application/json")
        .body(r#"{"model":"m","input":[{"role":"user","content":[{"type":"input_image","image_url":"https://example.invalid/x.png"}]}]}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("input-image-url-unsupported"));

    // Enable the txt2img adapter: the translation runs and the decode
    // reports the declared backend honestly - never a fabricated image.
    let resp = client
        .post(format!("{base}/v1/nexus/dialects"))
        .header("Content-Type", "application/json")
        .body(r#"{"adapter":"image-ui-txt2img","enable":true}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let resp = client
        .post(format!("{base}/sdapi/v1/txt2img"))
        .header("Content-Type", "application/json")
        .body(r#"{"prompt":"a quiet river at dawn","steps":28,"sampler_name":"euler_a"}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "backend-unavailable");
    assert_eq!(body["neutral_request"]["task"], "text-to-image");
    assert_eq!(body["neutral_request"]["sampler"], "euler_a");
    // An unknown field is refused by name before any backend is touched.
    let resp = client
        .post(format!("{base}/sdapi/v1/txt2img"))
        .header("Content-Type", "application/json")
        .body(r#"{"prompt":"x","banana":true}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "invalid_request");
    assert!(body["detail"]
        .as_str()
        .unwrap()
        .contains("field-unsupported:banana"));

    // Disabling an adapter turns its route off again.
    let resp = client
        .post(format!("{base}/v1/nexus/dialects"))
        .header("Content-Type", "application/json")
        .body(r#"{"adapter":"anthropic-messages","enable":false}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let resp = client
        .post(format!("{base}/v1/messages"))
        .header("Content-Type", "application/json")
        .body(r#"{"model":"m","messages":[{"role":"user","content":"hi"}],"max_tokens":8}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    server_handle.abort();
}

// =============================================================================
// `UNX-RUN-16`: the vision-encoder contract and the zero-shot scorer.
// =============================================================================

#[tokio::test]
async fn vision_contract_serves_the_flip_rule_and_zero_shot_ranks() {
    // `UNX-RUN-16`: the contract names the two tasks with the honest
    // decode status, the `DR-15` grounds-images rule is served, and the
    // pure zero-shot scoring ranks supplied embeddings by softmax cosine.
    let scratch = ScratchDir::new("run16");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    let resp = client
        .get(format!("{base}/v1/nexus/vision/contract"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    let tasks = body["tasks"].as_array().unwrap();
    assert_eq!(tasks.len(), 2);
    assert_eq!(tasks[0]["task"], "image-feature-extraction");
    assert_eq!(tasks[1]["task"], "zero-shot-image-classification");
    assert!(tasks[0]["when_it_passes"]
        .as_str()
        .unwrap()
        .contains("vision encoder backend is installed"));
    assert_eq!(body["grounds_images_rule"]["dr"], "DR-15");

    // Zero-shot: the river label wins; the scores sum to 1.
    let resp = client
        .post(format!("{base}/v1/nexus/vision/zero-shot"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "image_vector": [1.0, 0.0, 0.0],
                "labels": [
                    { "label": "river", "vector": [0.9, 0.1, 0.0] },
                    { "label": "bedroom", "vector": [0.0, 1.0, 0.0] },
                    { "label": "portrait", "vector": [0.3, 0.0, 0.9] }
                ],
                "k": 3
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let scores = body["scores"].as_array().unwrap();
    assert_eq!(scores.len(), 3);
    assert_eq!(scores[0]["label"], "river");
    assert_eq!(scores[0]["rank"], 1);
    let total: f64 = scores.iter().map(|s| s["score"].as_f64().unwrap()).sum();
    assert!((total - 1.0).abs() < 1e-4, "scores sum to 1, got {total}");

    // A dimension mismatch is refused with both numbers.
    let resp = client
        .post(format!("{base}/v1/nexus/vision/zero-shot"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "image_vector": [1.0, 0.0, 0.0],
                "labels": [ { "label": "a", "vector": [1.0, 2.0] } ]
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(body["refused"], "dimension-mismatch:2!=3");

    // An empty label set is refused before any scoring.
    let resp = client
        .post(format!("{base}/v1/nexus/vision/zero-shot"))
        .header("Content-Type", "application/json")
        .body(r#"{"image_vector":[1.0,0.0,0.0],"labels":[]}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["refused"], "labels-empty");

    // The declared surface carries both routes (runtime only).
    let resp = client
        .get(format!("{base}/v1/nexus/api/surface"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let routes = body["routes"].as_array().unwrap();
    let zero_shot = routes
        .iter()
        .find(|r| r["path"] == "/v1/nexus/vision/zero-shot")
        .expect("the zero-shot route is declared");
    assert_eq!(zero_shot["placement"], "runtime");
    server_handle.abort();
}

// =============================================================================
// `UNX-RUN-06`: the speech backend contract and the published metrics.
// =============================================================================

#[tokio::test]
async fn speech_contract_serves_tasks_dialect_and_metrics() {
    // `UNX-RUN-06`: the contract maps every declared speech task to its
    // conformance decider with the honest wording, the worker dialect is
    // declared (never executed), and the WER/CER scorer computes real
    // answers over supplied pairs.
    let scratch = ScratchDir::new("run06");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    let resp = client
        .get(format!("{base}/v1/nexus/speech/contract"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["backend_id"], "whisper-piper-isolated");
    let tasks = body["tasks"].as_array().unwrap();
    assert_eq!(tasks.len(), 5);
    let tts = tasks
        .iter()
        .find(|t| t["task"] == "text-to-speech")
        .unwrap();
    assert_eq!(tts["kind"], "declared");
    let clone = tasks.iter().find(|t| t["task"] == "voice-cloning").unwrap();
    assert_eq!(clone["kind"], "consent-gated");
    assert!(clone["when_it_passes"]
        .as_str()
        .unwrap()
        .contains("consent record"));
    let dialect = &body["worker_dialect"]["stt"];
    assert!(dialect["worker_endpoint"]
        .as_str()
        .unwrap()
        .contains("/inference"));
    let metrics = body["metrics"].as_array().unwrap();
    assert_eq!(metrics.len(), 4);
    assert_eq!(metrics[0]["id"], "WER");
    assert_eq!(metrics[0]["status"], "computed");

    // The scorer: an exact match scores 0; one substitution in three
    // words scores 1/3 with the operation counted.
    let resp = client
        .post(format!("{base}/v1/nexus/speech/score"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "pairs": [
                    { "reference": "the cat sat on the mat", "hypothesis": "the cat sat on the mat" },
                    { "reference": "hello big world", "hypothesis": "hello world" }
                ]
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let pairs = body["report"]["pairs"].as_array().unwrap();
    assert_eq!(pairs[0]["wer"], 0.0);
    assert_eq!(pairs[1]["deletions"], 1);
    assert!((pairs[1]["wer"].as_f64().unwrap() - 1.0 / 3.0).abs() < 1e-9);
    let aggregate = &body["report"]["aggregate"];
    assert!(aggregate["mean_wer"].as_f64().unwrap() > 0.0);
    assert!(body["report"]["publication_fields"]["sample_set"]
        .as_str()
        .unwrap()
        .contains("required in a publication"));

    // An empty reference is a named refusal.
    let resp = client
        .post(format!("{base}/v1/nexus/speech/score"))
        .header("Content-Type", "application/json")
        .body(r#"{"pairs":[{"reference":"","hypothesis":"x"}]}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(body["refused"], "empty-reference");

    // The declared surface carries both routes (runtime only).
    let resp = client
        .get(format!("{base}/v1/nexus/api/surface"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let routes = body["routes"].as_array().unwrap();
    let score = routes
        .iter()
        .find(|r| r["path"] == "/v1/nexus/speech/score")
        .expect("the score route is declared");
    assert_eq!(score["placement"], "runtime");
    server_handle.abort();
}

// =============================================================================
// `UNX-API-07`: the transcription and speech routes in the OpenAI shapes.
// =============================================================================

#[tokio::test]
async fn audio_routes_accept_the_openai_shapes_and_refuse_honestly() {
    // `UNX-API-07`: existing clients work unchanged - the multipart and
    // raw-body shapes parse, the fields validate, and the decode refusal
    // comes back in the client's error envelope with the audio facts.
    let scratch = ScratchDir::new("api07");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // A one-second 16-bit mono WAV at 16 kHz (header math checks out).
    let mut wav: Vec<u8> = Vec::new();
    wav.extend(b"RIFF");
    wav.extend(&0u32.to_le_bytes());
    wav.extend(b"WAVEfmt ");
    wav.extend(&16u32.to_le_bytes());
    wav.extend(&1u16.to_le_bytes());
    wav.extend(&1u16.to_le_bytes());
    wav.extend(&16000u32.to_le_bytes());
    wav.extend(&32000u32.to_le_bytes());
    wav.extend(&2u16.to_le_bytes());
    wav.extend(&16u16.to_le_bytes());
    wav.extend(b"data");
    wav.extend(&32000u32.to_le_bytes());
    wav.extend(vec![0u8; 32000]);

    // OpenAI-style multipart transcription: 503 with the client's error
    // envelope plus the audio facts (validated, not transcribed). The
    // multipart body is built by hand - the same bytes an OpenAI client
    // sends.
    let boundary = "nexusboundary7";
    let mut body: Vec<u8> = Vec::new();
    body.extend(format!("--{boundary}\r\n").as_bytes());
    body.extend(b"Content-Disposition: form-data; name=\"model\"\r\n\r\nwhisper-1\r\n");
    body.extend(format!("--{boundary}\r\n").as_bytes());
    body.extend(b"Content-Disposition: form-data; name=\"language\"\r\n\r\nen\r\n");
    body.extend(format!("--{boundary}\r\n").as_bytes());
    body.extend(b"Content-Disposition: form-data; name=\"file\"; filename=\"clip.wav\"\r\nContent-Type: audio/wav\r\n\r\n");
    body.extend(&wav);
    body.extend(format!("\r\n--{boundary}--\r\n").as_bytes());
    let resp = client
        .post(format!("{base}/v1/audio/transcriptions"))
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "backend-unavailable");
    assert_eq!(body["error"]["type"], "server_error");
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("not transcribed"));
    assert_eq!(body["nexus_audio"]["format"], "wav");
    assert_eq!(body["nexus_audio"]["model"], "whisper-1");
    assert_eq!(body["nexus_audio"]["language"], "en");
    assert_eq!(body["nexus_audio"]["duration_estimate_secs"], 1.0);

    // The whisper.cpp raw-body convention also works (model defaulted).
    let resp = client
        .post(format!("{base}/v1/audio/transcriptions"))
        .header("Content-Type", "audio/wav")
        .body(wav.clone())
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "backend-unavailable");
    assert_eq!(body["nexus_audio"]["raw_body"], true);
    assert_eq!(body["nexus_audio"]["model"], "default-worker-model");

    // A non-audio payload is refused with the named sniff reason.
    let resp = client
        .post(format!("{base}/v1/audio/transcriptions"))
        .header("Content-Type", "audio/wav")
        .body("this is not audio at all")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "invalid-audio");
    assert_eq!(body["error"]["message"], "unknown-audio-format");

    // A multipart body without the model field is the OpenAI-required
    // refusal.
    let boundary2 = "nexusboundary8";
    let mut body2: Vec<u8> = Vec::new();
    body2.extend(format!("--{boundary2}\r\n").as_bytes());
    body2.extend(b"Content-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\n\r\n");
    body2.extend(&wav);
    body2.extend(format!("\r\n--{boundary2}--\r\n").as_bytes());
    let resp = client
        .post(format!("{base}/v1/audio/transcriptions"))
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={boundary2}"),
        )
        .body(body2)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "invalid-parameter");
    assert_eq!(body["error"]["message"], "model-required");

    // A foreign content type is 415.
    let resp = client
        .post(format!("{base}/v1/audio/transcriptions"))
        .header("Content-Type", "application/json")
        .body(r#"{"file":"nope"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Translations share the shape.
    let resp = client
        .post(format!("{base}/v1/audio/translations"))
        .header("Content-Type", "audio/wav")
        .body(wav.clone())
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "backend-unavailable");

    // Speech: the body validates; a bad voice-less request is refused.
    let resp = client
        .post(format!("{base}/v1/audio/speech"))
        .header("Content-Type", "application/json")
        .body(r#"{"model":"tts-1","input":"hello there","voice":"alloy"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "backend-unavailable");
    assert_eq!(body["nexus_speech"]["voice"], "alloy");
    assert_eq!(body["nexus_speech"]["input_chars"], 11);
    let resp = client
        .post(format!("{base}/v1/audio/speech"))
        .header("Content-Type", "application/json")
        .body(r#"{"model":"tts-1","input":"hello"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["message"], "voice-required");

    // The declared surface carries the three audio rows (runtime only).
    let resp = client
        .get(format!("{base}/v1/nexus/api/surface"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let routes = body["routes"].as_array().unwrap();
    let row = routes
        .iter()
        .find(|r| r["path"] == "/v1/audio/transcriptions")
        .expect("the transcription route is declared");
    assert_eq!(row["placement"], "runtime");
    assert_eq!(row["modality"], "media");
    server_handle.abort();
}

// =============================================================================
// `UNX-RUN-07`: the cascade voice pipeline.
// =============================================================================

#[tokio::test]
async fn voice_cascade_plans_stages_and_gates_cloning() {
    // `UNX-RUN-07`: the cascade plans three named stages, supplied
    // artifacts skip their stage, missing pieces are named refusals, and
    // voice cloning hits the consent gate at planning time.
    let scratch = ScratchDir::new("run07");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // The contract names the three stages and the honest done-when.
    let resp = client
        .get(format!("{base}/v1/nexus/voice/cascade"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    let stages = body["stages"].as_array().unwrap();
    assert_eq!(stages.len(), 3);
    assert!(stages[1]["server"]
        .as_str()
        .unwrap()
        .contains("chat surface"));

    // A fully supplied run: transcribe + generate skip, synthesize awaits
    // the isolated worker.
    let resp = client
        .post(format!("{base}/v1/nexus/voice/cascade"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "transcript": "what is the weather",
                "response": "It is sunny today.",
                "voice": "en_US-amy-medium"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let stages = body["plan"]["stages"].as_array().unwrap();
    assert_eq!(stages.len(), 3);
    assert_eq!(stages[0]["source"], "supplied");
    assert_eq!(stages[1]["source"], "supplied");
    assert_eq!(stages[2]["source"], "isolated-worker");
    assert_eq!(stages[2]["awaits"], "awaiting-backend");
    assert_eq!(body["plan"]["complete"], false);

    // Speech in via the media handle: the transcribe stage awaits the
    // worker with the handle recorded.
    let resp = client
        .post(format!("{base}/v1/nexus/voice/cascade"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "audio_handle": "media/uploads/0123456789abcdef0123456789abcdef.wav",
                "response": "It is sunny today.",
                "voice": "en_US-amy-medium"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(
        body["plan"]["stages"][0]["detail"],
        "audio:media/uploads/0123456789abcdef0123456789abcdef.wav"
    );

    // Nothing supplied: the input refusal names the requirement.
    let resp = client
        .post(format!("{base}/v1/nexus/voice/cascade"))
        .header("Content-Type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(
        body["plan"]["refusals"].as_array().unwrap()[0],
        "input-required:audio-handle-or-transcript"
    );

    // A malformed handle is refused with the value (never normalized).
    let resp = client
        .post(format!("{base}/v1/nexus/voice/cascade"))
        .header("Content-Type", "application/json")
        .body(r#"{"audio_handle":"../escape.wav","voice":"v"}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["refused"], "audio-handle-invalid:../escape.wav");

    // Voice cloning hits the consent gate before any stage runs.
    let resp = client
        .post(format!("{base}/v1/nexus/voice/cascade"))
        .header("Content-Type", "application/json")
        .body(r#"{"transcript":"hi","voice":"cloned","voice_cloning":true}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(
        body["plan"]["refusals"].as_array().unwrap()[0],
        "consent-required:voice-cloning"
    );

    // Missing voice: no speech out without naming it.
    let resp = client
        .post(format!("{base}/v1/nexus/voice/cascade"))
        .header("Content-Type", "application/json")
        .body(r#"{"transcript":"hi"}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], false);
    let refusals = body["plan"]["refusals"].as_array().unwrap();
    assert!(refusals
        .iter()
        .any(|r| r == "voice-required-for-speech-out"));

    // The declared surface carries both routes.
    let resp = client
        .get(format!("{base}/v1/nexus/api/surface"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let routes = body["routes"].as_array().unwrap();
    assert!(
        routes
            .iter()
            .any(|r| r["path"] == "/v1/nexus/voice/cascade"),
        "the cascade route is declared"
    );
    server_handle.abort();
}

// =============================================================================
// `UNX-QA-04`: the speech measurement protocol and publication records.
// =============================================================================

#[tokio::test]
async fn speech_protocol_publishes_sets_and_enforces_record_shape() {
    // `UNX-QA-04`: the protocol names the public sample sets, the record
    // validation enforces hardware + settings (the acceptance is the
    // shape, not discipline), and the reports store starts honestly empty.
    let scratch = ScratchDir::new("qa04");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // The protocol serves the declared sets and the record fields.
    let resp = client
        .get(format!("{base}/v1/nexus/speech/protocol"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    let sets = body["sample_sets"].as_array().unwrap();
    assert_eq!(sets.len(), 2);
    assert_eq!(sets[0]["id"], "librispeech-test-clean");
    assert_eq!(sets[1]["licence"], "CC-BY-4.0");
    assert!(body["status"].as_str().unwrap().contains("starts empty"));
    assert!(body["record_fields"]["hardware"]
        .as_str()
        .unwrap()
        .contains("required"));
    assert!(body["scorer"]
        .as_str()
        .unwrap()
        .contains("Levenshtein scorer"));

    // The reports list starts empty with the honest meaning attached.
    let resp = client
        .get(format!("{base}/v1/nexus/speech/reports"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["count"], 0);
    assert!(body["empty_means"]
        .as_str()
        .unwrap()
        .contains("no measurement run"));

    // A valid record stores.
    let resp = client
        .post(format!("{base}/v1/nexus/speech/reports"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "sample_set": "librispeech-test-clean",
                "metric": "WER",
                "value": 0.062,
                "hardware": "AMD Ryzen 7 5800X, 32 GiB RAM, no accelerator",
                "settings": "whisper.cpp b4500, ggml-base.en-q5_1, language en, threads 8, beam 5",
                "run_date": "2026-11-27"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["count"], 1);

    // A record without hardware is refused - never stored.
    let resp = client
        .post(format!("{base}/v1/nexus/speech/reports"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "sample_set": "librispeech-test-clean",
                "metric": "WER",
                "value": 0.05,
                "hardware": "  ",
                "settings": "engine x",
                "run_date": "2026-11-27"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(body["refused"], "hardware-required");

    // An undeclared sample set is refused (numbers must be comparable).
    let resp = client
        .post(format!("{base}/v1/nexus/speech/reports"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "sample_set": "my-private-reads",
                "metric": "WER",
                "value": 0.05,
                "hardware": "cpu",
                "settings": "engine x",
                "run_date": "2026-11-27"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(
        body["refused"]
            .as_str()
            .unwrap()
            .contains("sample-set-undeclared:my-private-reads"),
        "{}",
        body["refused"]
    );

    // A metric that does not match the set's task is refused.
    let resp = client
        .post(format!("{base}/v1/nexus/speech/reports"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "sample_set": "librispeech-test-clean",
                "metric": "RTF",
                "value": 0.4,
                "hardware": "cpu",
                "settings": "engine x",
                "run_date": "2026-11-27"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["refused"]
        .as_str()
        .unwrap()
        .contains("metric-mismatch:RTF not scored on librispeech-test-clean"));

    // The stored report lists.
    let resp = client
        .get(format!("{base}/v1/nexus/speech/reports"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["count"], 1);
    assert_eq!(body["reports"][0]["metric"], "WER");
    server_handle.abort();
}

// =============================================================================
// `UNX-RUN-17`: audio encoders and video frame sampling as LM inputs.
// =============================================================================

#[tokio::test]
async fn av_plan_binds_encoders_and_names_the_refusals() {
    // `UNX-RUN-17`: the contract names the tasks and the binding
    // vocabulary, the audio/video plans carry stages with honest awaits,
    // and every missing piece is a named refusal.
    let scratch = ScratchDir::new("run17");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // The contract names the tasks, the either-or sampling rule and the
    // page-05 binding vocabulary.
    let resp = client
        .get(format!("{base}/v1/nexus/av/contract"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["tasks"].as_array().unwrap().len(), 4);
    assert!(body["sampling"]["either_fps_or_nframes"]
        .as_str()
        .unwrap()
        .contains("never both"));
    assert!(
        body["bindings"]["video_text_to_text"]["steps"]
            .as_array()
            .unwrap()
            .len()
            == 3
    );

    // An audio plan: encode awaits the worker, generate awaits a model.
    let resp = client
        .post(format!("{base}/v1/nexus/av/plan"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "task": "audio-text-to-text",
                "audioHandles": null,
                "audio_handles": ["media/uploads/0123456789abcdef0123456789abcdef.wav"],
                "question": "What does the speaker say about the deadline?"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let plan = &body["plan"];
    assert_eq!(plan["stages"][0]["awaits"], "awaiting-backend");
    assert_eq!(plan["stages"][1]["awaits"], "awaiting-model");
    assert_eq!(plan["bindings"][0]["checks"][0], "width-equal");
    assert_eq!(plan["complete"], false);

    // A video plan carries the frame table (default fps 2 over 8 s).
    let resp = client
        .post(format!("{base}/v1/nexus/av/plan"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "task": "video-text-to-text",
                "video_handle": "media/uploads/0123456789abcdef0123456789abcdef.mp4",
                "video_duration_secs": 8.0,
                "question": "What happens?"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["plan"]["frame_table"]["nframes"], 16);
    assert_eq!(body["plan"]["steps"].as_array().unwrap().len(), 3);

    // An unknown task is refused with its id.
    let resp = client
        .post(format!("{base}/v1/nexus/av/plan"))
        .header("Content-Type", "application/json")
        .body(r#"{"task":"smell-video"}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["refused"], "task-unknown:smell-video");

    // Both media kinds at once: the ambiguous-input refusal.
    let resp = client
        .post(format!("{base}/v1/nexus/av/plan"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "task": "audio-text-to-text",
                "audio_handles": ["media/uploads/0123456789abcdef0123456789abcdef.wav"],
                "video_handle": "media/uploads/0123456789abcdef0123456789abcdef.mp4",
                "question": "q"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["refused"], "input-ambiguous:audio-and-video");

    // A malformed handle is refused with its value, never normalized.
    let resp = client
        .post(format!("{base}/v1/nexus/av/plan"))
        .header("Content-Type", "application/json")
        .body(r#"{"task":"audio-text-to-text","audio_handles":["../escape.wav"],"question":"q"}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["plan"]["refusals"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "audio-handle-invalid:../escape.wav"));

    // Video without a duration: sampling is refused, never guessed.
    let resp = client
        .post(format!("{base}/v1/nexus/av/plan"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "task": "video-text-to-text",
                "video_handle": "media/uploads/0123456789abcdef0123456789abcdef.mp4",
                "question": "What happens?"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["plan"]["refusals"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "duration-required-for-sampling"));

    // The declared surface carries both routes.
    let resp = client
        .get(format!("{base}/v1/nexus/api/surface"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let routes = body["routes"].as_array().unwrap();
    assert!(
        routes.iter().any(|r| r["path"] == "/v1/nexus/av/plan"),
        "the av plan route is declared"
    );
    server_handle.abort();
}

// =============================================================================
// `UNX-SEC-07`: media safeguard presets and consent records.
// =============================================================================

#[tokio::test]
async fn media_safeguards_locked_core_and_consent_records() {
    // `UNX-SEC-07`: the locked core cannot be switched off - not by a
    // toggle, not by a preset - and the consent records carry the legal
    // bar (written, per-person, per-purpose, dated, revocable).
    let scratch = ScratchDir::new("sec07");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // The contract names the locked core and the UNX-D10 statement.
    let resp = client
        .get(format!("{base}/v1/nexus/media/safeguards"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    // UNX-D10 (2026-11-28): the child-safety block is the only locked rule.
    assert_eq!(
        body["locked_core"]["ids"],
        serde_json::json!(["ms-child-safety-block"])
    );
    assert_eq!(body["locked_core"]["intact"], true);
    assert!(body["locked_core"]["statement"]
        .as_str()
        .unwrap()
        .contains("cannot be switched off"));
    assert_eq!(body["presets"].as_array().unwrap().len(), 3);

    // THE ACCEPTANCE: the locked rule cannot be switched off over HTTP.
    let resp = client
        .post(format!("{base}/v1/nexus/media/safeguards/toggle"))
        .header("Content-Type", "application/json")
        .body(r#"{"rule_id":"ms-child-safety-block","enabled":false}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(
        body["refused"],
        "locked-core:ms-child-safety-block cannot be switched off"
    );
    // A switchable rule with legal weight turns off with its warning,
    // then back on (the rest of this test uses the consent gate).
    let resp = client
        .post(format!("{base}/v1/nexus/media/safeguards/toggle"))
        .header("Content-Type", "application/json")
        .body(r#"{"rule_id":"ms-synthetic-provenance-mark","enabled":false}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert!(body["warning"]
        .as_str()
        .unwrap()
        .contains("EU AI Act Article 50"));
    let resp = client
        .post(format!("{base}/v1/nexus/media/safeguards/toggle"))
        .header("Content-Type", "application/json")
        .body(r#"{"rule_id":"ms-synthetic-provenance-mark","enabled":true}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert!(body["warning"].is_null());
    // And the registry still reports the locked core intact.
    let resp = client
        .get(format!("{base}/v1/nexus/media/safeguards"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["locked_core"]["intact"], true);

    // A preset cannot ship a locked rule off either.
    let resp = client
        .post(format!("{base}/v1/nexus/media/safeguards/preset"))
        .header("Content-Type", "application/json")
        .body(r#"{"preset":"research-lab"}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["locked_core_intact"], true);
    let changed: Vec<&str> = body["changed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(changed.contains(&"ms-training-consent-hook"));
    assert!(!changed.iter().any(|id| id.starts_with("ms-voice-cloning")));

    // A verbal yes is below the bar: consent-not-written.
    let resp = client
        .post(format!("{base}/v1/nexus/media/consent"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "id": "consent-0123456789abcdef0123456789abcdef",
                "subject": "A. Person",
                "purpose": "read the news aloud in the user's own voice for a personal podcast",
                "scope": "voice-cloning",
                "granted_date": "2026-11-27",
                "written": false
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["refused"], "consent-not-written");

    // A valid written record stores.
    let resp = client
        .post(format!("{base}/v1/nexus/media/consent"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "id": "consent-0123456789abcdef0123456789abcdef",
                "subject": "A. Person",
                "purpose": "read the news aloud in the user's own voice for a personal podcast",
                "scope": "voice-cloning",
                "granted_date": "2026-11-27",
                "written": true
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["id"], "consent-0123456789abcdef0123456789abcdef");

    // The job gate: cloned-voice work without consent is refused with
    // the scope it needs.
    let resp = client
        .post(format!("{base}/v1/nexus/media/job-check"))
        .header("Content-Type", "application/json")
        .body(r#"{"job_kind":"voice-cloning","media_kind":"voice"}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["refused"], "consent-required:voice-cloning");

    // With the consent id the same job passes, rules applied listed.
    let resp = client
        .post(format!("{base}/v1/nexus/media/job-check"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "job_kind": "voice-cloning",
                "media_kind": "voice",
                "consent_id": "consent-0123456789abcdef0123456789abcdef"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert!(body["applied_rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "ms-voice-cloning-consent"));

    // Revocation is dated and every later check sees it.
    let resp = client
        .post(format!("{base}/v1/nexus/media/consent/revoke"))
        .header("Content-Type", "application/json")
        .body(r#"{"id":"consent-0123456789abcdef0123456789abcdef","date":"2026-11-28"}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let resp = client
        .post(format!("{base}/v1/nexus/media/job-check"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "job_kind": "voice-cloning",
                "media_kind": "voice",
                "consent_id": "consent-0123456789abcdef0123456789abcdef"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(
        body["refused"]
            .as_str()
            .unwrap()
            .starts_with("consent-revoked:"),
        "{}",
        body["refused"]
    );

    // The declared surface carries the routes.
    let resp = client
        .get(format!("{base}/v1/nexus/api/surface"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let routes = body["routes"].as_array().unwrap();
    assert!(
        routes
            .iter()
            .any(|r| r["path"] == "/v1/nexus/media/job-check"),
        "the job-check route is declared"
    );
    server_handle.abort();
}

// =============================================================================
// `UNX-SEC-08`: the generation record format and the marking decision.
// =============================================================================

#[tokio::test]
async fn generation_record_format_and_marking_decision() {
    // `UNX-SEC-08` (P4 split per F-G33): the record format validates,
    // the marking decision is recorded data (C2PA profile, layered
    // marking, no strip feature, separate from the modification
    // record), and verification binds the record to the bytes.
    let scratch = ScratchDir::new("sec08");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();
    let digest = "aa".repeat(32);

    // The contract carries the decision and the honest store state.
    let resp = client
        .get(format!("{base}/v1/nexus/media/generation-record"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["record_version"], "gen-record-1");
    assert!(body["provenance_decision"]["profile"]
        .as_str()
        .unwrap()
        .contains("c2pa"));
    assert!(body["provenance_decision"]["strip_feature"]
        .as_str()
        .unwrap()
        .contains("none ships"));
    assert!(
        body["provenance_decision"]["merge_with_modification_record"]
            .as_str()
            .unwrap()
            .contains("separate")
    );
    assert!(body["p5_boundary"]
        .as_str()
        .unwrap()
        .contains("not part of this record"));
    assert_eq!(body["store"]["count"], 0);

    // A synthetic-speech record stores (the F-G33 speech connection).
    let record = serde_json::json!({
        "record_version": "gen-record-1",
        "output_digest": digest,
        "media_kind": "voice",
        "task": "text-to-speech",
        "producer": "whisper-piper-isolated",
        "model_digests": ["bb".repeat(32)],
        "pipeline": ["normalize-text", "piper-synthesize"],
        "settings": "piper 1.4.0, voice en_US-amy-medium, length_scale 1.0",
        "generated_at": "2026-11-27T09:30:00Z",
        "explicit_label": { "required": true, "surface": "audible", "reason": "synthetic speech: deployer default on" },
        "edit_assist": false,
        "consent_ids": ["consent-0123456789abcdef0123456789abcdef"]
    });
    let resp = client
        .post(format!("{base}/v1/nexus/media/generation-record"))
        .header("Content-Type", "application/json")
        .body(record.to_string())
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["count"], 1);

    // The edit-assist contradiction is refused over the wire.
    let mut contradictory = record.clone();
    contradictory["edit_assist"] = serde_json::json!(true);
    let resp = client
        .post(format!("{base}/v1/nexus/media/generation-record"))
        .header("Content-Type", "application/json")
        .body(contradictory.to_string())
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        body["refused"],
        "marking-contradiction:edit-assist-not-generated"
    );

    // Verification binds the record to the actual bytes.
    let mut verify_body = serde_json::json!({ "record": record, "actual_output_digest": digest });
    let resp = client
        .post(format!("{base}/v1/nexus/media/generation-record/verify"))
        .header("Content-Type", "application/json")
        .body(verify_body.to_string())
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);

    // A mismatch names both digests, never silently accepted.
    verify_body["actual_output_digest"] = serde_json::json!("cc".repeat(32));
    let resp = client
        .post(format!("{base}/v1/nexus/media/generation-record/verify"))
        .header("Content-Type", "application/json")
        .body(verify_body.to_string())
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(
        body["refused"]
            .as_str()
            .unwrap()
            .starts_with("record-mismatch:aaaa"),
        "{}",
        body["refused"]
    );

    // The store serves the record; the surface declares the routes and
    // ships no strip feature.
    let resp = client
        .get(format!("{base}/v1/nexus/media/generation-record"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["store"]["count"], 1);
    let resp = client
        .get(format!("{base}/v1/nexus/api/surface"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let routes = body["routes"].as_array().unwrap();
    assert!(
        routes
            .iter()
            .any(|r| r["path"] == "/v1/nexus/media/generation-record/verify"),
        "the verify route is declared"
    );
    assert!(
        !routes
            .iter()
            .any(|r| r["path"].as_str().unwrap_or("").contains("strip")),
        "no strip feature ships"
    );
    server_handle.abort();
}

// =============================================================================
// `UNX-RUN-20`: the download job kind driven by the caller's feed.
// =============================================================================

#[tokio::test]
async fn download_job_reports_progress_from_the_store_feed() {
    // `UNX-RUN-20`: the runtime does not fetch (offline-first) - the
    // caller is the transport. A download job starts, the composite
    // operate `download_*` calls report progress, and the verified
    // finish completes (or fails) the job against the expected digest.
    let scratch = ScratchDir::new("run20");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // Payload "nexus-download-payload" (22 bytes) and its real digest.
    let payload_hex = "6e657875732d646f776e6c6f61642d7061796c6f6164";
    let payload_sha = "55ddd8a05ed666fef0f216ba2211ac5edeb460441077faa48b0ef52a8930e381";
    // "tampered-payload-xyz" (20 bytes): different bytes, different digest.
    let tampered_hex = "74616d70657265642d7061796c6f61642d78797a";
    let tampered_sha = "dc31deb6eb437848485a802099b0dbb5b8cd9be459d2e23a6d327d3a0e307203";

    // A malformed start is refused.
    let resp = client
        .post(format!("{base}/v1/nexus/jobs/download"))
        .header("Content-Type", "application/json")
        .body(r#"{"sha256":"short","byte_len":22}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // The job starts queued, with the honest note (no fetcher).
    let resp = client
        .post(format!("{base}/v1/nexus/jobs/download"))
        .header("Content-Type", "application/json")
        .body(format!(r#"{{"sha256":"{payload_sha}","byte_len":22}}"#))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::ACCEPTED);
    let body: serde_json::Value = resp.json().await.unwrap();
    let job = &body["job"];
    assert_eq!(job["kind"], "download");
    assert_eq!(job["state"], "queued");
    let job_id = job["id"].as_str().unwrap().to_string();
    assert!(body["note"].as_str().unwrap().contains("does not fetch"));

    // A foreign job id is refused; a wrong digest is refused.
    let resp = client
        .post(format!("{base}/v1/nexus/composites/operate"))
        .header("Content-Type", "application/json")
        .body(format!(
            r#"{{"op":"download_append","sha256":"{tampered_sha}","byte_len":20,"chunk_hex":"{tampered_hex}","job_id":"{job_id}"}}"#
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // begin marks the job running with the total; appends report progress.
    let resp = client
        .post(format!("{base}/v1/nexus/composites/operate"))
        .header("Content-Type", "application/json")
        .body(format!(
            r#"{{"op":"download_begin","sha256":"{payload_sha}","byte_len":22,"job_id":"{job_id}"}}"#
        ))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["bytes_written"], 0);

    let resp = client
        .post(format!("{base}/v1/nexus/composites/operate"))
        .header("Content-Type", "application/json")
        .body(format!(
            r#"{{"op":"download_append","sha256":"{payload_sha}","byte_len":22,"chunk_hex":"{}","job_id":"{job_id}"}}"#
        , &payload_hex[..11 * 2]))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["bytes_written"], 11);

    let resp = client
        .post(format!("{base}/v1/nexus/composites/operate"))
        .header("Content-Type", "application/json")
        .body(format!(
            r#"{{"op":"download_append","sha256":"{payload_sha}","byte_len":22,"chunk_hex":"{}","job_id":"{job_id}"}}"#
        , &payload_hex[11 * 2..]))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["bytes_written"], 22);

    // The job record shows running with 22 of 22 bytes.
    let resp = client
        .get(format!("{base}/v1/nexus/jobs/{job_id}"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["state"], "running");
    assert_eq!(body["progress_done"], 22);
    assert_eq!(body["progress_total"], 22);

    // The verified finish completes the job and ingests the blob.
    let resp = client
        .post(format!("{base}/v1/nexus/composites/operate"))
        .header("Content-Type", "application/json")
        .body(format!(
            r#"{{"op":"download_finish","sha256":"{payload_sha}","byte_len":22,"job_id":"{job_id}"}}"#
        ))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["result"]["sha256"], payload_sha);

    let resp = client
        .get(format!("{base}/v1/nexus/jobs/{job_id}"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["state"], "completed");
    assert_eq!(body["progress_done"], 22);

    // The event stream carried the progress events.
    let resp = client
        .get(format!("{base}/v1/nexus/jobs/events?since=0&job={job_id}"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let events = body["events"].as_array().unwrap();
    let progress_events = events.iter().filter(|e| e["event"] == "progress").count();
    assert!(progress_events >= 3, "progress events: {progress_events}");

    // A digest mismatch at finish fails the job and discards the partial.
    let resp = client
        .post(format!("{base}/v1/nexus/jobs/download"))
        .header("Content-Type", "application/json")
        .body(format!(r#"{{"sha256":"{payload_sha}","byte_len":20}}"#))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let bad_job = body["job"]["id"].as_str().unwrap().to_string();

    let resp = client
        .post(format!("{base}/v1/nexus/composites/operate"))
        .header("Content-Type", "application/json")
        .body(format!(
            r#"{{"op":"download_append","sha256":"{payload_sha}","byte_len":20,"chunk_hex":"{tampered_hex}","job_id":"{bad_job}"}}"#
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp = client
        .post(format!("{base}/v1/nexus/composites/operate"))
        .header("Content-Type", "application/json")
        .body(format!(
            r#"{{"op":"download_finish","sha256":"{payload_sha}","byte_len":20,"job_id":"{bad_job}"}}"#
        ))
        .send()
        .await
        .unwrap();
    // The store's digest mismatch is a Format error (422); the job is
    // failed with the fixed, path-free message either way.
    assert_eq!(resp.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);

    let resp = client
        .get(format!("{base}/v1/nexus/jobs/{bad_job}"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["state"], "failed");
    assert!(
        body["error"].as_str().unwrap().contains("wrong bytes"),
        "{}",
        body["error"]
    );

    // An abort cancels the job.
    let resp = client
        .post(format!("{base}/v1/nexus/jobs/download"))
        .header("Content-Type", "application/json")
        .body(format!(r#"{{"sha256":"{tampered_sha}","byte_len":20}}"#))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let abort_job = body["job"]["id"].as_str().unwrap().to_string();

    let resp = client
        .post(format!("{base}/v1/nexus/composites/operate"))
        .header("Content-Type", "application/json")
        .body(format!(
            r#"{{"op":"download_begin","sha256":"{tampered_sha}","byte_len":20,"job_id":"{abort_job}"}}"#
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp = client
        .post(format!("{base}/v1/nexus/composites/operate"))
        .header("Content-Type", "application/json")
        .body(format!(
            r#"{{"op":"download_abort","sha256":"{tampered_sha}","byte_len":20,"job_id":"{abort_job}"}}"#
        ))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["aborted"], true);

    let resp = client
        .get(format!("{base}/v1/nexus/jobs/{abort_job}"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["state"], "cancelled");
    server_handle.abort();
}

// =============================================================================
// `UNX-RUN-25`: the memory arbiter across several loaded backends.
// =============================================================================

#[tokio::test]
async fn memory_arbiter_refuses_or_evicts_and_tells_why() {
    // `UNX-RUN-25`: a load that would not fit is refused or evicts by
    // policy, and the desktop is told why - the answer carries the
    // numbers. Fail closed until a ceiling is configured.
    let scratch = ScratchDir::new("run25");
    let models_dir = scratch.path().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models_dir, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();

    // Fail closed: the fit check on an unconfigured device is refused.
    let resp = client
        .post(format!("{base}/v1/nexus/memory/plan"))
        .header("Content-Type", "application/json")
        .body(r#"{"owner":"chat-llm","device":"cpu","bytes":4000000000}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], false);
    assert!(body["refused"]
        .as_str()
        .unwrap()
        .contains("no ceiling is configured"));

    // Set the ceiling and reserve two residents.
    let resp = client
        .post(format!("{base}/v1/nexus/memory/policy"))
        .header("Content-Type", "application/json")
        .body(r#"{"device":"gpu:0","ceiling_bytes":10000000000}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);

    let resp = client
        .post(format!("{base}/v1/nexus/memory/reserve"))
        .header("Content-Type", "application/json")
        .body(r#"{"owner":"llm-a","device":"gpu:0","bytes":4000000000}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["plan"]["fits_without_eviction"], true);

    let resp = client
        .post(format!("{base}/v1/nexus/memory/reserve"))
        .header("Content-Type", "application/json")
        .body(r#"{"owner":"llm-b","device":"gpu:0","bytes":3000000000}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);

    // Touch llm-b so llm-a is the LRU victim for the next check.
    let resp = client
        .post(format!("{base}/v1/nexus/memory/plan"))
        .header("Content-Type", "application/json")
        .body(r#"{"owner":"vision","device":"gpu:0","bytes":4000000000}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let plan = &body["plan"];
    assert_eq!(plan["fits_without_eviction"], false);
    assert_eq!(plan["evict"].as_array().unwrap().len(), 1);
    assert_eq!(plan["evict"][0], "llm-a");
    assert_eq!(plan["freed_bytes"], 4_000_000_000u64);
    assert!(plan["explain"]
        .as_str()
        .unwrap()
        .contains("after evicting 1 reservation(s)"));

    // Applying the reservation evicts the victim.
    let resp = client
        .post(format!("{base}/v1/nexus/memory/reserve"))
        .header("Content-Type", "application/json")
        .body(r#"{"owner":"vision","device":"gpu:0","bytes":4000000000}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);

    // A pinned reservation blocks eviction and the refusal carries the
    // arithmetic (the desktop is told why).
    let resp = client
        .post(format!("{base}/v1/nexus/memory/policy"))
        .header("Content-Type", "application/json")
        .body(r#"{"device":"cpu","ceiling_bytes":8000000000}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let resp = client
        .post(format!("{base}/v1/nexus/memory/reserve"))
        .header("Content-Type", "application/json")
        .body(r#"{"owner":"pinned-llm","device":"cpu","bytes":6000000000,"pinned":true}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    let resp = client
        .post(format!("{base}/v1/nexus/memory/reserve"))
        .header("Content-Type", "application/json")
        .body(r#"{"owner":"next","device":"cpu","bytes":4000000000}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], false);
    let refused = body["refused"].as_str().unwrap();
    assert!(
        refused.starts_with("fit-refused:device 'cpu' has"),
        "{refused}"
    );
    assert!(
        refused.contains("6000000000 pinned bytes cannot be evicted"),
        "{refused}"
    );

    // The state summary carries the estimate disclaimer and the contract.
    let resp = client
        .get(format!("{base}/v1/nexus/memory/state"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["note"]
        .as_str()
        .unwrap()
        .contains("labelled an estimate"));
    assert!(body["contract"]["fit_check"]
        .as_str()
        .unwrap()
        .contains("the desktop is told why"));
    assert_eq!(body["reservations"].as_array().unwrap().len(), 3);

    // Release frees the bytes.
    let resp = client
        .post(format!("{base}/v1/nexus/memory/release"))
        .header("Content-Type", "application/json")
        .body(r#"{"owner":"vision"}"#)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["freed_bytes"], 4_000_000_000u64);

    // The declared surface carries the routes.
    let resp = client
        .get(format!("{base}/v1/nexus/api/surface"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let routes = body["routes"].as_array().unwrap();
    assert!(
        routes
            .iter()
            .any(|r| r["path"] == "/v1/nexus/memory/reserve"),
        "the reserve route is declared"
    );
    server_handle.abort();
}

// ---------------------------------------------------------------------------
// Serving: paged KV, stepwise sessions, greedy speculative decoding (RRW1-09)
// ---------------------------------------------------------------------------
mod serving_session {
    use super::*;
    use nexus_runtime::{SpecOptions, KV_PAGE_TOKENS};

    fn engine(scratch: &ScratchDir) -> NexusEngine {
        let source = scratch.path().join("source.gguf");
        build_synthetic_transformer_gguf(&source).unwrap();
        let out = scratch.path().join("m.nexus");
        compile_gguf(
            &source,
            &out,
            &CompileOptions {
                policy: QuantPolicy::Q8_0,
                group_size: 32,
                verify_digest: false,
            },
        )
        .unwrap();
        NexusEngine::load(&out, Some(256)).unwrap()
    }

    fn run(
        eng: &NexusEngine,
        prompt: &[u32],
        n: usize,
        spec: SpecOptions,
    ) -> nexus_runtime::GenerationResult {
        let params = GenParams {
            max_tokens: n,
            temperature: 0.0,
            ..GenParams::default()
        };
        let mut s = eng.begin_session(prompt.to_vec(), &params, spec).unwrap();
        s.prefill(usize::MAX).unwrap();
        let mut cb = |_: u32, _: &str| true;
        while !s.is_done() {
            s.step(&mut cb).unwrap();
        }
        s.finish(&mut cb)
    }

    fn spec_on() -> SpecOptions {
        let mut o = SpecOptions::off();
        o.enabled = true;
        o.lookup.ngram_n = 2;
        o.lookup.draft_m = 4;
        o
    }

    /// Prefix sharing: whole KV pages of an earlier prompt are reused (shared, copy-on-write) and the output equals a
    /// cold run bit for bit; the cache is bounded and never serves the last prompt token (CWE-400, ASVS V5).
    #[test]
    fn prefix_sharing_reuses_pages_and_equals_cold_runs() {
        let scratch = ScratchDir::new("prefix_share");
        let eng = engine(&scratch);
        let cold = engine(&ScratchDir::new("prefix_cold"));
        let base: Vec<u32> = (0..70).map(|i| 4 + (i * 7 % 11)).collect();
        let mut a = base.clone();
        a.extend([5, 6, 7]);
        let mut b = base[..53].to_vec(); // shares 53 tokens = 3 whole pages (48) with `a`
        b.extend([9, 9, 9, 8, 8]);
        eng.enable_prefix_cache(2, 4096);
        let want_a = run(&cold, &a, 16, SpecOptions::off());
        let want_b = run(&cold, &b, 16, SpecOptions::off());
        let got_a = run(&eng, &a, 16, SpecOptions::off());
        assert_eq!(got_a.token_ids, want_a.token_ids);
        assert_eq!(eng.prefix_cache_stats().hits, 0, "first prompt cannot hit");
        // NR-9: the first (cold) prompt had nothing to reuse, so its per-request cache-hit telemetry is 0.
        assert_eq!(
            got_a.cached_prompt_tokens, 0,
            "cold prompt must report zero cached prompt tokens"
        );
        let got_b = run(&eng, &b, 16, SpecOptions::off());
        assert_eq!(
            got_b.token_ids, want_b.token_ids,
            "shared prefix must not change the output"
        );
        let st = eng.prefix_cache_stats();
        assert_eq!((st.hits, st.reused_tokens), (1, 48), "{st:?}");
        // NR-9: honest end-to-end telemetry — the per-request cached count equals the 48 reused tokens the engine
        // actually served from the prefix cache, and never exceeds the prompt length (CWE-20). This is the real
        // value the gateway surfaces as `cached_tokens` in place of a hard-coded 0.
        assert_eq!(
            got_b.cached_prompt_tokens, 48,
            "per-request cache-hit count must match the engine's reused tokens"
        );
        assert!(got_b.cached_prompt_tokens <= got_b.prompt_tokens);
        // The same prompt again reuses all but the last page-aligned chunk below len-1 and still matches.
        let again = run(&eng, &a, 16, SpecOptions::off());
        assert_eq!(again.token_ids, want_a.token_ids);
        assert!(eng.prefix_cache_stats().reused_tokens >= 48 + 64);
        // Sharing is real: a session started from the cache holds pages shared with it, and appending (copy-on-write)
        // leaves the cached pages untouched.
        let params = GenParams {
            max_tokens: 4,
            temperature: 0.0,
            ..GenParams::default()
        };
        let mut s = eng
            .begin_session(a.clone(), &params, SpecOptions::off())
            .unwrap();
        assert!(s.shared_kv_pages() >= 4, "pages must be shared, not copied");
        s.prefill(usize::MAX).unwrap();
        let mut cb = |_: u32, _: &str| true;
        while !s.is_done() {
            s.step(&mut cb).unwrap();
        }
        let r = s.finish(&mut cb);
        assert_eq!(r.token_ids[..], want_a.token_ids[..4]);
        let after = run(&eng, &a, 16, SpecOptions::off());
        assert_eq!(
            after.token_ids, want_a.token_ids,
            "copy-on-write must keep cached pages intact"
        );
        // Bounds: at most `entries` entries; disabling clears.
        for k in 0..5u32 {
            let p: Vec<u32> = (0..40).map(|i| 4 + ((i + k * 3) % 13)).collect();
            run(&eng, &p, 2, SpecOptions::off());
        }
        assert!(eng.prefix_cache_stats().entries <= 2);
        eng.enable_prefix_cache(0, 0);
        assert_eq!(eng.prefix_cache_stats().entries, 0);
    }

    /// AR-02 (arena-nexus-engine chapter 53, patch B): two cold sessions are created before either prefills. The
    /// first fills the prefix cache; the second, on its first prefill, must pick up those pages (late hit) and still
    /// produce exactly the cold-run tokens. A session with processed state never takes a late hit.
    #[test]
    fn late_prefix_lookup_attaches_pages_filled_after_session_creation() {
        let scratch = ScratchDir::new("prefix_late");
        let eng = engine(&scratch);
        let cold = engine(&ScratchDir::new("prefix_late_cold"));
        let base: Vec<u32> = (0..70).map(|i| 4 + (i * 5 % 13)).collect();
        let mut a = base.clone();
        a.extend([5, 6]);
        let mut b = base.clone();
        b.extend([9, 8, 7]);
        eng.enable_prefix_cache(2, 4096);
        let want_b = run(&cold, &b, 12, SpecOptions::off());
        let params = GenParams {
            max_tokens: 12,
            temperature: 0.0,
            ..GenParams::default()
        };
        // Both sessions start cold: nothing is cached yet.
        let mut sa = eng
            .begin_session(a.clone(), &params, SpecOptions::off())
            .unwrap();
        let mut sb = eng
            .begin_session(b.clone(), &params, SpecOptions::off())
            .unwrap();
        assert_eq!(eng.prefix_cache_stats().hits, 0);
        let mut cb = |_: u32, _: &str| true;
        sa.prefill(usize::MAX).unwrap();
        while !sa.is_done() {
            sa.step(&mut cb).unwrap();
        }
        sa.finish(&mut cb);
        // `a` is now cached; `b` shares 70 tokens = 4 whole pages (64) with it.
        sb.prefill(usize::MAX).unwrap();
        while !sb.is_done() {
            sb.step(&mut cb).unwrap();
        }
        let got_b = sb.finish(&mut cb);
        let st = eng.prefix_cache_stats();
        assert_eq!(
            got_b.token_ids, want_b.token_ids,
            "late hit must not change the output"
        );
        assert_eq!(
            (st.late_hits, st.hits, st.reused_tokens),
            (1, 1, 64),
            "{st:?}"
        );
        // A session that already ran part of its prompt is never given a late hit.
        let mut sc = eng
            .begin_session(vec![3; 40], &params, SpecOptions::off())
            .unwrap();
        sc.prefill(8).unwrap();
        let before = eng.prefix_cache_stats().late_hits;
        sc.prefill(usize::MAX).unwrap();
        assert_eq!(eng.prefix_cache_stats().late_hits, before);
    }

    /// AR-20 instrumentation (arena ch.53 patch A): two cold sessions with a shared 64-token page prefix are created
    /// together; both run their first chunk before either publishes, so the second counts one cold overlap and one
    /// duplicate fill of 64 tokens; both publish (time-to-ready counted twice). A third session created after
    /// publication hits the cache and counts no overlap.
    #[test]
    fn prefix_flight_counters_see_cold_duplicate_fills() {
        let scratch = ScratchDir::new("prefix_flight");
        let eng = engine(&scratch);
        let base: Vec<u32> = (0..70).map(|i| 4 + (i * 5 % 13)).collect();
        let mut a = base.clone();
        a.extend([5, 6]);
        let mut b = base.clone();
        b.extend([9, 8, 7]);
        eng.enable_prefix_cache(4, 4096);
        let params = GenParams {
            max_tokens: 2,
            temperature: 0.0,
            ..GenParams::default()
        };
        let mut sa = eng
            .begin_session(a.clone(), &params, SpecOptions::off())
            .unwrap();
        let mut sb = eng
            .begin_session(b.clone(), &params, SpecOptions::off())
            .unwrap();
        let st = eng.prefix_cache_stats();
        assert_eq!((st.cold_overlaps, st.overlap_tokens), (1, 64), "{st:?}");
        sa.prefill(16).unwrap();
        sb.prefill(16).unwrap();
        let st = eng.prefix_cache_stats();
        assert_eq!((st.duplicate_fills, st.duplicate_tokens), (1, 64), "{st:?}");
        sa.prefill(usize::MAX).unwrap();
        sb.prefill(usize::MAX).unwrap();
        assert_eq!(eng.prefix_cache_stats().ready_count, 2);
        let mut sc = eng
            .begin_session(base.clone(), &params, SpecOptions::off())
            .unwrap();
        sc.prefill(usize::MAX).unwrap();
        let st = eng.prefix_cache_stats();
        assert_eq!(
            (st.cold_overlaps, st.duplicate_fills, st.hits),
            (1, 1, 1),
            "{st:?}"
        );
    }

    /// AR-20 prefix flights: a later cold session with the same 64-token prefix waits (prefix_wait) while the first
    /// fills it, then attaches the published pages through the late lookup and produces exactly the cold-run tokens.
    /// The first session never waits; a dropped filler stops being waited for; waits are counted.
    #[test]
    fn prefix_flight_follower_waits_then_reuses_pages() {
        let scratch = ScratchDir::new("prefix_flight_wait");
        let eng = engine(&scratch);
        let cold = engine(&ScratchDir::new("prefix_flight_wait_cold"));
        let base: Vec<u32> = (0..70).map(|i| 4 + (i * 5 % 13)).collect();
        let mut a = base.clone();
        a.extend([5, 6]);
        let mut b = base.clone();
        b.extend([9, 8, 7]);
        eng.enable_prefix_cache(4, 4096);
        let want_b = run(&cold, &b, 8, SpecOptions::off());
        let params = GenParams {
            max_tokens: 8,
            temperature: 0.0,
            ..GenParams::default()
        };
        let mut sa = eng
            .begin_session(a.clone(), &params, SpecOptions::off())
            .unwrap();
        let mut sb = eng
            .begin_session(b.clone(), &params, SpecOptions::off())
            .unwrap();
        assert!(!sa.prefix_wait(), "the first fill never waits");
        assert!(sb.prefix_wait(), "a later fill of the same prefix waits");
        sa.prefill(32).unwrap();
        assert!(sb.prefix_wait(), "still waiting while the first fill runs");
        sa.prefill(usize::MAX).unwrap();
        assert!(!sb.prefix_wait(), "the prefix is published: stop waiting");
        let mut cb = |_: u32, _: &str| true;
        sb.prefill(usize::MAX).unwrap();
        while !sb.is_done() {
            sb.step(&mut cb).unwrap();
        }
        assert_eq!(
            sb.finish(&mut cb).token_ids,
            want_b.token_ids,
            "waiting must not change the output"
        );
        let st = eng.prefix_cache_stats();
        assert_eq!(
            (st.flight_followers, st.flight_wait_ticks, st.late_hits),
            (1, 2, 1),
            "{st:?}"
        );
        assert_eq!(st.duplicate_fills, 0, "{st:?}");
        // A filler dropped before finishing is no longer waited for.
        let mut c1 = base.clone();
        c1.extend([1; 40]);
        let mut c2 = c1.clone();
        c2.push(2);
        eng.enable_prefix_cache(0, 0);
        eng.enable_prefix_cache(4, 4096);
        let sc1 = eng.begin_session(c1, &params, SpecOptions::off()).unwrap();
        let mut sc2 = eng.begin_session(c2, &params, SpecOptions::off()).unwrap();
        assert!(sc2.prefix_wait());
        drop(sc1);
        assert!(
            !sc2.prefix_wait(),
            "a dropped filler must not be waited for"
        );
    }

    /// AR-21 / RTM-8 (arena NX-08, NX-18): opt-in compressed KV pages. f16 halves and int8c roughly quarters the
    /// stored KV bytes; both still generate; f16 keeps the greedy tokens of the exact path on this model; the
    /// default stays exact f32; a prefix-cache hit with compressed pages gives the same tokens as a cold run.
    #[test]
    fn compressed_kv_pages_shrink_memory_and_keep_generating() {
        use nexus_runtime::kv_store::KvStore;
        let scratch = ScratchDir::new("kv_store");
        let eng = engine(&scratch);
        assert_eq!(eng.kv_store(), KvStore::F32, "default must stay exact");
        let prompt: Vec<u32> = (0..70).map(|i| 4 + (i * 7 % 17)).collect();
        let params = GenParams {
            max_tokens: 12,
            temperature: 0.0,
            ..GenParams::default()
        };
        let mut cb = |_: u32, _: &str| true;
        let mut results = Vec::new();
        for store in [KvStore::F32, KvStore::F16, KvStore::Int8Centered] {
            eng.set_kv_store(store);
            let mut s = eng
                .begin_session(prompt.clone(), &params, SpecOptions::off())
                .unwrap();
            s.prefill(usize::MAX).unwrap();
            while !s.is_done() {
                s.step(&mut cb).unwrap();
            }
            let bytes = s.kv_stored_bytes();
            let out = s.finish(&mut cb);
            assert_eq!(out.token_ids.len(), 12, "{store:?} stopped early");
            results.push((store, bytes, out.token_ids));
        }
        let (f32_bytes, f16_bytes, i8_bytes) = (results[0].1, results[1].1, results[2].1);
        assert_eq!(
            f16_bytes * 2,
            f32_bytes,
            "f16 pages are exactly half of f32 pages"
        );
        // Page 0 stays f32 (it defines the key centre) and every head adds a 4-byte scale per token, so on this
        // tiny synthetic model int8c lands between a quarter and a half; on real head sizes it is about 27%.
        assert!(
            i8_bytes < f16_bytes,
            "int8c must be below f16: {i8_bytes} vs {f16_bytes}"
        );
        assert_eq!(
            results[1].2, results[0].2,
            "f16 KV changed the greedy tokens"
        );
        // Prefix-cache hit with int8c pages: same tokens as a cold int8c run of the same prompt.
        eng.set_kv_store(KvStore::Int8Centered);
        eng.enable_prefix_cache(2, 4096);
        let cold = run(&eng, &prompt, 12, SpecOptions::off());
        let warm = run(&eng, &prompt, 12, SpecOptions::off());
        assert_eq!(cold.token_ids, warm.token_ids);
        assert!(eng.prefix_cache_stats().hits >= 1);
        eng.set_kv_store(KvStore::F32);
    }

    #[allow(clippy::duplicated_attributes)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    #[allow(clippy::useless_attribute)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    /// SECURITY: the batched pass must be bit-identical to the serial one (no divergence an attacker could use to
    /// make batched and unbatched answers differ, ASVS V5) and must refuse out-of-range inputs (CWE-20/125).
    #[test]
    fn forward_batch_is_bit_identical_to_forward_token() {
        #[allow(clippy::needless_range_loop)]
        // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
        #[allow(clippy::needless_range_loop)]
        // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
        #[allow(clippy::needless_range_loop)]
        // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
        #[allow(clippy::needless_range_loop)]
        // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
        use nexus_runtime::BatchToken;
        let scratch = ScratchDir::new("fwd_batch");
        let eng = engine(&scratch);
        let a: Vec<u32> = (0..9).map(|i| 4 + (i % 5)).collect();
        let b: Vec<u32> = (0..6).map(|i| 7 + (i % 3)).collect();
        // Serial reference: logits for every token of both sequences.
        let mut sa = eng.new_state().unwrap();
        let mut sb = eng.new_state().unwrap();
        let ref_a: Vec<Vec<f32>> = a
            .iter()
            .enumerate()
            .map(|(p, &t)| eng.forward_token(t, p, &mut sa).unwrap())
            .collect();
        let ref_b: Vec<Vec<f32>> = b
            .iter()
            .enumerate()
            .map(|(p, &t)| eng.forward_token(t, p, &mut sb).unwrap())
            .collect();
        // Batched: both sequences' chunks interleaved in one call, same-sequence items in position order.
        let mut ba = eng.new_state().unwrap();
        let mut bb = eng.new_state().unwrap();
        let mut items = Vec::new();
        #[allow(clippy::needless_range_loop)] // RRB-071: style lint accepted
        for p in 0..a.len() {
            items.push(BatchToken {
                state: 0,
                token: a[p],
                pos: p,
                want_logits: true,
            });
        }
        #[allow(clippy::needless_range_loop)] // RRB-071: style lint accepted
        for p in 0..b.len() {
            items.push(BatchToken {
                state: 1,
                token: b[p],
                pos: p,
                want_logits: p % 2 == 0,
            });
        }
        let out = eng.forward_batch(&mut [&mut ba, &mut bb], &items).unwrap();
        for p in 0..a.len() {
            assert_eq!(out[p].as_ref().unwrap(), &ref_a[p], "seq a pos {p}");
        }
        for p in 0..b.len() {
            let o = &out[a.len() + p];
            if p % 2 == 0 {
                assert_eq!(o.as_ref().unwrap(), &ref_b[p], "seq b pos {p}");
            } else {
                assert!(o.is_none());
            }
        }
        // The KV state left behind continues identically.
        let na = eng.forward_token(11, a.len(), &mut sa).unwrap();
        let nb = eng.forward_token(11, a.len(), &mut ba).unwrap();
        assert_eq!(na, nb);
        assert_eq!(sa.tokens_processed, ba.tokens_processed);
        // Hostile input fails closed.
        let mut s = eng.new_state().unwrap();
        assert!(eng.forward_batch(&mut [&mut s], &[]).is_err());
        assert!(eng
            .forward_batch(
                &mut [&mut s],
                &[BatchToken {
                    state: 3,
                    token: 1,
                    pos: 0,
                    want_logits: true
                }]
            )
            .is_err());
        assert!(eng
            .forward_batch(
                &mut [&mut s],
                &[BatchToken {
                    state: 0,
                    token: u32::MAX,
                    pos: 0,
                    want_logits: true
                }]
            )
            .is_err());
        assert!(eng
            .forward_batch(
                &mut [&mut s],
                &[BatchToken {
                    state: 0,
                    token: 1,
                    pos: 1_000_000,
                    want_logits: true
                }]
            )
            .is_err());
    }

    #[test]
    fn speculative_greedy_output_equals_plain_and_rolls_back_kv() {
        let scratch = ScratchDir::new("spec_equal");
        let eng = engine(&scratch);
        // A repeating prompt makes the n-gram drafter propose.
        let prompt: Vec<u32> = (0..40).map(|i| 4 + (i % 4)).collect();
        let plain = run(&eng, &prompt, 24, SpecOptions::off());
        let spec = run(&eng, &prompt, 24, spec_on());
        assert_eq!(
            spec.token_ids, plain.token_ids,
            "speculative greedy must equal plain greedy"
        );
        assert_eq!(spec.finish_reason, plain.finish_reason);
        assert!(
            spec.speculative.rounds > 0,
            "drafter never proposed: test is vacuous"
        );
        assert_eq!(plain.speculative.rounds, 0);
        assert_eq!(
            spec.speculative.proposed,
            spec.speculative.accepted + spec.speculative.rolled_back
        );
    }

    #[test]
    fn speculation_is_disabled_for_sampling_and_penalties() {
        let scratch = ScratchDir::new("spec_off");
        let eng = engine(&scratch);
        let prompt: Vec<u32> = (0..40).map(|i| 4 + (i % 4)).collect();
        let params = GenParams {
            max_tokens: 12,
            temperature: 0.8,
            ..GenParams::default()
        };
        let mut s = eng.begin_session(prompt, &params, spec_on()).unwrap();
        s.prefill(usize::MAX).unwrap();
        let mut cb = |_: u32, _: &str| true;
        while !s.is_done() {
            s.step(&mut cb).unwrap();
        }
        assert_eq!(s.spec_report().rounds, 0);
    }

    #[test]
    fn interleaved_chunked_sessions_match_serial_runs() {
        let scratch = ScratchDir::new("interleave");
        let eng = engine(&scratch);
        let p1: Vec<u32> = vec![4, 5, 6, 7, 8, 9, 10];
        let p2: Vec<u32> = (0..40).map(|i| 4 + (i % 5)).collect();
        let want1 = run(&eng, &p1, 16, SpecOptions::off());
        let want2 = run(&eng, &p2, 16, SpecOptions::off());
        let params = GenParams {
            max_tokens: 16,
            temperature: 0.0,
            ..GenParams::default()
        };
        let mut a = eng.begin_session(p1, &params, SpecOptions::off()).unwrap();
        let mut b = eng.begin_session(p2, &params, SpecOptions::off()).unwrap();
        let mut cb = |_: u32, _: &str| true;
        // Chunked prefill of 3 tokens per tick, decode one token per tick, alternating sessions.
        while !(a.is_done() && b.is_done()) {
            for s in [&mut a, &mut b] {
                if s.is_done() {
                    continue;
                }
                if s.needs_prefill() {
                    s.prefill(3).unwrap();
                } else {
                    s.step(&mut cb).unwrap();
                }
            }
        }
        assert_eq!(a.finish(&mut cb).token_ids, want1.token_ids);
        assert_eq!(b.finish(&mut cb).token_ids, want2.token_ids);
    }

    #[test]
    fn kv_pages_are_claimed_per_page_and_released_on_truncate() {
        let scratch = ScratchDir::new("kv_pages");
        let eng = engine(&scratch);
        let mut st = eng.new_state().unwrap();
        for pos in 0..(KV_PAGE_TOKENS + 1) {
            eng.forward_token(4, pos, &mut st).unwrap();
        }
        let kv = st.kv_caches.iter().flatten().next().unwrap();
        assert_eq!(kv.seq_len, KV_PAGE_TOKENS + 1);
        assert_eq!(kv.page_count(), 2);
        let mut kv2 = kv.clone();
        kv2.truncate(KV_PAGE_TOKENS);
        assert_eq!(kv2.page_count(), 1);
        kv2.truncate(0);
        assert_eq!(kv2.page_count(), 0);
        assert!(kv2.key_row(0).is_none());
    }
}

mod serving_batching {
    use super::*;
    use nexus_runtime::serving::BatchingConfig;

    fn compile(scratch: &ScratchDir) -> PathBuf {
        let source = scratch.path().join("source.gguf");
        build_synthetic_transformer_gguf(&source).unwrap();
        let out = scratch.path().join("m.nexus");
        compile_gguf(
            &source,
            &out,
            &CompileOptions {
                policy: QuantPolicy::Q8_0,
                group_size: 32,
                verify_digest: false,
            },
        )
        .unwrap();
        out
    }

    fn prompts() -> Vec<String> {
        (0..6)
            .map(|i| {
                format!(
                    "the quick brown fox {} jumps over the lazy dog number {}",
                    i,
                    i * 7
                )
            })
            .collect()
    }

    fn serial(path: &Path, n: usize) -> Vec<(Vec<u32>, String)> {
        let eng = NexusEngine::load(path, Some(256)).unwrap();
        let p = GenParams {
            max_tokens: n,
            temperature: 0.0,
            ..GenParams::default()
        };
        prompts()
            .iter()
            .map(|t| {
                let r = eng.generate(t, &p, |_, _| true).unwrap();
                (r.token_ids, r.finish_reason)
            })
            .collect()
    }

    fn concurrent(
        path: &Path,
        cfg: BatchingConfig,
        n: usize,
    ) -> (Vec<(Vec<u32>, String)>, Arc<NexusEngine>) {
        let eng = Arc::new(NexusEngine::load(path, Some(256)).unwrap());
        eng.enable_batching(cfg).unwrap();
        let p = GenParams {
            max_tokens: n,
            temperature: 0.0,
            ..GenParams::default()
        };
        let handles: Vec<_> = prompts()
            .into_iter()
            .map(|t| {
                let e = Arc::clone(&eng);
                let p = p.clone();
                std::thread::spawn(move || {
                    let mut streamed = Vec::new();
                    let r = e
                        .generate(&t, &p, |tok, _| {
                            streamed.push(tok);
                            true
                        })
                        .unwrap();
                    assert_eq!(
                        streamed, r.token_ids,
                        "streamed tokens must equal the final tokens"
                    );
                    (r.token_ids, r.finish_reason)
                })
            })
            .collect();
        (
            handles.into_iter().map(|h| h.join().unwrap()).collect(),
            eng,
        )
    }

    #[test]
    fn batched_requests_equal_serial_runs() {
        let scratch = ScratchDir::new("batch_equal");
        let path = compile(&scratch);
        let want = serial(&path, 20);
        let (got, eng) = concurrent(
            &path,
            BatchingConfig {
                enabled: true,
                ..BatchingConfig::default()
            },
            20,
        );
        assert_eq!(got, want);
        let st = eng.batching_stats().unwrap();
        assert_eq!(st.finished.load(std::sync::atomic::Ordering::Relaxed), 6);
    }

    #[test]
    fn tight_kv_budget_preempts_and_still_matches_serial() {
        let scratch = ScratchDir::new("batch_preempt");
        let path = compile(&scratch);
        let want = serial(&path, 90);
        // 12 pages = 128 tokens for 6 concurrent requests of ~30-40 tokens each: pages must run out.
        let cfg = BatchingConfig {
            enabled: true,
            kv_tokens: 192,
            max_running: 6,
            prefill_chunk: 4,
            ..BatchingConfig::default()
        };
        let (got, eng) = concurrent(&path, cfg, 90);
        assert_eq!(
            got, want,
            "preemption by recompute must not change any output"
        );
        let st = eng.batching_stats().unwrap();
        assert!(
            st.preempted.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "budget was not tight enough: vacuous test"
        );
    }

    /// AR-18: a global per-tick prefill budget (smaller than one chunk per request) changes scheduling only, never
    /// any output.
    #[test]
    fn global_prefill_budget_keeps_outputs() {
        let scratch = ScratchDir::new("batch_budget");
        let path = compile(&scratch);
        let want = serial(&path, 20);
        let cfg = BatchingConfig {
            enabled: true,
            prefill_chunk: 4,
            prefill_budget: 5,
            ..BatchingConfig::default()
        };
        let (got, eng) = concurrent(&path, cfg, 20);
        assert_eq!(got, want);
        assert_eq!(
            eng.batching_stats()
                .unwrap()
                .finished
                .load(std::sync::atomic::Ordering::Relaxed),
            6
        );
    }

    #[test]
    fn oversized_prompt_is_refused_and_cancel_works() {
        let scratch = ScratchDir::new("batch_refuse");
        let path = compile(&scratch);
        let eng = Arc::new(NexusEngine::load(&path, Some(256)).unwrap());
        eng.enable_batching(BatchingConfig {
            enabled: true,
            kv_tokens: 64,
            ..BatchingConfig::default()
        })
        .unwrap();
        let big = "word ".repeat(400);
        let p = GenParams {
            max_tokens: 4,
            temperature: 0.0,
            ..GenParams::default()
        };
        assert!(eng.generate(&big, &p, |_, _| true).is_err());
        assert!(
            eng.batching_stats()
                .unwrap()
                .refused
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        );
        // Cancelling from the callback ends the request with finish_reason "cancelled".
        // Cancellation is asynchronous (the scheduler may run a few tokens ahead of the caller), so ask for many
        // tokens and check the request stopped long before the limit.
        let p = GenParams {
            max_tokens: 3000,
            temperature: 0.0,
            ..GenParams::default()
        };
        let eng = Arc::new(NexusEngine::load(&path, Some(256)).unwrap());
        eng.enable_batching(BatchingConfig {
            enabled: true,
            ..BatchingConfig::default()
        })
        .unwrap();
        let mut n = 0;
        let r = eng
            .generate("hello there", &p, |_, _| {
                n += 1;
                n < 2
            })
            .unwrap();
        assert_eq!(r.finish_reason, "cancelled");
        assert!(r.generated_tokens < 3000);
    }
}

#[cfg(unix)]
mod serving_supervisor {
    use super::*;
    use nexus_runtime::supervised_service::{ServiceSupervisor, StartRequest};
    use std::os::unix::fs::PermissionsExt;

    fn script(dir: &Path, name: &str, body: &str, mode: u32) {
        fs::write(dir.join(name), format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(dir.join(name), fs::Permissions::from_mode(mode)).unwrap();
    }

    fn req(name: &str, program: &str, max_restarts: u32) -> StartRequest {
        serde_json::from_value(serde_json::json!({
            "name": name, "program": program, "max_restarts": max_restarts,
            "backoff_initial_ms": 20, "backoff_max_ms": 40
        }))
        .unwrap()
    }

    async fn wait_for<F: Fn(&serde_json::Value) -> bool>(
        sup: &ServiceSupervisor,
        f: F,
    ) -> serde_json::Value {
        for _ in 0..200 {
            let v = sup.list();
            if f(&v) {
                return v;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("condition not reached: {}", sup.list());
    }

    /// A helper that answers `backend.ping` stays up; a helper that never answers is killed and restarted by the normal
    /// restart path; probe settings without `health_probe` or out of range are refused (CWE-20, NIST SI-13).
    #[tokio::test]
    async fn health_probe_keeps_a_healthy_helper_and_restarts_a_silent_one() {
        let scratch = ScratchDir::new("sup_health");
        let dir = fs::canonicalize(scratch.path()).unwrap();
        // Answers a pong frame once per complete request (a request ends in "}}").
        fs::write(dir.join("good.sh"), "#!/bin/bash\nprev=\"\"\nwhile IFS= read -r -n1 -d '' c; do\n  if [ \"$c\" = \"}\" ] && [ \"$prev\" = \"}\" ]; then printf '\\x00\\x00\\x00\\x2f{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"pong\":true}}'; fi\n  prev=\"$c\"\ndone\n").unwrap();
        fs::set_permissions(dir.join("good.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        script(&dir, "mute.sh", "exec sleep 600", 0o755);
        let sup = ServiceSupervisor::with_dir(Some(dir.clone()));
        let mk = |name: &str, prog: &str| -> StartRequest {
            serde_json::from_value(serde_json::json!({
                "name": name, "program": prog, "max_restarts": 5, "backoff_initial_ms": 20, "backoff_max_ms": 40,
                "health_probe": true, "health_interval_secs": 1, "health_timeout_ms": 150, "health_failures": 2
            }))
            .unwrap()
        };
        let good_pid = sup.start(&mk("good", "good.sh")).unwrap()["pid"]
            .as_u64()
            .unwrap();
        let mute_pid = sup.start(&mk("mute", "mute.sh")).unwrap()["pid"]
            .as_u64()
            .unwrap();
        let find = |v: &serde_json::Value, n: &str| {
            v["helpers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|h| h["name"] == n)
                .unwrap()
                .clone()
        };
        let v = wait_for(&sup, |v| {
            let m = find(v, "mute");
            m["health"]["killed_unhealthy"].as_u64().unwrap_or(0) >= 1
                && m["restarts"].as_u64().unwrap_or(0) >= 1
        })
        .await;
        let m = find(&v, "mute");
        assert_ne!(
            m["pid"].as_u64().unwrap(),
            mute_pid,
            "silent helper must have been replaced"
        );
        let g = find(&v, "good");
        assert!(g["health"]["probes"].as_u64().unwrap() >= 1, "{g}");
        assert_eq!(g["health"]["last_ok"], true, "{g}");
        assert_eq!(
            g["pid"].as_u64().unwrap(),
            good_pid,
            "healthy helper must not be restarted"
        );
        assert_eq!(g["health"]["killed_unhealthy"], 0);
        sup.stop("good").unwrap();
        sup.stop("mute").unwrap();
        // Settings without the opt-in, or out of range, are refused.
        let bad = |extra: serde_json::Value| -> StartRequest {
            let mut b = serde_json::json!({"name": "x", "program": "mute.sh"});
            b.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            serde_json::from_value(b).unwrap()
        };
        assert!(sup
            .start(&bad(serde_json::json!({"health_interval_secs": 5})))
            .is_err());
        assert!(sup
            .start(&bad(
                serde_json::json!({"health_probe": true, "health_interval_secs": 0})
            ))
            .is_err());
        assert!(sup
            .start(&bad(
                serde_json::json!({"health_probe": true, "health_timeout_ms": 5})
            ))
            .is_err());
        assert!(sup
            .start(&bad(
                serde_json::json!({"health_probe": true, "health_failures": 99})
            ))
            .is_err());
    }

    #[tokio::test]
    async fn crashed_helper_is_restarted_with_a_new_pid_then_budget_stops_it() {
        let scratch = ScratchDir::new("sup_restart");
        let dir = fs::canonicalize(scratch.path()).unwrap();
        // Crashes (exit 3) on the first two runs, then stays up.
        script(&dir, "flaky.sh", &format!("n=$(cat {0}/count 2>/dev/null || echo 0); echo $((n+1)) > {0}/count; if [ $n -lt 2 ]; then exit 3; fi; exec sleep 600", dir.display()), 0o755);
        script(&dir, "doomed.sh", "exit 1", 0o755);
        let sup = ServiceSupervisor::with_dir(Some(dir.clone()));
        let first = sup.start(&req("flaky", "flaky.sh", 5)).unwrap();
        let first_pid = first["pid"].as_u64().unwrap();
        let v = wait_for(&sup, |v| {
            v["helpers"][0]["restarts"].as_u64().unwrap_or(0) >= 2
                && v["helpers"][0]["state"] == "restarted"
        })
        .await;
        let h = &v["helpers"][0];
        assert_ne!(
            h["pid"].as_u64().unwrap(),
            first_pid,
            "respawned helper must be a new process"
        );
        assert_eq!(h["last_exit_code"], 3);
        // Budget: an always-crashing helper is given up, not restarted forever.
        sup.start(&req("doomed", "doomed.sh", 2)).unwrap();
        let v = wait_for(&sup, |v| {
            v["helpers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|h| h["name"] == "doomed" && h["state"] == "down")
        })
        .await;
        let d = v["helpers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h["name"] == "doomed")
            .unwrap()
            .clone();
        assert!(
            d["reason"]
                .as_str()
                .unwrap()
                .contains("restart budget spent"),
            "{d}"
        );
        sup.stop("flaky").unwrap();
        assert!(sup.stop("flaky").is_err());
    }

    /// Reads one `Key:` line of `/proc/<pid>/status`.
    #[cfg(target_os = "linux")]
    fn proc_status(pid: u64, key: &str) -> Option<String> {
        fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()?
            .lines()
            .find(|l| l.starts_with(key))
            .map(|l| l[key.len()..].trim().to_string())
    }

    /// True once the pid is gone or a zombie (it ran no more).
    #[cfg(target_os = "linux")]
    fn ended(pid: u32) -> bool {
        match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            Ok(st) => st[st.rfind(')').unwrap() + 1..]
                .trim_start()
                .starts_with('Z'),
        }
    }

    /// `UNX-RUN-02` isolate: a helper started through the supervisor with an
    /// isolation profile really runs with it (read back from the kernel), an
    /// unknown profile is refused, and the list reports the profile.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[tokio::test]
    async fn isolation_profile_is_applied_to_the_real_helper_process() {
        let scratch = ScratchDir::new("sup_iso");
        let dir = fs::canonicalize(scratch.path()).unwrap();
        script(&dir, "idle.sh", "exec sleep 600", 0o755);
        let sup = ServiceSupervisor::with_dir(Some(dir.clone()));
        let mk = |name: &str, iso: Option<&str>| -> StartRequest {
            serde_json::from_value(
                serde_json::json!({"name": name, "program": "idle.sh", "isolation": iso}),
            )
            .unwrap()
        };
        let plain = sup.start(&mk("plain", None)).unwrap()["pid"]
            .as_u64()
            .unwrap();
        let gpu = sup.start(&mk("gpu", Some("gpu-helper"))).unwrap();
        assert_eq!(gpu["isolation"], "gpu-helper");
        let gpu = gpu["pid"].as_u64().unwrap();
        let cpu = sup.start(&mk("cpu", Some("cpu-parser"))).unwrap()["pid"]
            .as_u64()
            .unwrap();
        // Give exec a moment so /proc shows the helper itself.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let report: Vec<_> = [("plain", plain), ("gpu", gpu), ("cpu", cpu)]
            .iter()
            .map(|(n, p)| {
                serde_json::json!({"helper": n, "NoNewPrivs": proc_status(*p, "NoNewPrivs:"), "Seccomp": proc_status(*p, "Seccomp:")})
            })
            .collect();
        println!(
            "SUPERVISOR {}",
            serde_json::json!({"test": "isolation", "proc_status": report})
        );
        assert_eq!(proc_status(plain, "NoNewPrivs:").as_deref(), Some("0"));
        assert_eq!(proc_status(gpu, "NoNewPrivs:").as_deref(), Some("1"));
        assert_eq!(
            proc_status(gpu, "Seccomp:").as_deref(),
            Some("2"),
            "seccomp filter mode"
        );
        assert_eq!(proc_status(cpu, "NoNewPrivs:").as_deref(), Some("1"));
        assert_eq!(
            proc_status(cpu, "Seccomp:").as_deref(),
            Some("2"),
            "a program that does not imprison itself has a filter all the same"
        );
        let listed = sup.list();
        let iso: Vec<_> = listed["helpers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["isolation"].clone())
            .collect();
        assert!(
            iso.contains(&serde_json::json!("cpu-parser"))
                && iso.contains(&serde_json::Value::Null)
        );
        assert_eq!(listed["isolation_enforced_here"], true);
        assert!(
            sup.start(&mk("bad", Some("none"))).is_err(),
            "unknown profile refused"
        );
        for n in ["plain", "gpu", "cpu"] {
            sup.stop(n).unwrap();
        }
    }

    /// `UNX-RUN-24` leg of `UNX-RUN-02`: a helper left running by a run that
    /// died (its supervisor never stopped it) is killed by the next run's
    /// start-up sweep, while an unrelated live process whose pid sits in the
    /// state file with another identity (pid reuse) or with no identity is
    /// left alone.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn orphan_sweep_kills_a_previous_runs_helper_but_never_a_reused_pid() {
        let scratch = ScratchDir::new("sup_sweep");
        let dir = fs::canonicalize(scratch.path()).unwrap();
        let state = dir.join("models");
        fs::create_dir_all(&state).unwrap();
        script(&dir, "idle.sh", "exec sleep 600", 0o755);

        // Run A starts a helper, then "dies" without stopping it: the
        // supervisor is leaked, so its kill-on-drop never runs.
        let run_a =
            ServiceSupervisor::with_dir_and_state(Some(dir.clone()), Some(state.clone()), false);
        let req: StartRequest = serde_json::from_value(serde_json::json!({
            "name": "orphan", "program": "idle.sh", "max_restarts": 0
        }))
        .unwrap();
        let orphan = run_a.start(&req).unwrap()["pid"].as_u64().unwrap() as u32;
        let recorded: serde_json::Value = serde_json::from_slice(
            &fs::read(nexus_runtime::supervisor::state_path(&state)).unwrap(),
        )
        .unwrap();
        assert_eq!(recorded["helpers"][0]["pid"], orphan);
        assert!(
            recorded["helpers"][0]["identity"]["start_ticks"]
                .as_u64()
                .is_some(),
            "{recorded}"
        );
        assert!(
            !recorded.to_string().contains(dir.to_str().unwrap()),
            "no path in the state file"
        );
        std::mem::forget(run_a);

        // An unrelated live process; two forged records point at its pid.
        let mut bystander = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let bpid = bystander.id();
        let real = nexus_runtime::supervisor::process_identity(bpid).unwrap();
        let mut file: serde_json::Value = serde_json::from_slice(
            &fs::read(nexus_runtime::supervisor::state_path(&state)).unwrap(),
        )
        .unwrap();
        let boot = file["helpers"][0]["boot_id"].clone();
        file["helpers"].as_array_mut().unwrap().push(serde_json::json!({
            "name": "reused", "pid": bpid, "boot_id": boot, "recorded_at_utc": "2026-11-29T00:00:00Z",
            "identity": {"start_ticks": real.start_ticks + 1, "machine_boot": real.machine_boot}
        }));
        file["helpers"].as_array_mut().unwrap().push(serde_json::json!({
            "name": "old-format", "pid": bpid, "boot_id": boot, "recorded_at_utc": "2026-11-29T00:00:00Z"
        }));
        fs::write(
            nexus_runtime::supervisor::state_path(&state),
            file.to_string(),
        )
        .unwrap();

        // Run B starts: its sweep kills the orphan only.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let run_b =
            ServiceSupervisor::with_dir_and_state(Some(dir.clone()), Some(state.clone()), true);
        let report = run_b.list()["orphan_sweep_at_start"].clone();
        println!(
            "SUPERVISOR {}",
            serde_json::json!({"test": "orphan-sweep", "report": report})
        );
        assert_eq!(report["killed"], 1, "{report}");
        assert_eq!(report["skipped_unverified"], 2, "{report}");
        let mut gone = false;
        for _ in 0..100 {
            if ended(orphan) {
                gone = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(gone, "the orphan helper was terminated");
        assert!(
            bystander.try_wait().unwrap().is_none(),
            "the bystander still runs"
        );
        let _ = bystander.kill();
        let _ = bystander.wait();
        // The state file now belongs to run B and holds no stale record.
        let after: serde_json::Value = serde_json::from_slice(
            &fs::read(nexus_runtime::supervisor::state_path(&state)).unwrap(),
        )
        .unwrap();
        assert!(after["helpers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|h| h["name"] != "orphan"));
        // Run B's own helper is recorded and forgotten on stop; a second sweep
        // never touches it.
        let mine = run_b
            .start(
                &serde_json::from_value(serde_json::json!({"name": "mine", "program": "idle.sh"}))
                    .unwrap(),
            )
            .unwrap()["pid"]
            .as_u64()
            .unwrap();
        assert_eq!(run_b.sweep_orphans().unwrap().killed, 0);
        assert!(!ended(mine as u32));
        run_b.stop("mine").unwrap();
        let after: serde_json::Value = serde_json::from_slice(
            &fs::read(nexus_runtime::supervisor::state_path(&state)).unwrap(),
        )
        .unwrap();
        assert!(after["helpers"].as_array().unwrap().is_empty(), "{after}");
    }

    /// The routes: a server whose supervisor keeps state answers the sweep
    /// route and lists isolation and the start-up sweep.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[tokio::test]
    async fn supervisor_routes_start_an_isolated_helper_and_sweep() {
        let scratch = ScratchDir::new("sup_http");
        let dir = fs::canonicalize(scratch.path()).unwrap();
        let models = dir.join("models");
        fs::create_dir_all(&models).unwrap();
        script(&dir, "idle.sh", "exec sleep 600", 0o755);
        let mut st = nexus_runtime::RuntimeAppState::new(&models, Some(512));
        st.supervised =
            ServiceSupervisor::with_dir_and_state(Some(dir.clone()), Some(models.clone()), true);
        let app = nexus_runtime::build_router(Arc::new(st));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let c = nexus_tls::http_client();
        let r = c
            .post(format!("{base}/v1/nexus/supervisor/start"))
            .json(&serde_json::json!({"name": "iso", "program": "idle.sh", "isolation": "gpu-helper"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 201);
        let v: serde_json::Value = r.json().await.unwrap();
        let pid = v["pid"].as_u64().unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(proc_status(pid, "NoNewPrivs:").as_deref(), Some("1"));
        let r = c
            .post(format!("{base}/v1/nexus/supervisor/sweep"))
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 200);
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!(
            v["swept"]["killed"], 0,
            "this run's helper is never swept: {v}"
        );
        let list: serde_json::Value = c
            .get(format!("{base}/v1/nexus/supervisor"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(list["helpers"][0]["isolation"], "gpu-helper");
        assert_eq!(list["state_recorded"], true);
        assert!(list["orphan_sweep_at_start"].is_object(), "{list}");
        let r = c
            .post(format!("{base}/v1/nexus/supervisor/start"))
            .json(&serde_json::json!({"name": "bad", "program": "idle.sh", "isolation": "root"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 400);
        let r = c
            .post(format!("{base}/v1/nexus/supervisor/stop"))
            .json(&serde_json::json!({"name": "iso"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 200);
        server.abort();
    }

    #[tokio::test]
    async fn unsafe_programs_and_disabled_supervisor_are_refused() {
        let scratch = ScratchDir::new("sup_refuse");
        let dir = fs::canonicalize(scratch.path()).unwrap();
        script(&dir, "ok.sh", "exec sleep 600", 0o755);
        script(&dir, "gw.sh", "exit 0", 0o775); // group-writable
        script(&dir, "noexec.sh", "exit 0", 0o644);
        let outside = ScratchDir::new("sup_outside");
        script(outside.path(), "evil.sh", "exit 0", 0o755);
        // SECURITY: hard_link first (works on Windows without dev mode); the
        // link is the same directory entry the gateway must refuse to execute
        // from the trusted dir. Fall back to a Unix symlink only where a hard
        // link is impossible; a Windows symlink needs developer mode or
        // SeCreateSymbolicLinkPrivilege (CWE-59, CWE-73).
        if std::fs::hard_link(outside.path().join("evil.sh"), dir.join("link.sh")).is_err() {
            #[cfg(unix)]
            std::os::unix::fs::symlink(outside.path().join("evil.sh"), dir.join("link.sh"))
                .unwrap();
            #[cfg(not(unix))]
            panic!("hard link unavailable and this platform has no symlink fallback");
        }
        let sup = ServiceSupervisor::with_dir(Some(dir));
        for bad in [
            "../ok.sh",
            "/bin/sh",
            "sub/ok.sh",
            ".hidden",
            "gw.sh",
            "noexec.sh",
            "link.sh",
            "missing.sh",
            "a b.sh",
        ] {
            assert!(
                sup.start(&req("x", bad, 1)).is_err(),
                "{bad} must be refused"
            );
        }
        assert!(sup.start(&req("Bad Name", "ok.sh", 1)).is_err());
        let ok = sup.start(&req("good", "ok.sh", 1)).unwrap();
        assert_eq!(ok["state"], "running");
        assert!(
            sup.start(&req("good", "ok.sh", 1)).is_err(),
            "duplicate name"
        );
        sup.stop("good").unwrap();
        let off = ServiceSupervisor::with_dir(None);
        assert!(!off.enabled());
        assert_eq!(
            off.start(&req("x", "ok.sh", 1)).unwrap_err().0,
            axum::http::StatusCode::FORBIDDEN
        );
    }
}

/// The contract answers are read by people: they name the rule or the part in plain words, never a number of a
/// planning document that a reader cannot look up.
#[test]
fn contract_texts_carry_no_plan_numbers() {
    use nexus_runtime::{
        av, generation_record, image_backend, media_safeguards, memory_arbiter, realtime, speech,
        speech_measure, video_audio_backend, voice_cascade,
    };
    let contracts = [
        av::contract_json(),
        generation_record::contract_json(&generation_record::GenerationRecordStore::default()),
        image_backend::contract_json(),
        media_safeguards::contract_json(
            &media_safeguards::MediaSafeguardRegistry::new(),
            &media_safeguards::ConsentRegistry::default(),
        ),
        memory_arbiter::contract_json(),
        realtime::contract_json(),
        speech::contract_json(),
        speech_measure::protocol_json(),
        video_audio_backend::contract_json(false),
        video_audio_backend::contract_json(true),
        voice_cascade::contract_json(),
    ];
    for contract in contracts {
        let text = contract.to_string();
        for plan in ["UNX-", "PAR-G", "QA-0", "F-G3", "page-0", "page 0"] {
            assert!(!text.contains(plan), "{plan} in {text}");
        }
    }
}
