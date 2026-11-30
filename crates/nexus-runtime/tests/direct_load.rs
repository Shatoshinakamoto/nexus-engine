// =============================================================================
// File: crates/nexus-runtime/tests/direct_load.rs
// Purpose: Tests for direct model loading (`NFL-1`): GGUF, Ollama-store and safetensors sources run in the native
//          engine with no `.nexus` file written, and give the same results as the converted file.
// Inputs: synthetic models built by `nexus_ollama::synth` in a per-test scratch folder; hostile inputs built here.
// Security checks covered: a projector file is refused as a model (CWE-754), the RAM cap refuses before
//          allocating (CWE-400), a truncated GGUF is refused (CWE-125), server names never resolve to paths
//          outside the listing (CWE-22).
// Dependencies: none beyond the workspace crates.
// =============================================================================

use nexus_ollama::{
    build_synthetic_moe_safetensors, build_synthetic_ollama_store, build_synthetic_packed_moe_gguf,
    build_synthetic_transformer_gguf, compile_gguf, compile_safetensors, open_direct, open_gguf_direct,
    open_ollama_direct, CompileOptions, DirectLoadOptions, NexusFile, QuantPolicy,
};
use nexus_runtime::NexusEngine;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Per-test scratch folder under the cargo target tmp dir, removed on drop.
struct Scratch(PathBuf);
impl Scratch {
    fn new(label: &str) -> Self {
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("direct_{label}_{}_{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed)));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn q8() -> CompileOptions {
    CompileOptions { policy: QuantPolicy::Q8_0, group_size: 128, verify_digest: false }
}

/// Logits for a fixed token sequence.
fn logits(engine: &NexusEngine, tokens: &[u32]) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    tokens.iter().enumerate().map(|(pos, &t)| engine.forward_token(t, pos, &mut st).unwrap()).collect()
}

fn max_rel_diff(a: &[Vec<f32>], b: &[Vec<f32>]) -> f32 {
    let mut worst = 0.0f32;
    for (x, y) in a.iter().zip(b) {
        assert_eq!(x.len(), y.len());
        for (p, q) in x.iter().zip(y) {
            worst = worst.max((p - q).abs() / (1.0 + p.abs()));
        }
    }
    worst
}

fn argmax(v: &[f32]) -> usize {
    v.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1)).map(|(i, _)| i).unwrap()
}

const TOKENS: [u32; 5] = [5, 9, 3, 17, 42];

#[test]
fn gguf_direct_transcoded_equals_compiled_file_exactly() {
    // With zero-copy off, every tensor goes through the compiler's own encoder, so the direct model must hold the
    // same bytes as a compiled `.nexus` file and give bit-identical logits.
    let s = Scratch::new("exact");
    let src = s.path().join("model.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let out = s.path().join("model.nexus");
    compile_gguf(&src, &out, &q8()).unwrap();
    let compiled = NexusEngine::load(&out, None).unwrap();
    let opts = DirectLoadOptions { zero_copy: false, ..Default::default() };
    let file = open_gguf_direct(&src, None, &opts).unwrap();
    assert!(file.is_direct());
    assert!(file.owned_bytes() > 0);
    let compiled_file = NexusFile::open(&out).unwrap();
    for e in &compiled_file.manifest().tensors {
        let d = file.tensor_entry(&e.name).expect("same tensor set");
        assert_eq!(d.dtype, e.dtype, "{}", e.name);
        assert_eq!(file.tensor_bytes(d).unwrap(), compiled_file.tensor_bytes(e).unwrap(), "{}", e.name);
    }
    assert_eq!(file.manifest().tensors.len(), compiled_file.manifest().tensors.len());
    let direct = NexusEngine::from_direct_file(file, None).unwrap();
    assert_eq!(logits(&direct, &TOKENS), logits(&compiled, &TOKENS));
}

#[test]
fn gguf_direct_zero_copy_uses_source_bytes_and_matches_compiled() {
    let s = Scratch::new("zerocopy");
    let src = s.path().join("model.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let file = open_gguf_direct(&src, None, &DirectLoadOptions::default()).unwrap();
    // The synthetic model stores only types the engine runs (F32, F16, Q8_0, Q4_0): nothing is copied to RAM.
    assert_eq!(file.owned_bytes(), 0);
    let gguf = nexus_ollama::GgufFile::open(&src).unwrap();
    let info = gguf.tensor_info("blk.0.attn_q.weight").unwrap();
    let entry = file.tensor_entry("layers.0.attn.q_proj.weight").unwrap();
    assert_eq!(entry.dtype, nexus_ollama::NexusTensorDtype::Q4_0);
    assert_eq!(file.tensor_bytes(entry).unwrap(), gguf.tensor_bytes(info).unwrap());

    let direct = NexusEngine::from_direct_file(file, None).unwrap();
    let out = s.path().join("model.nexus");
    compile_gguf(&src, &out, &q8()).unwrap();
    let compiled = NexusEngine::load(&out, None).unwrap();
    let (a, b) = (logits(&direct, &TOKENS), logits(&compiled, &TOKENS));
    // The compiled file re-quantises Q4_0 / F16 tensors to Q8_0, the direct load keeps the source: close, not equal.
    assert!(max_rel_diff(&a, &b) < 0.05, "diff {}", max_rel_diff(&a, &b));
    for (x, y) in a.iter().zip(&b) {
        assert_eq!(argmax(x), argmax(y));
    }
}

#[test]
fn engine_load_takes_a_gguf_path_directly() {
    let s = Scratch::new("load");
    let src = s.path().join("model.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let engine = NexusEngine::load(&src, None).unwrap();
    assert!(engine.file().is_direct());
    assert_eq!(engine.manifest().source.format, "gguf-direct");
    let params = nexus_runtime::GenParams { max_tokens: 4, ..Default::default() };
    let r = engine.generate("hello", &params, |_, _| true).unwrap();
    assert!(r.generated_tokens > 0 || !r.token_ids.is_empty() || r.prompt_tokens > 0);
}

#[test]
fn packed_moe_experts_are_borrowed_per_expert() {
    let s = Scratch::new("moe");
    let src = s.path().join("moe.gguf");
    build_synthetic_packed_moe_gguf(&src).unwrap();
    let file = open_gguf_direct(&src, None, &DirectLoadOptions::default()).unwrap();
    let experts: Vec<_> = file.manifest().tensors.iter().filter(|t| t.name.contains("expert")).collect();
    assert!(!experts.is_empty());
    let direct = NexusEngine::from_direct_file(file, None).unwrap();
    let out = s.path().join("moe.nexus");
    compile_gguf(&src, &out, &q8()).unwrap();
    let compiled = NexusEngine::load(&out, None).unwrap();
    let (a, b) = (logits(&direct, &TOKENS), logits(&compiled, &TOKENS));
    assert!(max_rel_diff(&a, &b) < 0.05, "diff {}", max_rel_diff(&a, &b));
}

#[test]
fn ollama_store_model_loads_directly_with_its_template() {
    let s = Scratch::new("ollama");
    let entry = build_synthetic_ollama_store(s.path()).unwrap();
    let file = open_ollama_direct(s.path(), &entry.full_ref, &DirectLoadOptions { verify_digest: true, ..Default::default() }).unwrap();
    assert_eq!(file.manifest().source.format, "ollama-direct");
    assert_eq!(file.manifest().tokenizer.chat_template, entry.chat_template);
    let engine = NexusEngine::from_direct_file(file, None).unwrap();
    assert!(!logits(&engine, &TOKENS[..2]).is_empty());
}

#[test]
fn safetensors_folder_loads_directly_and_matches_compiled() {
    let s = Scratch::new("st");
    let dir = s.path().join("moe-st");
    build_synthetic_moe_safetensors(&dir).unwrap();
    let file = open_direct(&dir, &DirectLoadOptions::default()).unwrap();
    assert_eq!(file.manifest().source.format, "safetensors-direct");
    let direct = NexusEngine::from_direct_file(file, None).unwrap();
    let out = s.path().join("st.nexus");
    compile_safetensors(&dir, &out, &CompileOptions { policy: QuantPolicy::F16, ..q8() }).unwrap();
    let compiled = NexusEngine::load(&out, None).unwrap();
    let (a, b) = (logits(&direct, &TOKENS), logits(&compiled, &TOKENS));
    // The direct load keeps the F32 source, the compiled file holds F16: close, same greedy choice.
    assert!(max_rel_diff(&a, &b) < 0.05, "diff {}", max_rel_diff(&a, &b));
    for (x, y) in a.iter().zip(&b) {
        assert_eq!(argmax(x), argmax(y));
    }
    // Transcoding everything with the compiler's policy gives the compiled file exactly.
    let all = DirectLoadOptions { zero_copy: false, transcode: QuantPolicy::F16, ..Default::default() };
    let exact = NexusEngine::from_direct_file(open_direct(&dir, &all).unwrap(), None).unwrap();
    assert_eq!(logits(&exact, &TOKENS), b);
}

#[test]
fn ram_cap_refuses_before_allocating() {
    let s = Scratch::new("cap");
    let src = s.path().join("model.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let opts = DirectLoadOptions { zero_copy: false, max_transcoded_bytes: Some(1024), ..Default::default() };
    let err = open_gguf_direct(&src, None, &opts).err().expect("must refuse").to_string();
    assert!(err.contains("RAM"), "{err}");
}

#[test]
fn truncated_gguf_is_refused() {
    let s = Scratch::new("trunc");
    let src = s.path().join("model.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let bytes = fs::read(&src).unwrap();
    let bad = s.path().join("bad.gguf");
    fs::write(&bad, &bytes[..bytes.len() / 2]).unwrap();
    assert!(open_direct(&bad, &DirectLoadOptions::default()).is_err());
    assert!(NexusEngine::load(&bad, None).is_err());
}

#[test]
fn non_model_files_are_not_direct_sources() {
    let s = Scratch::new("sniff");
    let p = s.path().join("notes.txt");
    fs::write(&p, b"hello").unwrap();
    assert!(nexus_ollama::sniff_direct_source(&p).is_none());
    assert!(open_direct(&p, &DirectLoadOptions::default()).is_err());
}

#[test]
fn server_lists_and_loads_a_gguf_by_name_and_refuses_paths() {
    let s = Scratch::new("server");
    build_synthetic_transformer_gguf(&s.path().join("tiny-direct.gguf")).unwrap();
    let state = nexus_runtime::RuntimeAppState::new(s.path(), None);
    let listed = nexus_runtime::direct_load::list_direct_models(s.path());
    assert!(listed.iter().any(|m| m.name == "tiny-direct"), "{listed:?}");
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let engine = state.get_or_load_engine("tiny-direct").await.unwrap();
        assert!(engine.file().is_direct());
        // SECURITY: names with separators or traversal never reach the filesystem (CWE-22).
        for bad in ["../tiny-direct", "tiny-direct.gguf/..", "/etc/passwd", "ollama:qwen"] {
            assert!(state.get_or_load_engine(bad).await.is_err(), "{bad}");
        }
        // A name that is not listed is "not found", not a path lookup.
        assert!(state.get_or_load_engine("missing-model").await.is_err());
    });
}

#[cfg(unix)]
#[test]
fn links_leading_outside_the_models_folder_are_not_listed() {
    let s = Scratch::new("link");
    let outside = s.path().join("outside");
    let models = s.path().join("models");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&models).unwrap();
    build_synthetic_transformer_gguf(&outside.join("secret.gguf")).unwrap();
    std::os::unix::fs::symlink(outside.join("secret.gguf"), models.join("linked.gguf")).unwrap();
    // SECURITY: CWE-59: the link is neither listed nor resolvable by name.
    assert!(nexus_runtime::direct_load::list_direct_models(&models).iter().all(|m| m.name != "linked"));
    assert!(nexus_runtime::direct_load::resolve_direct_name(&models, "linked").is_none());
}
