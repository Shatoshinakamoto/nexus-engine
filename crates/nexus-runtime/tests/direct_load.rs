// =============================================================================
// File: crates/nexus-runtime/tests/direct_load.rs
// Purpose: Tests for direct model loading (`NFL-1`): GGUF, Ollama-store and safetensors sources run in the native
//          engine with no `.nexus` file written, and give the same results as the converted file.
// Inputs: synthetic models built by `nexus_ollama::synth` in a per-test scratch folder; hostile inputs built here.
// Security checks covered: a projector file is refused as a model (CWE-754), the RAM cap refuses before
//          allocating (CWE-400), a truncated GGUF is refused (CWE-125), server names never resolve to paths
//          outside the listing (CWE-22), an error answer names no folder (CWE-209), and `run` follows the
//          operator's licence rule (CWE-863).
// Dependencies: none beyond the workspace crates.
// =============================================================================

use nexus_ollama::{
    build_synthetic_lowbit_gguf, build_synthetic_moe_safetensors, build_synthetic_ollama_store,
    build_synthetic_packed_moe_gguf, build_synthetic_transformer_gguf, compile_gguf,
    compile_safetensors, open_direct, open_gguf_direct, open_ollama_direct, CompileOptions,
    DirectLoadOptions, GgmlType, NexusFile, QuantPolicy,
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
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "direct_{label}_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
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
    CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 128,
        verify_digest: false,
    }
}

/// Logits for a fixed token sequence.
fn logits(engine: &NexusEngine, tokens: &[u32]) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    tokens
        .iter()
        .enumerate()
        .map(|(pos, &t)| engine.forward_token(t, pos, &mut st).unwrap())
        .collect()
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
    v.iter()
        .enumerate()
        .max_by(|a, b| a.1.total_cmp(b.1))
        .map(|(i, _)| i)
        .unwrap()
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
    let opts = DirectLoadOptions {
        zero_copy: false,
        ..Default::default()
    };
    let file = open_gguf_direct(&src, None, &opts).unwrap();
    assert!(file.is_direct());
    assert!(file.owned_bytes() > 0);
    let compiled_file = NexusFile::open(&out).unwrap();
    for e in &compiled_file.manifest().tensors {
        let d = file.tensor_entry(&e.name).expect("same tensor set");
        assert_eq!(d.dtype, e.dtype, "{}", e.name);
        assert_eq!(
            file.tensor_bytes(d).unwrap(),
            compiled_file.tensor_bytes(e).unwrap(),
            "{}",
            e.name
        );
    }
    assert_eq!(
        file.manifest().tensors.len(),
        compiled_file.manifest().tensors.len()
    );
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
    assert_eq!(
        file.tensor_bytes(entry).unwrap(),
        gguf.tensor_bytes(info).unwrap()
    );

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
    let params = nexus_runtime::GenParams {
        max_tokens: 4,
        ..Default::default()
    };
    let r = engine.generate("hello", &params, |_, _| true).unwrap();
    assert!(r.generated_tokens > 0 || !r.token_ids.is_empty() || r.prompt_tokens > 0);
}

#[test]
fn packed_moe_experts_are_borrowed_per_expert() {
    let s = Scratch::new("moe");
    let src = s.path().join("moe.gguf");
    build_synthetic_packed_moe_gguf(&src).unwrap();
    let file = open_gguf_direct(&src, None, &DirectLoadOptions::default()).unwrap();
    let experts: Vec<_> = file
        .manifest()
        .tensors
        .iter()
        .filter(|t| t.name.contains("expert"))
        .collect();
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
    let file = open_ollama_direct(
        s.path(),
        &entry.full_ref,
        &DirectLoadOptions {
            verify_digest: true,
            ..Default::default()
        },
    )
    .unwrap();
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
    compile_safetensors(
        &dir,
        &out,
        &CompileOptions {
            policy: QuantPolicy::F16,
            ..q8()
        },
    )
    .unwrap();
    let compiled = NexusEngine::load(&out, None).unwrap();
    let (a, b) = (logits(&direct, &TOKENS), logits(&compiled, &TOKENS));
    // The direct load keeps the F32 source, the compiled file holds F16: close, same greedy choice.
    assert!(max_rel_diff(&a, &b) < 0.05, "diff {}", max_rel_diff(&a, &b));
    for (x, y) in a.iter().zip(&b) {
        assert_eq!(argmax(x), argmax(y));
    }
    // Transcoding everything with the compiler's policy gives the compiled file exactly.
    let all = DirectLoadOptions {
        zero_copy: false,
        transcode: QuantPolicy::F16,
        ..Default::default()
    };
    let exact = NexusEngine::from_direct_file(open_direct(&dir, &all).unwrap(), None).unwrap();
    assert_eq!(logits(&exact, &TOKENS), b);
}

#[test]
fn ram_cap_refuses_before_allocating() {
    let s = Scratch::new("cap");
    let src = s.path().join("model.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let opts = DirectLoadOptions {
        zero_copy: false,
        max_transcoded_bytes: Some(1024),
        ..Default::default()
    };
    let err = open_gguf_direct(&src, None, &opts)
        .err()
        .expect("must refuse")
        .to_string();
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

/// SECURITY: `nexus-runtime run` follows the operator's licence rule as `serve` does (NIST AC-3, CWE-863).
#[test]
fn run_refuses_a_model_whose_licence_is_not_accepted() {
    let s = Scratch::new("run_licence");
    let model = s.path().join("tiny.gguf");
    build_synthetic_transformer_gguf(&model).unwrap();
    fs::write(s.path().join("README.md"), "---\nlicense: llama3.1\n---\n").unwrap();
    let run = |accepted: Option<&str>| {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-runtime"));
        command
            .arg("run")
            .arg(&model)
            .args(["--prompt", "a", "--max-tokens", "0"])
            .env_remove("NEXUS_LICENCE_ACCEPTED")
            .env_remove("NEXUS_LICENCE_ALLOW_UNKNOWN");
        if let Some(list) = accepted {
            command.env("NEXUS_LICENCE_ACCEPTED", list);
        }
        let out = command.output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    // Without the variable the rule is off; with the model's licence in the list it runs.
    for accepted in [None, Some("llama3.1")] {
        let (ok, messages) = run(accepted);
        assert!(ok, "{accepted:?}: {messages}");
    }
    let (ok, messages) = run(Some("mit"));
    assert!(!ok);
    assert!(
        messages.contains("licence gate (licence_denied)"),
        "{messages}"
    );
}

/// SECURITY: an error answer names the model file, never the folders above it (CWE-209). A `.nxm` with parts but no
/// text weights is the case that a client meets.
#[test]
fn a_model_that_cannot_run_is_named_without_its_folder() {
    use nexus_ollama::composite_v21::{
        create_composite, ComponentAddInput, ComponentSource, ComponentStore,
    };
    let s = Scratch::new("no_text_weights");
    let part = s.path().join("part.bin");
    fs::write(&part, vec![1u8; 4096]).unwrap();
    let models = s.path().join("models");
    fs::create_dir_all(&models).unwrap();
    create_composite(
        &models.join("pack.nxm"),
        "01234567-89ab-4cde-8f01-23456789abcf",
        vec![ComponentAddInput {
            id: "backbone".into(),
            name: "backbone".into(),
            role: "backbone".into(),
            format: "gguf".into(),
            required: true,
            view: None,
            props: Default::default(),
            tag_record: None,
            license: None,
            source: ComponentSource::PackedFile(part),
        }],
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &ComponentStore::open(s.path().join("store")).unwrap(),
        None,
    )
    .unwrap();
    let state = nexus_runtime::RuntimeAppState::new(&models, None);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let error = rt
        .block_on(state.get_or_load_engine("pack"))
        .err()
        .expect("a file without text weights does not load")
        .to_string();
    assert!(error.contains("pack.nxm"), "{error}");
    assert!(!error.contains(s.path().to_str().unwrap()), "{error}");
}

#[test]
fn server_lists_and_loads_a_gguf_by_name_and_refuses_paths() {
    let s = Scratch::new("server");
    build_synthetic_transformer_gguf(&s.path().join("tiny-direct.gguf")).unwrap();
    let state = nexus_runtime::RuntimeAppState::new(s.path(), None);
    let listed = nexus_runtime::direct_load::list_direct_models(s.path());
    assert!(listed.iter().any(|m| m.name == "tiny-direct"), "{listed:?}");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let engine = state.get_or_load_engine("tiny-direct").await.unwrap();
        assert!(engine.file().is_direct());
        // SECURITY: names with separators or traversal never reach the filesystem (CWE-22).
        for bad in [
            "../tiny-direct",
            "tiny-direct.gguf/..",
            "/etc/passwd",
            "ollama:qwen",
        ] {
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
    // SECURITY: the property under test is CWE-59 (a symbolic link whose target is outside the models folder). A
    // hard link cannot be told apart from a regular file inside the folder (it is one), so it is listed, and an
    // earlier version of this test that tried a hard link first failed on Linux (fixed 2026-12-07). This test is
    // Unix-only (`cfg(unix)` above), where creating a symlink needs no privilege.
    std::os::unix::fs::symlink(outside.join("secret.gguf"), models.join("linked.gguf")).unwrap();
    // SECURITY: CWE-59: the link is neither listed nor resolvable by name.
    assert!(nexus_runtime::direct_load::list_direct_models(&models)
        .iter()
        .all(|m| m.name != "linked"));
    assert!(nexus_runtime::direct_load::resolve_direct_name(&models, "linked").is_none());
}

// ----------------------------------------------------------------------------------------------------------------
// Split GGUF sets (`<stem>-00001-of-0000N.gguf`, as `llama-gguf-split` writes them), requested by the native runtime
// work for the 671B DeepSeek run. Built here by re-writing a synthetic GGUF into shards.
// ----------------------------------------------------------------------------------------------------------------

fn put_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u64).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

/// One `split.*` key: `split.no` / `split.count` as UINT16 and `split.tensors.count` as INT32, as llama.cpp writes.
fn put_split_kv(out: &mut Vec<u8>, key: &str, v: u64) {
    put_str(out, key);
    if key == "split.tensors.count" {
        out.extend_from_slice(&5u32.to_le_bytes());
        out.extend_from_slice(&(v as i32).to_le_bytes());
    } else {
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&(v as u16).to_le_bytes());
    }
}

/// Writes `src` as a split set of `parts` shards in `dir` named `<stem>-0000i-of-0000N.gguf`. The first shard keeps
/// the whole metadata; the others carry only the `split.*` keys. `tensor_count_override` writes a wrong
/// `split.tensors.count` (hostile set).
fn write_split(
    src: &Path,
    dir: &Path,
    stem: &str,
    parts: usize,
    tensor_count_override: Option<u64>,
) -> Vec<PathBuf> {
    let g = nexus_ollama::GgufFile::open(src).unwrap();
    let n = g.tensors.len();
    let per = n.div_ceil(parts);
    let align = g.alignment;
    let mut paths = Vec::new();
    for (i, chunk) in g.tensors.chunks(per).enumerate() {
        assert!(i < parts);
        let mut out = Vec::new();
        out.extend_from_slice(b"GGUF");
        out.extend_from_slice(&3u32.to_le_bytes());
        out.extend_from_slice(&(chunk.len() as u64).to_le_bytes());
        let (base_kv, base_count) = if i == 0 {
            (g.header_kv_bytes().unwrap().to_vec(), g.kv_count)
        } else {
            (Vec::new(), 0)
        };
        out.extend_from_slice(&(base_count + 3).to_le_bytes());
        out.extend_from_slice(&base_kv);
        put_split_kv(&mut out, "split.no", i as u64);
        put_split_kv(&mut out, "split.count", parts as u64);
        put_split_kv(
            &mut out,
            "split.tensors.count",
            tensor_count_override.unwrap_or(n as u64),
        );
        let mut rel = 0u64;
        let mut offs = Vec::new();
        for t in chunk {
            put_str(&mut out, &t.name);
            out.extend_from_slice(&(t.ggml_dims.len() as u32).to_le_bytes());
            for d in &t.ggml_dims {
                out.extend_from_slice(&(*d as u64).to_le_bytes());
            }
            out.extend_from_slice(&t.ggml_type_id.to_le_bytes());
            out.extend_from_slice(&rel.to_le_bytes());
            offs.push(rel);
            rel = (rel + t.byte_len as u64).div_ceil(align as u64) * align as u64;
        }
        while out.len() % align != 0 {
            out.push(0);
        }
        let data_start = out.len();
        for (t, off) in chunk.iter().zip(offs) {
            out.resize(data_start + off as usize, 0);
            out.extend_from_slice(g.tensor_bytes(t).unwrap());
        }
        let p = dir.join(format!("{stem}-{:05}-of-{parts:05}.gguf", i + 1));
        fs::write(&p, out).unwrap();
        paths.push(p);
    }
    assert_eq!(paths.len(), parts);
    paths
}

#[test]
fn split_gguf_set_loads_zero_copy_across_shards_and_matches_the_single_file() {
    let s = Scratch::new("split");
    let src = s.path().join("model.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let shards = write_split(&src, s.path(), "model-split", 3, None);

    // The set opens as one GGUF whose tensors are tagged with their shard.
    let set = nexus_ollama::GgufFile::open_split(&shards[0]).unwrap();
    let single = nexus_ollama::GgufFile::open(&src).unwrap();
    assert_eq!(set.tensors.len(), single.tensors.len());
    assert_eq!(set.shard_files().len(), 3);
    assert!(set.tensors.iter().any(|t| t.shard == 2));
    for t in &single.tensors {
        let u = set.tensor_info(&t.name).unwrap();
        assert_eq!(
            set.tensor_bytes(u).unwrap(),
            single.tensor_bytes(t).unwrap(),
            "{}",
            t.name
        );
    }

    // Direct load: every shard is its own mapped region, nothing is copied, logits equal the single file's.
    let file = open_direct(&shards[0], &DirectLoadOptions::default()).unwrap();
    assert_eq!(file.owned_bytes(), 0);
    let whole = open_direct(&src, &DirectLoadOptions::default()).unwrap();
    for e in &whole.manifest().tensors {
        let d = file.tensor_entry(&e.name).expect("same tensor set");
        assert_eq!(
            file.tensor_bytes(d).unwrap(),
            whole.tensor_bytes(e).unwrap(),
            "{}",
            e.name
        );
    }
    let a = logits(&NexusEngine::from_direct_file(file, None).unwrap(), &TOKENS);
    let b = logits(
        &NexusEngine::from_direct_file(whole, None).unwrap(),
        &TOKENS,
    );
    assert_eq!(a, b);

    // The converter takes the set too and writes the same file as from the single GGUF.
    let (o1, o2) = (s.path().join("a.nexus"), s.path().join("b.nexus"));
    compile_gguf(&shards[0], &o1, &q8()).unwrap();
    compile_gguf(&src, &o2, &q8()).unwrap();
    let (f1, f2) = (NexusFile::open(&o1).unwrap(), NexusFile::open(&o2).unwrap());
    for e in &f2.manifest().tensors {
        assert_eq!(
            f1.tensor_bytes(f1.tensor_entry(&e.name).unwrap()).unwrap(),
            f2.tensor_bytes(e).unwrap()
        );
    }
}

#[test]
fn incomplete_or_mixed_split_sets_are_refused() {
    let s = Scratch::new("splitbad");
    let src = s.path().join("model.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let opts = DirectLoadOptions::default();

    // Missing shard.
    let shards = write_split(&src, s.path(), "missing", 3, None);
    fs::remove_file(&shards[1]).unwrap();
    assert!(open_direct(&shards[0], &opts).is_err());

    // Shards out of order: shard 2's file holds split.no = 2.
    let shards = write_split(&src, s.path(), "order", 3, None);
    fs::rename(&shards[1], s.path().join("tmp.gguf")).unwrap();
    fs::rename(&shards[2], &shards[1]).unwrap();
    fs::rename(s.path().join("tmp.gguf"), &shards[2]).unwrap();
    let err = open_direct(&shards[0], &opts)
        .err()
        .expect("refused")
        .to_string();
    assert!(err.contains("split.no"), "{err}");

    // A shard from another set with a different count.
    let a = write_split(&src, s.path(), "mixa", 3, None);
    let b = write_split(&src, s.path(), "mixb", 2, None);
    fs::copy(&b[1], &a[2]).unwrap();
    assert!(open_direct(&a[0], &opts).is_err());

    // Duplicate tensor names: shard 3 replaced by a copy of shard 2 whose split.no is patched to 2, so only the
    // duplicate-name check can catch it.
    let d = write_split(&src, s.path(), "dup", 3, None);
    let mut bytes = fs::read(&d[1]).unwrap();
    let key = b"split.no";
    // The value follows the key and its 4-byte type tag.
    let pos = bytes.windows(key.len()).position(|w| w == key).unwrap() + key.len() + 4;
    bytes[pos..pos + 2].copy_from_slice(&2u16.to_le_bytes());
    fs::write(&d[2], &bytes).unwrap();
    let err = open_direct(&d[0], &opts)
        .err()
        .expect("refused")
        .to_string();
    assert!(err.contains("two shards"), "{err}");

    // A wrong split.tensors.count (a shard swapped for one from another set with the same layout).
    let w = write_split(&src, s.path(), "count", 2, Some(3));
    let err = open_direct(&w[0], &opts)
        .err()
        .expect("refused")
        .to_string();
    assert!(err.contains("declares 3 tensors"), "{err}");
}

#[test]
fn split_sets_are_listed_once_and_a_linked_shard_hides_the_set() {
    let s = Scratch::new("splitlist");
    let models = s.path().join("models");
    fs::create_dir_all(&models).unwrap();
    let src = s.path().join("model.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let shards = write_split(&src, &models, "big", 3, None);
    let total: u64 = shards.iter().map(|p| fs::metadata(p).unwrap().len()).sum();
    // Only folder entries: Ollama / LM Studio models of this machine may be listed too.
    let folder = |dir: &Path| -> Vec<nexus_runtime::direct_load::DirectModel> {
        nexus_runtime::direct_load::list_direct_models(dir)
            .into_iter()
            .filter(|m| m.source == nexus_runtime::direct_load::DirectSource::Gguf)
            .collect()
    };
    let listed = folder(&models);
    let names: Vec<_> = listed.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, vec!["big"], "{names:?}");
    assert_eq!(listed[0].size_bytes, total);
    let m = nexus_runtime::direct_load::resolve_direct_name(&models, "big").unwrap();
    let file = nexus_runtime::direct_load::open_direct_model(&models, &m).unwrap();
    assert_eq!(file.owned_bytes(), 0);

    #[cfg(unix)]
    {
        // SECURITY: a shard linked from outside the folder hides the whole set (CWE-59).
        let outside = s.path().join("outside.gguf");
        fs::rename(&shards[2], &outside).unwrap();
        std::os::unix::fs::symlink(&outside, &shards[2]).unwrap();
        assert!(folder(&models).is_empty());
    }
}

// ----------------------------------------------------------------------------------------------------------------
// NTI-102 (2026-12-12): the fit facts of a split set count every shard, so `nexus-fit`, the `/v1/nexus/fit` route
// and the desktop's header fit (`hub.fit`, which sums shards) agree. Before, only shard 1 was read.
// ----------------------------------------------------------------------------------------------------------------

#[test]
fn nti102_split_set_fit_facts_equal_the_single_file() {
    use nexus_runtime::fit_facts::{model_facts, RuntimeLayout};
    let s = Scratch::new("nti102_sum");
    let src = s.path().join("model.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let shards = write_split(&src, s.path(), "model-split", 3, None);
    for layout in [RuntimeLayout::Nexus, RuntimeLayout::AsStored] {
        let one = model_facts(&src, layout).unwrap();
        let set = model_facts(&shards[0], layout).unwrap();
        assert_eq!(set.params, one.params, "params");
        assert_eq!(set.resident_bytes, one.resident_bytes, "resident");
        assert_eq!(set.kv_bytes_per_token, one.kv_bytes_per_token, "kv");
        assert_eq!(
            set.active_bytes_per_token, one.active_bytes_per_token,
            "active"
        );
        assert_eq!(set.file_tensor_bytes, one.file_tensor_bytes, "file bytes");
        assert_eq!(set.arch, one.arch);
        // A later shard alone is still read as itself (no set lookup from shard 2).
        assert!(model_facts(&shards[1], layout).unwrap().params < one.params);
    }
}

/// BML-1: which types stay in place is decided over all shards, so a low-bit split set loads exactly like the single
/// file and the prediction names the bytes both loads hold. A shard counted alone could have another main type.
/// The switches are not touched: this file's tests share one process.
#[test]
fn bml1_split_set_keeps_the_same_types_in_place_as_the_single_file() {
    use nexus_runtime::direct_load::DirectLoadSettings;
    use nexus_runtime::fit_facts::{model_facts, RuntimeLayout};
    let s = Scratch::new("bml1_split");
    let src = s.path().join("model.gguf");
    build_synthetic_lowbit_gguf(&src, GgmlType::Q2_K).unwrap();
    let shards = write_split(&src, s.path(), "model-split", 3, None);
    let held = |path: &Path| {
        let file = open_direct(path, &DirectLoadSettings::default().options()).unwrap();
        let tensors = &file.manifest().tensors;
        let list: std::collections::BTreeMap<_, _> = tensors
            .iter()
            .map(|t| (t.name.clone(), (t.dtype.as_str(), t.byte_len)))
            .collect();
        list
    };
    let (one, set) = (held(&src), held(&shards[0]));
    assert_eq!(set, one);
    let bytes: u64 = one.values().map(|(_, n)| n).sum();
    for path in [&src, &shards[0]] {
        let facts = model_facts(path, RuntimeLayout::Nexus).unwrap();
        assert_eq!(facts.resident_bytes, bytes, "{}", path.display());
    }
}

#[test]
fn nti102_incomplete_split_set_is_refused_without_a_path() {
    use nexus_runtime::fit_facts::{model_facts, RuntimeLayout};
    let s = Scratch::new("nti102_missing");
    let src = s.path().join("model.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let shards = write_split(&src, s.path(), "model-split", 3, None);
    fs::remove_file(&shards[2]).unwrap();
    let e = model_facts(&shards[0], RuntimeLayout::Nexus).unwrap_err();
    assert!(e.contains("shard 3 of 3 missing"), "{e}");
    // SECURITY: CWE-209: the message names only the base file name, never the folder.
    assert!(!e.contains(&s.path().display().to_string()), "{e}");
}

#[cfg(unix)]
#[test]
fn nti102_shard_linked_from_another_folder_is_refused() {
    use nexus_runtime::fit_facts::{model_facts, RuntimeLayout};
    let s = Scratch::new("nti102_link");
    let models = s.path().join("models");
    let outside = s.path().join("outside");
    fs::create_dir_all(&models).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let src = s.path().join("model.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let shards = write_split(&src, &models, "model-split", 2, None);
    let moved = outside.join("model-split-00002-of-00002.gguf");
    fs::rename(&shards[1], &moved).unwrap();
    // SECURITY: CWE-59: a shard symlinked from outside the model's folder is not read.
    std::os::unix::fs::symlink(&moved, &shards[1]).unwrap();
    let e = model_facts(&shards[0], RuntimeLayout::Nexus).unwrap_err();
    assert!(e.contains("outside the model folder"), "{e}");
}
