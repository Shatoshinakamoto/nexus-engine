// =============================================================================
// File: crates/nexus-runtime/tests/rtm2_fit_facts_formats.rs
// Purpose: RTM-2 (2026-12-12): header-only fit facts for safetensors checkpoints and compiled `.nexus` files must
//          equal what the engine actually holds: the resident bytes are compared with the sum of the tensor bytes
//          in the manifest the direct loader (safetensors) or the `.nexus` reader produces.
// Inputs:  synthetic models written to a scratch folder (no network).
// Security controls exercised: header-only reads (tensor data is never read by the facts code); scratch removed.
// =============================================================================
// Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use nexus_ollama::{
    build_synthetic_moe_safetensors, build_synthetic_transformer_gguf, compile_gguf, open_direct,
    CompileOptions, DirectLoadOptions, QuantPolicy,
};
use nexus_runtime::fit_facts::{model_facts, RuntimeLayout};
use std::fs;
use std::path::{Path, PathBuf};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> Scratch {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rtm2_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    Scratch(p)
}

fn manifest_bytes(path: &Path) -> u64 {
    let f = open_direct(path, &DirectLoadOptions::default()).unwrap();
    f.manifest().tensors.iter().map(|t| t.byte_len).sum()
}

#[test]
fn safetensors_resident_bytes_equal_the_direct_loader() {
    let s = scratch("st");
    let dir = s.0.join("moe_st");
    build_synthetic_moe_safetensors(&dir).unwrap();
    let facts = model_facts(&dir, RuntimeLayout::Nexus).unwrap();
    let engine = manifest_bytes(&dir);
    assert_eq!(facts.resident_bytes, engine, "{facts:?}");
    assert!(facts.params > 0 && facts.file_tensor_bytes > 0);
    // The synthetic MoE declares experts: routed experts count only used/total per token.
    assert!(facts.moe.is_some(), "{facts:?}");
    assert!(facts.active_bytes_per_token < facts.resident_bytes);
}

#[test]
fn nexus_file_facts_equal_its_manifest_and_the_gguf_source() {
    let s = scratch("nx");
    let src = s.0.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let out = s.0.join("dense.nexus");
    compile_gguf(
        &src,
        &out,
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let nx = model_facts(&out, RuntimeLayout::Nexus).unwrap();
    let file = nexus_ollama::NexusFile::open(&out).unwrap();
    let sum: u64 = file.manifest().tensors.iter().map(|t| t.byte_len).sum();
    assert_eq!(nx.resident_bytes, sum);
    // The same model read from its GGUF source gives the same KV bytes per token.
    let gg = model_facts(&src, RuntimeLayout::Nexus).unwrap();
    assert_eq!(
        nx.kv_bytes_per_token, gg.kv_bytes_per_token,
        "nexus {nx:?} gguf {gg:?}"
    );
    assert!(nx.kv_bytes_per_token > 0);
}

#[test]
fn unreadable_files_are_refused_with_the_base_name_only() {
    let s = scratch("bad");
    let p = s.0.join("junk.bin");
    fs::write(&p, b"not a model at all").unwrap();
    let e = model_facts(&p, RuntimeLayout::Nexus).unwrap_err();
    assert!(e.starts_with("junk.bin:"), "{e}");
    assert!(
        !e.contains(&s.0.to_string_lossy().to_string()),
        "no full path in errors (CWE-209)"
    );
}
