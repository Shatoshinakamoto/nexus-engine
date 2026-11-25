// =============================================================================
// File: crates/nexus-detect/tests/differential.rs
// Purpose: Differential check of the bounded header readers (`UNX-FMT-03`,
//          `UNX-FMT-04`) against the existing nexus-ollama readers on the same
//          synthetic GGUF and safetensors files, and of the sniffer on files the
//          compiler writes (`.nexus`). Two independent parsers that agree are
//          evidence that neither misreads the layout (CWE-436).
// Inputs:  Files written by nexus-ollama's synthetic builders into a scratch dir.
// Outputs: Test pass/fail only.
// Dependencies: nexus-ollama (dev-dependency only).
// =============================================================================

use nexus_detect::acquire::{ApprovedRoot, Limits};
use nexus_detect::gguf::read_gguf_header;
use nexus_detect::registry::FormatRegistry;
use nexus_detect::safetensors::read_safetensors_header;
use nexus_detect::sniff::{sniff_file, Trust};
use std::fs;
use std::path::PathBuf;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(label: &str) -> Scratch {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nexus_detect_diff_{label}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    Scratch(p)
}

#[test]
fn gguf_reader_agrees_with_nexus_ollama() {
    let s = scratch("gguf");
    let path = s.0.join("tiny.gguf");
    nexus_ollama::build_synthetic_transformer_gguf(&path).unwrap();
    let reference = nexus_ollama::GgufFile::open(&path).unwrap();

    let root = ApprovedRoot::new(&s.0).unwrap();
    let limits = Limits::default();
    let mut f = root.open("tiny.gguf", &limits).unwrap();
    let h = read_gguf_header(&mut f.file, f.len, &limits).unwrap();

    assert_eq!(h.version, reference.version);
    assert_eq!(h.tensor_count as usize, reference.tensors.len());
    let keys: Vec<&String> = h.metadata.keys().collect();
    let ref_keys: Vec<&String> = reference.metadata.keys().collect();
    assert_eq!(keys, ref_keys, "both readers see the same keys");
    assert_eq!(h.declared.architecture.as_deref(), reference.architecture());

    let mut f = root.open("tiny.gguf", &limits).unwrap();
    let r = sniff_file(&mut f, FormatRegistry::builtin(), &limits).unwrap();
    assert_eq!(r.format.as_deref(), Some("gguf"));
    assert_eq!(r.trust, Some(Trust::Derived));
}

#[test]
fn safetensors_reader_agrees_with_nexus_ollama() {
    let s = scratch("st");
    let dir = s.0.join("moe");
    nexus_ollama::build_synthetic_moe_safetensors(&dir).unwrap();
    let reference = nexus_ollama::SafetensorsModel::open(&dir).unwrap();
    let root = ApprovedRoot::new(&dir).unwrap();
    let limits = Limits::default();
    let scan = nexus_detect::acquire::scan_root(&root, &limits).unwrap();
    let mut total = 0usize;
    for e in scan
        .files
        .iter()
        .filter(|e| e.relative.extension().is_some_and(|x| x == "safetensors"))
    {
        let mut f = root.open(&e.relative, &limits).unwrap();
        let h = read_safetensors_header(&mut f.file, f.len, &limits).unwrap();
        total += h.tensors.len();
        let mut f = root.open(&e.relative, &limits).unwrap();
        let r = sniff_file(&mut f, FormatRegistry::builtin(), &limits).unwrap();
        assert!(
            r.format
                .as_deref()
                .is_some_and(|x| x.starts_with("safetensors")),
            "{r:?}"
        );
    }
    assert!(total > 0);
    assert_eq!(
        total,
        reference.tensors.len(),
        "both readers count the same tensors"
    );
}

#[test]
fn compiled_nexus_files_sniff_cleanly() {
    let s = scratch("nexus");
    let src = s.0.join("src.gguf");
    nexus_ollama::build_synthetic_transformer_gguf(&src).unwrap();
    let opts = nexus_ollama::CompileOptions {
        policy: nexus_ollama::QuantPolicy::TernaryHybrid,
        group_size: 32,
        verify_digest: false,
    };
    nexus_ollama::compile_gguf(&src, &s.0.join("m.nexus"), &opts).unwrap();
    let root = ApprovedRoot::new(&s.0).unwrap();
    let limits = Limits::default();
    let mut f = root.open("m.nexus", &limits).unwrap();
    let r = sniff_file(&mut f, FormatRegistry::builtin(), &limits).unwrap();
    assert_eq!(r.format.as_deref(), Some("nexus-v1"));
    assert!(
        !r.polyglot,
        "a compiled .nexus has no unaccounted bytes: {r:?}"
    );
}
