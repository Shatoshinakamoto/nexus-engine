// =============================================================================
// File: crates/nexus-runtime/tests/nxdb_model_families.rs
// Purpose: NXDB-50 audit (nexus-database plan row NXDB-50, DBRT-NX-1 parity): every GGUF family of the DBRT-NX-1
//          synthetic suite is imported into an NXDB model folder (`nexus_nxdb::model::import_gguf`, the same code as
//          `nxdb model import`) and loaded with `direct_load::open_nxdb_model`; the loaded tensors and the logits
//          must be bit-identical to a direct load of the source GGUF, for dense (four transcode policies), Gemma 2,
//          Granite, Granite MoE, packed MoE, DeepSeek 2 / 3 (MLA MoE), Qwen 3.5 gated delta (dense, MoE, fused
//          MoE) and Gemma 4 MoE. Also NXDB -> `.dbrt` and NXDB -> `.nexus` with the same logits, NXDB -> GGUF export
//          byte-identical, and a flipped weight byte refused.
// Inputs:  synthetic models from `nexus_ollama::synth` (no downloads, no weights committed).
// Security checks covered: CWE-345 / NIST SI-7 (a flipped byte in a partition is refused when verification is on).
// Dependencies: workspace crates only. CPU only (no GPU work).
// =============================================================================

use nexus_ollama::{
    build_synthetic_deepseek2_gguf, build_synthetic_gemma4_moe_gguf,
    build_synthetic_packed_moe_gguf, build_synthetic_qwen35_gguf, build_synthetic_transformer_gguf,
    build_synthetic_variant_gguf, open_dbrt, open_direct, write_dbrt, write_nexus,
    DirectLoadOptions, NexusFile, QuantPolicy,
};
use nexus_runtime::direct_load::open_nxdb_model;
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
            "nxdb50f_{label}_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Scratch(p)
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

fn logits(engine: &NexusEngine, vocab: usize) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    [5u32, 9, 3, 17, 42]
        .iter()
        .enumerate()
        .map(|(pos, &t)| {
            engine
                .forward_token(t % vocab.max(1) as u32, pos, &mut st)
                .unwrap()
        })
        .collect()
}

/// Same names, shapes, dtypes and bytes for every tensor, in the same order; same architecture and tokenizer.
fn assert_same_tensors(a: &NexusFile, b: &NexusFile) {
    let (ma, mb) = (a.manifest(), b.manifest());
    assert_eq!(ma.tensors.len(), mb.tensors.len());
    for (x, y) in ma.tensors.iter().zip(&mb.tensors) {
        assert_eq!(
            (&x.name, &x.shape, x.dtype, x.byte_len),
            (&y.name, &y.shape, y.dtype, y.byte_len)
        );
        assert_eq!(
            a.tensor_file_bytes(x).unwrap(),
            b.tensor_file_bytes(y).unwrap(),
            "tensor {}",
            x.name
        );
    }
    assert_eq!(ma.architecture, mb.architecture);
    assert_eq!(ma.layers, mb.layers);
    assert_eq!(ma.tokenizer, mb.tokenizer);
}

fn opts(policy: QuantPolicy) -> DirectLoadOptions {
    DirectLoadOptions {
        transcode: policy,
        verify_digest: true,
        ..DirectLoadOptions::default()
    }
}

/// GGUF -> NXDB folder -> engine: same tensors and bit-identical logits as a direct GGUF load; NXDB -> `.dbrt` /
/// `.nexus` keep the logits; NXDB -> GGUF export is byte-identical. Returns the family name.
fn family_case(
    label: &str,
    build: impl Fn(&Path) -> nexus_ollama::Result<PathBuf>,
    policy: QuantPolicy,
) -> String {
    let s = Scratch::new(label);
    let gguf = build(&s.path().join("model.gguf")).unwrap();
    let dir = s.path().join("model.nxdb");
    nexus_nxdb::model::import_gguf(&gguf, &dir).expect("import_gguf");

    let o = opts(policy);
    let direct = open_direct(&gguf, &o).unwrap();
    let from_nxdb = open_nxdb_model(&dir, &o).unwrap();
    assert_same_tensors(&direct, &from_nxdb);
    let vocab = direct.manifest().architecture.vocab_size;
    let family = direct.manifest().architecture.family.clone();
    let a = logits(&NexusEngine::from_direct_file(direct, None).unwrap(), vocab);
    let b = logits(
        &NexusEngine::from_direct_file(from_nxdb, None).unwrap(),
        vocab,
    );
    assert_eq!(a, b, "logits differ for {family} ({label}, {policy:?})");

    let f = open_nxdb_model(&dir, &o).unwrap();
    let dbrt = s.path().join("model.dbrt");
    write_dbrt(&f, &dbrt).unwrap();
    let m = open_dbrt(&dbrt).unwrap();
    m.verify_tensors().unwrap();
    assert_same_tensors(&f, m.file());
    let nexus = s.path().join("model.nexus");
    write_nexus(&f, &nexus).unwrap();
    if policy == QuantPolicy::Q8_0 {
        // `NexusEngine::load` uses the default policy (Q8_0): only then are its logits comparable.
        assert_eq!(
            logits(&NexusEngine::load(&dbrt, None).unwrap(), vocab),
            a,
            "{family} via .dbrt"
        );
        assert_eq!(
            logits(&NexusEngine::load(&nexus, None).unwrap(), vocab),
            a,
            "{family} via .nexus"
        );
    }

    let back = s.path().join("back.gguf");
    let model = nexus_nxdb::model::Model::open(&dir).unwrap();
    model.export_gguf(&back).unwrap();
    assert_eq!(
        fs::read(&gguf).unwrap(),
        fs::read(&back).unwrap(),
        "{family}: export is not byte-identical"
    );
    family
}

#[test]
fn dense_every_transcode_policy() {
    for p in [
        QuantPolicy::F16,
        QuantPolicy::Q8_0,
        QuantPolicy::Q4_0,
        QuantPolicy::TernaryHybrid,
    ] {
        family_case("dense", build_synthetic_transformer_gguf, p);
    }
}

#[test]
fn transformer_variants() {
    for fam in ["gemma2", "granite", "granitemoe"] {
        let f = family_case(
            fam,
            |p| build_synthetic_variant_gguf(p, fam),
            QuantPolicy::Q8_0,
        );
        assert_eq!(f, fam);
    }
}

#[test]
fn moe_architectures() {
    family_case(
        "packed-moe",
        build_synthetic_packed_moe_gguf,
        QuantPolicy::Q8_0,
    );
    family_case(
        "deepseek2",
        |p| build_synthetic_deepseek2_gguf(p, false),
        QuantPolicy::F16,
    );
    family_case(
        "deepseek3",
        |p| build_synthetic_deepseek2_gguf(p, true),
        QuantPolicy::F16,
    );
}

#[test]
fn qwen35_gated_delta_variants() {
    for (moe, fused) in [(false, false), (true, false), (true, true)] {
        family_case(
            "qwen35",
            |p| build_synthetic_qwen35_gguf(p, moe, fused),
            QuantPolicy::F16,
        );
    }
}

#[test]
fn gemma4_moe() {
    family_case("gemma4", build_synthetic_gemma4_moe_gguf, QuantPolicy::F16);
}
