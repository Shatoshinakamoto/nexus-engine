// =============================================================================
// File: crates/nexus-runtime/tests/nxdb_direct_load.rs
// Purpose: NXDB-50/60 proof — a model folder (`model.nxdbp` + per-block partitions)
//          produced by `nxdb model import` loads through the NEXUS runtime and
//          produces logits bit-identical to loading the source GGUF directly.
// Inputs: a synthetic GGUF built in a per-test scratch folder (no network, no
//         real model weights).
// Security checks covered:
//   - the loader only opens a verified NXDB model (`Model::open` enforces schema,
//     allow-listed partition paths and per-chunk SHA-256; NIST SI-7, CWE-22,
//     CWE-125, CWE-345, CWE-400).
//   - a non-model folder / wrong path is refused (open_if_direct returns None /
//     open_nxdb_model errors) rather than reading arbitrary bytes.
// Dependencies: workspace crates only (`nexus-runtime`, `nexus-ollama`, `nexus-nxdb`).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, DirectLoadOptions};
use nexus_runtime::direct_load::{is_nxdb_model_folder, open_if_direct, open_nxdb_model};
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
            "nxdb_{label}_{}_{}",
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

fn logits(engine: &NexusEngine, tokens: &[u32]) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    tokens
        .iter()
        .enumerate()
        .map(|(pos, &t)| engine.forward_token(t, pos, &mut st).unwrap())
        .collect()
}

const TOKENS: [u32; 5] = [5, 9, 3, 17, 42];

#[test]
fn nxdb_model_folder_loads_bit_identical_to_source_gguf() {
    // Build a small, deterministic GGUF and import it into an NXDB model folder.
    let s = Scratch::new("roundtrip");
    let src = s.path().join("model.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let model_dir = s.path().join("model.nxdb");
    // SECURITY: import reads the GGUF header with caps and records the source SHA-256 (NIST SI-7).
    nexus_nxdb::model::import_gguf(&src, &model_dir).expect("import_gguf");

    // The folder must be recognised as an NXDB model, not as a loose GGUF.
    assert!(is_nxdb_model_folder(&model_dir));
    assert!(!is_nxdb_model_folder(&src));

    // Load via the NXDB direct loader (rebuilds verified source bytes -> proven GGUF path).
    let nxdb_file =
        open_nxdb_model(&model_dir, &DirectLoadOptions::default()).expect("open_nxdb_model");
    assert!(nxdb_file.is_direct());
    let nxdb_engine = NexusEngine::from_direct_file(nxdb_file, None).expect("engine from nxdb");

    // Load the original GGUF the normal way for the reference logits.
    let gguf_engine = NexusEngine::load(&src, None).expect("engine from gguf");

    // Bit-identical logits: the NXDB rebuild is byte-identical to the source GGUF and the same
    // GGUF->Nexus direct loader is used, so tensor bytes and manifest are identical.
    let a = logits(&nxdb_engine, &TOKENS);
    let b = logits(&gguf_engine, &TOKENS);
    assert_eq!(
        a, b,
        "NXDB-loaded model must produce bit-identical logits to the source GGUF"
    );
}

#[test]
fn open_if_direct_accepts_nxdb_model_folder() {
    let s = Scratch::new("openif");
    let src = s.path().join("model.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let model_dir = s.path().join("model.nxdb");
    nexus_nxdb::model::import_gguf(&src, &model_dir).expect("import_gguf");

    // `open_if_direct` must recognise the folder and load it.
    let file = open_if_direct(&model_dir)
        .expect("open_if_direct")
        .expect("some nxdb model");
    let engine = NexusEngine::from_direct_file(file, None).expect("engine");
    let out = logits(&engine, &TOKENS);
    assert!(!out.is_empty());
    // Sanity: logits are finite numbers.
    assert!(out.iter().flat_map(|v| v.iter()).all(|x| x.is_finite()));
}

#[test]
fn non_model_folder_is_refused() {
    let s = Scratch::new("refuse");
    // A plain directory (no model.nxdbp) is not an NXDB model.
    let not_model = s.path().join("not-a-model");
    fs::create_dir_all(&not_model).unwrap();
    fs::write(not_model.join("notes.txt"), b"hello").unwrap();
    assert!(!is_nxdb_model_folder(&not_model));
    // open_if_direct should not claim it.
    let res = open_if_direct(&not_model).expect("open_if_direct");
    assert!(
        res.is_none(),
        "a random folder must not be treated as a model"
    );
    // open_nxdb_model must error (not panic / not read arbitrary files).
    let err = open_nxdb_model(&not_model, &DirectLoadOptions::default())
        .err()
        .expect("a non-model folder must be refused");
    let msg = err.to_string();
    assert!(!msg.is_empty());
}
