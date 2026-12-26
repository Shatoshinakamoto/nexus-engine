// =============================================================================
// File: crates/nexus-runtime/tests/composite_text_model.rs
// Scope: RRB-013 (docs/qa/real-run/bug-ledger.md): the runtime loads the `.nexus` text model packed in a `.nxm` v2.1
//        composite, in place.
// Purpose: on a deterministic synthetic model
//            - a composite answers exactly like the `.nexus` file that was packed into it;
//            - a changed byte in the packed model, two packed models, or none are refused with a reason;
//            - a licence pool cannot leave out the packed model that would run.
// Trust boundaries: every file is built here in a private temporary folder; no network.
// Security controls exercised: CWE-345 (packed bytes are hashed before use), CWE-754 (no guess between two models),
//          CWE-863 (an excluded part never runs).
// Dependencies: nexus_runtime, nexus_ollama (synthetic fixtures, composite writer).
// =============================================================================

use nexus_ollama::composite_v21::{
    add_v1_passthrough, create_composite, open_composite, runnable_component, ComponentStore,
};
use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::licence_gate::{check_pool_exclude, POOL_MISMATCH};
use nexus_runtime::{GenParams, NexusEngine};
use std::path::{Path, PathBuf};

/// A private folder with a compiled synthetic model and a composite that packs it as `text`.
struct Fixture {
    dir: PathBuf,
    model: PathBuf,
    composite: PathBuf,
    store: ComponentStore,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rrb013_{label}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (source, model) = (dir.join("s.gguf"), dir.join("m.nexus"));
        build_synthetic_transformer_gguf(&source).unwrap();
        compile(&source, &model, QuantPolicy::F16);
        let store = ComponentStore::open(dir.join("store")).unwrap();
        let composite = dir.join("c.nxm");
        create_composite(
            &composite,
            "01234567-89ab-4cde-8f01-0000000000a1",
            vec![],
            vec![],
            vec![],
            serde_json::json!({"schema_version": 1}),
            &store,
            None,
        )
        .unwrap();
        Self {
            dir,
            model,
            composite,
            store,
        }
    }

    fn pack(&self, model: &Path, id: &str) {
        add_v1_passthrough(&self.composite, model, id, &self.store, None).unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn compile(source: &Path, out: &Path, policy: QuantPolicy) {
    let options = CompileOptions {
        policy,
        group_size: 32,
        verify_digest: false,
    };
    compile_gguf(source, out, &options).unwrap();
}

/// Greedy ids for a fixed prompt.
fn answer(engine: &NexusEngine) -> Vec<u32> {
    let params = GenParams {
        max_tokens: 16,
        temperature: 0.0,
        ..GenParams::default()
    };
    let mut ids = Vec::new();
    engine
        .generate("the cat sat on the mat", &params, |id, _| {
            ids.push(id);
            true
        })
        .unwrap();
    ids
}

fn refusal(path: &Path) -> String {
    match NexusEngine::load(path, None) {
        Ok(_) => panic!("the file must be refused"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn a_composite_answers_like_the_model_packed_in_it() {
    let f = Fixture::new("same");
    // A composite without a text model still says that it has none.
    assert!(refusal(&f.composite).contains("without compiled text-generation weights"));
    f.pack(&f.model, "text");
    let alone = answer(&NexusEngine::load(&f.model, None).unwrap());
    let packed = answer(&NexusEngine::load(&f.composite, None).unwrap());
    assert!(!alone.is_empty());
    assert_eq!(alone, packed);
}

#[test]
fn a_changed_or_ambiguous_composite_is_refused() {
    let f = Fixture::new("bad");
    f.pack(&f.model, "text");
    // Flip one byte in the last tensor bytes of the packed model.
    let opened = open_composite(&f.composite).unwrap();
    let (_, location) = runnable_component(&opened).unwrap().unwrap();
    let number = |v: &Option<String>| v.as_deref().unwrap().parse::<usize>().unwrap();
    let at = number(&location.offset) + number(&location.byte_len) - 1;
    let mut bytes = std::fs::read(&f.composite).unwrap();
    bytes[at] ^= 1;
    let changed = f.dir.join("changed.nxm");
    std::fs::write(&changed, bytes).unwrap();
    assert!(refusal(&changed).contains("component text"));
    // Two packed models: the runtime does not choose.
    let second = f.dir.join("m2.nexus");
    compile(&f.dir.join("s.gguf"), &second, QuantPolicy::Q8_0);
    f.pack(&second, "text-2");
    assert!(refusal(&f.composite).contains("more than one"));
}

#[test]
fn a_licence_pool_cannot_leave_out_the_model_that_runs() {
    let f = Fixture::new("pool");
    f.pack(&f.model, "text");
    let exclude = vec!["text".to_string()];
    assert_eq!(
        check_pool_exclude(Some(&f.composite), &exclude),
        Err(POOL_MISMATCH)
    );
    assert_eq!(check_pool_exclude(Some(&f.composite), &[]), Ok(()));
}
