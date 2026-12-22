// =============================================================================
// File: crates/nexus-runtime/tests/nxdb45_bundle_real.rs
// Purpose: NXDB-45 on REAL models (nexus-database plan row NXDB-45, "one store with at least 3 families answers each
//          family's test set like the separate stores; executor chosen correctly"). Three real GGUFs of three
//          families (qwen2 = Qwen2.5-0.5B-Instruct, llama = SmolLM2-135M-Instruct, granitehybrid = Granite 4.0 H
//          350M, a Mamba-2 / attention hybrid) are each imported into their own NXDB model folder (the separate
//          stores) and added to ONE bundle store (`nexus_nxdb::hetero::bundle_add`). Every family's test set (real
//          prompts through the model's own tokenizer, logits at every position) must give bit-identical logits and
//          the same greedy next tokens from the bundle member as from the separate store; `bundle_check` proves the
//          roots; the bundle's executor must be `mamba_hybrid` for the hybrid and `standard_proxy` for the others.
// Inputs:  NEXUS_REAL_QWEN2_GGUF, NEXUS_REAL_LLAMA_GGUF, NEXUS_REAL_GRANITEH_GGUF (paths to the GGUF files, from
//          scripts/real/fetch_models.py: qwen2.5-0.5b-instruct-gguf, smollm2-135m-instruct-gguf,
//          granite-4.0-h-350m-gguf; all Apache-2.0). Skipped when any is unset. Optional NEXUS_NXDB45_OUT (scratch).
// Security: weights are verified on every open (verify_digest); bundle copies are root-checked (NIST SI-7);
//          no prompt or output text is printed, only counts (CWE-532). CPU only (no GPU work).
// Dependencies: workspace crates only.
// =============================================================================

use nexus_nxdb::hetero::{bundle_add, bundle_check, Executor, Role};
use nexus_ollama::DirectLoadOptions;
use nexus_runtime::direct_load::open_nxdb_model;
use nexus_runtime::NexusEngine;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// One family's test set: short real prompts of different kinds.
const PROMPTS: [&str; 5] = [
    "The capital of France is",
    "def fibonacci(n):\n    \"\"\"Return the n-th Fibonacci number.\"\"\"\n",
    "Translate to German: The weather is nice today.",
    "Q: What is 12 times 7?\nA:",
    "List three primary colours:",
];

/// Logits at every position of every prompt, and the greedy next token after each prompt.
fn answers(dir: &Path) -> (Vec<Vec<f32>>, Vec<u32>) {
    let o = DirectLoadOptions {
        verify_digest: true,
        ..DirectLoadOptions::default()
    };
    let engine = NexusEngine::from_direct_file(open_nxdb_model(dir, &o).unwrap(), None).unwrap();
    let mut all = Vec::new();
    let mut next = Vec::new();
    for p in PROMPTS {
        let ids = engine.tokenizer().encode(p, true);
        assert!(!ids.is_empty() && ids.len() < 128, "prompt tokens");
        let mut st = engine.new_state().unwrap();
        let mut last = Vec::new();
        for (pos, &t) in ids.iter().enumerate() {
            last = engine.forward_token(t, pos, &mut st).unwrap();
            all.push(last.clone());
        }
        let arg = last
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .map(|(i, _)| i as u32)
            .unwrap();
        next.push(arg);
    }
    (all, next)
}

#[test]
fn three_family_bundle_answers_like_separate_stores() {
    let vars = [
        ("qwen2", "NEXUS_REAL_QWEN2_GGUF"),
        ("smollm2", "NEXUS_REAL_LLAMA_GGUF"),
        ("granite-h", "NEXUS_REAL_GRANITEH_GGUF"),
    ];
    let mut models = Vec::new();
    for (id, v) in vars {
        let Ok(p) = std::env::var(v) else {
            eprintln!("skipped: {v} not set");
            return;
        };
        models.push((id, PathBuf::from(p)));
    }
    let root = std::env::var("NEXUS_NXDB45_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_TARGET_TMPDIR")))
        .join(format!("nxdb45-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    // import_gguf creates the model folder itself but not its parent.
    std::fs::create_dir_all(root.join("separate")).unwrap();
    let store = root.join("bundle");

    // Separate stores first, then the same folders added to one bundle.
    for (id, gguf) in &models {
        let sep = root.join("separate").join(id);
        let t = Instant::now();
        nexus_nxdb::model::import_gguf(gguf, &sep).expect("import_gguf");
        let e = bundle_add(&store, id, &sep, Role::Base, None).expect("bundle_add");
        eprintln!(
            "{id}: family {}, executor {:?}, imported + bundled in {:.1} s",
            e.family,
            e.executor,
            t.elapsed().as_secs_f64()
        );
    }
    let entries = bundle_check(&store).expect("bundle_check proves every member root");
    assert_eq!(entries.len(), 3);
    let families: std::collections::BTreeSet<_> =
        entries.iter().map(|e| e.family.clone()).collect();
    assert_eq!(families.len(), 3, "three different families: {families:?}");
    for e in &entries {
        let want = if e.id == "granite-h" {
            Executor::MambaHybrid
        } else {
            Executor::StandardProxy
        };
        assert_eq!(e.executor, want, "executor for {}", e.id);
    }

    for (id, _) in &models {
        let t = Instant::now();
        let (a, na) = answers(&root.join("separate").join(id));
        let ta = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let (b, nb) = answers(&store.join(id));
        let tb = t.elapsed().as_secs_f64();
        let same = a.iter().zip(&b).filter(|(x, y)| x == y).count();
        eprintln!(
            "{id}: {} positions, {same} with bit-identical logits; next tokens equal {}/{}; separate {ta:.1} s, bundle {tb:.1} s",
            a.len(),
            na.iter().zip(&nb).filter(|(x, y)| x == y).count(),
            na.len()
        );
        assert_eq!(
            a, b,
            "{id}: logits differ between the bundle and the separate store"
        );
        assert_eq!(na, nb);
    }
    let _ = std::fs::remove_dir_all(&root);
    eprintln!("NXDB-45 real: PASS (3 families, every logit identical, executors right)");
}
