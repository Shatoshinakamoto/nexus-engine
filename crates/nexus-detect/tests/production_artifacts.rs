// =============================================================================
// Test: crates/nexus-detect/tests/production_artifacts.rs
// Security: NIST SP 800-53 SI-10, CWE-502, CWE-22 (metadata-only fixture scan; S2 pickle files never opened).
// Purpose: `UNX-FMT-18` — the production-artefact recogniser over the
//          committed fixtures in `tests/fixtures/unx-production/`. Every
//          kind gets a test file, a role and a safety class; the pickle
//          members are S2 and are never opened: the recogniser takes name +
//          size pairs only, so no byte of any fixture is read here.
// Dependencies: `nexus_detect` (production_artifacts, acquire), std.
// =============================================================================

use nexus_detect::production_artifacts::recognize_artefacts;
use nexus_detect::registry::SafetyClass;
use std::path::PathBuf;

fn fixture_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/unx-production")
}

/// Walks the fixture tree into `(relative path, len)` pairs — the same shape
/// the bounded scan produces — without reading any file content.
fn scan_fixtures() -> Vec<(PathBuf, u64)> {
    let root = fixture_root();
    let mut out = Vec::new();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("fixture dir readable") {
            let entry = entry.expect("entry readable");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let len = entry.metadata().expect("metadata readable").len();
                let rel = path
                    .strip_prefix(&root)
                    .expect("fixture stays inside the root")
                    .to_path_buf();
                out.push((rel, len));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn every_kind_is_recognized_from_the_fixture_tree() {
    let scan = scan_fixtures();
    // The recogniser never opens files: it gets names and sizes only.
    let out = recognize_artefacts(&scan);

    // The RVC voice pair: weights pickle + faiss index, S2.
    let rvc = out
        .iter()
        .find(|a| a.kind == "rvc-voice-pair")
        .expect("the RVC fixture pair is recognized");
    assert_eq!(rvc.role, "voice-conversion");
    assert_eq!(rvc.safety_class, SafetyClass::S2);
    assert_eq!(
        rvc.members,
        vec!["rvc-voice/rvc-voice.index", "rvc-voice/rvc-voice.pth"]
    );
    assert!(rvc.guidance.contains("never opened"));

    // The trainer checkpoint folder: optimizer/scheduler/rng pickles, S2.
    let ckpt = out
        .iter()
        .find(|a| a.kind == "trainer-checkpoint")
        .expect("the trainer checkpoint fixture is recognized");
    assert_eq!(ckpt.role, "training-checkpoint");
    assert_eq!(ckpt.safety_class, SafetyClass::S2);
    assert!(ckpt
        .members
        .iter()
        .any(|m| m.ends_with("checkpoint-150/optimizer.pt")));
    assert!(ckpt
        .members
        .iter()
        .any(|m| m.ends_with("checkpoint-150/trainer_state.json")));
    assert!(ckpt.guidance.contains("never opened in a trusted process"));

    // Nothing else is reported (SOURCES.json is not an artefact).
    assert_eq!(out.len(), 2, "exactly the two fixture kinds: {:?}", out);
}

#[test]
fn no_fixture_byte_is_ever_read_by_the_recogniser() {
    // The recogniser's signature takes `&[(PathBuf, u64)]`: name + size
    // pairs. This test walks the fixture tree the same way, so the scan
    // proves recognition works with zero content reads — even the synthetic
    // pickle shapes inside the fixtures are never parsed here.
    let scan = scan_fixtures();
    assert!(scan.iter().all(|(p, _)| p.is_relative()));
    let _ = recognize_artefacts(&scan);
}
