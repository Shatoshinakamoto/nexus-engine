// =============================================================================
// File: crates/nexus-detect/tests/scan_and_sniff.rs
// Purpose: End-to-end check of stages 0 and 1 together (`UNX-DET-01`,
//          `UNX-DET-02`): scan an approved folder, open each file through the
//          confinement check, sniff it, and confirm that nothing outside the root
//          is read and that no report carries an absolute path.
// Inputs:  Fixture files written to a scratch folder by the test itself.
// Outputs: Test pass/fail only.
// Security controls exercised: CWE-22/CWE-59 (escaping links), CWE-200 (no local
//          paths in reports), UNX-SR-02 (renamed files flagged).
// Dependencies: this crate and the standard library.
// =============================================================================

use nexus_detect::acquire::{scan_root, ApprovedRoot, Limits};
use nexus_detect::registry::{FormatRegistry, SafetyClass};
use nexus_detect::sniff::sniff_file;
use std::fs;
use std::path::PathBuf;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn scan_then_sniff_a_models_folder() {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nexus_detect_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let s = Scratch(base.clone());
    let root_dir = s.0.join("models");
    fs::create_dir_all(root_dir.join("text")).unwrap();

    let mut gguf = b"GGUF\x03\x00\x00\x00".to_vec();
    gguf.resize(1024, 0);
    fs::write(root_dir.join("text/llm.gguf"), &gguf).unwrap();
    // A pickle renamed to .safetensors.
    fs::write(
        root_dir.join("text/renamed.safetensors"),
        b"\x80\x04\x95\x05\x00\x00\x00\x00\x00\x00\x00}\x94.",
    )
    .unwrap();
    fs::write(root_dir.join("notes.txt"), b"plain text").unwrap();
    // A secret outside the root, reachable only through an escaping link.
    fs::write(s.0.join("secret.gguf"), &gguf).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(s.0.join("secret.gguf"), root_dir.join("link.gguf")).unwrap();

    let root = ApprovedRoot::new(&root_dir).unwrap();
    let limits = Limits::default();
    let reg = FormatRegistry::builtin();
    let scan = scan_root(&root, &limits).unwrap();

    let mut seen = Vec::new();
    for entry in &scan.files {
        let mut f = root.open(&entry.relative, &limits).unwrap();
        let report = sniff_file(&mut f, reg, &limits).unwrap();
        let json = serde_json::to_string(&report).unwrap();
        // SECURITY: no absolute path of this machine in any report (CWE-200, UNX-SR-11).
        assert!(!json.contains(&*base.to_string_lossy()), "{json}");
        seen.push((entry.relative.clone(), report));
    }
    let names: Vec<_> = seen.iter().map(|(p, _)| p.clone()).collect();
    assert_eq!(
        names,
        vec![
            PathBuf::from("notes.txt"),
            PathBuf::from("text/llm.gguf"),
            PathBuf::from("text/renamed.safetensors")
        ],
        "the escaping link is not listed"
    );
    let renamed = &seen[2].1;
    assert!(renamed.extension_mismatch);
    assert_eq!(renamed.safety_class, Some(SafetyClass::S2));
    assert_eq!(seen[1].1.format.as_deref(), Some("gguf"));
    assert_eq!(seen[0].1.format, None);
    #[cfg(unix)]
    assert!(root.open("link.gguf", &limits).is_err());
}
