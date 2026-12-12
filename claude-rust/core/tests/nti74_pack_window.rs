//! File: claude-rust/core/tests/nti74_pack_window.rs
//!
//! Purpose: NTI-74 gate, second half (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): the Develop tab's Pack button
//! (`workspace.pack` -> `pack::pack_folder`) produces exactly the bytes `nexus pack FOLDER` prints, in Markdown and
//! XML, whole and signatures-only, on a real folder of this repository (crates/nexus-codescan) and on a folder with a
//! planted secret (redacted the same way in both).
//! Inputs: the built `nexus` binary (CARGO_BIN_EXE_nexus) and in-tree source. Outputs: test results.
//! Security: the comparison proves one code path, so the window cannot leak what the CLI redacts (CWE-200).
//! Dependencies: claude-rust-core.

use claude_rust_core::pack::{pack_folder, PackFormat};
use std::path::{Path, PathBuf};
use std::process::Command;

fn cli(folder: &Path, args: &[&str]) -> Vec<u8> {
    let out = Command::new(env!("CARGO_BIN_EXE_nexus"))
        .arg("pack")
        .arg(folder)
        .args(args)
        .env_remove("NEXUS_API_KEY")
        .output()
        .expect("run nexus pack");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

fn check(folder: &Path) {
    for (sig, fmt, args) in [
        (false, None, vec![]),
        (true, None, vec!["--signatures"]),
        (false, Some(PackFormat::Xml), vec!["--format", "xml"]),
        (true, Some(PackFormat::Xml), vec!["--signatures", "--format", "xml"]),
    ] {
        let (window, _) = pack_folder(folder, sig, fmt).expect("pack");
        assert_eq!(
            window.as_bytes(),
            cli(folder, &args).as_slice(),
            "{args:?} on {}",
            folder.display()
        );
    }
}

#[test]
fn window_pack_equals_the_command_line_on_this_repository() {
    let real = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../crates/nexus-codescan");
    check(&real.canonicalize().unwrap());
}

#[test]
fn window_pack_equals_the_command_line_with_a_planted_secret() {
    let d = std::env::temp_dir().join(format!("nti74-pack-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("src")).unwrap();
    // Split so secret scanners do not flag this test file itself.
    let key = concat!("AKIA", "IOSFODNN7", "EXAMPLE");
    std::fs::write(
        d.join("src/lib.rs"),
        format!("/// Doc.\npub fn f(\n    a: u8,\n) -> u8 {{\n    let k = \"{key}\";\n    a\n}}\n"),
    )
    .unwrap();
    std::fs::write(d.join(".env"), "TOKEN=x\n").unwrap();
    check(&d);
    let (text, _) = pack_folder(&d, false, None).unwrap();
    assert!(!text.contains(key), "secret redacted");
    let (sig, _) = pack_folder(&d, true, None).unwrap();
    assert!(sig.contains("pub fn f(\n    a: u8,\n) -> u8 { ... }"), "{sig}");
    let _ = std::fs::remove_dir_all(&d);
}
