// =============================================================================
// File: crates/nexus-runtime/tests/cli_paths_and_version.rs
// Purpose: runs the real `nexus-runtime` program: `grow-scan` takes a relative folder, and `--version` names the build.
// Inputs / trust boundaries: a new temporary folder with one file that is not a model. No network, no model load.
// Security: CWE-22 (the reader below still gets full paths without `..` only), NIST SP 800-53 CM-8 (named builds).
// Dependencies: std, serde_json; the program under test (built by Cargo).
// =============================================================================

use std::process::Command;

#[test]
fn grow_scan_reads_a_relative_folder() {
    let dir = std::env::temp_dir().join(format!("nexus-grow-scan-rel-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("bad.gguf"), b"not a model").unwrap();
    for (folder, named) in [(".", ""), ("..", "sub")] {
        let out = Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
            .args(["grow-scan", folder])
            .current_dir(dir.join(named))
            .output()
            .unwrap();
        assert!(out.status.success());
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        // The file was opened: the reason is its content, not its path.
        assert_eq!(v["skipped"][0]["reason"], "not a readable GGUF file", "{v}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn version_names_the_build() {
    let out = Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .arg("--version")
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let build = text
        .trim()
        .rsplit_once('(')
        .unwrap()
        .1
        .trim_end_matches(')');
    assert!(
        build == "unknown"
            || ((7..=12).contains(&build.len()) && build.bytes().all(|b| b.is_ascii_hexdigit())),
        "{text}"
    );
}
