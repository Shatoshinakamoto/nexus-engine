//! File: claude-rust/core/tests/fqk_external_ide.rs
//!
//! Purpose: proves that a normal build of NEXUS shows no second IDE (plan rows FQK-4 and FQK-43). This test links the
//!          library the way a release does, without its `cfg(test)`, so it sees the real default.
//! Inputs:  a choice file that asks for Kairos. Outputs: pass or fail.
//! Security controls: NIST SP 800-53 CM-7 (least functionality), CWE-862 (a file cannot switch the feature on).
//! Dependencies: claude_rust_core, serde_json.

use claude_rust_core::{external_ide, ide_choice};

#[test]
fn a_normal_build_has_no_second_ide() {
    // The same test runs in a test build with the feature; there the switch exists.
    let expected = cfg!(feature = "experimental-external-ide");
    assert_eq!(external_ide::tile_allowed(), expected);

    let dir = std::env::temp_dir().join(format!("nexus-ide-gate-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(ide_choice::FILE), r#"{"version":1,"chosen":"kairos","showOther":true}"#).unwrap();
    let choice = ide_choice::load(&dir, external_ide::tile_allowed());
    let status = ide_choice::status(&choice, None, &dir, external_ide::tile_allowed(), false);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(choice.stored.chosen, if expected { "kairos" } else { "nexus-p2p-ide" });
    assert_eq!(status["tiles"].as_array().unwrap().len(), if expected { 2 } else { 1 });
    assert_eq!(status["othersAllowed"], expected);
}
