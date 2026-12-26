//! File: claude-rust/core/tests/settings_version.rs
//!
//! Purpose: `nexus-settings --version` answers like the other programs of the installer (it said "needs a value").
//! Inputs: one fixed command line. Security: no settings are read, no network (NIST SP 800-53 CM-8, CWE-20).
//! Dependencies: std; the program under test (built by Cargo).

use std::process::Command;

#[test]
fn settings_names_its_version_and_build() {
    for flag in ["--version", "-V"] {
        let out = Command::new(env!("CARGO_BIN_EXE_nexus-settings")).arg(flag).output().unwrap();
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            text.trim(),
            format!("nexus-settings {} ({})", env!("CARGO_PKG_VERSION"), claude_rust_core::BUILD_ID)
        );
    }
}
