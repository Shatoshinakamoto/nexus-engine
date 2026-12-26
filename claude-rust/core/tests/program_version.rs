//! File: claude-rust/core/tests/program_version.rs
//!
//! Purpose: `nexus --version` and `nexus-develop --version` name the program, its version and the commit it was built
//! from, so that a test on a computer can be matched to a commit (NED-01).
//! Inputs: the two built programs (Cargo's CARGO_BIN_EXE). Outputs: test results.
//! Trust boundary: none; the programs get one fixed argument and read nothing.
//! Security: a build that cannot be told apart cannot be checked (NIST SP 800-53 CM-8, SI-7); the text is a version and
//! a commit only, no path or name of a person (CWE-200).
//! Dependencies: claude-rust-core.

use std::process::Command;

#[test]
fn the_programs_print_their_version_and_build() {
    for (name, exe) in [
        ("nexus", env!("CARGO_BIN_EXE_nexus")),
        ("nexus-develop", env!("CARGO_BIN_EXE_nexus-develop")),
    ] {
        let out = Command::new(exe).arg("--version").output().expect("start the program");
        assert!(out.status.success(), "{name}");
        // The installer packaging needs the name and a space at the start (scripts/package.mjs).
        let want = format!("{name} {} ({})", env!("CARGO_PKG_VERSION"), claude_rust_core::BUILD_ID);
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), want);
    }
}
