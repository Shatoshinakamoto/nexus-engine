// =============================================================================
// File: crates/nexus-runtime/src/toolchain_catalog.rs
// Purpose: Opt-in Phase 1 Blood & FTLC toolchain catalog plus dual-compiler
//          release gate (docs/standards/BLOOD-FTLC-AGENT-WORKFLOW-AND-INTEGRATION-PLAN.md).
// Security controls:
//   - CCR-2: every descriptor sets `default_enabled = false` and
//     `silent_download_allowed = false`.
//   - CWE-754 / Dual-compiler safety: `ftlc-dev-check` and `blood-check-exp`
//     have `release_compiler_allowed = false` and emit attestation label
//     `"dev-check-only"`.
//   - anomalyco/blood#4980 autofix review warning carried explicitly.
//   - NIST SP 800-53 CM-7 / SA-11; OWASP ASVS L2 V14.2.
// Dependencies: `serde`, `thiserror` (workspace pins only).
// =============================================================================

//! Opt-in Blood/FTLC developer toolchain descriptors and dual-compiler release gate.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned when validating a release compiler choice.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ToolchainError {
    #[error("unknown toolchain id: {0}")]
    Unknown(String),
    #[error("toolchain {id} is forbidden for production release builds (use {fallback})")]
    ReleaseBlocked { id: String, fallback: &'static str },
}

/// Declarative descriptor for one opt-in developer or peer sandbox toolchain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ToolchainDescriptor {
    pub id: &'static str,
    pub title: &'static str,
    pub license: &'static str,
    pub default_enabled: bool,
    pub silent_download_allowed: bool,
    pub dev_check_only: bool,
    pub release_compiler_allowed: bool,
    pub experimental_on_windows: bool,
    pub peer_capability_tag: &'static str,
    pub attestation_label: &'static str,
    pub warnings: &'static [&'static str],
}

/// Verdict returned by [`check_release_compiler`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseCompilerVerdict {
    pub toolchain_id: String,
    pub release_compiler_allowed: bool,
    pub attestation_label: String,
    pub recommended_fallback: String,
    pub warnings: Vec<String>,
}

const BLOOD_WARNINGS: &[&str] = &[
    "Windows support is experimental; keep Rust/Go/TS/Python core runtimes until benchmarks prove parity.",
    "Always inspect `blood lint --fix` diffs (see anomalyco/blood#4980).",
    "Fast ~200 ms checks do not imply faster cold/full native builds.",
];

const FTLC_WARNINGS: &[&str] = &[
    "Strictly dev-check-only: never ship production binaries compiled by FTLC (~8% avg runtime regression, -31% worst case in Lemire benchmarks).",
    "Always build final signed release artifacts with clang-gcc-msvc.",
];

const TOOLCHAINS: &[ToolchainDescriptor] = &[
    ToolchainDescriptor {
        id: "blood-check-exp",
        title: "Blood Incremental Checker (Experimental)",
        license: "MIT",
        default_enabled: false,
        silent_download_allowed: false,
        dev_check_only: true,
        release_compiler_allowed: false,
        experimental_on_windows: true,
        peer_capability_tag: "toolchain:blood-check-exp",
        attestation_label: "dev-check-only",
        warnings: BLOOD_WARNINGS,
    },
    ToolchainDescriptor {
        id: "ftlc-dev-check",
        title: "FTLC C/C++ Fast Dev Checker (Dual-Compiler Loop)",
        license: "MIT-with-runtime-exception",
        default_enabled: false,
        silent_download_allowed: false,
        dev_check_only: true,
        release_compiler_allowed: false,
        experimental_on_windows: true,
        peer_capability_tag: "toolchain:ftlc-check-dev",
        attestation_label: "dev-check-only",
        warnings: FTLC_WARNINGS,
    },
    ToolchainDescriptor {
        id: "rust-cargo",
        title: "Rust / Cargo (Release Toolchain)",
        license: "MIT-OR-Apache-2.0",
        default_enabled: false,
        silent_download_allowed: false,
        dev_check_only: false,
        release_compiler_allowed: true,
        experimental_on_windows: false,
        peer_capability_tag: "toolchain:rust-cargo",
        attestation_label: "release-eligible",
        warnings: &[],
    },
    ToolchainDescriptor {
        id: "go-toolchain",
        title: "Go Compiler & Vet (Release Toolchain)",
        license: "BSD-3-Clause",
        default_enabled: false,
        silent_download_allowed: false,
        dev_check_only: false,
        release_compiler_allowed: true,
        experimental_on_windows: false,
        peer_capability_tag: "toolchain:go",
        attestation_label: "release-eligible",
        warnings: &[],
    },
    ToolchainDescriptor {
        id: "clang-gcc-msvc",
        title: "Clang / GCC / MSVC (C/C++ Release Toolchain)",
        license: "Various-System",
        default_enabled: false,
        silent_download_allowed: false,
        dev_check_only: false,
        release_compiler_allowed: true,
        experimental_on_windows: false,
        peer_capability_tag: "toolchain:cpp-release",
        attestation_label: "release-eligible",
        warnings: &[],
    },
    ToolchainDescriptor {
        id: "node-ts",
        title: "Node.js / TypeScript (tsc --noEmit)",
        license: "MIT-AND-Apache-2.0",
        default_enabled: false,
        silent_download_allowed: false,
        dev_check_only: false,
        release_compiler_allowed: true,
        experimental_on_windows: false,
        peer_capability_tag: "toolchain:node-ts",
        attestation_label: "release-eligible",
        warnings: &[],
    },
    ToolchainDescriptor {
        id: "python-uv",
        title: "Python / uv / pytest",
        license: "PSF-AND-MIT-OR-Apache-2.0",
        default_enabled: false,
        silent_download_allowed: false,
        dev_check_only: false,
        release_compiler_allowed: true,
        experimental_on_windows: false,
        peer_capability_tag: "toolchain:python-uv",
        attestation_label: "release-eligible",
        warnings: &[],
    },
];

/// Returns all 7 curated opt-in toolchain descriptors.
#[must_use]
pub fn default_toolchains() -> &'static [ToolchainDescriptor] {
    TOOLCHAINS
}

/// Looks up one toolchain by case-insensitive ID.
#[must_use]
pub fn find_toolchain(id: &str) -> Option<&'static ToolchainDescriptor> {
    let norm = id.trim().to_ascii_lowercase();
    TOOLCHAINS.iter().find(|t| t.id == norm)
}

/// Fails closed if a dev-check-only toolchain is requested for production release builds.
pub fn check_release_compiler(id: &str) -> Result<ReleaseCompilerVerdict, ToolchainError> {
    let Some(tc) = find_toolchain(id) else {
        return Err(ToolchainError::Unknown(id.to_string()));
    };
    if !tc.release_compiler_allowed {
        let fallback = if tc.id == "ftlc-dev-check" {
            "clang-gcc-msvc"
        } else {
            "rust-cargo"
        };
        return Err(ToolchainError::ReleaseBlocked {
            id: tc.id.to_string(),
            fallback,
        });
    }
    Ok(ReleaseCompilerVerdict {
        toolchain_id: tc.id.to_string(),
        release_compiler_allowed: true,
        attestation_label: tc.attestation_label.to_string(),
        recommended_fallback: String::new(),
        warnings: tc.warnings.iter().map(|s| (*s).to_string()).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_deny_by_default_and_blocks_dev_only_release_compilers() {
        assert_eq!(default_toolchains().len(), 7);
        for tc in default_toolchains() {
            assert!(!tc.default_enabled);
            assert!(!tc.silent_download_allowed);
        }
        assert_eq!(
            check_release_compiler("ftlc-dev-check"),
            Err(ToolchainError::ReleaseBlocked {
                id: "ftlc-dev-check".into(),
                fallback: "clang-gcc-msvc",
            })
        );
        assert_eq!(
            check_release_compiler("blood-check-exp"),
            Err(ToolchainError::ReleaseBlocked {
                id: "blood-check-exp".into(),
                fallback: "rust-cargo",
            })
        );
        assert!(
            check_release_compiler("rust-cargo")
                .unwrap()
                .release_compiler_allowed
        );
    }
}
