// =============================================================================
// File: scripts/build/build_id.rs
// Purpose: Shared build-script code that gives a program the short Git commit it was built from, as the compile-time
//          variable NEXUS_BUILD_ID. `--version` prints it and `GET /health` answers it as `build`, so a bug report
//          names the exact source. Included with `include!` by crates/nexus-proxy/build.rs and
//          crates/nexus-runtime/build.rs.
// Inputs: NEXUS_BUILD_COMMIT (optional; for builds without a Git folder, such as a container image), else
//         `git rev-parse` in the repository.
// Outputs: `cargo:rustc-env=NEXUS_BUILD_ID=<7 to 40 hex digits, or "unknown">`. It names the last commit only: changes
//          that were not committed are not visible in it.
// Security: only hexadecimal text is passed on, so an environment value cannot add another Cargo instruction (CWE-20,
//           CWE-93); git runs from an argument list, never through a shell (CWE-78). A commit of a public repository
//           is not a secret. NIST SP 800-53 SI-7, CM-8.
// Dependencies: the Rust standard library only.
// =============================================================================

mod nexus_build_id {
    use std::path::Path;
    use std::process::Command;

    /// A Git commit id: 7 to 40 hexadecimal digits, shortened to 12. Anything else is `None`.
    fn commit(text: &str) -> Option<String> {
        let t = text.trim();
        ((7..=40).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| t[..t.len().min(12)].to_ascii_lowercase())
    }

    /// Sets NEXUS_BUILD_ID for the crate that is being built. Never fails: without a commit the value is "unknown".
    pub fn emit() {
        let root = Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default()).join("../..");
        println!("cargo:rerun-if-env-changed=NEXUS_BUILD_COMMIT");
        // Build again after a commit or a checkout.
        let head = root.join(".git/HEAD");
        if let Ok(text) = std::fs::read_to_string(&head) {
            println!("cargo:rerun-if-changed={}", head.display());
            if let Some(name) = text.trim().strip_prefix("ref: ") {
                let branch = root.join(".git").join(name);
                if branch.exists() {
                    println!("cargo:rerun-if-changed={}", branch.display());
                }
            }
        }
        let id = std::env::var("NEXUS_BUILD_COMMIT")
            .ok()
            .and_then(|v| commit(&v))
            .or_else(|| {
                let out = Command::new("git")
                    .args(["rev-parse", "HEAD"])
                    .current_dir(&root)
                    .output()
                    .ok()?;
                out.status
                    .success()
                    .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
                    .and_then(|v| commit(&v))
            })
            .unwrap_or_else(|| "unknown".to_string());
        println!("cargo:rustc-env=NEXUS_BUILD_ID={id}");
    }
}
