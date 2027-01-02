// =============================================================================
// File: crates/nexus-runtime/build.rs
// Security: NIST SP 800-53 SI-7, CWE-78 (argument-list rc.exe invocation, no shell).
// Purpose: Gives nexus-runtime.exe a Windows version resource (product name "NEXUS Desktop", the app's version) so that
//          SignPath can sign it under its file metadata restrictions and Windows shows the right details. Does
//          nothing on other targets.
// Inputs/Outputs, Security, Dependencies: see scripts/build/windows_version_resource.rs (shared with the other
//          service program; checked values only, rc.exe from an argument list, standard library only).
// =============================================================================

include!("../../scripts/build/windows_version_resource.rs");

fn emit_build_id() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let repo_root = std::path::Path::new(&manifest_dir).join("../..");
    let git_head = repo_root.join(".git/HEAD");
    if git_head.exists() {
        println!("cargo:rerun-if-changed={}", git_head.display());
        if let Ok(head) = std::fs::read_to_string(&git_head) {
            if let Some(r) = head.trim().strip_prefix("ref: ") {
                let ref_path = repo_root.join(".git").join(r);
                if ref_path.exists() {
                    println!("cargo:rerun-if-changed={}", ref_path.display());
                }
            }
        }
    }
    let build_id = std::process::Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .current_dir(&repo_root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=NEXUS_BUILD_ID={build_id}");
}

fn main() {
    emit_build_id();
    nexus_version_resource::embed("nexus-runtime", "NEXUS runtime service");
}
