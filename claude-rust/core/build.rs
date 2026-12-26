// Emits NEXUS_BUILD_ID (the first 12 characters of the Git commit) for `claude_rust_core::BUILD_ID`. The app shows it
// behind its version (Help, support bundle), and `nexus --version` and `nexus-develop --version` print it (NED-01).
// It names the last commit only: changes that were not committed are not visible in it.
fn main() {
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
