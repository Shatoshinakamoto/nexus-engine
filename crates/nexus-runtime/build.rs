// =============================================================================
// File: crates/nexus-runtime/build.rs
// Security: NIST SP 800-53 SI-7, CWE-78 (argument-list rc.exe invocation, no shell).
// Purpose: Gives nexus-runtime.exe a Windows version resource (product name "NEXUS Desktop", the app's version) so that
//          SignPath can sign it under its file metadata restrictions and Windows shows the right details. Does
//          nothing on other targets. Also names the Git commit the program is built from (scripts/build/build_id.rs).
// Inputs/Outputs, Security, Dependencies: see scripts/build/windows_version_resource.rs (shared with the other
//          service program; checked values only, rc.exe from an argument list, standard library only).
// =============================================================================

include!("../../scripts/build/windows_version_resource.rs");

include!("../../scripts/build/build_id.rs");

fn main() {
    nexus_build_id::emit();
    nexus_version_resource::embed("nexus-runtime", "NEXUS runtime service");
}
