// =============================================================================
// File: crates/nexus-proxy/build.rs
// Security: NIST SP 800-53 SI-7, CWE-78 (argument-list rc.exe invocation, no shell).
// Purpose: Gives nexus-proxy.exe a Windows version resource (product name "NEXUS Desktop", the app's version) so that
//          SignPath can sign it under its file metadata restrictions and Windows shows the right details. Does
//          nothing on other targets.
// Inputs/Outputs, Security, Dependencies: see scripts/build/windows_version_resource.rs (shared with the other
//          service program; checked values only, rc.exe from an argument list, standard library only).
// =============================================================================

include!("../../scripts/build/windows_version_resource.rs");

fn main() {
    nexus_version_resource::embed("nexus-proxy", "NEXUS proxy service");
}
