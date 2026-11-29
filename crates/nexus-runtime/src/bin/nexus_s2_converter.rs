// =============================================================================
// File: crates/nexus-runtime/src/bin/nexus_s2_converter.rs
// Purpose: The small stand-alone converter binary the S2 sandbox starts by
//          default (`nexus-s2-converter[.exe]`, mock audit MA-10). It holds
//          only the PyTorch-to-safetensors converter, so its import table has
//          no GUI or graphics DLLs (USER32, GDI32, OPENGL32). The full
//          `nexus-runtime.exe` imports those, and their start-up code fails
//          inside the Windows AppContainer + Job Object profile
//          (STATUS_DLL_INIT_FAILED, 0xC0000142, seen on the owner's PC).
// Inputs:  argv must be exactly `[prog, --sandboxed-converter-v1]`; stdin =
//          the S2 file; stdout = the safetensors output (see torch_convert.rs).
// Trust boundary: runs only inside the sandbox; reads attacker-controlled bytes.
// Security controls: fixed argv protocol (CWE-78, CWE-88): anything else is
//          refused with exit code 64 and no input is read (`--version` only prints the
//          version, for the packager); no threads, no
//          network code; the parser's controls are in torch_convert.rs.
// Dependencies: the nexus-runtime library's `torch_convert` module only.
// =============================================================================

use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args_os();
    let _ = args.next();
    // SECURITY: exactly the protocol flag; no other argument is ever honoured.
    match (args.next(), args.next()) {
        (Some(flag), None) if flag == nexus_runtime::torch_convert::PROTOCOL_FLAG => {
            ExitCode::from(nexus_runtime::torch_convert::run_converter_main() as u8)
        }
        // The packager checks every shipped program with `--version` (claude-rust/scripts/package.mjs).
        (Some(flag), None) if flag == "--version" => {
            println!("nexus-s2-converter {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: nexus-s2-converter --sandboxed-converter-v1 < input > output (started by the S2 sandbox)");
            ExitCode::from(64)
        }
    }
}
