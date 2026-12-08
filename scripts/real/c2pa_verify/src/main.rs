//! nexus-c2pa-verify - TEST TOOLING (UNX-SEC-08).
//!
//! Purpose: verify the C2PA manifest of NEXUS output files with an implementation that is independent of the
//!   signer (encypher-c2pa, offline, telemetry off) and print one JSON line per file.
//! Usage: nexus-c2pa-verify <mime> <file>...
//! Output: {"file", "present", "integrity", "signature", "hard_binding", "validation_state", "trust", "codes"}.
//! Trust boundary: local files chosen by the tester; the library bounds its own parsing.
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        eprintln!("usage: nexus-c2pa-verify <mime> <file>...");
        return ExitCode::from(2);
    }
    let mime = &args[0];
    let mut bad = false;
    for f in &args[1..] {
        let data = match std::fs::read(f) {
            Ok(d) => d,
            Err(_) => {
                println!("{}", serde_json::json!({"file": f, "error": "unreadable"}));
                bad = true;
                continue;
            }
        };
        match encypher_c2pa::verify(&data, mime) {
            Ok(r) => {
                let v = serde_json::to_value(&r).unwrap_or_default();
                println!(
                    "{}",
                    serde_json::json!({
                        "file": f, "present": r.present, "integrity": r.integrity, "signature": r.signature,
                        "hard_binding": r.hard_binding, "validation_state": r.validation_state,
                        "trust": v.get("trust"), "results": v.get("validation_results"),
                    })
                );
            }
            Err(e) => {
                println!("{}", serde_json::json!({"file": f, "error": e.to_string()}));
                bad = true;
            }
        }
    }
    if bad { ExitCode::from(1) } else { ExitCode::SUCCESS }
}
