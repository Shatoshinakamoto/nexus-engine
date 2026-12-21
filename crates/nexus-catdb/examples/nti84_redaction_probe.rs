//! File: crates/nexus-catdb/examples/nti84_redaction_probe.rs
//!
//! Purpose: NTI-84 measurement aid. Reads planted secrets (one per line, `name<TAB>text-with-secret<TAB>secret`)
//! from stdin and prints, per line, whether the `nexus pack` redactor alone and the importer's redaction
//! (`transcripts::redact_text` = pack redactor + catdb scrubber) remove the secret. Prints names only, never the
//! secret. Test-only tool; not shipped.
//!
//! Dependencies: nexus-catdb, nexus-redact.
//!
//! Security: developer probe/benchmark, never shipped or exposed to untrusted input (NIST SP 800-218 PW.8 test tooling).

use std::io::BufRead;

fn main() {
    let (mut pack_left, mut both_left, mut n) = (0, 0, 0);
    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        let parts: Vec<&str> = line.splitn(3, '\t').collect();
        if parts.len() != 3 {
            continue;
        }
        n += 1;
        let (name, text, secret) = (parts[0], parts[1], parts[2]);
        let pack = nexus_redact::redact_counted(text).0.contains(secret);
        let both = nexus_catdb::transcripts::redact_text(text)
            .0
            .contains(secret);
        pack_left += usize::from(pack);
        both_left += usize::from(both);
        println!("{name}\tpack_leaks={pack}\timporter_leaks={both}");
    }
    println!("TOTAL {n}\tpack_leaks={pack_left}\timporter_leaks={both_left}");
}
