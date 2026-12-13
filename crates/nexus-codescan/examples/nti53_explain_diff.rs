//! File: crates/nexus-codescan/examples/nti53_explain_diff.rs
//!
//! Purpose: the NTI-53 study tool (docs/research/nti53-explain-layer-study.md), now a thin wrapper over the
//! library module `nexus_codescan::explain` (NTI-108, 2026-12-13). It prints the explain outline of a diff as
//! Markdown and, with `--json`, writes the marks in the format read by `scripts/research/nti53_mutation_check.py`.
//! The product command is `nexus explain` (claude-rust); this example stays for the study's mutation check.
//!
//! Usage: cargo run -p nexus-codescan --example nti53_explain_diff --release -- \
//!          --diff FILE.patch --root HEAD_TREE [--message FILE] [--json OUT.json] > outline.md
//!   FILE.patch   `git diff --unified=0 BASE HEAD` (the tool never runs git itself)
//!   HEAD_TREE    the checkout at HEAD (files are read to find the symbols around each changed line)
//!   --message    the commit message(s) of the range, plain text
//!   --json       optional machine-readable marks for the study's spot checks (created new, never overwritten)
//!
//! Inputs and trust boundaries: the diff, the tree and the message are untrusted data. Nothing is executed (no
//! git, no build: running git on an untrusted repository can execute filters, CWE-94). Path checks, caps and
//! Markdown escaping are in the library (CWE-22, CWE-59, CWE-400, CWE-116).
//!
//! Dependencies: nexus-codescan only.

use nexus_codescan::explain::{explain, DirTree, MAX_DIFF};
use std::fs;
use std::io::Read;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let get = |k: &str| {
        args.iter()
            .position(|a| a == k)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let (Some(diff_p), Some(root)) = (get("--diff"), get("--root")) else {
        eprintln!("usage: --diff FILE.patch --root HEAD_TREE [--message FILE] [--json OUT]");
        std::process::exit(2);
    };
    let mut raw = Vec::new();
    // SECURITY: read at most one byte past the cap so an oversized diff is refused, not loaded (CWE-400).
    let ok = fs::File::open(&diff_p)
        .and_then(|f| f.take(MAX_DIFF as u64 + 1).read_to_end(&mut raw))
        .is_ok();
    if !ok {
        eprintln!("cannot read the diff");
        std::process::exit(2);
    }
    let diff = String::from_utf8_lossy(&raw);
    let message = get("--message")
        .and_then(|m| fs::read_to_string(m).ok())
        .unwrap_or_default();
    let outline = match explain(&diff, &DirTree::new(root), &message) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    print!("{}", outline.to_markdown());
    if let Some(out) = get("--json") {
        // The study format: one object per symbol (handle, path, name, kind, start, end, lines, mark, tests).
        let esc = |x: &str| x.replace('\\', "\\\\").replace('"', "\\\"");
        let mut s = String::from("[\n");
        for (n, m) in outline.symbols.iter().enumerate() {
            s.push_str(&format!(
                "{{\"handle\":\"{}\",\"path\":\"{}\",\"name\":\"{}\",\"kind\":\"{}\",\"start\":{},\"end\":{},\"lines\":{},\"mark\":\"{}\",\"tests\":[{}]}}{}\n",
                esc(&m.handle), esc(&m.path), esc(&m.name), esc(&m.kind), m.start, m.end, m.lines, m.mark.as_str(),
                m.tests.iter().map(|t| format!("\"{}\"", esc(t))).collect::<Vec<_>>().join(","),
                if n + 1 < outline.symbols.len() { "," } else { "" }
            ));
        }
        s.push_str("]\n");
        // SECURITY: create_new so an existing file is never overwritten (CWE-73).
        let written = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out)
            .and_then(|mut f| std::io::Write::write_all(&mut f, s.as_bytes()));
        if written.is_err() {
            eprintln!("cannot write the JSON file (it must not exist yet)");
            std::process::exit(2);
        }
    }
}
