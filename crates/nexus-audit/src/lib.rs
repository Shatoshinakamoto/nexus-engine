//! File: crates/nexus-audit/src/lib.rs
//!
//! Purpose: security audits of a person's own projects, whatever they are made of (roadmap rows AUDIT-SEC-05..12,
//! docs/roadmap/ANY-PROJECT-AUDIT-PLAN.md). The flow is profile -> plan -> approve -> run -> report:
//! - [`catalog`]: 50 project types, the tools for each and the built-in rules, read from one JSON file that
//!   nexus-p2p-network carries byte for byte;
//! - [`profile`]: which types a folder contains (reads file names and small parts of files, runs nothing);
//! - [`plan`]: the steps, their isolation, why a step is skipped, and the digest an approval is bound to;
//! - [`builtin`]: checks written in Rust that need no installed tool;
//! - [`sandbox`]: runs a scanner in bubblewrap, Podman or Docker, never directly on the computer;
//! - [`kernel`]: applies, builds and boots Linux kernel patches in a virtual machine without a network;
//! - [`parse`] and [`report`]: findings, SARIF, Markdown, comparison with an earlier run;
//! - [`run`]: executes a plan and keeps a hash-chained record.
//!
//! Security: the project under audit is untrusted input (CWE-20). It is mounted read-only, scanners get no network,
//! no credentials and an empty environment (CWE-250, CWE-522, NIST AC-6, SC-7, SC-39). Steps that run the project's
//! own code wait for a person's approval that is bound to the exact plan and works once (NIST AC-3).
//! There is no attack, exploit, phishing, persistence or evasion capability here, on purpose.
//! Dependencies: serde, serde_json, sha2, hex, regex, nexus-redact (all already in the workspace).

#![forbid(unsafe_code)]

pub mod approval;
pub mod builtin;
pub mod catalog;
pub mod kernel;
pub mod parse;
pub mod plan;
pub mod profile;
pub mod report;
pub mod run;
pub mod sandbox;

use sha2::{Digest, Sha256};

/// SHA-256 of `data` as lower-case hex.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// One line of printable text, at most `max` characters: scanner output and file names are untrusted and end up in
/// terminals, logs and web pages (CWE-117, CWE-150). Direction-changing characters are dropped too.
pub fn clean(s: &str, max: usize) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .filter(
            |c| !matches!(*c as u32, 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2069 | 0xFEFF),
        )
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Seconds since 1970 (0 when the clock is before that).
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
