//! File: claude-rust/core/tests/nti81_command_risk_gate.rs
//!
//! Purpose: NTI-81 measured gate (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). Replays a labelled set of
//! argument lists through the real NEXUS command checks and writes one verdict line per case, so
//! `scripts/research/nti81_command_risk_gate.py` can score detection of destructive commands and false asks on
//! everyday commands. The test is `#[ignore]`d: it runs only when the gate script (or a person) sets
//! `NEXUS_NTI81_CASES` (input JSON Lines: `{"id": "...", "argv": ["..."], "root": "optional folder"}`) and
//! `NEXUS_NTI81_REPORT` (output path, must not exist yet). With `root`, the case is also judged with the project
//! folder known (`command_risk_in`, NTI-85), which only looks at whether names exist there.
//!
//! Inputs and trust boundaries: the cases file is local test data built by the gate script from HistoryTest
//! command records and a pinned third-party fixture; it is parsed as bounded JSON (at most 100,000 cases, lines of
//! at most 64 KiB, argv of at most 64 parts) and nothing in it is ever run: the checks are pure functions.
//! Output: JSON Lines `{"id", "tier", "family", "tier_folder", "family_folder", "program", "bypass"}` written with
//! create-new (never overwrites a file; CWE-73). Security: test tooling only; reads no secrets and starts no process.
//! Dependencies: serde_json; claude-rust-core (command_risk, develop).

use std::io::{BufRead, BufReader, Write};

use claude_rust_core::command_risk::{command_risk, command_risk_in, CommandRisk};
use claude_rust_core::develop::{bypass_refusal, program_refusal};
use serde_json::{json, Value};

/// Most cases read from one file (CWE-400).
const MAX_CASES: usize = 100_000;
/// Longest input line, bytes (CWE-400).
const MAX_LINE: usize = 64 * 1024;

/// The tier as the report's word.
fn tier_name(r: CommandRisk) -> &'static str {
    match r {
        CommandRisk::Normal => "normal",
        CommandRisk::Destructive(_) => "destructive",
        CommandRisk::Catastrophic(_) => "catastrophic",
    }
}

#[test]
#[ignore = "NTI-81 gate: run by scripts/research/nti81_command_risk_gate.py"]
fn gate_replay() {
    let (Ok(cases), Ok(report)) = (std::env::var("NEXUS_NTI81_CASES"), std::env::var("NEXUS_NTI81_REPORT")) else {
        eprintln!("set NEXUS_NTI81_CASES and NEXUS_NTI81_REPORT to run the NTI-81 gate");
        return;
    };
    let input = BufReader::new(std::fs::File::open(&cases).expect("open the cases file"));
    // SECURITY: create-new, so the gate never overwrites an existing file (CWE-73).
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&report)
        .expect("create the report");
    let mut n = 0usize;
    for line in input.lines() {
        let line = line.expect("read a line");
        if line.trim().is_empty() {
            continue;
        }
        assert!(line.len() <= MAX_LINE, "line {} is longer than {MAX_LINE} bytes", n + 1);
        n += 1;
        assert!(n <= MAX_CASES, "more than {MAX_CASES} cases");
        let v: Value = serde_json::from_str(&line).expect("each line is JSON");
        let id = v.get("id").and_then(Value::as_str).expect("id").to_string();
        let argv: Vec<String> = v
            .get("argv")
            .and_then(Value::as_array)
            .expect("argv")
            .iter()
            .map(|a| a.as_str().expect("argv parts are text").to_string())
            .collect();
        assert!(argv.len() <= 64, "{id}: argv longer than 64 parts");
        let risk = command_risk(&argv);
        // NTI-85: an optional "root" (a scratch tree the gate script built, or the repository a HistoryTest
        // command ran in) is judged the way the `nexus` agent judges it, with the project folder known.
        let in_folder = v
            .get("root")
            .and_then(Value::as_str)
            .map(|r| command_risk_in(&argv, std::path::Path::new(r)));
        let row = json!({
            "id": id,
            "tier": tier_name(risk),
            "family": risk.reason(),
            "tier_folder": in_folder.map(tier_name),
            "family_folder": in_folder.and_then(|r| r.reason()),
            "program": program_refusal(&argv),
            "bypass": bypass_refusal(&argv),
        });
        writeln!(out, "{row}").expect("write the report");
    }
    eprintln!("nti81 gate: {n} cases judged");
}
