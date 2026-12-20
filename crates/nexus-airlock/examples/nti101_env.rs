//! File: crates/nexus-airlock/examples/nti101_env.rs
//!
//! Purpose: `NTI-101` study environment. The model-in-the-loop harness (`scripts/research/nti101_fold_agent.py`) is
//! written in Python; this small program gives it the REAL Airlock, so the model reads exactly what an agent would:
//! the Concept Map or the query-aware fold of a big tool output, and answers to `artifact.query` follow-ups
//! (`Airlock::query_artifact`). It is the same corpus as `tests/nti8_fold_study.rs`.
//!
//! Protocol (one JSON object per line on stdin, one JSON line back on stdout):
//!   {"op":"cases"}                       -> {"cases":[{"id","ask","set","raw_tokens"}...]}
//!   {"op":"open","case":ID,"arm":ARM}    -> {"artifact_id","view","view_tokens","ask","gold":[...]}   ARM = concept-map | fold-250
//!   {"op":"query","case":ID,"q":QUERY}   -> {"content","tokens"} or {"error"}   (call `open` for the case first)
//!
//! Inputs and trust boundaries: reads only the checked-in fixtures (read-only test data); the store is in memory;
//! the only other input is the harness's own stdin (local pipe). Output is JSON text. No network, no files written.
//! Security: queries go through `Airlock::query_artifact`, which bounds regexes (ReDoS, CWE-1333) and line ranges
//! (CWE-125); an unknown case or arm is an error, never a path (CWE-22: case names are looked up in `cases.json`).
//! Run: `cargo run -q -p nexus-airlock --example nti101_env`.

use nexus_airlock::fold::fold_for_query;
use nexus_airlock::{estimate_tokens, Airlock, AirlockOutcome};
use nexus_store::NexusStore;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::PathBuf;

fn main() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nti8");
    let cases: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("cases.json")).expect("cases.json"))
        .expect("cases.json is JSON");
    let list = cases["cases"].as_array().expect("cases array").clone();
    let store = NexusStore::open_in_memory().expect("store");
    let airlock = Airlock::new();
    let mut opened: HashMap<String, String> = HashMap::new(); // case id -> artifact id
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let Ok(req) = serde_json::from_str::<Value>(&line) else {
            let _ = writeln!(out, "{}", json!({"error": "bad json"}));
            continue;
        };
        let find = |id: &str| list.iter().find(|c| c["id"].as_str() == Some(id));
        let reply = match req["op"].as_str().unwrap_or("") {
            "cases" => {
                let rows: Vec<Value> = list
                    .iter()
                    .map(|c| {
                        let text = std::fs::read_to_string(dir.join(c["file"].as_str().unwrap_or(""))).unwrap_or_default();
                        json!({"id": c["id"], "ask": c["query"], "set": c["set"], "raw_tokens": estimate_tokens(&text)})
                    })
                    .collect();
                json!({ "cases": rows })
            }
            "open" => match (find(req["case"].as_str().unwrap_or("")), req["arm"].as_str().unwrap_or("")) {
                (Some(c), arm @ ("concept-map" | "fold-250")) => {
                    let text = std::fs::read_to_string(dir.join(c["file"].as_str().unwrap_or(""))).unwrap_or_default();
                    let args = format!("{{\"case\":\"{}\"}}", c["id"].as_str().unwrap_or(""));
                    match airlock.intercept(c["tool"].as_str().unwrap_or("tool"), &args, text.as_bytes(), None, &store) {
                        Ok(AirlockOutcome::Intercepted { artifact_id, concept_map, .. }) => {
                            let ask = c["query"].as_str().unwrap_or("");
                            let view = if arm == "fold-250" { fold_for_query(&text, ask, 250, &artifact_id) } else { concept_map };
                            opened.insert(c["id"].as_str().unwrap_or("").to_string(), artifact_id.clone());
                            json!({"artifact_id": artifact_id, "view": view, "view_tokens": estimate_tokens(&view),
                                   "ask": ask, "gold": c["gold"]})
                        }
                        _ => json!({"error": "case was not intercepted"}),
                    }
                }
                _ => json!({"error": "unknown case or arm"}),
            },
            "query" => match opened.get(req["case"].as_str().unwrap_or("")) {
                Some(id) => match Airlock::query_artifact(&store, id, req["q"].as_str().unwrap_or(""), 0) {
                    Ok(r) => json!({"content": r.matched_content, "tokens": estimate_tokens(&r.matched_content)}),
                    Err(e) => json!({"error": e.to_string()}),
                },
                None => json!({"error": "open the case first"}),
            },
            _ => json!({"error": "unknown op"}),
        };
        let _ = writeln!(out, "{reply}");
        let _ = out.flush();
    }
}
