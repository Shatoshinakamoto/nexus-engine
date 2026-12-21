//! File: crates/nexus-airlock/tests/nti8_fold_study.rs
//!
//! Purpose: `NTI-8` study. Compares, on 19 real tool outputs (13 design + 6 held-out) (fixtures/nti8, from this repository and its HistoryTest
//! logs), what an agent has to read to answer its ask when a large output is (A) replaced by the Airlock Concept Map
//! / build-log summary (today's default) or (B) folded for the ask (`fold::fold_for_query`, budgets 250 and 500
//! tokens). Both arms then follow the same scripted follow-up policy with the real `Airlock::query_artifact`
//! (regex of the two most specific ask terms, then a 11-line window around the first hit), until every gold line
//! is in view or three follow-ups were used. Measures tokens read, follow-up calls and whether the ask was answerable.
//! Model-free on purpose: it measures what reaches the context, not a model's answer (a model run is the next step
//! only if this passes). Run: `cargo test -p nexus-airlock --test nti8_fold_study -- --nocapture`.
//! Security: fixtures are read-only test data; the store is in memory.
//! Dependencies: nexus-airlock, nexus-store, regex, serde_json (crate dependencies).
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use nexus_airlock::fold::{fold_for_query, terms_of};
use nexus_airlock::{estimate_tokens, Airlock, AirlockOutcome};
use nexus_store::NexusStore;
use serde_json::Value;
use std::path::PathBuf;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nti8")
}

struct Outcome {
    tokens: usize,
    followups: usize,
    solved: bool,
}

fn all_gold(ctx: &str, gold: &[String]) -> bool {
    gold.iter().all(|g| ctx.contains(g.as_str()))
}

/// Scripted follow-ups shared by both arms (an agent that knows only its ask).
fn follow_up(
    store: &NexusStore,
    id: &str,
    text: &str,
    ask: &str,
    gold: &[String],
    mut ctx: String,
    mut tokens: usize,
) -> Outcome {
    let mut terms = terms_of(ask);
    terms.sort_by_key(|t| std::cmp::Reverse(t.len()));
    let mut queries: Vec<String> = terms
        .iter()
        .take(2)
        .map(|t| format!("regex:(?i){}", regex::escape(t)))
        .collect();
    if let Some(t) = terms.first() {
        if let Some(i) = text
            .lines()
            .position(|l| l.to_lowercase().contains(t.as_str()))
        {
            queries.push(format!(
                "lines:{}-{}",
                (i + 1).saturating_sub(5).max(1),
                i + 6
            ));
        }
    }
    let mut followups = 0;
    for q in queries.into_iter().take(3) {
        if all_gold(&ctx, gold) {
            break;
        }
        followups += 1;
        if let Ok(r) = Airlock::query_artifact(store, id, &q, 0) {
            tokens += estimate_tokens(&r.matched_content) + 12; // + the call itself
            ctx.push('\n');
            ctx.push_str(&r.matched_content);
        }
    }
    Outcome {
        tokens,
        followups,
        solved: all_gold(&ctx, gold),
    }
}

#[test]
fn nti8_fold_vs_concept_map() {
    let cases: Value =
        serde_json::from_str(&std::fs::read_to_string(fixtures().join("cases.json")).unwrap())
            .unwrap();
    let store = NexusStore::open_in_memory().unwrap();
    let airlock = Airlock::new();
    let arms = ["concept-map", "fold-250", "fold-500"];
    // (tokens, follow-ups, solved) per arm, for all cases and for the held-out set only.
    let mut sums = [(0usize, 0usize, 0usize); 3];
    let mut held = [(0usize, 0usize, 0usize); 3];
    let mut n_held = 0;
    println!("NTI8 case | raw tokens | arm: tokens/followups/solved ...");
    for c in cases["cases"].as_array().unwrap() {
        let text = std::fs::read_to_string(fixtures().join(c["file"].as_str().unwrap())).unwrap();
        let ask = c["query"].as_str().unwrap();
        let gold: Vec<String> = c["gold"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g.as_str().unwrap().to_string())
            .collect();
        let tool = c["tool"].as_str().unwrap();
        let args = format!("{{\"case\":\"{}\"}}", c["id"].as_str().unwrap());
        let (id, first) = match airlock
            .intercept(tool, &args, text.as_bytes(), None, &store)
            .unwrap()
        {
            AirlockOutcome::Intercepted {
                artifact_id,
                concept_map,
                ..
            } => (artifact_id, concept_map),
            AirlockOutcome::PassThrough { text, .. } => panic!(
                "case {} passed through ({} chars); corpus must be large",
                c["id"],
                text.len()
            ),
        };
        let views = [
            first.clone(),
            fold_for_query(&text, ask, 250, &id),
            fold_for_query(&text, ask, 500, &id),
        ];
        let is_held = c["set"] == "held-out";
        n_held += is_held as usize;
        let mut row = format!(
            "NTI8 {:<14} | {:>6}",
            c["id"].as_str().unwrap(),
            estimate_tokens(&text)
        );
        for (k, v) in views.iter().enumerate() {
            let o = follow_up(
                &store,
                &id,
                &text,
                ask,
                &gold,
                v.clone(),
                estimate_tokens(v),
            );
            row.push_str(&format!(
                " | {}: {}/{}/{}",
                arms[k],
                o.tokens,
                o.followups,
                if o.solved { "yes" } else { "NO" }
            ));
            sums[k].0 += o.tokens;
            sums[k].1 += o.followups;
            sums[k].2 += o.solved as usize;
            if is_held {
                held[k].0 += o.tokens;
                held[k].1 += o.followups;
                held[k].2 += o.solved as usize;
            }
        }
        println!("{row}");
    }
    let n = cases["cases"].as_array().unwrap().len();
    for (k, a) in arms.iter().enumerate() {
        println!(
            "NTI8_RESULT arm={a} cases={n} solved={} total_tokens={} followups={}",
            sums[k].2, sums[k].0, sums[k].1
        );
        println!(
            "NTI8_HELDOUT arm={a} cases={n_held} solved={} total_tokens={} followups={}",
            held[k].2, held[k].0, held[k].1
        );
    }
}
