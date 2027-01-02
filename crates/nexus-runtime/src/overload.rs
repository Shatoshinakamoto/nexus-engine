//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// Security: CWE-400 (bounded input) and CWE-835 (acyclic task graph); details below.
// =============================================================================
// File: crates/nexus-runtime/src/overload.rs
// @security: request size and ask count are bounded (CWE-400); the task graph is acyclic (CWE-835).
// Purpose: Cognitive load and thrashing detector (fourth mode CAP-416, Domain XI, 2026-12-08).
//          Before a request is answered, its PLANNING ENTROPY is measured: the request is split
//          into its independent asks (numbered / bulleted items, sentences joined by "also",
//          "then", ";"), a `PlanProbe` gives a probability over "which ask to start with" (a model
//          in production; the default probe weighs asks by size), and the Shannon entropy H (bits)
//          of that distribution is compared with tau_overload (default 1.5 bits, i.e. about three
//          equally weighted asks). Above the threshold the request is decomposed into an explicit
//          ACYCLIC TaskNode DAG in NexusStore (one Goal, one Subgoal per ask, `depends_on` edges
//          only from a later ask to an earlier one) and executed one sub-goal at a time, each
//          inside its own `CognitiveGitRepo` fork: a verified sub-goal is merged (and recorded with
//          `complete_subgoal`), a failed one is reverted with its lesson and marked failed.
//
// Inputs:  the request text (untrusted), a probe, an executor and a verifier (caller code), store.
// Outputs: `LoadReport`, task graph rows, `RunReport`.
// Security controls:
//   - CWE-400: request <= 64 KiB, <= 32 asks, each ask <= 2 KiB in the stored summary.
//   - CWE-835: edges only point from a higher to a lower ask index, so the graph is acyclic by
//     construction; execution follows that order.
//   - CWE-89: store writes use the store's parameterized statements and allow-listed node types.
//   - Fail closed: an unverified sub-goal never merges into the main cognitive state.
// Dependencies: nexus-store (workspace), crate::fourth_mode::CognitiveGitRepo.
// =============================================================================

use std::collections::BTreeMap;

use nexus_store::{NexusStore, TaskEdge, TaskNode};

use crate::error::{Result, RuntimeError};
use crate::fourth_mode::CognitiveGitRepo;

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(format!("overload: {m}"))
}

const MAX_REQUEST: usize = 64 * 1024;
const MAX_ASKS: usize = 32;
/// Default overload threshold in bits.
pub const TAU_OVERLOAD_BITS: f64 = 1.5;

/// Splits a request into its asks.
pub fn split_asks(request: &str) -> Vec<String> {
    let mut asks: Vec<String> = Vec::new();
    let is_item = |l: &str| {
        let t = l.trim_start();
        t.starts_with("- ") || t.starts_with("* ") || {
            let digits: String = t.chars().take_while(|c| c.is_ascii_digit()).collect();
            !digits.is_empty()
                && (t[digits.len()..].starts_with(". ") || t[digits.len()..].starts_with(") "))
        }
    };
    let lines: Vec<&str> = request.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.iter().filter(|l| is_item(l)).count() >= 2 {
        for l in lines.iter().filter(|l| is_item(l)) {
            let t = l
                .trim_start()
                .trim_start_matches(|c: char| {
                    c.is_ascii_digit() || c == '.' || c == ')' || c == '-' || c == '*'
                })
                .trim();
            asks.push(t.to_string());
        }
    } else {
        let mut s = request
            .replace("; ", "\n")
            .replace(". Also ", "\n")
            .replace(", then ", "\n")
            .replace(". Then ", "\n")
            .replace(" and also ", "\n");
        s = s.replace(". ", ".\n");
        for part in s
            .lines()
            .map(str::trim)
            .filter(|p| p.split_whitespace().count() >= 2)
        {
            asks.push(part.trim_end_matches('.').to_string());
        }
    }
    asks.truncate(MAX_ASKS);
    asks
}

/// A probability over "which ask to start with".
pub trait PlanProbe {
    fn distribution(&mut self, asks: &[String]) -> Vec<f64>;
}

/// Default probe: weight = number of words (bigger asks are likelier first moves).
pub struct SizeProbe;

impl PlanProbe for SizeProbe {
    fn distribution(&mut self, asks: &[String]) -> Vec<f64> {
        let w: Vec<f64> = asks
            .iter()
            .map(|a| a.split_whitespace().count().max(1) as f64)
            .collect();
        let s: f64 = w.iter().sum();
        w.into_iter().map(|x| x / s).collect()
    }
}

/// Shannon entropy in bits of a probability vector (invalid input -> error).
pub fn entropy_bits(p: &[f64]) -> Result<f64> {
    if p.is_empty() || p.iter().any(|x| !x.is_finite() || *x < 0.0) {
        return Err(bad("probe returned a non-probability"));
    }
    let s: f64 = p.iter().sum();
    if (s - 1.0).abs() > 1e-6 {
        return Err(bad("probe distribution does not sum to 1"));
    }
    Ok(-p
        .iter()
        .filter(|x| **x > 0.0)
        .map(|x| x * x.log2())
        .sum::<f64>())
}

/// Result of the load check.
#[derive(Debug, Clone, PartialEq)]
pub struct LoadReport {
    pub asks: Vec<String>,
    pub entropy_bits: f64,
    pub overloaded: bool,
}

/// Measures planning entropy.
pub fn assess(request: &str, probe: &mut dyn PlanProbe, tau_bits: f64) -> Result<LoadReport> {
    if request.trim().is_empty() || request.len() > MAX_REQUEST {
        return Err(bad("request must be 1 byte ..= 64 KiB"));
    }
    let asks = split_asks(request);
    let entropy = if asks.len() <= 1 {
        0.0
    } else {
        entropy_bits(&probe.distribution(&asks))?
    };
    let overloaded = entropy > tau_bits;
    crate::telemetry_bus::publish(
        "overload.assess",
        "plan",
        crate::telemetry_bus::TelemetryKind::Epistemic,
        entropy,
        Some(tau_bits),
        true,
    );
    Ok(LoadReport {
        asks,
        entropy_bits: entropy,
        overloaded,
    })
}

fn depends_on_previous(ask: &str) -> bool {
    let a = ask.to_ascii_lowercase();
    [
        "then ",
        "after that",
        "using the result",
        "using that",
        "with the result",
        "based on that",
        "once that",
    ]
    .iter()
    .any(|k| a.contains(k))
}

/// Writes the DAG: Goal + Subgoals + edges. Returns the sub-goal ids in execution order.
pub fn decompose(store: &NexusStore, session: &str, report: &LoadReport) -> Result<Vec<String>> {
    if session.is_empty()
        || session.len() > 128
        || !session
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(bad("session id must be 1..=128 of [A-Za-z0-9_-]"));
    }
    let goal = format!("{session}:goal");
    let summary: String = report.asks.join(" | ").chars().take(2048).collect();
    store
        .upsert_task_node(&TaskNode {
            id: goal.clone(),
            session_id: session.into(),
            node_type: "Goal".into(),
            status: "active".into(),
            summary,
            provenance_id: None,
        })
        .map_err(|e| bad(&format!("store: {e}")))?;
    let mut ids: Vec<String> = Vec::new();
    for (i, ask) in report.asks.iter().enumerate() {
        let id = format!("{session}:sub{i:02}");
        let text: String = ask.chars().filter(|c| !c.is_control()).take(2048).collect();
        store
            .upsert_task_node(&TaskNode {
                id: id.clone(),
                session_id: session.into(),
                node_type: "Subgoal".into(),
                status: "active".into(),
                summary: text,
                provenance_id: None,
            })
            .map_err(|e| bad(&format!("store: {e}")))?;
        store
            .insert_task_edge(&TaskEdge {
                source_id: goal.clone(),
                target_id: id.clone(),
                relation: "depends_on".into(),
            })
            .map_err(|e| bad(&format!("store: {e}")))?;
        // SECURITY: only backward edges (i -> i-1), acyclic by construction (CWE-835).
        if i > 0 && depends_on_previous(ask) {
            store
                .insert_task_edge(&TaskEdge {
                    source_id: id.clone(),
                    target_id: ids[i - 1].clone(),
                    relation: "depends_on".into(),
                })
                .map_err(|e| bad(&format!("store: {e}")))?;
        }
        ids.push(id);
    }
    Ok(ids)
}

/// Outcome of executing the DAG.
#[derive(Debug, Clone, PartialEq)]
pub struct RunReport {
    pub verified: Vec<String>,
    pub failed: Vec<String>,
    /// Sub-goals skipped because a dependency failed.
    pub skipped: Vec<String>,
    pub head: String,
}

/// Executes one verified sub-goal per cognitive fork, in index order.
pub fn execute(
    store: &NexusStore,
    session: &str,
    repo: &mut CognitiveGitRepo,
    subgoals: &[String],
    exec: &mut dyn FnMut(&str) -> Result<String>,
    verify: &mut dyn FnMut(&str, &str) -> bool,
) -> Result<RunReport> {
    let (nodes, edges) = store
        .get_session_task_graph(session)
        .map_err(|e| bad(&format!("store: {e}")))?;
    let summary: BTreeMap<String, String> = nodes.into_iter().map(|n| (n.id, n.summary)).collect();
    let mut rep = RunReport {
        verified: vec![],
        failed: vec![],
        skipped: vec![],
        head: repo.head_commit_id.clone(),
    };
    for id in subgoals {
        let ask = summary
            .get(id)
            .ok_or_else(|| bad("sub-goal missing from the store"))?
            .clone();
        let deps: Vec<&String> = edges
            .iter()
            .filter(|e| &e.source_id == id && e.relation == "depends_on")
            .map(|e| &e.target_id)
            .collect();
        if deps
            .iter()
            .any(|d| rep.failed.contains(d) || rep.skipped.contains(d))
        {
            rep.skipped.push(id.clone());
            continue;
        }
        let base = repo.head_commit_id.clone();
        let mut b = BTreeMap::new();
        b.insert(format!("subgoal:{id}"), "running".to_string());
        // Branch names allow [A-Za-z0-9._/-] only: the ':' of the node id becomes '-'.
        let branch = format!("subgoal/{}", id.replace(':', "-"));
        let child = repo.fork(&branch, &[], b)?;
        let out = exec(&ask);
        match out {
            Ok(text) if verify(&ask, &text) => {
                let mut done = BTreeMap::new();
                done.insert(format!("subgoal:{id}"), "verified".to_string());
                let verified_commit = repo.fork(&format!("{branch}/verified"), &[], done)?;
                let merged = repo.merge(&verified_commit, &base, 1.0)?;
                let _ = child;
                store
                    .complete_subgoal(
                        session,
                        id,
                        &text.chars().take(2048).collect::<String>(),
                        &merged,
                    )
                    .map_err(|e| bad(&format!("store: {e}")))?;
                rep.verified.push(id.clone());
            }
            other => {
                // Fail closed: restore the pre-fork state with the lesson; never merge.
                let lesson = match other {
                    Ok(_) => "verifier rejected the output".to_string(),
                    Err(e) => format!(
                        "executor failed: {}",
                        e.to_string().chars().take(200).collect::<String>()
                    ),
                };
                repo.revert(&base, Some(lesson))?;
                let mut n = store
                    .get_task_node(id)
                    .map_err(|e| bad(&format!("store: {e}")))?
                    .ok_or_else(|| bad("sub-goal vanished"))?;
                n.status = "failed".into();
                store
                    .upsert_task_node(&n)
                    .map_err(|e| bad(&format!("store: {e}")))?;
                rep.failed.push(id.clone());
            }
        }
    }
    rep.head = repo.head_commit_id.clone();
    Ok(rep)
}
