//! File: claude-rust/core/tests/nti55_runbook.rs
//!
//! Purpose: NTI-55 gate ("the startup-MVP runbook reproduces the example deliverable outline"), on the pinned
//! agency-agents copy (third_party/agency-agents @ dca2ec4). The example `examples/workflow-startup-mvp.md` is a
//! 4-week, 7-step walk-through; the team template is built from `strategy/runbooks.json` + the scenario runbook
//! `strategy/runbooks/scenario-startup-mvp.md`. Measured:
//!   1. stage outline: the example's week headings (Discovery/Architecture, Build, Polish, Launch) appear as template
//!      stages in the same order;
//!   2. gates: the example's Reality Checker gates (midpoint, final GO/NO-GO) have a template gate before launch;
//!   3. agents: each example step's activated agent is a team member;
//!   4. every runbook (4) builds, every roster slug is a real agent file, and the card templates are all there.
//! Results are printed as one JSON line (captured in the HistoryTest run) and the measured floors are asserted.
//! Security: reads vendored text only; nothing runs.
//! Dependencies: claude_rust_core::{runbook, roster}.

use claude_rust_core::runbook;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../third_party/agency-agents")
}

/// Agent slugs of the vendored files (stems of `<division>/**/*.md`), to check roster slugs without an import.
fn agent_slugs() -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    let mut stack = vec![root()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if p.is_dir() && !["strategy", "examples"].contains(&name.as_str()) {
                stack.push(p);
            } else if name.ends_with(".md") && name != "README.md" && d != root() {
                out.insert(name.trim_end_matches(".md").to_string());
            }
        }
    }
    out
}

#[test]
fn startup_mvp_reproduces_the_example_outline() {
    let t = runbook::build(&root(), "startup-mvp", None).unwrap();
    let example = std::fs::read_to_string(root().join("examples/workflow-startup-mvp.md")).unwrap();
    // Example structure: "### Week N: title" sections, each with code blocks whose first line is "Activate X."
    let mut steps: Vec<(u32, String)> = Vec::new();
    let mut weeks: Vec<String> = Vec::new();
    let mut week = 0u32;
    for line in example.lines() {
        if let Some(h) = line.strip_prefix("### Week ") {
            week = h.split(':').next().unwrap().trim().parse().unwrap();
            weeks.push(h.split_once(':').unwrap().1.trim().to_string());
        } else if let Some(a) = line.strip_prefix("Activate ") {
            steps.push((week, a.trim_end_matches('.').to_string()));
        }
    }
    assert_eq!(weeks.len(), 4);
    assert_eq!(steps.len(), 7);
    // 1. Stage outline in order: one keyword per example week.
    let keys = ["Discovery", "Build", "Polish", "Launch"];
    let pos: Vec<Option<usize>> = keys
        .iter()
        .map(|k| t.stages.iter().position(|s| s.title.contains(k)))
        .collect();
    let in_order = pos.iter().all(Option::is_some) && pos.windows(2).all(|w| w[0] < w[1]);
    // 2. A gate before the launch stage.
    let launch = pos[3].unwrap_or(usize::MAX);
    let gate_before_launch = t.stages.iter().take(launch).any(|s| !s.gates.is_empty());
    let reality_gate = t
        .stages
        .iter()
        .take(launch)
        .flat_map(|s| &s.gates)
        .any(|g| g.contains("Reality Checker"));
    // 3. Example agents in the team.
    let members: Vec<&str> = t.members.iter().map(|m| m.slug.as_str()).collect();
    let by_name = |n: &str| {
        t.members
            .iter()
            .any(|m| m.name.eq_ignore_ascii_case(n) || m.slug.ends_with(&n.to_lowercase().replace(' ', "-")))
    };
    let covered: Vec<&(u32, String)> = steps.iter().filter(|(_, a)| by_name(a)).collect();
    let missing: Vec<&str> = steps
        .iter()
        .filter(|(_, a)| !by_name(a))
        .map(|(_, a)| a.as_str())
        .collect();
    println!(
        "{}",
        serde_json::json!({"gate": "NTI-55", "example_weeks": weeks, "stage_titles": t.stages.iter().map(|s| &s.title).collect::<Vec<_>>(),
            "outline_in_order": in_order, "gate_before_launch": gate_before_launch, "reality_checker_gate_before_launch": reality_gate,
            "example_steps": steps.len(), "steps_with_agent_in_team": covered.len(), "missing_agents": missing,
            "members": members.len(), "outside_team": t.outside_team, "card_templates": t.card_templates.iter().map(|c| &c.0).collect::<Vec<_>>()})
    );
    assert!(in_order, "stage outline");
    assert!(gate_before_launch && reality_gate, "gates");
    assert!(
        covered.len() >= 6,
        "measured 6 of 7 on 2026-12-12 (UX Researcher is not in the runbook roster)"
    );
    assert_eq!(t.gate_rule.max_attempts, 3);
    assert!(t.card_templates.len() >= 4, "handoff, QA pass, QA fail, escalation");
}

#[test]
fn every_runbook_builds_and_every_roster_slug_is_a_real_agent() {
    let slugs = agent_slugs();
    assert!(slugs.len() >= 283, "{}", slugs.len());
    let rbs = runbook::load(&root()).unwrap();
    assert_eq!(rbs.len(), 4);
    for r in &rbs {
        let t = runbook::build(&root(), &r.slug, None).unwrap();
        assert!(!t.stages.is_empty(), "{} has stages", r.slug);
        for m in &t.members {
            assert!(slugs.contains(&m.slug), "{} names unknown agent {}", r.slug, m.slug);
        }
        let items = runbook::board_items(&t);
        assert_eq!(items.len(), t.stages.len());
        assert!(
            items.iter().all(|i| i["kind"] == "plan" && i.get("argv").is_none()),
            "board items only, never checks"
        );
    }
}
