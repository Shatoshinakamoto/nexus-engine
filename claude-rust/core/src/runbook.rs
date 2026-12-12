//! File: claude-rust/core/src/runbook.rs
//!
//! Purpose: NTI-55 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md section 5.8, docs/research/nti-items/05): runbook
//! team templates from The Agency's playbook (agency-agents `strategy/`, pinned in `third_party/agency-agents`).
//! A runbook (`strategy/runbooks.json` roster + its scenario Markdown) becomes a NEXUS team template: the members
//! (agent slugs, grouped, with when they join), the stages in order with who does what, the quality gates (at most 3
//! re-attempts, then escalate), the handoff / QA PASS / QA FAIL / escalation card templates and each agent's
//! activation prompt. `nexus team deploy` puts it on the Develop board as one item per stage, each depending on the
//! one before, with the gate as a checklist, so a phase cannot start before the earlier one is done.
//!
//! Inputs and trust boundaries: the folder comes from the person; every file in it is untrusted third-party text.
//! The roster (crate::roster) resolves agent names and slugs. Outputs: a `nexus-team-v1` template (JSON or
//! Markdown) and board item payloads (the caller adds them through the board's own `act`, as the model actor).
//!
//! Security controls:
//! - Data only (OWASP LLM01/LLM06, NIST AC-6): nothing in a runbook runs, grants tools or approves anything. Board
//!   items are added as the MODEL actor through `develop::DevelopStore::act`, so every board limit and person-only
//!   rule applies; no check (command) is ever created from runbook text.
//! - Paths (CWE-22, CWE-59): files are read only under `<from>/strategy/`; a runbook's `doc` must match
//!   `strategy/runbooks/<[a-z0-9-]+>.md`; links are refused (`symlink_metadata`).
//! - Resources (CWE-400): files read with a 1 MiB cap; at most 64 runbooks, 64 stages, 64 lines per stage, 200
//!   members; text fields cut to fixed lengths.
//! - Output injection (CWE-150): control characters (except newline/tab) are removed from every text field.
//! - Deserialisation (CWE-502): JSON via serde into plain structs.
//!
//! Dependencies: serde / serde_json (already used), crate::roster. No new crates.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use crate::roster::{self, Roster};

/// Template kind.
pub const TEAM_KIND: &str = "nexus-team-v1";
/// Re-attempts a failed gate gets before it is escalated (The Agency's playbook rule).
pub const GATE_MAX_ATTEMPTS: u32 = 3;
const MAX_FILE: u64 = 1024 * 1024;
const MAX_RUNBOOKS: usize = 64;
const MAX_STAGES: usize = 64;
const MAX_LINES: usize = 64;
const MAX_MEMBERS: usize = 200;

/// One roster group of a runbook (`runbooks.json`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Group {
    pub group: String,
    /// When the group joins (`always`, `week 3+`, `as needed`, ...).
    pub activation: String,
    /// Agent slugs.
    pub agents: Vec<String>,
}

/// One runbook entry of `runbooks.json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Runbook {
    pub slug: String,
    pub title: String,
    pub mode: String,
    pub duration: String,
    pub summary: String,
    pub doc: String,
    pub roster: Vec<Group>,
}

#[derive(Deserialize)]
struct RunbooksFile {
    runbooks: Vec<Runbook>,
}

/// One "agent → task" line of a stage.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Assignment {
    pub agent: String,
    /// Roster slug when the name resolved.
    pub slug: Option<String>,
    pub task: String,
}

/// One stage (week, phase or step) of a runbook, in order.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Stage {
    pub title: String,
    pub assignments: Vec<Assignment>,
    /// Other lines of the stage (sub-headings such as "Day 1-2: ...", reviews, decisions).
    pub notes: Vec<String>,
    /// Gate lines ("Quality Gate: ...", "Gate Decision", "verdict").
    pub gates: Vec<String>,
}

/// One team member.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Member {
    pub slug: String,
    pub name: String,
    pub group: String,
    pub activation: String,
    /// False when the slug is not in the roster (shown, never guessed).
    pub resolved: bool,
    /// The playbook's activation prompt for this agent, when it has one (data: the person reads or sends it).
    pub activation_prompt: Option<String>,
}

/// The gate rule every gate uses.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct GateRule {
    pub max_attempts: u32,
    pub on_fail: String,
}

/// A team template.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Team {
    pub kind: String,
    pub slug: String,
    pub title: String,
    pub mode: String,
    pub duration: String,
    pub summary: String,
    pub source: String,
    pub members: Vec<Member>,
    pub stages: Vec<Stage>,
    pub gate_rule: GateRule,
    /// Card templates: (name, Markdown body) from `strategy/coordination/handoff-templates.md`.
    pub card_templates: Vec<(String, String)>,
    /// Agent names in the stages that are not team members (or not in the roster at all).
    pub outside_team: Vec<String>,
}

/// Removes control characters except newline and tab, cuts to `max` characters.
fn clean(s: &str, max: usize) -> String {
    roster::clean(s, max)
}

/// Reads a text file under `root` (no links on the way, 1 MiB cap).
fn read_under(root: &Path, rel: &str) -> Result<String, String> {
    let mut p = root.to_path_buf();
    for part in rel.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(format!("{rel}: not a safe path"));
        }
        p.push(part);
        // SECURITY: refuse a link anywhere on the way (CWE-59).
        if std::fs::symlink_metadata(&p)
            .map_err(|_| format!("{rel}: missing"))?
            .file_type()
            .is_symlink()
        {
            return Err(format!("{rel}: is a link"));
        }
    }
    let meta = std::fs::symlink_metadata(&p).map_err(|_| format!("{rel}: missing"))?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return Err(format!("{rel}: not a file or larger than 1 MiB"));
    }
    let mut s = String::new();
    std::fs::File::open(&p)
        .and_then(|f| f.take(MAX_FILE).read_to_string(&mut s))
        .map_err(|_| format!("{rel}: not readable UTF-8 text"))?;
    Ok(s)
}

/// Lists the runbooks in `<root>/strategy/runbooks.json`.
///
/// # Errors
/// Missing or unsafe file, bad JSON, too many runbooks, or a runbook whose slug or `doc` path is not allow-listed.
pub fn load(root: &Path) -> Result<Vec<Runbook>, String> {
    let text = read_under(root, "strategy/runbooks.json")?;
    let f: RunbooksFile =
        serde_json::from_str(&text).map_err(|_| "strategy/runbooks.json is not runbook JSON".to_string())?;
    if f.runbooks.len() > MAX_RUNBOOKS {
        return Err("more than 64 runbooks".into());
    }
    for r in &f.runbooks {
        let doc_ok = r
            .doc
            .strip_prefix("strategy/runbooks/")
            .and_then(|n| n.strip_suffix(".md"))
            .is_some_and(roster::is_slug);
        if !roster::is_slug(&r.slug) || !doc_ok {
            return Err(format!(
                "runbook {:?} has an unsafe slug or doc path",
                clean(&r.slug, 64)
            ));
        }
        if r.roster.iter().flat_map(|g| &g.agents).any(|a| !roster::is_slug(a)) {
            return Err(format!("runbook {} names an agent with a bad slug", r.slug));
        }
    }
    Ok(f.runbooks)
}

/// Splits a Markdown file into `### ` sections under the first `## ` section whose sub-headings look like stages
/// (they start with Week, Phase, Step, Day, Sprint or Hour). Returns (title, body) pairs in order.
fn stage_sections(md: &str) -> Vec<(String, String)> {
    let is_stage = |t: &str| {
        ["Week", "Phase", "Step", "Day", "Sprint", "Hour"]
            .iter()
            .any(|w| t.starts_with(w))
    };
    let mut out: Vec<(String, String)> = Vec::new();
    let mut in_code = false;
    let mut cur: Option<(String, String)> = None;
    let mut section_has_stage = false;
    for line in md.lines() {
        if line.trim_start().starts_with("```") {
            in_code = !in_code;
        }
        if !in_code && line.starts_with("## ") {
            if let Some(c) = cur.take() {
                out.push(c);
            }
            if section_has_stage && !out.is_empty() {
                break; // only the first stage section
            }
            continue;
        }
        if !in_code && line.starts_with("### ") {
            if let Some(c) = cur.take() {
                out.push(c);
            }
            let t = line[4..].trim().to_string();
            if is_stage(&t) {
                section_has_stage = true;
                cur = Some((t, String::new()));
            } else if section_has_stage {
                break;
            }
            continue;
        }
        if let Some((_, body)) = cur.as_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    if let Some(c) = cur {
        out.push(c);
    }
    out.retain(|(t, _)| is_stage(t));
    out
}

/// Parses the stages of a scenario runbook.
pub fn parse_stages(md: &str, roster: Option<&Roster>) -> Vec<Stage> {
    let by_name: BTreeMap<String, String> = roster
        .map(|r| {
            r.profiles
                .iter()
                .map(|p| (p.name.to_lowercase(), p.slug.clone()))
                .collect()
        })
        .unwrap_or_default();
    let mut stages = Vec::new();
    for (title, body) in stage_sections(md).into_iter().take(MAX_STAGES) {
        let mut st = Stage {
            title: clean(&title, 200),
            assignments: vec![],
            notes: vec![],
            gates: vec![],
        };
        for raw in body.lines() {
            let line = raw
                .trim()
                .trim_start_matches(['├', '└', '│', '─', '-', '*', ' '])
                .trim();
            if line.is_empty() || line.starts_with("```") || line.starts_with('|') {
                continue;
            }
            let lower = line.to_lowercase();
            if lower.contains("quality gate") || lower.contains("gate decision") || lower.contains("verdict") {
                st.gates.push(clean(line, 300));
            } else if let Some((agent, task)) = line.split_once('→') {
                let agent = agent.trim().trim_matches('*').trim();
                let starts_upper = agent.chars().next().is_some_and(char::is_uppercase);
                if starts_upper && agent.len() <= 60 && st.assignments.len() < MAX_LINES {
                    st.assignments.push(Assignment {
                        agent: clean(agent, 60),
                        slug: by_name.get(&agent.to_lowercase()).cloned(),
                        task: clean(task.trim(), 300),
                    });
                    continue;
                }
                st.notes.push(clean(line, 300));
            } else if st.notes.len() < MAX_LINES {
                st.notes.push(clean(line, 300));
            }
        }
        stages.push(st);
    }
    stages
}

/// Activation prompts: `### Agent Name[ — variant]` headings followed by a code block. The first prompt per agent
/// name wins (the general one comes first in the playbook).
pub fn parse_prompts(md: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut name: Option<String> = None;
    let mut buf: Option<String> = None;
    for line in md.lines() {
        if let Some(b) = buf.as_mut() {
            if line.trim_start().starts_with("```") {
                if let Some(n) = name.take() {
                    out.entry(n).or_insert_with(|| clean(b, 8_000));
                }
                buf = None;
            } else {
                b.push_str(line);
                b.push('\n');
            }
            continue;
        }
        if let Some(h) = line.strip_prefix("### ") {
            let n = h.split(['—', '(']).next().unwrap_or("").trim().to_lowercase();
            name = (!n.is_empty()).then_some(n);
        } else if line.trim_start().starts_with("```") && name.is_some() {
            buf = Some(String::new());
        }
    }
    out
}

/// Card templates: `## N. Title` headings with their first code block.
pub fn parse_card_templates(md: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut title: Option<String> = None;
    let mut buf: Option<String> = None;
    for line in md.lines() {
        if let Some(b) = buf.as_mut() {
            if line.trim_start() == "```" {
                if let Some(t) = title.take() {
                    out.push((t, clean(b, 8_000)));
                }
                buf = None;
            } else {
                b.push_str(line);
                b.push('\n');
            }
            continue;
        }
        if let Some(h) = line.strip_prefix("## ") {
            let t = h.trim();
            let numbered = t
                .split_once(". ")
                .is_some_and(|(n, _)| n.chars().all(|c| c.is_ascii_digit()));
            title = numbered.then(|| clean(t.split_once(". ").map_or(t, |x| x.1), 120));
        } else if line.trim_start().starts_with("```") && title.is_some() {
            buf = Some(String::new());
        }
    }
    out
}

/// Builds the team template for runbook `slug` from the folder `root` (the vendored agency-agents copy).
///
/// # Errors
/// Unknown runbook, unsafe or unreadable files (see [`load`]).
pub fn build(root: &Path, slug: &str, roster: Option<&Roster>) -> Result<Team, String> {
    let rb = load(root)?
        .into_iter()
        .find(|r| r.slug == slug)
        .ok_or_else(|| format!("no runbook {:?}", clean(slug, 64)))?;
    let doc = read_under(root, &rb.doc)?;
    let prompts = read_under(root, "strategy/coordination/agent-activation-prompts.md")
        .map(|t| parse_prompts(&t))
        .unwrap_or_default();
    let cards = read_under(root, "strategy/coordination/handoff-templates.md")
        .map(|t| parse_card_templates(&t))
        .unwrap_or_default();
    let mut members = Vec::new();
    for g in &rb.roster {
        for a in &g.agents {
            if members.len() >= MAX_MEMBERS || members.iter().any(|m: &Member| &m.slug == a) {
                continue;
            }
            let p = roster.and_then(|r| r.get(a));
            let name = p.map_or_else(|| a.clone(), |p| clean(&p.name, 200));
            members.push(Member {
                slug: a.clone(),
                activation_prompt: prompts.get(&name.to_lowercase()).cloned(),
                name,
                group: clean(&g.group, 100),
                activation: clean(&g.activation, 100),
                resolved: p.is_some(),
            });
        }
    }
    let stages = parse_stages(&doc, roster);
    let mut outside: Vec<String> = stages
        .iter()
        .flat_map(|s| &s.assignments)
        .filter(|a| {
            let in_team = match &a.slug {
                Some(sl) => members.iter().any(|m| &m.slug == sl),
                // Without a roster: match by name, or by the name in slug form at the end of a member slug.
                None => {
                    let form = a.agent.to_lowercase().replace([' ', '/'], "-");
                    members
                        .iter()
                        .any(|m| m.name.eq_ignore_ascii_case(&a.agent) || m.slug.ends_with(&form))
                }
            };
            !in_team
        })
        .map(|a| a.agent.clone())
        .collect();
    outside.sort();
    outside.dedup();
    Ok(Team {
        kind: TEAM_KIND.into(),
        slug: rb.slug.clone(),
        title: clean(&rb.title, 200),
        mode: clean(&rb.mode, 60),
        duration: clean(&rb.duration, 60),
        summary: clean(&rb.summary, 600),
        source: rb.doc.clone(),
        members,
        stages,
        gate_rule: GateRule {
            max_attempts: GATE_MAX_ATTEMPTS,
            on_fail: "escalate".into(),
        },
        card_templates: cards,
        outside_team: outside,
    })
}

/// The template as a Markdown outline (members by group, stages with assignments and gates, the gate rule, card
/// templates by name).
pub fn outline_md(t: &Team) -> String {
    let mut s = format!(
        "# Team template: {} ({})\n\nFrom The Agency's playbook (agency-agents, MIT), `{}`. Mode {}, {}.\n\n{}\n\n## Team\n",
        t.title, t.slug, t.source, t.mode, t.duration, t.summary
    );
    let mut groups: Vec<(&str, &str)> = Vec::new();
    for m in &t.members {
        if !groups.contains(&(m.group.as_str(), m.activation.as_str())) {
            groups.push((&m.group, &m.activation));
        }
    }
    for (g, act) in groups {
        s.push_str(&format!("\n### {g} (joins: {act})\n"));
        for m in t.members.iter().filter(|m| m.group == g) {
            s.push_str(&format!(
                "- {} (`{}`){}{}\n",
                m.name,
                m.slug,
                if m.resolved { "" } else { " (not in the roster)" },
                if m.activation_prompt.is_some() {
                    ", activation prompt"
                } else {
                    ""
                }
            ));
        }
    }
    s.push_str("\n## Stages\n");
    for (i, st) in t.stages.iter().enumerate() {
        s.push_str(&format!("\n### {}. {}\n", i + 1, st.title));
        for a in &st.assignments {
            s.push_str(&format!("- {} → {}\n", a.agent, a.task));
        }
        for g in &st.gates {
            s.push_str(&format!("- GATE: {g}\n"));
        }
    }
    s.push_str(&format!(
        "\n## Gate rule\n\nA failed gate is re-attempted at most {} times with the QA feedback card, then escalated \
         with the escalation report card.\n\n## Card templates\n\n",
        t.gate_rule.max_attempts
    ));
    for (n, _) in &t.card_templates {
        s.push_str(&format!("- {n}\n"));
    }
    if !t.outside_team.is_empty() {
        s.push_str(&format!(
            "\nNamed in the stages but not in the team roster: {}.\n",
            t.outside_team.join(", ")
        ));
    }
    s
}

/// Board item payloads (without `projectId` / `dependsOn`; the caller adds them): one `plan` item per stage, with
/// the assignments as detail and the gates plus the gate rule as the checklist.
pub fn board_items(t: &Team) -> Vec<Value> {
    t.stages
        .iter()
        .enumerate()
        .map(|(i, st)| {
            let mut detail = format!(
                "Team template {} ({}), stage {} of {}.\n",
                t.title,
                t.slug,
                i + 1,
                t.stages.len()
            );
            for a in &st.assignments {
                detail.push_str(&format!(
                    "- {}{} → {}\n",
                    a.agent,
                    a.slug.as_ref().map_or(String::new(), |s| format!(" (`{s}`)")),
                    a.task
                ));
            }
            let mut checklist: Vec<String> = st.gates.iter().map(|g| clean(g, 200)).collect();
            if !checklist.is_empty() {
                checklist.push(format!(
                    "Gate failed: re-attempt (at most {}), then escalate",
                    t.gate_rule.max_attempts
                ));
            }
            checklist.truncate(64);
            let title: String = format!("{}: {}", t.title, st.title).chars().take(200).collect();
            json!({"kind": "plan", "state": if i == 0 { "queued" } else { "triage" }, "title": title,
                   "detail": detail.chars().take(16_000).collect::<String>(), "checklist": checklist,
                   "milestone": t.title.chars().take(120).collect::<String>()})
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = "# R\n\n## Agent Roster\n\n### Core Team\n| A | B |\n\n## Execution\n\n### Week 1: Discovery\n\n```\nDay 1\n├── Trend Researcher → Quick scan\n├── Ghost Agent → something\n└── Quality Gate: Architecture approved\n```\n\n### Week 2: Launch\n\n```\n├── Reality Checker → GO / NO-GO\n└── Reality Checker verdict\n```\n\n## Key Decisions\n\n### Not a stage\n";

    #[test]
    fn stages_assignments_and_gates() {
        let st = parse_stages(DOC, None);
        assert_eq!(st.len(), 2);
        assert_eq!(st[0].title, "Week 1: Discovery");
        assert_eq!(st[0].assignments.len(), 2);
        assert_eq!(st[0].assignments[0].agent, "Trend Researcher");
        assert_eq!(st[0].gates, vec!["Quality Gate: Architecture approved"]);
        assert_eq!(st[1].gates.len(), 1);
    }

    #[test]
    fn prompts_and_cards() {
        let p = parse_prompts(
            "### Frontend Developer\n```\nYou are FD.\n```\n### Agents Orchestrator — Dev loop\n```\nLoop.\n```\n",
        );
        assert_eq!(p["frontend developer"], "You are FD.\n");
        assert!(p.contains_key("agents orchestrator"));
        let c = parse_card_templates(
            "## 1. Standard Handoff Template\n\n```markdown\n# Handoff\n```\n## Notes\n```\nx\n```\n",
        );
        assert_eq!(
            c,
            vec![("Standard Handoff Template".to_string(), "# Handoff\n".to_string())]
        );
    }

    #[test]
    fn unsafe_doc_paths_are_refused() {
        let d = std::env::temp_dir().join(format!("nti55-{}", crate::rng::random_hex(6).unwrap()));
        std::fs::create_dir_all(d.join("strategy")).unwrap();
        std::fs::write(
            d.join("strategy/runbooks.json"),
            r#"{"runbooks":[{"slug":"x","doc":"strategy/runbooks/../../etc.md","roster":[]}]}"#,
        )
        .unwrap();
        assert!(load(&d).unwrap_err().contains("unsafe"));
        std::fs::write(
            d.join("strategy/runbooks.json"),
            r#"{"runbooks":[{"slug":"x","doc":"strategy/runbooks/x.md","roster":[{"agents":["../a"]}]}]}"#,
        )
        .unwrap();
        assert!(load(&d).unwrap_err().contains("bad slug"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
