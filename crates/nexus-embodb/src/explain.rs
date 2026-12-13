//! File: crates/nexus-embodb/src/explain.rs
//!
//! Purpose: EMB-34 explain-yourself trace from task to evidence
//! (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md §8–9). Joins a ledger task, its ledger events, screen atlas
//! routes / skill competence, matching preferences with their correction evidence, per-control affordance stats,
//! saga entries, and signed action receipts into one structured response so any question of "why did you do that?"
//! answers in a single query.
//!
//! Inputs: `task_id` plus read-only handles to the embodied databases on the current machine.
//! Outputs: [`ExplainReport`] serializable directly over MCP or CLI JSON.
//!
//! Security controls:
//! - Read-only query across databases; returns sanitized summaries & hashes, never raw vault values (CWE-200).
//!
//! Dependencies: serde, crate::{ledger, competence, preferences, affordance, saga, receipts, skills}.

use serde::Serialize;

use crate::affordance::{AffordanceEntry, AffordanceManual};
use crate::competence::{Assessment, Competence};
use crate::ledger::{Ledger, Task};
use crate::preferences::{PreferenceView, Preferences};
use crate::receipts::{Receipt, ReceiptLog};
use crate::saga::{SagaEntry, SagaJournal};
use crate::skills::{Skill, SkillLibrary};
use crate::store::EmbError;

/// Single-query causal explanation tying a ledger task to competence, preferences, affordances, saga, and receipts.
#[derive(Debug, Clone, Serialize)]
pub struct ExplainReport {
    pub task: Task,
    pub parent_title: Option<String>,
    pub children: Vec<(i64, String, String)>,
    pub competence_advice: Option<Assessment>,
    pub matching_skills: Vec<Skill>,
    pub relevant_preferences: Vec<PreferenceView>,
    pub affordances: Vec<AffordanceEntry>,
    pub saga_steps: Vec<SagaEntry>,
    pub receipts: Vec<Receipt>,
    pub summary: String,
}

/// Parameters scoping optional joins in [`explain_task`].
#[derive(Debug, Clone, Default)]
pub struct ExplainContext<'a> {
    pub app: Option<&'a str>,
    pub session: Option<&'a str>,
    pub pref_scope: Option<&'a str>,
}

/// Builds a causal [`ExplainReport`] for `task_id` in one structured pass across the available databases.
#[allow(clippy::too_many_arguments)]
pub fn explain_task(
    ledger: &Ledger,
    task_id: i64,
    ctx: ExplainContext<'_>,
    competence: Option<&Competence>,
    skills: Option<&SkillLibrary>,
    preferences: Option<&Preferences>,
    affordances: Option<&AffordanceManual>,
    saga: Option<&SagaJournal>,
    receipts: Option<&ReceiptLog>,
) -> Result<ExplainReport, EmbError> {
    let task = ledger.get(task_id)?;
    let parent_title = match task.parent {
        Some(pid) => ledger.get(pid).ok().map(|p| p.title),
        None => None,
    };
    let children = ledger
        .list()?
        .into_iter()
        .filter(|t| t.parent == Some(task_id))
        .map(|t| (t.id, t.title, t.status))
        .collect::<Vec<_>>();
    // Competence keys an app's know-how as `app:<app>` (see `Competence::seed_from_atlas`). A bare app name has no
    // `:`, so it is never a valid domain: asking with it always failed and the advice was always empty (found by the
    // NXDB-58.34 bench, 2026-12-13). `app` is the same bare name the skills and affordances below are listed by.
    // SECURITY: the domain is still checked by `Competence::assess` (allow-listed characters, length cap; CWE-20).
    let competence_advice = match (competence, ctx.app) {
        (Some(c), Some(app)) => c.assess(&format!("app:{app}")).ok(),
        _ => None,
    };
    let matching_skills = match (skills, ctx.app) {
        (Some(s), app) => s.list(app)?,
        _ => Vec::new(),
    };
    let relevant_preferences = match (preferences, ctx.pref_scope) {
        (Some(p), scope) => p.list(scope, crate::store::now_ms())?,
        _ => Vec::new(),
    };
    let affordance_entries = match (affordances, ctx.app) {
        (Some(a), app) => a.list(app, 25)?,
        _ => Vec::new(),
    };
    let saga_steps = match (saga, ctx.session) {
        (Some(sj), sess) => sj.list(sess, 25)?,
        _ => Vec::new(),
    };
    let task_receipts = match receipts {
        Some(r) => r.list_for_task(task_id)?,
        None => Vec::new(),
    };

    let summary = format!(
        "task #{} '{}' ({}, attempts {}): {} child step(s), {} preference(s), {} affordance(s), {} saga step(s), {} signed receipt(s)",
        task.id,
        task.title,
        task.status,
        task.attempts,
        children.len(),
        relevant_preferences.len(),
        affordance_entries.len(),
        saga_steps.len(),
        task_receipts.len(),
    );

    Ok(ExplainReport {
        task,
        parent_title,
        children,
        competence_advice,
        matching_skills,
        relevant_preferences,
        affordances: affordance_entries,
        saga_steps,
        receipts: task_receipts,
        summary,
    })
}
