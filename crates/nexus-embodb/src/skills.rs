//! File: crates/nexus-embodb/src/skills.rs
//!
//! Purpose: EMB-5 skill library (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md sec 5.5). Motor skills for a
//! computer-use agent, in the spirit of Soar "chunking": a route through the screen atlas that has *proven*
//! itself (every edge succeeded at least `min_successes` times) is compiled into a named, parameterised skill
//! with a start-state precondition and a goal-state postcondition. Running a skill is one call that hands out
//! each step in turn and checks, after every step, that the screen is the expected one. When the screen
//! differs, the run stops (`diverged`) and a fresh route from where the agent really is is proposed from the
//! atlas. Outcomes are counted, so a skill that stops working loses reliability.
//!
//! Inputs and trust boundaries: names, arguments and observed states come from an agent or model (untrusted).
//! The library never acts on the computer; it hands out steps and checks results.
//!
//! Security controls:
//! - Privacy (CWE-359): text an agent types comes in as run arguments, lives only in the in-memory run and is
//!   never written to the skill file; skills store `{param}` slots instead.
//! - Only proven routes become skills (no skill from a single lucky try), and every step is checked against
//!   the expected screen before the next one is handed out: a skill cannot "keep clicking" on the wrong screen.
//! - Text that was typed on a screen of the route is never left out without a word ([`Typing`]): a skill that presses the
//!   button without the text would do something else than what was shown (OWASP LLM06).
//! - A peer's skill with a step that sends, pays, publishes, deletes or touches credentials (ENW-12,
//!   [`crate::irreversible`]) is neither imported nor handed out (OWASP LLM06).
//! - Bounds (CWE-400, CWE-770): name 1..64 allow-listed characters, <= 64 steps, <= 16 parameters, argument
//!   <= 4 KiB, <= 10,000 skills, <= 256 open runs per library.
//! - Every SQL value bound (CWE-89). Export digest is SHA-256 over canonical JSON; import refuses a mismatch.
//!
//! Dependencies: rusqlite, serde, serde_json, crate::{atlas, irreversible, store}.

use std::collections::HashMap;
use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::atlas::{Action, Atlas, TypingDetour};
use crate::irreversible::target_irreversible;
use crate::store::{now_ms, open_db, open_memory, random_token, sha256_hex, sq, EmbError};

/// `meta.kind` of a skill library file (`.nxskill` database).
pub const KIND: &str = "nexus-embodb-skills-v1";
/// Kind tag of an exported skill (JSON).
pub const EXPORT_KIND: &str = "nexus-embodb-skill-v1";
/// Most steps in one skill.
pub const MAX_STEPS: usize = 64;
/// Most parameters in one skill.
pub const MAX_PARAMS: usize = 16;
/// Most skills in a library.
pub const MAX_SKILLS: i64 = 10_000;
/// Most runs open at once.
pub const MAX_RUNS: usize = 256;
/// ENW-29: what a whole skill does, one word of the P2P-AI remote-hands intent menu (`embodiedscope.Intents`; the same
/// list as nexus-database `body_skills::SKILL_INTENTS`). No pay, send, publish, delete or credential intent (ENW-12).
pub const SKILL_INTENTS: &[&str] = &[
    "navigate",
    "read",
    "click",
    "type_handle",
    "select",
    "scroll",
    "edit_document",
    "create_file",
    "move_file",
    "rename_file",
    "print",
    "capture",
    "move_robot",
    "wait",
];

/// Checks an optional skill intent against [`SKILL_INTENTS`] (CWE-20 allow-list). Errors: `bad_intent`.
pub fn check_intent(i: Option<&str>) -> Result<(), EmbError> {
    match i {
        Some(x) if !SKILL_INTENTS.contains(&x) => Err(EmbError("bad_intent")),
        _ => Ok(()),
    }
}

const SCHEMA: &str = "
CREATE TABLE skills(name TEXT PRIMARY KEY, app TEXT NOT NULL, start_state TEXT NOT NULL, goal_state TEXT NOT NULL,
  steps TEXT NOT NULL, params TEXT NOT NULL, ok INTEGER NOT NULL, fail INTEGER NOT NULL,
  created_ms INTEGER NOT NULL, updated_ms INTEGER NOT NULL);
";

/// One step of a skill.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SkillStep {
    /// Screen the step starts on.
    pub expect_from: String,
    pub action: Action,
    /// Screen the step must lead to.
    pub expect_to: String,
    /// For `type` steps: the parameter whose value is typed (never a literal).
    pub param: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SkillExportBody {
    kind: String,
    name: String,
    app: String,
    start_state: String,
    goal_state: String,
    steps: Vec<SkillStep>,
    params: Vec<String>,
    #[serde(default)]
    intent: Option<String>,
}

fn parse_skill_body(body: &serde_json::Value) -> Result<SkillExportBody, EmbError> {
    let object = body.as_object().ok_or(EmbError("bad_export"))?;
    let steps = object
        .get("steps")
        .and_then(serde_json::Value::as_array)
        .ok_or(EmbError("bad_export"))?;
    for step in steps {
        let step = step.as_object().ok_or(EmbError("bad_export"))?;
        if !step.get("action").is_some_and(serde_json::Value::is_object) {
            return Err(EmbError("bad_export"));
        }
    }
    serde_json::from_value(body.clone()).map_err(|_| EmbError("bad_export"))
}

/// Reads an exported skill and checks everything that needs no atlas: digest, kind, name, intent word and sizes.
///
/// Errors: `bad_export`, `digest_mismatch`, `bad_name`, `bad_intent`, `too_long`.
fn checked_body(v: &serde_json::Value) -> Result<SkillExportBody, EmbError> {
    let body = v.get("skill").ok_or(EmbError("bad_export"))?;
    let want = v
        .get("sha256")
        .and_then(|d| d.as_str())
        .ok_or(EmbError("bad_export"))?;
    // Re-serialise through a typed struct so key order and fields are canonical before hashing.
    let b = parse_skill_body(body)?;
    let mut canon = serde_json::json!({"kind": b.kind, "name": b.name, "app": b.app, "start_state": b.start_state,
        "goal_state": b.goal_state, "steps": b.steps, "params": b.params});
    // SECURITY: the tag is covered by the digest when present (CWE-345).
    if let Some(i) = &b.intent {
        canon["intent"] = serde_json::Value::from(i.as_str());
    }
    if sha256_hex(canon.to_string().as_bytes()) != want {
        return Err(EmbError("digest_mismatch"));
    }
    if b.kind != EXPORT_KIND || b.steps.is_empty() {
        return Err(EmbError("bad_export"));
    }
    check_name(&b.name)?;
    check_intent(b.intent.as_deref())?;
    if b.steps.len() > MAX_STEPS || b.params.len() > MAX_PARAMS {
        return Err(EmbError("too_long"));
    }
    Ok(b)
}

/// The words of [`SKILL_INTENTS`] that the skills of a pack's `skills` segment carry, in the order of the menu.
///
/// `segment` is the text of the segment, already checked against the signed head; `apps` are the apps the head names.
/// A skill without a word, with a wrong digest, with a broken chain of steps, or for another app does not count: an
/// importer would refuse or skip it too. A segment that is not readable gives no words.
pub fn segment_intents(segment: &str, apps: &[String]) -> Vec<&'static str> {
    #[derive(Deserialize)]
    struct Segment {
        skills: Vec<serde_json::Value>,
    }
    let Ok(s) = serde_json::from_str::<Segment>(segment) else {
        return Vec::new();
    };
    let mut found = std::collections::BTreeSet::new();
    // SECURITY: the count is capped like an import (CWE-400).
    for v in s.skills.iter().take(crate::pack::MAX_PACK_SKILLS) {
        let Ok(b) = checked_body(v) else { continue };
        let linked = b
            .steps
            .windows(2)
            .all(|w| w[0].expect_to == w[1].expect_from)
            && b.steps.first().map(|s| &s.expect_from) == Some(&b.start_state)
            && b.steps.last().map(|s| &s.expect_to) == Some(&b.goal_state)
            && b.steps.iter().all(|s| s.action.key().is_ok());
        if let (true, true, Some(i)) = (linked, apps.contains(&b.app), b.intent) {
            found.insert(i);
        }
    }
    SKILL_INTENTS
        .iter()
        .copied()
        .filter(|w| found.contains(*w))
        .collect()
}

/// A compiled skill.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Skill {
    pub name: String,
    pub app: String,
    pub start_state: String,
    pub goal_state: String,
    pub steps: Vec<SkillStep>,
    pub params: Vec<String>,
    pub ok: i64,
    pub fail: i64,
    /// Laplace reliability (ok+1)/(ok+fail+2) of whole runs.
    pub reliability: f64,
    /// ENW-29 intent tag, if any (absent in older libraries and exports).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<String>,
}

/// What a compile does with text that was typed on a screen of the route without changing the screen. Whether such a
/// step belongs to the skill cannot be read from the atlas, and a skill that presses "Send" without the address is worse
/// than none, so nothing is decided silently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Typing {
    /// Refuse with `typing_left_out`: the person decides.
    #[default]
    Ask,
    /// Put it into the skill, on its screen, in the order in which it was first recorded (a step that a pack brought
    /// first keeps the place it got there); each gets a parameter. Text that opened another screen, from which steps
    /// led back (a list of suggestions), cannot be put in: it is named in [`Compiled::left_out`].
    Include,
    /// Leave it out and name it in [`Compiled::left_out`].
    Skip,
}

impl Typing {
    /// The choice named `word`: `include` or `skip`; none = [`Typing::Ask`].
    ///
    /// Errors: `bad_typing` for any other word (CWE-20).
    pub fn parse(word: Option<&str>) -> Result<Self, EmbError> {
        match word {
            None => Ok(Typing::Ask),
            Some("include") => Ok(Typing::Include),
            Some("skip") => Ok(Typing::Skip),
            Some(_) => Err(EmbError("bad_typing")),
        }
    }
}

/// A step that worked on a screen of the route and is not in the skill: one that left the screen as it was, or typed text
/// that opened a screen beside the route.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LeftOut {
    pub state: String,
    pub action: Action,
    /// The screen that the text opened, for example a list of suggestions; absent when the screen stayed as it was.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
}

/// A skill that was just compiled, and what it does not do.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Compiled {
    #[serde(flatten)]
    pub skill: Skill,
    /// The first [`MAX_STEPS`] steps that were left out, typed text first; absent when there were none. Text that was typed
    /// on the last screen is among them: it comes after the skill.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<LeftOut>,
    /// How many more there are than `left_out` has room for; absent when it names them all.
    #[serde(skip_serializing_if = "is_zero")]
    pub left_out_more: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// One step of a route: `(from, action, to)`.
pub(crate) type WayStep = (String, Action, String);

/// What a skill over a given way holds, before anything is stored: see [`SkillLibrary::lay_out`].
pub(crate) struct Layout {
    steps: Vec<SkillStep>,
    params: Vec<String>,
    left_out: Vec<LeftOut>,
    left_out_more: usize,
}

/// What the agent must do next in a run.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct NextStep {
    pub run: String,
    pub index: usize,
    pub of: usize,
    pub action: Action,
    /// Text to type for a `type` step (from the run's arguments; not stored).
    pub text: Option<String>,
    /// Screen the agent should see after the action.
    pub expect: String,
}

/// Outcome of reporting the screen after a step.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RunStatus {
    /// Step matched; here is the next one.
    Next(NextStep),
    /// The goal screen was reached.
    Done { run: String, skill: String },
    /// The screen was not the expected one; the run ended. `replan` is a fresh atlas route to the goal, if any.
    Diverged {
        run: String,
        expected: String,
        observed: String,
        replan: Option<crate::atlas::Route>,
    },
}

struct Run {
    skill: Skill,
    index: usize,
    args: HashMap<String, String>,
}

/// The skill library.
pub struct SkillLibrary {
    con: Connection,
    runs: HashMap<String, Run>,
}

/// What this machine did with success on screen `from` beside a route's own steps there (`own`): the steps that left the
/// screen as it was, with their counts ([`Atlas::local_loops`]), and the texts that opened another screen for a moment
/// ([`Atlas::local_typing_detours`]). An action of the route itself, or one that stayed on the screen at another time, is
/// not named twice.
#[allow(clippy::type_complexity)]
fn beside(
    atlas: &Atlas,
    from: &str,
    own: &[&Action],
) -> Result<(Vec<(Action, i64, i64)>, Vec<TypingDetour>), EmbError> {
    let mut loops = atlas.local_loops(from)?;
    loops.retain(|(a, ..)| !own.contains(&a));
    let mut detours = atlas.local_typing_detours(from)?;
    detours.retain(|d| !own.contains(&&d.action) && !loops.iter().any(|(l, ..)| *l == d.action));
    Ok((loops, detours))
}

/// Skill names: 1..64 of `A-Z a-z 0-9 . _ -`. Errors: `bad_name`.
pub(crate) fn check_name(n: &str) -> Result<(), EmbError> {
    let ok = !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    if ok {
        Ok(())
    } else {
        Err(EmbError("bad_name"))
    }
}

impl SkillLibrary {
    /// Opens or creates a skill library file (0600, symlinks refused).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        Self::with_peer_table(SkillLibrary {
            con: open_db(path.as_ref(), KIND, SCHEMA)?,
            runs: HashMap::new(),
        })
    }

    /// Adds the EMB-15 `peer_skills` table (skills imported from a peer pack) to new and older files alike.
    fn with_peer_table(l: SkillLibrary) -> Result<Self, EmbError> {
        l.con
            // ENW-29: intent tags live in their own table, so older files open unchanged (no column migration).
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS peer_skills(name TEXT PRIMARY KEY);
                 CREATE TABLE IF NOT EXISTS skill_intents(name TEXT PRIMARY KEY, intent TEXT NOT NULL);",
            )
            .map_err(sq)?;
        Ok(l)
    }

    /// Imports a skill from a peer pack and remembers that it came from a peer, so it is never re-shared.
    ///
    /// Errors: as [`SkillLibrary::import`]; `irreversible_step` when a step sends, pays, publishes, deletes or touches
    /// credentials (ENW-12): it would be replayed here without the person ever having done it (OWASP LLM06).
    pub fn import_peer(&self, atlas: &Atlas, v: &serde_json::Value) -> Result<String, EmbError> {
        // SECURITY: read before anything is stored, so a refused skill leaves nothing behind.
        let body = parse_skill_body(v.get("skill").ok_or(EmbError("bad_export"))?)?;
        let mut targets = body.steps.iter().map(|s| s.action.target.as_str());
        if targets.any(target_irreversible) {
            return Err(EmbError("irreversible_step"));
        }
        // SECURITY: the skill and its mark together or not at all: without the mark it would later be shared under this
        // machine's key (CWE-345). An early return drops the transaction, which takes both back.
        let tx = self.con.unchecked_transaction().map_err(sq)?;
        let name = self.import(atlas, v)?;
        self.con
            .execute(
                "INSERT OR IGNORE INTO peer_skills(name) VALUES(?1)",
                [&name],
            )
            .map_err(sq)?;
        tx.commit().map_err(sq)?;
        Ok(name)
    }

    /// True when the skill came from a peer pack.
    pub fn is_peer(&self, name: &str) -> Result<bool, EmbError> {
        self.con
            .query_row(
                "SELECT 1 FROM peer_skills WHERE name=?1",
                [name],
                |_| Ok(()),
            )
            .optional()
            .map(|o| o.is_some())
            .map_err(sq)
    }

    /// An in-memory library.
    pub fn memory() -> Result<Self, EmbError> {
        Self::with_peer_table(SkillLibrary {
            con: open_memory(KIND, SCHEMA)?,
            runs: HashMap::new(),
        })
    }

    /// Compiles the most reliable proven route `from` -> `goal` in `atlas` into skill `name`.
    ///
    /// Every edge of the route must have at least `min_successes` (1..=1000) successes and reliability >= 0.5.
    /// `type` steps get parameters `text_1`, `text_2`, ... in order. Text that was typed beside the route is asked about
    /// ([`Typing::Ask`]); [`SkillLibrary::compile_with`] takes the answer.
    ///
    /// Errors: `bad_name`, `skill_exists`, `no_route`, `not_proven` (an edge is below the bar), `too_long`,
    /// `already_there`, `too_many_skills`, `bad_min`, `typing_left_out`.
    pub fn compile(
        &self,
        atlas: &Atlas,
        name: &str,
        from: &str,
        goal: &str,
        min_successes: i64,
    ) -> Result<Skill, EmbError> {
        self.compile_tagged(atlas, name, from, goal, min_successes, None)
    }

    /// [`SkillLibrary::compile`] with an ENW-29 intent tag (one of [`SKILL_INTENTS`]) saying what the skill does;
    /// exports carry it inside the digested content. Errors: as `compile`, and `bad_intent`.
    pub fn compile_tagged(
        &self,
        atlas: &Atlas,
        name: &str,
        from: &str,
        goal: &str,
        min_successes: i64,
        intent: Option<&str>,
    ) -> Result<Skill, EmbError> {
        self.compile_with(atlas, name, from, goal, min_successes, intent, Typing::Ask)
            .map(|c| c.skill)
    }

    /// [`SkillLibrary::compile_tagged`] with the person's choice for text that was typed on a screen of the route and
    /// that the route itself does not hold ([`Typing`]). The answer names what the skill leaves out.
    ///
    /// # Security
    /// Only successes this machine measured itself count as proof ([`Atlas::local_edge_counts`]), for typed text as for
    /// every other step, so a skill that is exported under this machine's key never rests on a peer's claim (EMB-15,
    /// CWE-345).
    ///
    /// Errors: as `compile_tagged`; `typing_left_out` only with [`Typing::Ask`]; `not_proven` also for typed text that
    /// is to be put in and was not done often enough or failed more often than it worked.
    #[allow(clippy::too_many_arguments)]
    pub fn compile_with(
        &self,
        atlas: &Atlas,
        name: &str,
        from: &str,
        goal: &str,
        min_successes: i64,
        intent: Option<&str>,
        typing: Typing,
    ) -> Result<Compiled, EmbError> {
        check_name(name)?;
        // SECURITY: allow-listed intent words only (CWE-20).
        check_intent(intent)?;
        if !(1..=1000).contains(&min_successes) {
            return Err(EmbError("bad_min"));
        }
        self.check_new(name)?;
        let route = atlas.plan(from, goal, 0.5)?.ok_or(EmbError("no_route"))?;
        if route.steps.is_empty() {
            return Err(EmbError("already_there"));
        }
        if route.steps.len() > MAX_STEPS {
            return Err(EmbError("too_long"));
        }
        let way: Vec<WayStep> = route
            .steps
            .into_iter()
            .map(|s| (s.from, s.action, s.to))
            .collect();
        let laid = Self::lay_out(atlas, &way, min_successes, typing, false)?;
        self.store_way(atlas, name, &way, laid, intent)
    }

    /// The checks of a compile that need no route: the name, that it is free, and room in the library.
    ///
    /// Errors: `bad_name`, `skill_exists`, `too_many_skills`.
    pub(crate) fn check_new(&self, name: &str) -> Result<(), EmbError> {
        check_name(name)?;
        if self.get(name)?.is_some() {
            return Err(EmbError("skill_exists"));
        }
        let n: i64 = self
            .con
            .query_row("SELECT COUNT(*) FROM skills", [], |r| r.get(0))
            .map_err(sq)?;
        if n >= MAX_SKILLS {
            return Err(EmbError("too_many_skills"));
        }
        Ok(())
    }

    /// Works out the skill over exactly the steps of `way`, with the typed text beside it treated as `typing` says. Nothing
    /// is stored.
    ///
    /// * `shown`: the person has just shown these very steps (a demonstration), so they need no earlier proof. Text that is
    ///   put in from beside the way needs `min_successes` in any case.
    ///
    /// Errors: `typing_left_out`, `not_proven`, `too_long`, `already_there`.
    pub(crate) fn lay_out(
        atlas: &Atlas,
        way: &[WayStep],
        min_successes: i64,
        typing: Typing,
        shown: bool,
    ) -> Result<Layout, EmbError> {
        let goal = match (way.first(), way.last()) {
            (Some((from, ..)), Some((_, _, goal))) if from != goal => goal,
            _ => return Err(EmbError("already_there")),
        };
        // The way with the typed text that belongs before its steps: (from, action, to, needs a proof).
        let (mut all, mut typed, mut other) = (Vec::new(), Vec::new(), Vec::new());
        let mut looked_at: Vec<&str> = Vec::new();
        for (from, action, to) in way {
            // A demonstration may come to a screen twice: what was done beside it is asked about and named once.
            if !looked_at.contains(&from.as_str()) {
                looked_at.push(from);
                let own: Vec<&Action> = way.iter().filter(|w| w.0 == *from).map(|w| &w.1).collect();
                let (loops, detours) = beside(atlas, from, &own)?;
                // SECURITY: a skill that would go on without the text is never made without a word (OWASP LLM06). Text
                // with a longer way back than one step does not count here: a search that opened its results, from which
                // the agent came back later, looks the same, and nearly every screen has such a field. It is named.
                if typing == Typing::Ask
                    && (detours.iter().any(|d| d.straight_back)
                        || loops.iter().any(|(a, ..)| a.kind == "type"))
                {
                    return Err(EmbError("typing_left_out"));
                }
                typed.extend(detours.into_iter().map(|d| LeftOut {
                    state: from.clone(),
                    action: d.action,
                    to: Some(d.to),
                }));
                for (action, ok, fail) in loops {
                    match (action.kind == "type", typing) {
                        // The rule of the route itself: reliability of at least 0.5.
                        (true, Typing::Include) if ok < fail => return Err(EmbError("not_proven")),
                        (true, Typing::Include) => all.push((from, action, from, true)),
                        (is_text, _) => {
                            if is_text { &mut typed } else { &mut other }.push(LeftOut {
                                state: from.clone(),
                                action,
                                to: None,
                            })
                        }
                    }
                }
            }
            all.push((from, action.clone(), to, !shown));
        }
        // Text on the last screen comes after the skill, so it is no question; but the skill does not type it.
        if !looked_at.contains(&goal.as_str()) {
            let loops = atlas.local_loops(goal)?.into_iter();
            typed.extend(
                loops
                    .filter(|(a, ..)| a.kind == "type")
                    .map(|(action, ..)| LeftOut {
                        state: goal.clone(),
                        action,
                        to: None,
                    }),
            );
        }
        if all.len() > MAX_STEPS {
            return Err(EmbError("too_long"));
        }
        let mut steps = Vec::new();
        let mut params_v = Vec::new();
        for (step_from, action, step_to, prove) in all {
            // SECURITY/quality: chunk only what has been seen to work locally on this machine (NXDB-101).
            if prove && atlas.local_edge_counts(step_from, &action, step_to)?.0 < min_successes {
                return Err(EmbError("not_proven"));
            }
            let param = if action.kind == "type" {
                if params_v.len() >= MAX_PARAMS {
                    return Err(EmbError("too_long"));
                }
                let p = format!("text_{}", params_v.len() + 1);
                params_v.push(p.clone());
                Some(p)
            } else {
                None
            };
            steps.push(SkillStep {
                expect_from: step_from.clone(),
                action,
                expect_to: step_to.clone(),
                param,
            });
        }
        // Typed text first: it is what a person must hear about when the list is cut (CWE-223).
        typed.append(&mut other);
        let left_out_more = typed.len().saturating_sub(MAX_STEPS);
        typed.truncate(MAX_STEPS);
        Ok(Layout {
            steps,
            params: params_v,
            left_out: typed,
            left_out_more,
        })
    }

    /// Stores the skill that [`SkillLibrary::lay_out`] worked out for `way`.
    ///
    /// Errors: `unknown_state`, `already_there`, `store`.
    pub(crate) fn store_way(
        &self,
        atlas: &Atlas,
        name: &str,
        way: &[WayStep],
        laid: Layout,
        intent: Option<&str>,
    ) -> Result<Compiled, EmbError> {
        let (Some((from, ..)), Some((_, _, goal))) = (way.first(), way.last()) else {
            return Err(EmbError("already_there"));
        };
        let app = atlas.app_of(from)?.ok_or(EmbError("unknown_state"))?;
        let skill = Skill {
            name: name.to_string(),
            app,
            start_state: from.to_string(),
            goal_state: goal.to_string(),
            steps: laid.steps,
            params: laid.params,
            ok: 0,
            fail: 0,
            reliability: 0.5,
            intent: intent.map(str::to_string),
        };
        self.insert(&skill)?;
        Ok(Compiled {
            skill,
            left_out: laid.left_out,
            left_out_more: laid.left_out_more,
        })
    }

    fn insert(&self, s: &Skill) -> Result<(), EmbError> {
        let now = now_ms();
        self.con
            .execute(
                "INSERT INTO skills(name, app, start_state, goal_state, steps, params, ok, fail, created_ms, updated_ms)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?9)",
                params![
                    s.name,
                    s.app,
                    s.start_state,
                    s.goal_state,
                    serde_json::to_string(&s.steps).map_err(|_| EmbError("encode"))?,
                    serde_json::to_string(&s.params).map_err(|_| EmbError("encode"))?,
                    s.ok,
                    s.fail,
                    now
                ],
            )
            .map_err(sq)?;
        if let Some(i) = &s.intent {
            // SECURITY: bound value (CWE-89); the word was allow-listed by compile / import.
            self.con
                .execute(
                    "INSERT OR REPLACE INTO skill_intents(name, intent) VALUES(?1, ?2)",
                    params![s.name, i],
                )
                .map_err(sq)?;
        }
        Ok(())
    }

    /// Reads one skill.
    pub fn get(&self, name: &str) -> Result<Option<Skill>, EmbError> {
        let row: Option<(String, String, String, String, String, i64, i64)> = self
            .con
            .query_row(
                "SELECT app, start_state, goal_state, steps, params, ok, fail FROM skills WHERE name=?1",
                [name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .optional()
            .map_err(sq)?;
        let Some((app, start, goal, steps, ps, ok, fail)) = row else {
            return Ok(None);
        };
        let intent: Option<String> = self
            .con
            .query_row(
                "SELECT intent FROM skill_intents WHERE name=?1",
                [name],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?;
        // A damaged or hand-edited file cannot smuggle an off-menu word out through exports.
        check_intent(intent.as_deref()).map_err(|_| EmbError("store"))?;
        Ok(Some(Skill {
            name: name.to_string(),
            app,
            start_state: start,
            goal_state: goal,
            steps: serde_json::from_str(&steps).map_err(|_| EmbError("store"))?,
            params: serde_json::from_str(&ps).map_err(|_| EmbError("store"))?,
            ok,
            fail,
            reliability: (ok as f64 + 1.0) / ((ok + fail) as f64 + 2.0),
            intent,
        }))
    }

    /// Skills, optionally of one app, sorted by name.
    pub fn list(&self, app: Option<&str>) -> Result<Vec<Skill>, EmbError> {
        let names: Vec<String> = {
            let mut st = self
                .con
                .prepare("SELECT name FROM skills WHERE (?1 IS NULL OR app=?1) ORDER BY name")
                .map_err(sq)?;
            let v = st
                .query_map([app], |r| r.get(0))
                .map_err(sq)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(sq)?;
            v
        };
        let mut out = Vec::new();
        for n in names {
            if let Some(s) = self.get(&n)? {
                out.push(s);
            }
        }
        Ok(out)
    }

    /// Removes a skill. Errors: `unknown_skill`.
    pub fn forget(&self, name: &str) -> Result<(), EmbError> {
        if self
            .con
            .execute("DELETE FROM skills WHERE name=?1", [name])
            .map_err(sq)?
            == 0
        {
            return Err(EmbError("unknown_skill"));
        }
        self.con
            .execute("DELETE FROM peer_skills WHERE name=?1", [name])
            .map_err(sq)?;
        self.con
            .execute("DELETE FROM skill_intents WHERE name=?1", [name])
            .map_err(sq)?;
        Ok(())
    }

    /// Proposes skills to compile: proven routes between labelled states of `app` (Soar-style chunking
    /// candidates). Returns `(from_label, to_label, steps)`; nothing is stored.
    pub fn suggest(
        &self,
        atlas: &Atlas,
        app: &str,
        min_successes: i64,
    ) -> Result<Vec<(String, String, usize)>, EmbError> {
        let labels = atlas.labels(app)?;
        let mut out = Vec::new();
        for (fid, fl) in &labels {
            for (tid, tl) in &labels {
                if fid == tid {
                    continue;
                }
                if let Some(r) = atlas.plan(fid, tid, 0.5)? {
                    let mut proven = !r.steps.is_empty() && r.steps.len() > 1;
                    for s in &r.steps {
                        if atlas.local_edge_counts(&s.from, &s.action, &s.to)?.0 < min_successes {
                            proven = false;
                        }
                    }
                    if proven {
                        out.push((fl.clone(), tl.clone(), r.steps.len()));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Starts a run of `name` from the screen `current`, with values for the skill's parameters.
    ///
    /// Errors: `unknown_skill`, `wrong_start` (precondition: the agent must be on the start screen),
    /// `missing_argument`, `bad_argument` (unknown name, > 4 KiB, or a NUL byte), `too_many_runs`, `irreversible_step`
    /// (a peer's skill with a step that sends, pays, publishes, deletes or touches credentials; see
    /// [`SkillLibrary::begin_on`], which also looks at the screen map).
    pub fn begin(
        &mut self,
        name: &str,
        current: &str,
        args: HashMap<String, String>,
    ) -> Result<NextStep, EmbError> {
        let skill = self.get(name)?.ok_or(EmbError("unknown_skill"))?;
        // SECURITY: ENW-12 also for what an older version stored before imports refused it (OWASP LLM06). The skill
        // stays in the library and can be read or forgotten, but is never handed out step by step.
        let mut targets = skill.steps.iter().map(|s| s.action.target.as_str());
        if targets.any(target_irreversible) && self.is_peer(name)? {
            return Err(EmbError("irreversible_step"));
        }
        if current != skill.start_state {
            return Err(EmbError("wrong_start"));
        }
        for (k, v) in &args {
            if !skill.params.contains(k) || v.len() > 4096 || v.contains('\0') {
                return Err(EmbError("bad_argument"));
            }
        }
        if skill.params.iter().any(|p| !args.contains_key(p)) {
            return Err(EmbError("missing_argument"));
        }
        if self.runs.len() >= MAX_RUNS {
            return Err(EmbError("too_many_runs"));
        }
        let id = random_token()?;
        let run = Run {
            skill,
            index: 0,
            args,
        };
        let next = Self::step_of(&id, &run);
        self.runs.insert(id, run);
        Ok(next)
    }

    /// [`SkillLibrary::begin`] for a caller that has the screen map at hand: it also refuses a skill that was compiled
    /// here (by an older version) over a step which only a peer has shown and which cannot be taken back.
    ///
    /// Errors: as `begin`; `irreversible_step` also for such a step ([`Atlas::step_blocked`]).
    pub fn begin_on(
        &mut self,
        atlas: &Atlas,
        name: &str,
        current: &str,
        args: HashMap<String, String>,
    ) -> Result<NextStep, EmbError> {
        for s in &self.get(name)?.ok_or(EmbError("unknown_skill"))?.steps {
            // SECURITY: a peer's word is not this machine's experience (CWE-345, OWASP LLM06).
            if atlas.step_blocked(&s.expect_from, &s.action, &s.expect_to)? {
                return Err(EmbError("irreversible_step"));
            }
        }
        self.begin(name, current, args)
    }

    fn step_of(id: &str, run: &Run) -> NextStep {
        let s = &run.skill.steps[run.index];
        NextStep {
            run: id.to_string(),
            index: run.index,
            of: run.skill.steps.len(),
            action: s.action.clone(),
            text: s.param.as_ref().and_then(|p| run.args.get(p).cloned()),
            expect: s.expect_to.clone(),
        }
    }

    /// Reports the screen seen after the current step. Advances, finishes, or ends the run as diverged
    /// (with a fresh route from `observed` to the goal when the atlas knows one).
    ///
    /// Errors: `unknown_run`.
    pub fn observe(
        &mut self,
        atlas: &Atlas,
        run: &str,
        observed: &str,
    ) -> Result<RunStatus, EmbError> {
        let r = self.runs.get_mut(run).ok_or(EmbError("unknown_run"))?;
        let expected = r.skill.steps[r.index].expect_to.clone();
        if observed != expected {
            let r = self.runs.remove(run).ok_or(EmbError("unknown_run"))?;
            self.count(&r.skill.name, false)?;
            let replan = if atlas.app_of(observed)?.is_some() {
                atlas.plan(observed, &r.skill.goal_state, 0.2)?
            } else {
                None
            };
            return Ok(RunStatus::Diverged {
                run: run.to_string(),
                expected,
                observed: observed.to_string(),
                replan,
            });
        }
        r.index += 1;
        if r.index == r.skill.steps.len() {
            let r = self.runs.remove(run).ok_or(EmbError("unknown_run"))?;
            self.count(&r.skill.name, true)?;
            return Ok(RunStatus::Done {
                run: run.to_string(),
                skill: r.skill.name,
            });
        }
        Ok(RunStatus::Next(Self::step_of(run, r)))
    }

    /// Abandons a run (counted as a failure).
    pub fn abort(&mut self, run: &str) -> Result<(), EmbError> {
        let r = self.runs.remove(run).ok_or(EmbError("unknown_run"))?;
        self.count(&r.skill.name, false)
    }

    fn count(&self, name: &str, ok: bool) -> Result<(), EmbError> {
        let col = if ok { "ok=ok+1" } else { "fail=fail+1" };
        // `col` is one of two constants above, never input (CWE-89).
        self.con
            .execute(
                // SECURITY: `col` is one of two constant SET clauses; name and time are bound (CWE-89).
                &format!("UPDATE skills SET {col}, updated_ms=?2 WHERE name=?1"),
                params![name, now_ms()],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Exports a skill as JSON with a SHA-256 digest over its canonical content (counts excluded).
    pub fn export(&self, name: &str) -> Result<serde_json::Value, EmbError> {
        let s = self.get(name)?.ok_or(EmbError("unknown_skill"))?;
        let mut body = serde_json::json!({"kind": EXPORT_KIND, "name": s.name, "app": s.app, "start_state": s.start_state,
            "goal_state": s.goal_state, "steps": s.steps, "params": s.params});
        // ENW-29: the intent is digested only when present, so untagged exports keep their bytes and digest.
        if let Some(i) = &s.intent {
            body["intent"] = serde_json::Value::from(i.as_str());
        }
        let digest = sha256_hex(body.to_string().as_bytes());
        Ok(serde_json::json!({"skill": body, "sha256": digest}))
    }

    /// Imports an exported skill. The digest must match; the skill must name states known to `atlas` (the
    /// importing machine has seen those screens), step chains must connect, and it starts with zero counts.
    ///
    /// Errors: `bad_export`, `digest_mismatch`, `unknown_state`, `skill_exists`, `bad_name`, `too_long`.
    pub fn import(&self, atlas: &Atlas, v: &serde_json::Value) -> Result<String, EmbError> {
        let b = checked_body(v)?;
        if self.get(&b.name)?.is_some() {
            return Err(EmbError("skill_exists"));
        }
        let mut prev = b.start_state.clone();
        for s in &b.steps {
            s.action.key()?;
            if s.expect_from != prev
                || atlas.app_of(&s.expect_from)?.is_none()
                || atlas.app_of(&s.expect_to)?.is_none()
            {
                return Err(EmbError("unknown_state"));
            }
            if let Some(p) = &s.param {
                if !b.params.contains(p) || s.action.kind != "type" {
                    return Err(EmbError("bad_export"));
                }
            }
            prev = s.expect_to.clone();
        }
        if prev != b.goal_state {
            return Err(EmbError("bad_export"));
        }
        let skill = Skill {
            name: b.name.clone(),
            app: b.app,
            start_state: b.start_state,
            goal_state: b.goal_state,
            steps: b.steps,
            params: b.params,
            ok: 0,
            fail: 0,
            reliability: 0.5,
            intent: b.intent,
        };
        self.insert(&skill)?;
        Ok(b.name)
    }
}

#[cfg(test)]
mod cross_language_vectors {
    use super::*;
    use serde_json::Value;

    #[test]
    fn skill_body_shape_matches_shared_cross_language_vectors() {
        let doc: Value = serde_json::from_str(include_str!(
            "../tests/data/embodied-pack-cross-language-vectors.json"
        ))
        .unwrap();
        for case in doc["skill_body_cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let raw = case["body"].as_str().unwrap();
            let body: Value = serde_json::from_str(raw).unwrap();
            let expected = case["valid"].as_bool().unwrap();
            assert_eq!(parse_skill_body(&body).is_ok(), expected, "{name}");
        }
    }
}
