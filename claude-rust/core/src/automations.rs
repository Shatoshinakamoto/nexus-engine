//! File: claude-rust/core/src/automations.rs
//!
//! Purpose: SHP-20 (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md): small automations that a person writes as JSON: pull the
//! project, run an approved check, start an agent with a prompt. No script and no interpreter: the three kinds of step
//! below are all there is.
//! Used by: `nexus-develop automation` (crate::automations_cli) and the Automations card of the desktop
//! (crate::automations_bridge).
//!
//! Rules:
//! - Every automation has a token limit and a time limit. A run gets a budget of its own (SHP-14) with both, and a
//!   clock for the whole run, so waiting, checks and pulls count too.
//! - It runs only when the person approved exactly this text: the approval is the SHA-256 of the definition. Any change
//!   takes the approval away.
//! - Only the person or the person's plan (`every`) starts a run. A nudge, from an agent for example, leaves a question
//!   for the person and never starts anything.
//! - A planned run that was missed is not made up for: the person is asked once per missed time.
//! - A run with a `resource` waits in its queue as class automation, behind people and agents (SHP-17).
//!
//! Inputs and trust boundaries: definitions from the person; the project folder, its git remote, check output and model
//! answers, which are all untrusted. Outputs: `<data>/develop/automations.json` with the last [`MAX_RUNS`] runs of each.
//!
//! Security controls:
//! - Closed format: unknown fields and steps are refused, everything has a size limit (CWE-20, CWE-400, CWE-770).
//! - Approval bound to the hash (CWE-345, CWE-367, NIST CM-5): asked again under the lock when the run starts. A check
//!   needs its own approval of its exact command as well (crate::develop::check_digest).
//! - Processes that an agent started are refused every change except a nudge (NIST AC-6, OWASP LLM06); see
//!   [`agent_refusal`] for what that cannot stop.
//! - Nobody is there to answer, so every question of the agent is answered no (crate::schedule::Unattended): it can
//!   change files in `auto-edit` mode, and runs no command.
//! - Pull is fetch plus fast-forward with hardened git (crate::git_run): no hooks, no filters, https and ssh only
//!   (CWE-94, NIST SC-7).
//! - Logs are redacted before they are cut and stored (CWE-532, CWE-150). A definition with a key in it is refused
//!   (CWE-312). Keys for the model come from `NEXUS_API_KEY` only.
//! - Store changes under a lock file with an atomic replace; one run at a time per automation under a lock of the
//!   operating system, which a crash frees (CWE-362).
//!
//! Dependencies: crate::{develop, coord, task_budget, turn_journal, agent_cli, git_run, schedule}, serde. No new crates.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::agent_cli::{self, AgentSpec, AgentState, Mode, Sandbox, SessionMeta, SessionStore};
use crate::coord::{refuse_secrets, CoordStore, Who};
use crate::develop::{self, exclusive_lock, is_id, Actor, DevelopStore};
use crate::event_log::{Draft, EventLog};
use crate::fsutil::{open_append_private, read_text_capped, write_file_atomic};
use crate::git_run::{is_branch, person_setting, plain_path, Net, Repo};
use crate::path_locks::{PathLocks, TurnLocks};
use crate::rng::random_hex;
use crate::schedule::{parse_every, Unattended};
use crate::task_budget::{self, Budgets, Limits, BUDGET_ENV};
use crate::turn_journal::{self, Origin, TurnStore};
use crate::work_loop::{run_command_with, CheckSpec, HttpModel, Model, Sent};

type R<T> = Result<T, String>;

pub const VERSION: u32 = 1;
/// Largest definition as text.
pub const MAX_TEXT: usize = 64 * 1024;
pub const MAX_AUTOMATIONS: usize = 32;
pub const MAX_STEPS: usize = 16;
/// Runs kept for each automation; the oldest go first.
pub const MAX_RUNS: usize = 50;
pub const MAX_PROMPT: usize = 16_000;
/// Limits a definition may ask for.
pub const TOKENS: std::ops::RangeInclusive<u64> = 1_000..=50_000_000;
pub const SECONDS: std::ops::RangeInclusive<u64> = 10..=86_400;
/// Log kept of one run.
const MAX_LOG: usize = 4 * 1024;
/// Log text held before it is redacted and cut.
const LOG_BUFFER: usize = 64 * 1024;
const MAX_FILE: usize = 24 * 1024 * 1024;
const FILE: &str = "automations.json";
const LOCK: &str = "automations.lock";
/// How often a run looks whether its resource is free.
const POLL: Duration = Duration::from_secs(2);
/// Longest answer of the agent step's model.
const MAX_ANSWER: u32 = 2_048;

/// What an automation does. This text is what the person approves.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Definition {
    pub version: u32,
    pub name: String,
    /// The Develop project (`pj_...`).
    pub project: String,
    /// The folder the steps work in (absolute).
    pub folder: String,
    pub steps: Vec<Step>,
    pub caps: Caps,
    /// `30m`, `2h`, `1d`; without it only the person starts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub every: Option<String>,
    /// A shared resource (`rs_...`) to hold during the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

/// Both are required.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Caps {
    pub tokens: u64,
    pub seconds: u64,
}

/// `{"pull": {}}`, `{"check": "ck_..."}` or `{"agent": {...}}`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum Step {
    Pull(PullStep),
    Check(String),
    Agent(AgentStep),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PullStep {}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentStep {
    pub prompt: String,
    pub endpoint: String,
    pub model: String,
    /// `plan` (reads only, the default) or `auto-edit` (changes files without asking).
    #[serde(default = "plan_mode")]
    pub mode: String,
    #[serde(default = "agent_steps")]
    pub max_steps: usize,
}

fn plan_mode() -> String {
    "plan".into()
}
fn agent_steps() -> usize {
    20
}

/// One step of one run.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StepRun {
    /// pull | check | agent | queue
    pub kind: String,
    pub ok: bool,
    pub note: String,
}

/// One run.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Run {
    pub id: String,
    /// person | plan
    pub trigger: String,
    /// The revision that ran.
    pub sha256: String,
    /// Seconds since the epoch.
    pub at: u64,
    #[serde(default)]
    pub ended: u64,
    /// running | passed | failed | capped | stopped | broken-off
    pub result: String,
    #[serde(default)]
    pub steps: Vec<StepRun>,
    #[serde(default)]
    pub budget: String,
    #[serde(default)]
    pub tokens: u64,
    /// The saved `nexus` session of the last agent step.
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub log: String,
}

/// A question that waits for the person.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Question {
    /// missed | approval | nudge | broken-off
    pub kind: String,
    /// The planned time that was missed, or when it was asked. One question for each.
    pub key: u64,
    #[serde(default)]
    pub note: String,
}

/// One automation with its state.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Automation {
    pub id: String,
    pub definition: Definition,
    /// SHA-256 of the definition the person approved.
    #[serde(default)]
    pub approved: Option<String>,
    #[serde(default)]
    pub paused: bool,
    /// Next planned start, seconds since the epoch; 0 without a plan.
    #[serde(default)]
    pub next_at: u64,
    #[serde(default)]
    pub question: Option<Question>,
    /// The board thread that stands in the queue of the resource.
    #[serde(default)]
    pub thread: Option<String>,
    #[serde(default)]
    pub runs: Vec<Run>,
    pub created: u64,
    pub updated: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Book {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    automations: Vec<Automation>,
}

/// Who starts a run. There is no third way: a nudge has no trigger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    Person,
    Plan,
}

impl Automation {
    /// True when the person approved the definition as it is now.
    pub fn is_approved(&self) -> bool {
        self.approved.as_deref() == Some(self.definition.sha256().as_str())
    }
}

impl Definition {
    /// Reads and checks a definition. The folder comes back in its real form.
    ///
    /// Security: closed format, bounds on every value, no secrets (CWE-20, CWE-312). Nothing is started or fetched.
    pub fn parse(text: &str) -> R<Definition> {
        if text.len() > MAX_TEXT {
            return Err("An automation has at most 64 KiB of text.".into());
        }
        let mut d: Definition = serde_json::from_str(text).map_err(|e| {
            format!(
                "This is not an automation: {}",
                crate::rail::clean(&e.to_string(), 200)
            )
        })?;
        d.check()?;
        let folder = std::fs::canonicalize(&d.folder)
            .ok()
            .filter(|p| p.is_dir())
            .ok_or("The folder does not exist.")?;
        d.folder = plain_path(&folder).to_string_lossy().into_owned();
        Ok(d)
    }

    fn check(&self) -> R<()> {
        if self.version != VERSION {
            return Err("\"version\" must be 1.".into());
        }
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > 100 || crate::rail::clean(name, 400) != name {
            return Err("The name has 1 to 100 characters on one line.".into());
        }
        if !self.project.starts_with("pj_") || !is_id(&self.project) {
            return Err("\"project\" is a project id such as pj_0123456789abcdef.".into());
        }
        if self.folder.len() > 4_096 || !Path::new(&self.folder).is_absolute() {
            return Err("\"folder\" is an absolute path.".into());
        }
        if self.steps.is_empty() || self.steps.len() > MAX_STEPS {
            return Err(format!("An automation has 1 to {MAX_STEPS} steps."));
        }
        // Both limits are required by the format; here they get their bounds.
        if !TOKENS.contains(&self.caps.tokens) || !SECONDS.contains(&self.caps.seconds) {
            return Err(format!(
                "\"caps\" needs tokens from {} to {} and seconds from {} to {}.",
                TOKENS.start(),
                TOKENS.end(),
                SECONDS.start(),
                SECONDS.end()
            ));
        }
        if let Some(e) = &self.every {
            let every = parse_every(e).map_err(|e| e.replace("--every", "\"every\""))?;
            if every < self.caps.seconds {
                return Err("\"every\" is shorter than the time limit of one run.".into());
            }
        }
        if self
            .resource
            .as_ref()
            .is_some_and(|r| !r.starts_with("rs_") || !is_id(r))
        {
            return Err("\"resource\" is a resource id such as rs_0123456789abcdef.".into());
        }
        for (i, s) in self.steps.iter().enumerate() {
            let n = i + 1;
            match s {
                Step::Pull(_) => {}
                Step::Check(id) if id.starts_with("ck_") && is_id(id) => {}
                Step::Check(_) => {
                    return Err(format!(
                        "Step {n}: \"check\" is a check id such as ck_0123456789abcdef."
                    ))
                }
                Step::Agent(a) => {
                    if a.prompt.trim().is_empty() || a.prompt.len() > MAX_PROMPT {
                        return Err(format!("Step {n}: the prompt has 1 to {MAX_PROMPT} bytes."));
                    }
                    // `ask` would only collect questions that nobody answers.
                    if !matches!(a.mode.as_str(), "plan" | "auto-edit") {
                        return Err(format!("Step {n}: \"mode\" is plan or auto-edit."));
                    }
                    if !(1..=agent_cli::MAX_STEPS).contains(&a.max_steps) {
                        return Err(format!(
                            "Step {n}: \"maxSteps\" is 1 to {}.",
                            agent_cli::MAX_STEPS
                        ));
                    }
                    if a.endpoint.len() > 2_000 {
                        return Err(format!("Step {n}: the endpoint is too long."));
                    }
                    // SECURITY: https, or http on this computer (CWE-319).
                    HttpModel::new(&a.endpoint, &a.model, None, MAX_ANSWER)
                        .map_err(|e| format!("Step {n}: {e}"))?;
                }
            }
        }
        refuse_secrets(&serde_json::to_value(self).unwrap_or_default())
    }

    /// The revision: SHA-256 of the definition in one fixed form, so spaces and the order of fields do not matter.
    pub fn sha256(&self) -> String {
        let mut bytes = b"nexus-automation-v1\n".to_vec();
        bytes.extend(serde_json::to_vec(self).unwrap_or_default());
        crate::audit::sha256_hex_bytes(&bytes)
    }

    /// Everything it will do, in words, one line each; for `show` and for the approval dialog.
    pub fn describe(&self, board: Option<&develop::Board>) -> Vec<String> {
        let q = |s: &str| crate::describe::quote(s, crate::describe::FULL);
        let mut out = vec![format!("Folder: {}", q(&self.folder))];
        if let Some(r) = &self.resource {
            out.push(format!(
                "Waits for the shared resource {r}, behind people and agents."
            ));
        }
        for (i, s) in self.steps.iter().enumerate() {
            let n = i + 1;
            match s {
                Step::Pull(_) => out.push(format!(
                    "{n}. Pull: git fetch from origin, then fast-forward only."
                )),
                Step::Check(id) => {
                    let what = board
                        .and_then(|b| {
                            b.checks
                                .iter()
                                .find(|c| &c.id == id && c.project_id == self.project)
                        })
                        .map(|c| format!("{} ({})", q(&c.name), q(&c.argv.join(" "))))
                        .unwrap_or_else(|| format!("{id} (not in this project)"));
                    out.push(format!("{n}. Run the check {what}."));
                }
                Step::Agent(a) => {
                    let how = if a.mode == "auto-edit" {
                        "It changes files without asking."
                    } else {
                        "It only reads."
                    };
                    out.push(format!(
                        "{n}. Start an agent with {} at {}, at most {} steps. {how} It runs no command.",
                        q(&a.model),
                        q(&a.endpoint),
                        a.max_steps
                    ));
                    out.push(format!("   Prompt: {}", q(&a.prompt)));
                }
            }
        }
        out.push(format!(
            "Limits for one run: {} tokens, {} seconds.",
            self.caps.tokens, self.caps.seconds
        ));
        out.push(match &self.every {
            Some(e) => format!(
                "Starts every {} while `nexus-develop automation run-due` is called by a timer.",
                q(e)
            ),
            None => "Starts only when you start it.".into(),
        });
        out
    }

    fn every_secs(&self) -> Option<u64> {
        self.every.as_deref().and_then(|e| parse_every(e).ok())
    }
}

/// Why this process may not change or start automations, when an agent started it.
///
/// Security: least privilege (NIST AC-6). The two variables are set on every command that a NEXUS agent runs. A program
/// that removes them on purpose is not stopped here; it needs a command the person let run without a sandbox.
pub fn agent_refusal() -> Option<&'static str> {
    (std::env::var_os(crate::rail::AGENT_ENV).is_some() || task_budget::is_child())
        .then_some("An agent cannot do this. It can ask with `nexus-develop automation nudge ID`; the person decides.")
}

/// Log text of a run, limited while it is written.
#[derive(Default)]
struct Log(Vec<u8>);

impl std::io::Write for Log {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(b);
        if self.0.len() > 2 * LOG_BUFFER {
            let from = self.0.len() - LOG_BUFFER;
            // Go on at a line start: half a line could hold half a key that no pattern knows.
            let cut = self.0[from..]
                .iter()
                .position(|c| *c == b'\n')
                .map_or(self.0.len(), |i| from + i + 1);
            self.0.drain(..cut);
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    /// SECURITY: redaction first, then control characters, then the cut (CWE-532, CWE-150).
    fn finish(&self) -> String {
        let text = crate::redact::redact(&String::from_utf8_lossy(&self.0));
        let lines: Vec<String> = text.lines().map(|l| crate::rail::clean(l, 400)).collect();
        develop::tail_text(lines.join("\n").as_bytes(), MAX_LOG)
    }
}

/// One line for a step's note.
fn note(s: &str) -> String {
    crate::rail::clean(&crate::redact::redact(s).replace(['\n', '\r'], " "), 300)
}

/// A model that is cut off when the run's time is up. The budget limits the time of the model calls; this limits the
/// time on the clock.
struct Until<'a> {
    inner: &'a mut dyn Model,
    end: Instant,
    over: bool,
}

impl Until<'_> {
    fn go(&mut self, send: &mut dyn FnMut(&mut dyn Model) -> R<String>) -> R<String> {
        let left = self.end.saturating_duration_since(Instant::now());
        self.over = left.is_zero();
        if self.over {
            return Err("The time limit of this run is used up.".into());
        }
        send(self.inner)
    }
}

impl Model for Until<'_> {
    fn chat(&mut self, system: &str, user: &str) -> R<String> {
        self.go(&mut |m| m.chat(system, user))
    }
    fn chat_slot(&mut self, slot: &str, system: &str, user: &str) -> R<String> {
        self.go(&mut |m| m.chat_slot(slot, system, user))
    }
    fn chat_sample(
        &mut self,
        slot: &str,
        system: &str,
        user: &str,
        t: f32,
        seed: u64,
    ) -> R<String> {
        self.go(&mut |m| m.chat_sample(slot, system, user, t, seed))
    }
    fn chat_turns(&mut self, slot: &str, system: &str, turns: &[(String, String)]) -> R<String> {
        self.go(&mut |m| m.chat_turns(slot, system, turns))
    }
    fn usage(&self) -> (u64, u64) {
        self.inner.usage()
    }
    fn last_send(&self) -> Sent {
        if self.over {
            Sent::NotSent
        } else {
            self.inner.last_send()
        }
    }
    fn limit_call(&mut self, max: Option<Duration>) {
        let left = self
            .end
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        self.inner
            .limit_call(Some(max.map_or(left, |m| m.min(left))));
    }
    fn ready(&mut self) -> R<()> {
        self.inner.ready()
    }
    fn stopped(&self) -> Option<String> {
        self.inner.stopped()
    }
    fn limit(&self) -> Option<crate::usage_limit::UsageLimit> {
        self.inner.limit()
    }
}

/// Makes the model of an agent step; tests give a scripted one.
pub type MakeModel<'a> = &'a mut dyn FnMut(&AgentStep) -> R<Box<dyn Model>>;

/// The model of a real run. The key comes from the environment only (CWE-214, CWE-256).
pub fn http_model(a: &AgentStep) -> R<Box<dyn Model>> {
    let key = std::env::var("NEXUS_API_KEY")
        .ok()
        .filter(|k| !k.is_empty());
    Ok(Box::new(HttpModel::new(
        &a.endpoint,
        &a.model,
        key,
        MAX_ANSWER,
    )?))
}

/// The store in one data folder.
pub struct Automations {
    /// The NEXUS data folder; the store is in its `develop` folder.
    data: PathBuf,
}

/// What a finished step says.
struct Done {
    ok: bool,
    note: String,
}

fn done(ok: bool, text: impl AsRef<str>) -> Done {
    Done {
        ok,
        note: note(text.as_ref()),
    }
}

fn now() -> u64 {
    (develop::now_ms() / 1_000.0) as u64
}

impl Automations {
    pub fn new(data: &Path) -> Self {
        Automations {
            data: data.to_path_buf(),
        }
    }

    fn dir(&self) -> PathBuf {
        self.data.join("develop")
    }

    fn load(&self) -> R<Book> {
        let text = read_text_capped(&self.dir().join(FILE), MAX_FILE)
            .map_err(|_| "The automations could not be read.".to_string())?;
        let Some(text) = text else {
            return Ok(Book {
                version: VERSION,
                automations: vec![],
            });
        };
        let b: Book = serde_json::from_str(&text)
            .map_err(|_| "The automations file is damaged.".to_string())?;
        // SECURITY: the file is read as untrusted: ids become file names, and a definition is checked again (CWE-22).
        if b.version > VERSION
            || b.automations.len() > MAX_AUTOMATIONS
            || !b
                .automations
                .iter()
                .all(|a| is_automation_id(&a.id) && a.definition.check().is_ok())
        {
            return Err("The automations file is damaged or from a newer version.".into());
        }
        Ok(b)
    }

    /// Changes the store under its lock. `act` names the change in the event file, without texts.
    fn update<T>(
        &self,
        act: &str,
        change: impl FnOnce(&mut Book) -> R<(T, String, String)>,
    ) -> R<T> {
        let dir = self.dir();
        let _lock = exclusive_lock(
            &dir,
            LOCK,
            "The automations are busy. Try again in a moment.",
        )?;
        let mut b = self.load()?;
        let (out, id, project) = change(&mut b)?;
        b.version = VERSION;
        let text = serde_json::to_vec_pretty(&b)
            .map_err(|_| "The automations could not be saved.".to_string())?;
        if text.len() > MAX_FILE {
            return Err("The automations file is full. Remove an automation first.".into());
        }
        write_file_atomic(&dir.join(FILE), &text)
            .map_err(|_| "The automations could not be saved.".to_string())?;
        let who = if agent_refusal().is_some() {
            Actor::Model
        } else {
            Actor::Person
        }
        .as_str();
        EventLog::new(&dir).append(
            "automation",
            None,
            &[Draft {
                action: act.into(),
                project,
                who: who.into(),
                ids: vec![id],
            }],
        );
        Ok(out)
    }

    /// [`Automations::update`] of one automation.
    fn on<T>(&self, act: &str, id: &str, change: impl FnOnce(&mut Automation) -> R<T>) -> R<T> {
        self.update(act, |b| {
            let a = b
                .automations
                .iter_mut()
                .find(|a| a.id == id)
                .ok_or("No such automation.")?;
            let out = change(a)?;
            a.updated = now();
            Ok((out, a.id.clone(), a.definition.project.clone()))
        })
    }

    /// All automations, newest first. A run whose program is gone shows as broken off.
    pub fn list(&self, project: Option<&str>) -> R<Vec<Automation>> {
        let mut all: Vec<Automation> = self
            .load()?
            .automations
            .into_iter()
            .filter(|a| project.is_none_or(|p| p == a.definition.project))
            .collect();
        for a in &mut all {
            if a.runs.last().is_some_and(|r| r.result == "running") && !self.in_use(&a.id) {
                a.runs.last_mut().unwrap().result = "broken-off".into();
            }
        }
        all.reverse();
        Ok(all)
    }

    pub fn get(&self, id: &str) -> R<Automation> {
        self.list(None)?
            .into_iter()
            .find(|a| a.id == id)
            .ok_or("No such automation.".into())
    }

    /// Adds a definition, or replaces the one of `id`. It is not approved by this. The person only.
    pub fn save(&self, id: Option<&str>, text: &str) -> R<Automation> {
        let d = Definition::parse(text)?;
        let board = DevelopStore::new(self.dir()).load()?;
        if !board.projects.iter().any(|p| p.id == d.project) {
            return Err("There is no such project.".into());
        }
        let t = now();
        let next = d.every_secs().map_or(0, |e| t + e);
        match id {
            Some(id) => self.on("automationSave", id, |a| {
                if d.sha256() != a.definition.sha256() {
                    // SECURITY: a changed text is a new text (CWE-367, NIST CM-5).
                    a.approved = None;
                    a.next_at = next;
                    a.definition = d;
                }
                Ok(a.clone())
            }),
            None => self.update("automationSave", |b| {
                if b.automations.len() >= MAX_AUTOMATIONS {
                    return Err(format!(
                        "There can be {MAX_AUTOMATIONS} automations. Remove one first."
                    ));
                }
                let a = Automation {
                    id: format!("au_{}", random_hex(8).map_err(str::to_string)?),
                    definition: d,
                    approved: None,
                    paused: false,
                    next_at: next,
                    question: None,
                    thread: None,
                    runs: vec![],
                    created: t,
                    updated: t,
                };
                b.automations.push(a.clone());
                Ok((a.clone(), a.id, a.definition.project))
            }),
        }
    }

    /// The person's yes to the revision `sha256`. Fails when the text is another one by now.
    pub fn approve(&self, id: &str, sha256: &str) -> R<Automation> {
        self.on("automationApprove", id, |a| {
            if a.definition.sha256() != sha256 {
                return Err("The automation changed meanwhile. Look at it again.".into());
            }
            a.approved = Some(sha256.into());
            if a.question.as_ref().is_some_and(|q| q.kind == "approval") {
                a.question = None;
            }
            Ok(a.clone())
        })
    }

    /// Stops the plan and a run that is on its way: its budget gives no further model call, and no further step starts.
    /// `on = false` lets the plan go on from now. The person only.
    pub fn pause(&self, id: &str, on: bool) -> R<Automation> {
        let a = self.on("automationPause", id, |a| {
            a.paused = on;
            if !on {
                a.next_at = a.definition.every_secs().map_or(0, |e| now() + e);
            }
            Ok(a.clone())
        })?;
        if let Some(r) = a
            .runs
            .last()
            .filter(|r| on && r.result == "running" && !r.budget.is_empty())
        {
            // The run may have ended in this moment; then its budget is closed and there is nothing to stop.
            let _ = Budgets::open(&self.dir()).pause(&r.budget);
        }
        Ok(a)
    }

    /// Removes an automation with its runs. The person only.
    pub fn remove(&self, id: &str) -> R<()> {
        let _run = self.run_lock(id)?;
        self.update("automationRemove", |b| {
            let i = b
                .automations
                .iter()
                .position(|a| a.id == id)
                .ok_or("No such automation.")?;
            let a = b.automations.remove(i);
            Ok(((), a.id, a.definition.project))
        })
    }

    /// Leaves a question for the person; anybody may do this, also an agent. It never starts a run.
    pub fn nudge(&self, id: &str, text: &str) -> R<()> {
        self.on("automationNudge", id, |a| {
            // The first question stays: a stream of nudges cannot replace what the person has not read (CWE-400).
            if a.question.is_none() {
                a.question = Some(Question {
                    kind: "nudge".into(),
                    key: now(),
                    note: note(text),
                });
            }
            Ok(())
        })
    }

    /// The person has seen the question and wants nothing.
    pub fn dismiss(&self, id: &str) -> R<()> {
        self.on("automationDismiss", id, |a| {
            a.question = None;
            Ok(())
        })
    }

    fn lock_file(&self, id: &str) -> R<PathBuf> {
        if !is_automation_id(id) {
            return Err("That is not an automation id.".into());
        }
        Ok(self.dir().join(format!("automation-{id}.lock")))
    }

    /// One run at a time. The system frees the lock when the process ends, however it ends.
    fn run_lock(&self, id: &str) -> R<File> {
        let path = self.lock_file(id)?;
        crate::fsutil::ensure_private_dir(&self.dir())
            .map_err(|_| "The Develop folder could not be created.".to_string())?;
        let f = open_append_private(&path)
            .map_err(|_| "The automation's lock could not be opened.".to_string())?;
        // A list that looks whether somebody runs holds the lock for an instant.
        for _ in 0..25 {
            if f.try_lock().is_ok() {
                return Ok(f);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err("This automation is running.".into())
    }

    fn in_use(&self, id: &str) -> bool {
        let f = self
            .lock_file(id)
            .ok()
            .and_then(|p| std::fs::OpenOptions::new().read(true).open(p).ok());
        f.is_some_and(|f| matches!(f.try_lock_shared(), Err(std::fs::TryLockError::WouldBlock)))
    }

    /// Runs what the plan says is due now. Returns the ids that ran.
    ///
    /// The next time is saved before a run starts, so a run that dies is not repeated by the next tick (SHP-11). A time
    /// that was missed by a whole interval is not made up for; the person is asked once (FQK-32).
    pub fn run_due(&self, make: MakeModel) -> R<Vec<(String, Run)>> {
        let t = now();
        let due: Vec<String> = self
            .load()?
            .automations
            .iter()
            .filter(|a| {
                !a.paused && a.next_at > 0 && a.next_at <= t && a.definition.every.is_some()
            })
            .map(|a| a.id.clone())
            .collect();
        let mut ran = Vec::new();
        for id in due {
            let go = self.on("automationDue", &id, |a| {
                let Some(every) = a
                    .definition
                    .every_secs()
                    .filter(|_| !a.paused && a.next_at <= t)
                else {
                    return Ok(false);
                };
                let planned = a.next_at;
                let late = (t - planned) / every;
                a.next_at = planned + (late + 1) * every;
                let ask = |kind: &str| {
                    Some(Question {
                        kind: kind.into(),
                        key: planned,
                        note: String::new(),
                    })
                };
                if !a.is_approved() {
                    a.question = a.question.take().or_else(|| ask("approval"));
                    return Ok(false);
                }
                if late > 0 {
                    a.question = a.question.take().or_else(|| ask("missed"));
                    return Ok(false);
                }
                Ok(true)
            })?;
            if go {
                // One automation that cannot start does not keep the others from running.
                match self.run(&id, Trigger::Plan, make) {
                    Ok(r) => ran.push((id, r)),
                    Err(e) => eprintln!("automation {id}: {e}"),
                }
            }
        }
        Ok(ran)
    }

    /// Runs one automation to its end and returns the record of the run.
    ///
    /// # Errors
    /// Not approved, already running, or a store that cannot be written: then nothing was started. What goes wrong later
    /// is in the record.
    pub fn run(&self, id: &str, trigger: Trigger, make: MakeModel) -> R<Run> {
        let _lock = self.run_lock(id)?;
        let budgets = Budgets::open(&self.dir());
        let seen = self.get(id)?;
        if !seen.is_approved() {
            return Err("Approve this automation first; its text is new or was changed.".into());
        }
        let caps = seen.definition.caps;
        let budget = budgets.create(
            "automation",
            Some(&seen.definition.project),
            Limits {
                turns: None,
                tokens: Some(caps.tokens),
                seconds: Some(caps.seconds),
            },
        )?;
        let started = self.on("automationRun", id, |a| {
            // SECURITY: asked again under the store's lock, for the very text that runs below (CWE-367).
            if !a.is_approved() || a.definition != seen.definition {
                return Err("The automation changed meanwhile. Look at it again.".into());
            }
            if trigger == Trigger::Plan && a.paused {
                return Err("This automation is paused.".into());
            }
            a.paused = false;
            a.question = None;
            if let Some(r) = a.runs.last_mut().filter(|r| r.result == "running") {
                r.result = "broken-off".into();
            }
            let run = Run {
                id: format!("ar_{}", random_hex(8).map_err(str::to_string)?),
                trigger: if trigger == Trigger::Person {
                    "person"
                } else {
                    "plan"
                }
                .into(),
                sha256: a.definition.sha256(),
                at: now(),
                ended: 0,
                result: "running".into(),
                steps: vec![],
                budget: budget.id.clone(),
                tokens: 0,
                session: None,
                log: String::new(),
            };
            a.runs.push(run.clone());
            let extra = a.runs.len().saturating_sub(MAX_RUNS);
            a.runs.drain(..extra);
            Ok(run)
        });
        let mut run = match started {
            Ok(r) => r,
            Err(e) => {
                let _ = budgets.close(&budget.id);
                return Err(e);
            }
        };
        let mut w = Worker {
            all: self,
            id,
            def: &seen.definition,
            budgets: &budgets,
            budget: &budget.id,
            end: Instant::now() + Duration::from_secs(caps.seconds),
            log: Log::default(),
            thread: None,
            session: None,
            used_up: false,
        };
        w.go(&mut run, make);
        run.log = w.log.finish();
        run.session = w.session.take();
        run.ended = now();
        run.tokens = budgets.get(&budget.id).map_or(0, |b| b.used.tokens);
        // The rest of the budget is worth nothing after the run; a held turn cannot spend it either.
        let _ = budgets.close(&budget.id);
        self.on("automationEnd", id, |a| {
            if let Some(r) = a.runs.iter_mut().find(|r| r.id == run.id) {
                *r = run.clone();
            }
            Ok(())
        })?;
        Ok(run)
    }
}

/// True for `au_` + 16 hex.
pub fn is_automation_id(s: &str) -> bool {
    s.strip_prefix("au_").is_some_and(|h| {
        h.len() == 16
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// One run on its way.
struct Worker<'a> {
    all: &'a Automations,
    id: &'a str,
    def: &'a Definition,
    budgets: &'a Budgets,
    budget: &'a str,
    end: Instant,
    log: Log,
    /// The thread that holds the resource.
    thread: Option<String>,
    session: Option<String>,
    /// A limit of the run ended a step: its time, or its budget (also when a rest was left that is too small).
    used_up: bool,
}

impl Worker<'_> {
    fn left(&self) -> Duration {
        self.end.saturating_duration_since(Instant::now())
    }

    /// Runs the steps in order and stops at the first that fails.
    fn go(&mut self, run: &mut Run, make: MakeModel) {
        if let Some(r) = self.def.resource.clone() {
            let d = self.join(&r).unwrap_or_else(|e| done(false, e));
            let ok = d.ok;
            run.steps.push(StepRun {
                kind: "queue".into(),
                ok,
                note: d.note,
            });
            if !ok {
                self.leave(&r);
                run.result = if self.left().is_zero() {
                    "capped"
                } else {
                    "stopped"
                }
                .into();
                return;
            }
        }
        run.result = "passed".into();
        for s in &self.def.steps {
            if let Some(why) = self.halted() {
                run.steps.push(StepRun {
                    kind: kind(s).into(),
                    ok: false,
                    note: note(&why),
                });
                run.result = if self.left().is_zero() {
                    "capped"
                } else {
                    "stopped"
                }
                .into();
                break;
            }
            let d = match s {
                Step::Pull(_) => pull(Path::new(&self.def.folder), &[]).map(|t| done(true, t)),
                Step::Check(c) => self.check(c),
                Step::Agent(a) => self.agent(a, make),
            }
            .unwrap_or_else(|e| done(false, e));
            let ok = d.ok;
            run.steps.push(StepRun {
                kind: kind(s).into(),
                ok,
                note: d.note,
            });
            if !ok {
                let spent = self
                    .budgets
                    .get(self.budget)
                    .is_ok_and(|b| b.used.tokens >= self.def.caps.tokens);
                let paused = self
                    .budgets
                    .get(self.budget)
                    .is_ok_and(|b| b.state == task_budget::State::Paused);
                run.result = if paused {
                    "stopped"
                } else if spent
                    || self.used_up
                    || self.left().is_zero()
                    || self
                        .budgets
                        .stop_reason(self.budget)
                        .is_ok_and(|w| w.is_some())
                {
                    "capped"
                } else {
                    "failed"
                }
                .into();
                break;
            }
        }
        if let Some(r) = &self.def.resource {
            self.leave(r);
        }
    }

    /// Why no further step may start: the time is up, the person paused it, or the resource is gone.
    fn halted(&self) -> Option<String> {
        if self.left().is_zero() {
            return Some("The time limit of this run is used up.".into());
        }
        match self
            .all
            .load()
            .map(|b| b.automations.into_iter().find(|a| a.id == self.id))
        {
            Ok(Some(a)) if a.paused => return Some("You paused this automation.".into()),
            Ok(Some(_)) => {}
            // Fail closed: without its record nobody could stop it.
            _ => return Some("The automation's record cannot be read.".into()),
        }
        let (Some(t), Some(r)) = (&self.thread, &self.def.resource) else {
            return None;
        };
        // SECURITY: a lease that ran out or was taken by the person ends the run here (NIST AC-3).
        CoordStore::new(self.all.dir())
            .act(
                &Who::Model { thread: t.clone() },
                "renew",
                &json!({ "resourceId": r }),
            )
            .err()
            .map(|_| "It no longer holds the shared resource.".into())
    }

    /// Waits in the queue of the resource as class automation, at most until the run's time is up.
    fn join(&mut self, resource: &str) -> R<Done> {
        let coord = CoordStore::new(self.all.dir());
        let thread = self.board_thread(&coord)?;
        let me = Who::Model {
            thread: thread.clone(),
        };
        self.thread = Some(thread.clone());
        // A crash may have left it in the queue; then this says so and it waits on.
        let joined = coord.act(
            &me,
            "queueJoin",
            &json!({ "resourceId": resource, "class": "automation", "note": "automation" }),
        );
        let start = Instant::now();
        loop {
            let c = coord.load()?;
            let r = c
                .resources
                .iter()
                .find(|r| r.id == resource && r.project_id == self.def.project)
                .ok_or("The shared resource is not in this project.")?;
            if r.holders.iter().any(|h| h.thread_id == thread) {
                return Ok(done(
                    true,
                    format!("Got {} after {} s.", r.name, start.elapsed().as_secs()),
                ));
            }
            if !r.queue.iter().any(|w| w.thread_id == thread) {
                return Ok(done(
                    false,
                    joined
                        .err()
                        .unwrap_or_else(|| "It was taken out of the queue.".into()),
                ));
            }
            let paused = self.all.get(self.id).is_ok_and(|a| a.paused);
            if self.left().is_zero() || paused {
                return Ok(done(
                    false,
                    if paused {
                        "You paused it while it waited."
                    } else {
                        "The resource did not get free within the time limit."
                    },
                ));
            }
            std::thread::sleep(POLL.min(self.left()));
        }
    }

    fn leave(&self, resource: &str) {
        let Some(t) = &self.thread else { return };
        let coord = CoordStore::new(self.all.dir());
        let me = Who::Model { thread: t.clone() };
        for a in ["release", "queueLeave"] {
            // One of the two fits; the other says that there is nothing to do.
            let _ = coord.act(&me, a, &json!({ "resourceId": resource }));
        }
    }

    /// The automation's own thread on the board, which stands in the queue. Made once, by the person's approval.
    fn board_thread(&self, coord: &CoordStore) -> R<String> {
        let store = DevelopStore::new(self.all.dir());
        let known = self.all.get(self.id)?.thread;
        if let Some(t) = known.filter(|t| {
            store
                .load()
                .is_ok_and(|b| b.threads.iter().any(|x| &x.id == t))
        }) {
            return Ok(t);
        }
        let title = format!("Automation: {}", self.def.name);
        let (v, _) = store.act(
            Actor::Person,
            "threadCreate",
            &json!({ "projectId": self.def.project, "title": title, "kind": "subagent" }),
        )?;
        let t = v["id"]
            .as_str()
            .ok_or("The thread could not be made.")?
            .to_string();
        coord.act(&Who::Person, "roleSet", &json!({ "projectId": self.def.project, "threadId": t, "role": "worker", "title": title }))?;
        self.all.on("automationThread", self.id, |a| {
            a.thread = Some(t.clone());
            Ok(())
        })?;
        Ok(t)
    }

    /// Runs a check of the board, with its own approval, within the time that is left.
    fn check(&mut self, id: &str) -> R<Done> {
        let b = DevelopStore::new(self.all.dir()).load()?;
        let c = b
            .checks
            .iter()
            .find(|c| c.id == id && c.project_id == self.def.project)
            .ok_or("The check is not in this project.")?;
        // SECURITY: the exact command must be approved, whatever the automation's own approval says (CWE-862).
        if c.approved_digest.as_deref() != Some(develop::check_digest(&c.argv, &c.workdir).as_str())
        {
            return Err(format!(
                "The check \"{}\" is not approved. Approve it in Develop, Checks.",
                c.name
            ));
        }
        if let Some(why) = develop::program_refusal(&c.argv) {
            return Err(why.into());
        }
        let left = self.left().as_secs().max(1);
        let spec = CheckSpec {
            id: c.id.clone(),
            argv: c.argv.clone(),
            workdir: c.workdir.clone(),
            timeout_secs: c.timeout_secs.min(left),
        };
        // SECURITY: a check that calls `nexus` spends from this run's budget, not from a new one (CWE-770).
        let env = [(BUDGET_ENV.to_string(), self.budget.to_string())];
        let (ok, code, out) =
            run_command_with(Path::new(&self.def.folder), &spec, true, &env, LOG_BUFFER)?;
        self.say(&format!(
            "check {}: {}\n{out}",
            c.name,
            if ok { "passed" } else { "failed" }
        ));
        let how = match code {
            _ if ok => "passed".to_string(),
            Some(n) => format!("failed with exit code {n}"),
            None => {
                // The run's own time limit ended it, not the check's.
                self.used_up |= left < c.timeout_secs;
                "was stopped".into()
            }
        };
        Ok(done(ok, format!("\"{}\" {how}.", c.name)))
    }

    /// Starts an agent with the prompt and waits for its end. It pays from the run's budget; its turns are in the
    /// journal, so a crash leaves them held for review (SHP-11).
    fn agent(&mut self, a: &AgentStep, make: MakeModel) -> R<Done> {
        let mut model = make(a)?;
        let root = PathBuf::from(&self.def.folder);
        let spec = AgentSpec {
            task: a.prompt.clone(),
            root: root.clone(),
            mode: Mode::parse(&a.mode).ok_or("Unknown mode.")?,
            max_steps: a.max_steps,
            project_id: None,
            command_timeout_secs: 300,
            check: vec![],
            show_answers: false,
            sandbox: Sandbox::Auto,
            allow_net: false,
            persona: None,
            plan_files: false,
            challenge: None,
        };
        let sid = SessionStore::new_id()?;
        let sessions = SessionStore::new(self.all.data.join("cli").join("sessions"));
        let t = now();
        let meta = SessionMeta {
            id: sid.clone(),
            task: a.prompt.clone(),
            root: self.def.folder.clone(),
            mode: a.mode.clone(),
            endpoint: a.endpoint.clone(),
            model: a.model.clone(),
            check: vec![],
            budget: self.budget.to_string(),
            created: t,
            updated: t,
        };
        let mut state = AgentState::default();
        sessions.save(&meta, &state)?;
        self.session = Some(sid.clone());
        let mut save = |s: &AgentState| {
            let _ = sessions.save(&meta, s);
        };
        // SHP-1: an unattended agent locks what it changes, like one that a person started.
        let mut locks = TurnLocks::for_run(PathLocks::open(&self.all.dir(), &root)?, "")?;
        let journal = TurnStore::new(&self.all.data).open(&sid, Origin::Schedule)?;
        let mut nobody = Unattended::default();
        let mut until = Until {
            inner: &mut *model,
            end: self.end,
            over: false,
        };
        let purse = (self.budgets.clone(), self.budget.to_string());
        let log = &mut self.log;
        let (out, why) = task_budget::with_budget(
            &mut until,
            Some(&purse),
            "agent",
            u64::from(MAX_ANSWER),
            |m| {
                turn_journal::with(Some(journal), || {
                    agent_cli::run_state_guarded(
                        &spec,
                        m,
                        &mut nobody,
                        None,
                        log,
                        &mut state,
                        &mut save,
                        None,
                        &mut locks,
                    )
                })
            },
        )?;
        self.used_up |= why.is_some();
        for q in &nobody.asked {
            self.say(&format!("answered no: {q}"));
        }
        let r = &state.report;
        let text = match (out, why) {
            (_, Some(why)) => why,
            (Err(e), _) => e,
            (Ok(()), _) if r.finished => format!(
                "Done after {} steps, {} files changed. {}",
                r.steps,
                r.files_written.len(),
                r.summary
            ),
            (Ok(()), _) => format!("Not finished after {} steps. {}", r.steps, r.summary),
        };
        Ok(done(r.finished, text))
    }

    fn say(&mut self, s: &str) {
        use std::io::Write;
        let _ = writeln!(self.log, "{s}");
    }
}

fn kind(s: &Step) -> &'static str {
    match s {
        Step::Pull(_) => "pull",
        Step::Check(_) => "check",
        Step::Agent(_) => "agent",
    }
}

/// Fetches the checked-out branch from `origin` and moves it forward. It never merges, rebases or throws away changes.
///
/// Security: crate::git_run (hardened git; https and ssh only); the branch name is checked before it is an argument
/// (CWE-88). `extra` are fixed settings for tests.
fn pull(folder: &Path, extra: &[&str]) -> R<String> {
    let repo = Repo::open(folder)?;
    let mut g = repo.git();
    // The files were written with the person's line-ending settings; write with the same ones.
    let own = [
        person_setting(&repo, "core.autocrlf", &["true", "false", "input"]),
        person_setting(&repo, "core.eol", &["lf", "crlf", "native"]),
    ];
    for s in own
        .into_iter()
        .flatten()
        .chain(extra.iter().map(|s| s.to_string()))
    {
        g = g.setting(s);
    }
    let branch = g
        .text(&["symbolic-ref", "--short", "HEAD"])
        .map_err(|_| "No branch is checked out.".to_string())?;
    if !is_branch(&branch) {
        return Err("The branch has a name that NEXUS does not pass to git.".into());
    }
    let spec = format!("+refs/heads/{branch}:refs/remotes/origin/{branch}");
    g.clone()
        .net(Net::On)
        .bytes(&["fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "origin", &spec], None)
        .map_err(|_| "git fetch from origin failed. Sign-in helpers are off; use ssh with an agent, or pull yourself.".to_string())?;
    let new = g
        .commit_of(&format!("refs/remotes/origin/{branch}"))?
        .ok_or("origin has no such branch.")?;
    let old = g.commit_of("HEAD")?.ok_or("The branch has no commit.")?;
    if g.is_ancestor(&new, &old)? {
        return Ok("Already up to date.".into());
    }
    if !g.is_ancestor(&old, &new)? {
        return Err("Your branch and origin went apart. Merge or rebase it yourself.".into());
    }
    g.bytes(&["merge", "--quiet", "--ff-only", "--no-edit", &new], None)
        .map_err(|_| "The files could not be updated; look for uncommitted changes.".to_string())?;
    Ok(format!("Moved {branch} to {}.", &new[..12]))
}

/// The automations for the window and `--json`: everything of the record plus what a reader needs to decide.
pub fn view(all: &[Automation], board: Option<&develop::Board>) -> Value {
    let rows: Vec<Value> = all
        .iter()
        .map(|a| {
            let mut v = serde_json::to_value(a).unwrap_or_default();
            v["sha256"] = json!(a.definition.sha256());
            v["isApproved"] = json!(a.is_approved());
            v["words"] = json!(a.definition.describe(board));
            v["runs"] = json!(a.runs.iter().rev().collect::<Vec<_>>());
            v
        })
        .collect();
    json!({ "automations": rows })
}

#[cfg(test)]
#[path = "automations_tests.rs"]
mod tests;
