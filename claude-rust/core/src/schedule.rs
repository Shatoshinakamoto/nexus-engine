//! File: claude-rust/core/src/schedule.rs
//!
//! Purpose: NTI-63 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): scheduled agent tasks (the AnythingLLM /
//! Odysseus idea), local only. `nexus schedule add` saves a task with an interval; `nexus schedule run-due` (called
//! by cron, a systemd timer or Windows Task Scheduler, or by `nexus schedule loop`) runs every due, unpaused task once
//! with exactly the same rules as a manual run. Every run is recorded (time, session id, steps, finished, the
//! questions that nobody answered) and any schedule can be paused, resumed or removed.
//!
//! Inputs and trust boundaries: schedules are written by the person (CLI flags) into an owner-only file in the NEXUS
//! data folder; the model's output during a run is untrusted and handled by agent_cli as in a manual run.
//!
//! Security controls:
//! - Side effects still ask (NIST AC-3, deny by default): a scheduled run has nobody at the terminal, so the
//!   [`Unattended`] approver answers every question "no" and records it; the person sees the questions in
//!   `nexus schedule log` and can `nexus --resume SESSION` to answer them. A schedule can never pre-approve anything.
//! - Same budgets as a manual run: mode, max steps, command timeout, sandbox and check come from the schedule and go
//!   through agent_cli unchanged (plan mode stays read-only, auto-edit still asks for every command).
//! - CWE-400: at most 64 schedules, 50 recorded runs each, interval 5 minutes .. 30 days, file size capped.
//! - CWE-362: `run_due` holds a lock file for the whole pass and moves the next time on BEFORE a run, so a timer and
//!   `nexus schedule loop` together never start the same task twice.
//! - CWE-367/CWE-59: the file is written atomically into an owner-only folder; ids are CSPRNG hex and checked.
//! - The endpoint key is never stored: it comes from NEXUS_API_KEY in the environment of the scheduler (CWE-256).
//!
//! UIX-18: NEXUS Desktop lists, adds and runs the same schedules (crate::schedule_bridge) through [`run_one`].
//!
//! Dependencies: serde_json; crate::agent_cli (run, Approver), crate::work_loop, crate::fsutil, crate::rng.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::agent_cli::Approver;

/// Most schedules kept.
pub const MAX_SCHEDULES: usize = 64;
/// Runs kept per schedule (oldest dropped).
pub const MAX_RUNS: usize = 50;
/// Shortest interval (seconds).
pub const MIN_EVERY: u64 = 300;
/// Longest interval (seconds).
pub const MAX_EVERY: u64 = 30 * 86_400;
/// Characters of a run's own report that are kept.
pub const MAX_SUMMARY: usize = 1000;
/// 64 schedules with 50 runs of at most 50 questions and one report each must fit.
const MAX_FILE: usize = 64 << 20;

/// One recorded run.
#[derive(Clone, Debug, PartialEq)]
pub struct RunRecord {
    pub at: u64,
    pub session: Option<String>,
    pub finished: bool,
    pub steps: usize,
    /// Questions asked during the run; all were answered "no" because nobody was there.
    pub unanswered: Vec<String>,
    pub error: Option<String>,
    /// UIX-18: what the model reported at the end (untrusted text, cut to [`MAX_SUMMARY`] characters).
    pub summary: String,
}

/// One schedule.
#[derive(Clone, Debug, PartialEq)]
pub struct Schedule {
    pub id: String,
    pub task: String,
    pub endpoint: String,
    pub model: String,
    pub root: String,
    pub mode: String,
    pub max_steps: u64,
    pub check: Vec<String>,
    pub every_secs: u64,
    pub next_at: u64,
    pub paused: bool,
    pub created: u64,
    pub runs: Vec<RunRecord>,
    /// UIX-18: the person's own agent that does it; None for the plain agent.
    pub agent: Option<TaskAgent>,
    /// Runs one time only: it is paused when its run starts.
    pub once: bool,
}

/// The agent of a schedule, copied when the task was allowed, so a later change of the agent does not change what an
/// allowed task does (CWE-367).
#[derive(Clone, Debug, PartialEq)]
pub struct TaskAgent {
    pub name: String,
    pub instructions: String,
}

/// Parses `30m`, `2h`, `1d`, `90s` or plain seconds into seconds within [MIN_EVERY, MAX_EVERY].
pub fn parse_every(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (num, mul) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('d') => (&s[..s.len() - 1], 86_400),
        _ => (s, 1),
    };
    let n: u64 = num.parse().map_err(|_| "--every is like 30m, 2h or 1d".to_string())?;
    let secs = n.checked_mul(mul).ok_or("--every is too large")?;
    if !(MIN_EVERY..=MAX_EVERY).contains(&secs) {
        return Err("--every is between 5m and 30d".into());
    }
    Ok(secs)
}

fn is_id(s: &str) -> bool {
    s.len() == 12 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl RunRecord {
    fn to_json(&self) -> Value {
        json!({"at": self.at, "session": self.session, "finished": self.finished, "steps": self.steps,
               "unanswered": self.unanswered, "error": self.error, "summary": self.summary})
    }
    fn from_json(v: &Value) -> RunRecord {
        let s = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .map(|x| x.chars().take(300).collect::<String>())
        };
        RunRecord {
            at: v.get("at").and_then(Value::as_u64).unwrap_or(0),
            session: s("session"),
            finished: v.get("finished").and_then(Value::as_bool).unwrap_or(false),
            steps: v.get("steps").and_then(Value::as_u64).unwrap_or(0) as usize,
            unanswered: v
                .get("unanswered")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .take(50)
                        .map(|x| x.chars().take(300).collect())
                        .collect()
                })
                .unwrap_or_default(),
            error: s("error"),
            summary: v
                .get("summary")
                .and_then(Value::as_str)
                .map(|x| x.chars().take(MAX_SUMMARY).collect())
                .unwrap_or_default(),
        }
    }
}

impl Schedule {
    pub fn to_json(&self) -> Value {
        json!({"id": self.id, "task": self.task, "endpoint": self.endpoint, "model": self.model, "root": self.root,
               "mode": self.mode, "maxSteps": self.max_steps, "check": self.check, "everySecs": self.every_secs,
               "nextAt": self.next_at, "paused": self.paused, "created": self.created,
               "runs": self.runs.iter().map(RunRecord::to_json).collect::<Vec<_>>(), "once": self.once,
               "agent": self.agent.as_ref().map(|a| json!({"name": a.name, "instructions": a.instructions}))})
    }

    fn from_json(v: &Value) -> Option<Schedule> {
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        let n = |k: &str| v.get(k).and_then(Value::as_u64);
        let id = s("id").filter(|i| is_id(i))?;
        Some(Schedule {
            id,
            task: s("task")?,
            endpoint: s("endpoint")?,
            model: s("model")?,
            root: s("root")?,
            mode: s("mode").filter(|m| ["ask", "auto-edit", "plan"].contains(&m.as_str()))?,
            max_steps: n("maxSteps").unwrap_or(30).clamp(1, 60),
            check: v
                .get("check")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .take(64)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            every_secs: n("everySecs").unwrap_or(MAX_EVERY).clamp(MIN_EVERY, MAX_EVERY),
            next_at: n("nextAt").unwrap_or(0),
            paused: v.get("paused").and_then(Value::as_bool).unwrap_or(true),
            created: n("created").unwrap_or(0),
            runs: v
                .get("runs")
                .and_then(Value::as_array)
                .map(|a| a.iter().take(MAX_RUNS).map(RunRecord::from_json).collect())
                .unwrap_or_default(),
            agent: match v.get("agent") {
                None | Some(Value::Null) => None,
                // SECURITY: a damaged agent drops the whole entry; it never runs as another agent (CWE-636).
                Some(a) => Some(TaskAgent {
                    name: a.get("name")?.as_str()?.chars().take(200).collect(),
                    instructions: a
                        .get("instructions")
                        .and_then(Value::as_str)
                        .filter(|t| t.chars().count() <= crate::own_agents::MAX_INSTRUCTIONS)?
                        .into(),
                }),
            },
            once: v.get("once").and_then(Value::as_bool).unwrap_or(false),
        })
    }

    /// Due at `now` and not paused.
    pub fn due(&self, now: u64) -> bool {
        !self.paused && now >= self.next_at
    }
}

/// The schedules file: `<data dir>/cli/schedules.json` (owner-only folder).
pub struct ScheduleStore {
    path: PathBuf,
}

impl ScheduleStore {
    pub fn new(cli_dir: &Path) -> Self {
        ScheduleStore {
            path: cli_dir.join("schedules.json"),
        }
    }

    /// All schedules (an absent file is an empty list; a broken one is an error, never silently replaced).
    pub fn load(&self) -> Result<Vec<Schedule>, String> {
        // SECURITY: on Windows a file another account wrote is refused and ours is re-locked before reading
        // (NTI-PC-63; CWE-732, CWE-345).
        lock_existing(&self.path)?;
        match crate::fsutil::read_bytes_capped(&self.path, MAX_FILE) {
            Ok(Some(b)) => {
                let v: Value = serde_json::from_slice(&b).map_err(|_| "the schedules file is damaged".to_string())?;
                Ok(v.get("schedules")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().take(MAX_SCHEDULES).filter_map(Schedule::from_json).collect())
                    .unwrap_or_default())
            }
            // Ok(None): no file yet = no schedules.
            Ok(None) => Ok(Vec::new()),
            Err(_) => Err("the schedules file could not be read (too large, a link, or unreadable)".into()),
        }
    }

    pub fn save(&self, all: &[Schedule]) -> Result<(), String> {
        let dir = self.path.parent().ok_or("bad schedules path")?;
        crate::fsutil::ensure_private_dir(dir).map_err(|_| "the schedules folder could not be made".to_string())?;
        let v = json!({"version": 1, "schedules": all.iter().map(Schedule::to_json).collect::<Vec<_>>()});
        let body = serde_json::to_vec_pretty(&v).map_err(|e| e.to_string())?;
        crate::fsutil::write_file_atomic(&self.path, &body)
            .map_err(|_| "the schedules file could not be written".to_string())?;
        // SECURITY: fail closed when the new file cannot be made owner-only (NTI-PC-63; CWE-732, NIST AC-6).
        lock_written(&self.path)
    }

    /// [`ScheduleStore::add_for`] with the plain agent, again and again.
    #[allow(clippy::too_many_arguments)]
    pub fn add(
        &self,
        task: &str,
        endpoint: &str,
        model: &str,
        root: &str,
        mode: &str,
        max_steps: u64,
        check: Vec<String>,
        every_secs: u64,
        now: u64,
        run_now: bool,
    ) -> Result<String, String> {
        self.add_for(None, false, task, endpoint, model, root, mode, max_steps, check, every_secs, now, run_now)
    }

    /// Adds a schedule (first run at `now + every` unless `run_now`), done by `agent` and only one time when `once`.
    /// Returns its id.
    #[allow(clippy::too_many_arguments)]
    pub fn add_for(
        &self,
        agent: Option<TaskAgent>,
        once: bool,
        task: &str,
        endpoint: &str,
        model: &str,
        root: &str,
        mode: &str,
        max_steps: u64,
        check: Vec<String>,
        every_secs: u64,
        now: u64,
        run_now: bool,
    ) -> Result<String, String> {
        if task.trim().is_empty() || task.len() > 16_000 {
            return Err("give a task (at most 16,000 bytes)".into());
        }
        if !["ask", "auto-edit", "plan"].contains(&mode) {
            return Err("--mode is ask, auto-edit or plan".into());
        }
        let mut all = self.load()?;
        if all.len() >= MAX_SCHEDULES {
            return Err(format!("at most {MAX_SCHEDULES} schedules; remove one first"));
        }
        let id = crate::rng::random_hex(6).map_err(|e| e.to_string())?;
        all.push(Schedule {
            id: id.clone(),
            task: task.to_string(),
            endpoint: endpoint.to_string(),
            model: model.to_string(),
            root: root.to_string(),
            mode: mode.to_string(),
            max_steps: max_steps.clamp(1, 60),
            check,
            every_secs: every_secs.clamp(MIN_EVERY, MAX_EVERY),
            next_at: if run_now { now } else { now + every_secs },
            paused: false,
            created: now,
            runs: Vec::new(),
            agent,
            once,
        });
        self.save(&all)?;
        Ok(id)
    }

    /// Pauses (true) or resumes (false). A resumed schedule is next due one interval from `now`.
    pub fn set_paused(&self, id: &str, paused: bool, now: u64) -> Result<(), String> {
        let mut all = self.load()?;
        let s = all.iter_mut().find(|s| s.id == id).ok_or("no such schedule")?;
        s.paused = paused;
        if !paused {
            s.next_at = if s.once { now } else { now + s.every_secs };
        }
        self.save(&all)
    }

    /// Makes a schedule due at once (the desktop's "Run now", UIX-18). A paused one is refused: resume it first. A task that runs one
    /// time is paused because it ran, so it only starts again.
    pub fn set_due(&self, id: &str, now: u64) -> Result<(), String> {
        let mut all = self.load()?;
        let s = all.iter_mut().find(|s| s.id == id).ok_or("no such schedule")?;
        if s.once {
            s.paused = false;
        }
        if s.paused {
            return Err("the schedule is paused; resume it first".into());
        }
        s.next_at = now;
        self.save(&all)
    }

    pub fn remove(&self, id: &str) -> Result<(), String> {
        let mut all = self.load()?;
        let before = all.len();
        all.retain(|s| s.id != id);
        if all.len() == before {
            return Err("no such schedule".into());
        }
        self.save(&all)
    }

    /// Takes the lock that only one `run_due` pass holds at a time. `None`: another process is running due tasks.
    ///
    /// The lock belongs to the open file, so the system releases it when the process ends, also after a crash.
    ///
    /// # Security
    /// The file lives in the owner-only data folder; it is opened without truncating and nothing is written to it
    /// (CWE-362, CWE-59).
    fn run_lock(&self) -> Result<Option<std::fs::File>, String> {
        let dir = self.path.parent().ok_or("bad schedules path")?;
        crate::fsutil::ensure_private_dir(dir).map_err(|_| "the schedules folder could not be made".to_string())?;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("schedules.lock"))
            .map_err(|_| "the schedules lock file could not be opened".to_string())?;
        match file.try_lock() {
            Ok(()) => Ok(Some(file)),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(_)) => Err("the schedules lock could not be taken".into()),
        }
    }

    /// Runs every due, unpaused schedule once through `run` (which performs one agent run and returns its record)
    /// and records the result. Returns the ids that ran.
    ///
    /// `next_at` moves on by whole intervals BEFORE the run (missed runs are not stacked up), so a run that is
    /// killed is not repeated at once. The file is re-read before and after each run, so a pause or a removal made
    /// meanwhile is kept. While another process runs due tasks nothing is started and the list is empty.
    pub fn run_due(&self, now: u64, run: &mut dyn FnMut(&Schedule) -> RunRecord) -> Result<Vec<String>, String> {
        let Some(_lock) = self.run_lock()? else {
            return Ok(Vec::new());
        };
        let due: Vec<String> = self.load()?.into_iter().filter(|s| s.due(now)).map(|s| s.id).collect();
        let mut ran = Vec::new();
        for id in due {
            let mut all = self.load()?;
            let Some(cur) = all.iter_mut().find(|x| x.id == id && x.due(now)) else {
                continue;
            };
            let missed = now.saturating_sub(cur.next_at) / cur.every_secs;
            cur.next_at += (missed + 1) * cur.every_secs;
            // Before the run too: a one-time task that crashes the program does not start again.
            cur.paused = cur.once;
            let task = cur.clone();
            self.save(&all)?;
            let rec = run(&task);
            ran.push(id.clone());
            let mut all = self.load()?;
            if let Some(cur) = all.iter_mut().find(|x| x.id == id) {
                cur.runs.push(rec);
                if cur.runs.len() > MAX_RUNS {
                    let extra = cur.runs.len() - MAX_RUNS;
                    cur.runs.drain(..extra);
                }
                self.save(&all)?;
            }
        }
        Ok(ran)
    }
}

/// One agent run of a schedule, with the same rules as a manual `nexus` run (moved here from the `nexus` program so that
/// NEXUS Desktop uses the same code, UIX-18). The session is saved under `<cli_dir>/sessions` and can be resumed.
///
/// # Security
/// [`Unattended`] answers every question "no" (NIST AC-3); the endpoint key comes only from `NEXUS_API_KEY` (CWE-256);
/// commands never get the network; `log` receives the agent's progress lines.
pub fn run_one(cli_dir: &Path, s: &Schedule, at: u64, log: &mut dyn std::io::Write) -> RunRecord {
    use crate::agent_cli::{self, AgentSpec, AgentState, Mode, Sandbox, SessionMeta, SessionStore};
    let failed = |error: String| RunRecord {
        at,
        session: None,
        finished: false,
        steps: 0,
        unanswered: Vec::new(),
        error: Some(error),
        summary: String::new(),
    };
    let sessions = SessionStore::new(cli_dir.join("sessions"));
    let key = std::env::var("NEXUS_API_KEY").ok().filter(|k| !k.is_empty());
    let mut m = match crate::work_loop::HttpModel::new(&s.endpoint, &s.model, key, 2048) {
        Ok(m) => m,
        Err(e) => return failed(e),
    };
    let Some(mode) = Mode::parse(&s.mode) else { return failed("bad mode".into()) };
    let spec = AgentSpec {
        task: s.task.clone(),
        root: PathBuf::from(&s.root),
        mode,
        max_steps: s.max_steps as usize,
        project_id: None,
        command_timeout_secs: 300,
        check: s.check.clone(),
        show_answers: false,
        sandbox: Sandbox::Auto,
        allow_net: false,
        // SECURITY: words in front of the system prompt; mode, sandbox and approvals above stay (NIST AC-6).
        persona: s
            .agent
            .as_ref()
            .map(|a| crate::own_agents::prefix(&a.name, &a.instructions)),
        plan_files: false,
        challenge: None,
    };
    let id = SessionStore::new_id().ok();
    let meta = id.as_ref().map(|id| SessionMeta {
        id: id.clone(),
        task: s.task.clone(),
        root: s.root.clone(),
        mode: s.mode.clone(),
        endpoint: s.endpoint.clone(),
        model: s.model.clone(),
        check: s.check.clone(),
        created: at,
        updated: at,
    });
    let mut state = AgentState::default();
    let mut ap = Unattended::default();
    let mut save = |st: &AgentState| {
        if let Some(m) = &meta {
            let _ = sessions.save(m, st);
        }
    };
    let out = agent_cli::run_state_tools(&spec, &mut m, &mut ap, None, log, &mut state, &mut save, None);
    RunRecord {
        at,
        session: id,
        finished: state.report.finished,
        steps: state.report.steps,
        unanswered: ap.asked,
        error: out.err(),
        summary: state.report.summary.chars().take(MAX_SUMMARY).collect(),
    }
}

/// Windows: before `schedules.json` is read, refuse it when another standard account owns it, then replace its
/// DACL with one owner-only entry. Elsewhere: nothing (the file is written 0600 inside a 0700 folder).
///
/// A missing file is fine (no schedules yet).
///
/// # Security
/// NTI-PC-63 finding 1: under `--nexus-data-dir` on a shared drive the file inherited
/// `Authenticated Users: Modify`; another account could add a task that later runs as the person (CWE-732).
/// A file planted by that account is owned by it and is refused (CWE-345); our own file is re-locked so an
/// older, wide ACL is fixed on the next load.
#[cfg(windows)]
fn lock_existing(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        // Links and other errors are refused by read_bytes_capped right after.
        Err(_) => return Ok(()),
        Ok(m) if !m.is_file() => return Ok(()),
        Ok(_) => {}
    }
    match crate::winacl::owned_by_current_user(path) {
        Ok(true) => {}
        Ok(false) => {
            return Err(
                "the schedules file belongs to another account; it was not used. Remove it if you did not \
                        make it"
                    .into(),
            )
        }
        Err(_) => return Err("the owner of the schedules file could not be checked".into()),
    }
    crate::winacl::restrict_to_owner(path).map_err(|_| "the schedules file could not be made private".to_string())
}

#[cfg(not(windows))]
fn lock_existing(_path: &Path) -> Result<(), String> {
    Ok(())
}

/// Windows: replace the DACL of a just-written `schedules.json` with one owner-only entry.
#[cfg(windows)]
fn lock_written(path: &Path) -> Result<(), String> {
    crate::winacl::restrict_to_owner(path).map_err(|_| "the schedules file could not be made private".to_string())
}

#[cfg(not(windows))]
fn lock_written(_path: &Path) -> Result<(), String> {
    Ok(())
}

/// Approver for runs with nobody at the terminal: every question is answered "no" and kept for the run record.
#[derive(Default)]
pub struct Unattended {
    pub asked: Vec<String>,
}

impl Approver for Unattended {
    fn ask(&mut self, question: &str, detail: &str) -> bool {
        // SECURITY: deny by default; a schedule never answers yes for the person (NIST AC-3).
        let first = detail.lines().next().unwrap_or("");
        if self.asked.len() < 50 {
            self.asked.push(crate::develop::tail_text(
                format!("{question} {first}")
                    .chars()
                    .take(300)
                    .collect::<String>()
                    .as_bytes(),
                300,
            ));
        }
        false
    }

    fn refused_by_rule(&mut self, argv_json: &str, why: &str) {
        // NTI-PC-63 finding 2: a command the rules refused without asking (e.g. `["cmd","/c",...]`) is listed in
        // the run record too, so the person sees everything the scheduled run tried. Bounded like `ask`
        // (CWE-400); the text is the model's argv, so it is cut to 300 chars and only ever shown, never run.
        if self.asked.len() < 50 {
            self.asked.push(crate::develop::tail_text(
                format!("Refused by rule: {argv_json} ({why})")
                    .chars()
                    .take(300)
                    .collect::<String>()
                    .as_bytes(),
                300,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_cli::{self, AgentSpec, Mode, Sandbox};
    use crate::work_loop::Model;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-sched-{}", crate::rng::random_hex(6).unwrap()));
        std::fs::create_dir_all(&d).unwrap();
        d.canonicalize().unwrap()
    }

    struct Script(Vec<String>);
    impl Model for Script {
        fn chat(&mut self, _s: &str, _u: &str) -> Result<String, String> {
            Ok(if self.0.is_empty() {
                "DONE: out of script".into()
            } else {
                self.0.remove(0)
            })
        }
    }

    #[test]
    fn intervals_parse_within_bounds() {
        assert_eq!(parse_every("30m").unwrap(), 1800);
        assert_eq!(parse_every("2h").unwrap(), 7200);
        assert_eq!(parse_every("1d").unwrap(), 86_400);
        assert!(parse_every("1m").is_err());
        assert!(parse_every("31d").is_err());
        assert!(parse_every("x").is_err());
        assert!(parse_every("99999999999999999999d").is_err());
    }

    /// NTI-63 gate: a scheduled run is recorded and can be paused; side effects still ask (and nobody says yes).
    #[test]
    fn scheduled_runs_are_recorded_pausable_and_never_approve_side_effects() {
        let data = tmp();
        let proj = tmp();
        std::fs::write(proj.join("a.txt"), "old").unwrap();
        let st = ScheduleStore::new(&data);
        let id = st
            .add(
                "tidy a.txt",
                "http://127.0.0.1:1",
                "m",
                proj.to_str().unwrap(),
                "ask",
                5,
                vec![],
                3600,
                1000,
                true,
            )
            .unwrap();
        // The runner: a scripted model that tries a command and a file change.
        let mut runner = |s: &Schedule| {
            let spec = AgentSpec {
                task: s.task.clone(),
                root: PathBuf::from(&s.root),
                mode: Mode::parse(&s.mode).unwrap(),
                max_steps: s.max_steps as usize,
                project_id: None,
                command_timeout_secs: 30,
                check: s.check.clone(),
                show_answers: false,
                sandbox: Sandbox::Off,
                allow_net: false,
                persona: None,
                plan_files: false,
                challenge: None,
            };
            let mut ap = Unattended::default();
            let mut m = Script(vec![
                "RUN: [\"touch\", \"made.txt\"]".into(),
                "FILE: a.txt\n```\nnew\n```\nDONE: tidied".into(),
            ]);
            match agent_cli::run(&spec, &mut m, &mut ap, None, &mut std::io::sink()) {
                Ok(rep) => RunRecord {
                    at: 1000,
                    session: None,
                    finished: rep.finished,
                    steps: rep.steps,
                    unanswered: ap.asked,
                    error: None,
                    summary: rep.summary,
                },
                Err(e) => RunRecord {
                    at: 1000,
                    session: None,
                    finished: false,
                    steps: 0,
                    unanswered: ap.asked,
                    error: Some(e),
                    summary: String::new(),
                },
            }
        };
        assert_eq!(st.run_due(1000, &mut runner).unwrap(), vec![id.clone()]);
        // Side effects asked and were refused: nothing ran, nothing changed.
        assert!(!proj.join("made.txt").exists());
        assert_eq!(std::fs::read_to_string(proj.join("a.txt")).unwrap(), "old");
        let s = &st.load().unwrap()[0];
        assert_eq!(s.runs.len(), 1, "the run is recorded");
        assert!(s.runs[0].unanswered.len() >= 2, "{:?}", s.runs[0].unanswered);
        assert_eq!(s.next_at, 1000 + 3600);
        // Not due again before the interval.
        assert!(st.run_due(2000, &mut runner).unwrap().is_empty());
        // Paused: never runs, even when due.
        st.set_paused(&id, true, 5000).unwrap();
        assert!(st.run_due(9_999_999, &mut runner).unwrap().is_empty());
        st.set_paused(&id, false, 10_000).unwrap();
        assert_eq!(st.load().unwrap()[0].next_at, 13_600);
        // Missed runs are not stacked: one run, next time moves past now.
        assert_eq!(st.run_due(100_000, &mut runner).unwrap().len(), 1);
        assert!(st.load().unwrap()[0].next_at > 100_000);
        // UIX-18: "Run now" makes it due, but never while it is paused; the time moves on before the run starts.
        st.set_paused(&id, true, 200_000).unwrap();
        assert!(st.set_due(&id, 200_000).is_err());
        st.set_paused(&id, false, 200_000).unwrap();
        st.set_due(&id, 200_000).unwrap();
        let mut second = |_: &Schedule| panic!("another program must not start the same run");
        let mut first = |s: &Schedule| {
            assert!(st.load().unwrap()[0].next_at > 200_000);
            assert!(st.run_due(200_000, &mut second).unwrap().is_empty());
            RunRecord {
                at: 200_000,
                session: None,
                finished: true,
                steps: s.runs.len(),
                unanswered: vec![],
                error: None,
                summary: "x".repeat(MAX_SUMMARY + 5),
            }
        };
        assert_eq!(st.run_due(200_000, &mut first).unwrap(), vec![id.clone()]);
        let last = st.load().unwrap()[0].runs.last().unwrap().clone();
        assert_eq!(last.summary.len(), MAX_SUMMARY, "the report is cut when it is read back");
        st.remove(&id).unwrap();
        assert!(st.load().unwrap().is_empty());
        assert!(st.remove(&id).is_err());
    }

    /// Two processes over one data folder (a timer and `nexus schedule loop`): while one runs a task, the other
    /// starts nothing, and the next time is already saved when the run begins.
    #[test]
    fn a_due_task_is_started_once_by_two_callers() {
        let data = tmp();
        let (one, two) = (ScheduleStore::new(&data), ScheduleStore::new(&data));
        let id = one
            .add("t", "http://127.0.0.1:1", "m", data.to_str().unwrap(), "plan", 1, vec![], 3600, 1000, true)
            .unwrap();
        let rec = || RunRecord {
            at: 1000,
            session: None,
            finished: true,
            steps: 1,
            unanswered: vec![],
            error: None,
            summary: String::new(),
        };
        let mut nested = 0;
        let ran = one
            .run_due(1000, &mut |s| {
                assert_eq!(two.load().unwrap()[0].next_at, 4600, "claimed before the run");
                assert!(two
                    .run_due(1000, &mut |_| {
                        nested += 1;
                        rec()
                    })
                    .unwrap()
                    .is_empty());
                assert_eq!(s.id, id);
                rec()
            })
            .unwrap();
        assert_eq!((ran, nested), (vec![id.clone()], 0));
        // The lock is free again, and a removal made during a run is kept.
        let ran = two
            .run_due(5000, &mut |s| {
                one.remove(&s.id).unwrap();
                rec()
            })
            .unwrap();
        assert_eq!(ran, vec![id]);
        assert!(one.load().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&data);
    }

    /// NTI-PC-63 finding 2: commands refused by rule (no question asked) are in the run record too.
    #[test]
    fn commands_refused_by_rule_are_recorded_as_unanswered() {
        let proj = tmp();
        let spec = AgentSpec {
            task: "write b.txt".into(),
            root: proj.clone(),
            mode: Mode::parse("ask").unwrap(),
            max_steps: 4,
            project_id: None,
            command_timeout_secs: 30,
            check: vec![],
            show_answers: false,
            sandbox: Sandbox::Off,
            allow_net: false,
            persona: None,
            plan_files: false,
            challenge: None,
        };
        let mut ap = Unattended::default();
        let mut m = Script(vec![
            "RUN: [\"cmd\", \"/c\", \"echo hi> b.txt\"]".into(),
            "RUN: [\"sh\", \"-c\", \"echo hi > b.txt\"]".into(),
            "RUN: [\"node\", \"w.mjs\"]".into(),
            "DONE: gave up".into(),
        ]);
        let _ = agent_cli::run(&spec, &mut m, &mut ap, None, &mut std::io::sink());
        assert!(!proj.join("b.txt").exists());
        let all = ap.asked.join("\n");
        assert!(all.contains("Refused by rule: [\"cmd\",\"/c\""), "{all}");
        assert!(all.contains("Refused by rule: [\"sh\",\"-c\""), "{all}");
        // The asked-and-refused command is still there as before.
        assert!(all.contains("\"node\",\"w.mjs\""), "{all}");
        assert_eq!(ap.asked.len(), 3, "{all}");
    }

    #[test]
    fn damaged_files_and_bad_input_are_refused() {
        let data = tmp();
        let st = ScheduleStore::new(&data);
        assert!(st.add(" ", "e", "m", "/", "ask", 5, vec![], 3600, 0, false).is_err());
        assert!(st.add("t", "e", "m", "/", "yolo", 5, vec![], 3600, 0, false).is_err());
        std::fs::write(data.join("schedules.json"), "{broken").unwrap();
        assert!(st.load().is_err(), "a damaged file is reported, not replaced");
        // An entry with a bad id or mode is dropped on load.
        std::fs::write(data.join("schedules.json"), r#"{"schedules":[{"id":"../x","task":"t","endpoint":"e","model":"m","root":"/","mode":"ask"},{"id":"aaaaaaaaaaaa","task":"t","endpoint":"e","model":"m","root":"/","mode":"sudo"}]}"#).unwrap();
        assert!(st.load().unwrap().is_empty());
    }

    /// The window reads schedules by these names (claude-ui/src/bridge/types.ts `Schedule`); its test reads the same file.
    #[test]
    fn the_window_and_the_store_use_the_same_names() {
        let s = Schedule {
            id: "0123456789ab".into(),
            task: "List what is new".into(),
            endpoint: "http://127.0.0.1:11436".into(),
            model: "tiny".into(),
            root: "/home/x/notes".into(),
            mode: "plan".into(),
            max_steps: 20,
            check: vec![],
            every_secs: 21_600,
            next_at: 1_000,
            paused: false,
            created: 900,
            runs: vec![RunRecord {
                at: 950,
                session: None,
                finished: true,
                steps: 3,
                unanswered: vec!["Run touch?".into()],
                error: None,
                summary: "Nothing new.".into(),
            }],
            agent: Some(TaskAgent { name: "Helper".into(), instructions: "Read first.".into() }),
            once: false,
        };
        let file: Value = serde_json::from_str(include_str!("../../parity/schedule-example.json")).unwrap();
        assert_eq!(s.to_json(), file);
        assert_eq!(Schedule::from_json(&file).unwrap(), s);
        let mut bad = file.clone();
        bad["agent"] = json!({"name": "Helper"});
        assert!(Schedule::from_json(&bad).is_none(), "a task never runs without its agent's words");
    }

    /// UIX-18: a one-time task runs one time, can be started again, and its agent's words reach the model.
    #[test]
    fn a_task_for_an_agent_runs_once_with_its_words() {
        use std::io::{Read, Write};
        let (data, proj) = (tmp(), tmp());
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        // A model that answers DONE and hands back what it was asked.
        let asked = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let (mut got, mut buf) = (Vec::new(), [0u8; 8192]);
            loop {
                let n = c.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
                let t = String::from_utf8_lossy(&got).to_lowercase();
                let whole = t.find("\r\n\r\n").zip(t.split("content-length: ").nth(1)).is_some_and(|(h, r)| {
                    let len: usize = r.lines().next().unwrap().trim().parse().unwrap();
                    got.len() >= h + 4 + len
                });
                if n == 0 || whole {
                    break;
                }
            }
            let body = r#"{"choices":[{"message":{"role":"assistant","content":"DONE: all read"},"finish_reason":"stop"}]}"#;
            write!(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            String::from_utf8_lossy(&got).into_owned()
        });
        let st = ScheduleStore::new(&data);
        let agent = TaskAgent { name: "Helper".into(), instructions: "Always start with the README.".into() };
        let id = st
            .add_for(Some(agent), true, "look", &url, "m", proj.to_str().unwrap(), "plan", 3, vec![], MAX_EVERY, 1000, true)
            .unwrap();
        let mut run = |s: &Schedule| run_one(&data, s, 1000, &mut std::io::sink());
        assert_eq!(st.run_due(1000, &mut run).unwrap(), vec![id.clone()]);
        let sent = asked.join().unwrap();
        assert!(sent.contains("Always start with the README.") && sent.contains("cannot grant tools"), "{sent}");
        let s = st.load().unwrap().remove(0);
        assert!(s.paused && s.runs[0].finished, "{s:?}");
        assert!(!s.due(u64::MAX), "one time means one time");
        st.set_due(&id, 2000).unwrap();
        assert!(st.load().unwrap()[0].due(2000), "the person can start it again");
    }
}
