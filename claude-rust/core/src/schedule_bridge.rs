//! File: claude-rust/core/src/schedule_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the "Scheduled tasks" screen of NEXUS Desktop (roadmap UIX-18, PAR-D4; the engine is NTI-63,
//! crate::schedule). Four methods on the same `<data>/cli/schedules.json` that `nexus schedule` uses:
//! - `schedules.list`: every schedule with its runs, what waits, and whether a run goes on now;
//! - `schedules.add {task, folder, model?, every, mode, maxSteps?, now?, agent?}`: asks in a native dialog, then saves;
//! - `schedules.change {id, action}`: `pause`, `resume`, `remove` or `runNow`;
//! - `schedules.tick`: starts the due ones in the background (the window calls it once a minute while it is open).
//! Inputs: window payloads (untrusted), the schedules file (the person's own). Outputs: `{ok, ...}` envelopes.
//!
//! Security controls:
//! - Nothing new is scheduled without "Schedule" in the native dialog, which shows the whole task, the folder, the
//!   model, the interval and what the agent may do (CWE-862, CWE-451, NIST AC-3). `tick` and `runNow` start only what a
//!   person allowed that way or typed in a terminal; they take no task, folder or endpoint from the window.
//! - `agent` names one of the person's own agents (crate::own_agents). Its instructions are read by the shell, shown whole
//!   in the dialog and copied into the schedule, so a later change of the agent changes nothing here (CWE-367).
//! - During a run nobody is asked: crate::schedule::Unattended answers every question "no" and lists it.
//! - The folder passes crate::workspace::check_root (no drive, no home folder, no key folders; CWE-22, NIST AC-6). The
//!   model runs on this computer's own runtime; the window cannot name an address (CWE-918).
//! - Unknown keys and values are refused whole (CWE-20, CWE-915); one background run at a time (CWE-770).
//! - Adding, removing and every background run are written to the activity log with the id, never the task text
//!   (NIST AU-2, CWE-532).
//! Dependencies: crate::schedule, crate::workspace, crate::approvals.

use super::*;
use crate::describe::{quote, ApprovalRequest, FULL};
use crate::schedule::{self, ScheduleStore, TaskAgent};
use std::sync::atomic::AtomicBool;

/// Longest task the window may send, in characters (it must fit the native dialog).
const MAX_TASK_CHARS: usize = 2_000;
/// Instructions of an agent with more lines than this are shown as one quoted text, so that they fit the dialog.
const MAX_AGENT_LINES: usize = 40;
/// Steps of a run when the window names none.
const DEFAULT_STEPS: u64 = 20;

/// True while a background run goes on (one at a time in this program).
static RUNNING: AtomicBool = AtomicBool::new(false);

/// Clears [`RUNNING`] however the run ends, a panic included.
struct RunFlag;
impl Drop for RunFlag {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::SeqCst);
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |x| x.as_secs())
}

fn refuse(msg: &str, code: &str) -> Value {
    json!({ "ok": false, "error": msg, "code": code })
}

/// A checked `schedules.add` payload (the folder is checked separately because that reads the disk).
#[derive(Debug, PartialEq)]
pub(crate) struct NewSchedule {
    pub task: String,
    pub folder: String,
    pub model: Option<String>,
    pub every: u64,
    pub mode: String,
    pub max_steps: u64,
    pub now: bool,
    /// `every` was "once".
    pub once: bool,
    /// Id of an own agent, or None for the plain agent.
    pub agent: Option<String>,
}

/// Checks a `schedules.add` payload.
///
/// Security: allow-list validation at the trust boundary (CWE-20, ASVS V5.1): unknown keys, wrong types, control
/// characters and values out of range refuse the whole request.
pub(crate) fn check_add(p: &Value) -> Result<NewSchedule, String> {
    const KEYS: [&str; 8] = ["task", "folder", "model", "every", "mode", "maxSteps", "now", "agent"];
    let o = p.as_object().ok_or("Describe the task, the folder and how often.")?;
    if o.keys().any(|k| !KEYS.contains(&k.as_str())) {
        return Err("Unknown field in the request.".into());
    }
    let text = |k: &str| o.get(k).and_then(Value::as_str).map(str::trim).unwrap_or("");
    let task = text("task");
    if task.is_empty() || task.chars().count() > MAX_TASK_CHARS {
        return Err("Describe the task in 1 to 2,000 characters.".into());
    }
    if task.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err("The task contains control characters.".into());
    }
    let model = Some(text("model")).filter(|m| !m.is_empty());
    if model.is_some_and(|m| m.len() > 200 || m.chars().any(char::is_control)) {
        return Err("Name a model (at most 200 characters).".into());
    }
    let once = text("every") == "once";
    let every = match once {
        true => schedule::MAX_EVERY,
        false => schedule::parse_every(text("every")).map_err(|_| "Repeat every 5 minutes to 30 days.")?,
    };
    let agent = match o.get("agent") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if crate::own_agents::is_own_slug(s) => Some(s.clone()),
        Some(_) => return Err("That is not one of your agents.".into()),
    };
    let mode = text("mode");
    if !["plan", "auto-edit"].contains(&mode) {
        return Err("Choose what the agent may do.".into());
    }
    let max_steps = match o.get("maxSteps") {
        None | Some(Value::Null) => DEFAULT_STEPS,
        Some(v) => v.as_u64().filter(|n| (1..=60).contains(n)).ok_or("Steps are 1 to 60.")?,
    };
    let now = match o.get("now") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("now must be true or false.".into()),
    };
    Ok(NewSchedule {
        task: task.into(),
        folder: text("folder").into(),
        model: model.map(str::to_string),
        every,
        mode: mode.into(),
        max_steps,
        // There is no interval to wait for.
        now: now || once,
        once,
        agent,
    })
}

/// "every 2 hours", "every day", "every 90 minutes".
fn every_words(secs: u64) -> String {
    let (n, unit) = match secs {
        s if s % 86_400 == 0 => (s / 86_400, "day"),
        s if s % 3_600 == 0 => (s / 3_600, "hour"),
        s if s % 60 == 0 => (s / 60, "minute"),
        s => (s, "second"),
    };
    if n == 1 {
        format!("every {unit}")
    } else {
        format!("every {n} {unit}s")
    }
}

impl Bridge {
    fn schedules(&self) -> ScheduleStore {
        ScheduleStore::new(&self.cli_dir())
    }

    /// The runtime's own address, the only endpoint the window can schedule on.
    fn schedule_endpoint(&self) -> String {
        format!("http://127.0.0.1:{}", self.service(ServiceId::Runtime).port)
    }

    /// `schedules.list`.
    pub(super) async fn schedules_list(&self) -> Result<Value, BridgeError> {
        let store = self.schedules();
        let running = RUNNING.load(Ordering::SeqCst);
        blocking(move || {
            Ok(match store.load() {
                Ok(all) => json!({ "ok": true, "running": running, "now": unix_now(),
                                   "schedules": all.iter().map(schedule::Schedule::to_json).collect::<Vec<_>>() }),
                Err(e) => refuse(&e, "E_UNAVAILABLE"),
            })
        })
        .await
    }

    /// `schedules.add`: checks, asks in the native dialog, saves.
    pub(super) async fn schedules_add(&self, p: &Value) -> Result<Value, BridgeError> {
        let n = match check_add(p) {
            Ok(n) => n,
            Err(e) => return Ok(refuse(&e, "E_BAD_REQUEST")),
        };
        let (home, folder) = (self.deps.home.clone(), n.folder.clone());
        let root = match blocking(move || Ok(crate::workspace::check_root(&folder, &home))).await? {
            Ok(r) => r.to_string_lossy().into_owned(),
            Err(e) => return Ok(refuse(e, "E_BAD_REQUEST")),
        };
        let model = n.model.clone().unwrap_or_else(|| self.deps.config.get().chat.default_model.clone());
        if model.is_empty() {
            return Ok(refuse("Choose a model.", "E_BAD_REQUEST"));
        }
        let agent = match n.agent.clone() {
            None => None,
            Some(slug) => {
                let agents = self.own_agents();
                match blocking(move || Ok(agents.get(&slug))).await? {
                    Ok(a) => Some(TaskAgent { name: a.name, instructions: a.instructions }),
                    Err(e) => return Ok(refuse(&e, "E_BAD_REQUEST")),
                }
            }
        };
        let when = if n.once { "one time".to_string() } else { every_words(n.every) };
        let mut detail = vec![
            format!("When: {when}, while NEXUS Desktop is open"),
            format!("Folder: {}", quote(&root, FULL)),
            format!("Model: {} on the NEXUS runtime; at most {} steps", quote(&model, FULL), n.max_steps),
            if n.mode == "auto-edit" {
                "May change files in the folder without asking. Commands are refused and listed.".to_string()
            } else {
                "May only read the folder and report. Changes and commands are refused and listed.".to_string()
            },
            "Task:".to_string(),
        ];
        // SECURITY: the whole task, line by line; one that does not fit the dialog is refused there (CWE-451).
        detail.extend(n.task.lines().map(|l| quote(l, FULL)));
        if let Some(a) = &agent {
            detail.push(format!("Done by your agent {}, which is told:", quote(&a.name, FULL)));
            // SECURITY: all of it, whatever its form (CWE-451).
            if a.instructions.lines().count() > MAX_AGENT_LINES {
                detail.push(quote(&a.instructions, FULL));
            } else {
                detail.extend(a.instructions.lines().map(|l| quote(l, FULL)));
            }
        }
        let req = ApprovalRequest {
            action: "schedules.add".into(),
            target: utf16_prefix(&root, 200),
            title: if n.once { "Run this task?" } else { "Run this task on a schedule?" }.into(),
            detail,
            body: json!({ "task": n.task, "root": root, "model": model, "every": n.every, "mode": n.mode,
                          "maxSteps": n.max_steps, "now": n.now, "once": n.once,
                          "agent": agent.as_ref().map(|a| json!({ "name": a.name, "instructions": a.instructions })) }),
            allow_label: Some(if n.once { "Run" } else { "Schedule" }.into()),
        };
        // SECURITY: deny by default; only the person's "Schedule" in the native dialog saves it (CWE-862, NIST AC-3).
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "Nothing was scheduled."));
        }
        let (store, endpoint) = (self.schedules(), self.schedule_endpoint());
        blocking(move || {
            Ok(
                match store.add_for(
                    agent,
                    n.once,
                    &n.task,
                    &endpoint,
                    &model,
                    &root,
                    &n.mode,
                    n.max_steps,
                    vec![],
                    n.every,
                    unix_now(),
                    n.now,
                ) {
                    Ok(id) => json!({ "ok": true, "id": id }),
                    Err(e) => refuse(&e, "E_UNAVAILABLE"),
                },
            )
        })
        .await
    }

    /// `schedules.change {id, action}`.
    pub(super) async fn schedules_change(&self, p: &Value) -> Result<Value, BridgeError> {
        let id = field(p, "id").and_then(Value::as_str).unwrap_or("").to_string();
        let action = field(p, "action").and_then(Value::as_str).unwrap_or("").to_string();
        // SECURITY: ids in the form the store makes, and four known actions (CWE-20).
        if id.len() != 12 || !id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Ok(refuse("That is not a schedule.", "E_BAD_REQUEST"));
        }
        if !["pause", "resume", "remove", "runNow"].contains(&action.as_str()) {
            return Ok(refuse("Unknown action.", "E_BAD_REQUEST"));
        }
        let (store, i, a) = (self.schedules(), id.clone(), action.clone());
        let r = blocking(move || {
            Ok(match a.as_str() {
                "remove" => store.remove(&i),
                "runNow" => store.set_due(&i, unix_now()),
                other => store.set_paused(&i, other == "pause", unix_now()),
            })
        })
        .await?;
        if let Err(e) = r {
            return Ok(refuse(&e, "E_BAD_REQUEST"));
        }
        self.audit(NewAuditEntry {
            action: "schedules.change".into(),
            target: id,
            decision: "auto".into(),
            detail: format!("The person chose {action}"),
            digest: NO_DIGEST.into(),
        })
        .await;
        if action == "runNow" {
            return self.schedules_tick().await;
        }
        Ok(json!({ "ok": true }))
    }

    /// `schedules.tick`: starts the due schedules in the background and answers at once.
    /// `waiting` says why nothing started although something is due.
    pub(super) async fn schedules_tick(&self) -> Result<Value, BridgeError> {
        let store = self.schedules();
        let due = match blocking(move || Ok(store.load())).await? {
            Ok(all) => all.into_iter().filter(|s| s.due(unix_now())).collect::<Vec<_>>(),
            Err(e) => return Ok(refuse(&e, "E_UNAVAILABLE")),
        };
        if due.is_empty() {
            return Ok(json!({ "ok": true, "running": RUNNING.load(Ordering::SeqCst), "started": 0, "waiting": null }));
        }
        let ep = self.schedule_endpoint();
        // A run without its model would only record an error, so the due ones wait until the runtime is up.
        if due.iter().any(|s| s.endpoint == ep) && !self.service(ServiceId::Runtime).state.is_up() {
            return Ok(json!({ "ok": true, "running": false, "started": 0, "waiting": "runtime" }));
        }
        // SECURITY: one background run at a time (CWE-770, CWE-362).
        if RUNNING.swap(true, Ordering::SeqCst) {
            return Ok(json!({ "ok": true, "running": true, "started": 0, "waiting": "run" }));
        }
        let flag = RunFlag;
        for s in &due {
            self.audit(NewAuditEntry {
                action: "schedules.run".into(),
                target: s.id.clone(),
                decision: "auto".into(),
                detail: "A scheduled task started; questions are answered no".into(),
                digest: NO_DIGEST.into(),
            })
            .await;
        }
        let (store, cli, n) = (self.schedules(), self.cli_dir(), due.len());
        // A plain thread: the agent's model client has its own single-threaded runtime, which must not start inside tokio's.
        std::thread::spawn(move || {
            let _flag = flag;
            let _ = store.run_due(unix_now(), &mut |s| {
                schedule::run_one(&cli, s, unix_now(), &mut std::io::sink())
            });
        });
        Ok(json!({ "ok": true, "running": true, "started": n, "waiting": null }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_schedule_is_checked_whole() {
        let ok = json!({ "task": " tidy \n notes ", "folder": "/p", "every": "2h", "mode": "plan" });
        let n = check_add(&ok).unwrap();
        assert_eq!((n.task.as_str(), n.every, n.max_steps, n.now), ("tidy \n notes", 7200, DEFAULT_STEPS, false));
        for (k, v) in [
            ("task", json!("")),
            ("task", json!("a\u{0}b")),
            ("task", json!("x".repeat(MAX_TASK_CHARS + 1))),
            ("every", json!("1m")),
            ("every", json!(7200)),
            // "ask" would only look like it could ask: nobody is there.
            ("mode", json!("ask")),
            ("mode", json!("sudo")),
            ("maxSteps", json!(0)),
            ("maxSteps", json!(61)),
            ("now", json!("yes")),
            ("model", json!("m".repeat(201))),
            ("agent", json!("engineering-x")),
            ("agent", json!({"instructions": "x"})),
            ("endpoint", json!("http://evil.example")),
        ] {
            let mut bad = ok.clone();
            bad[k] = v;
            assert!(check_add(&bad).is_err(), "{bad}");
        }
        let mut one = ok;
        one["every"] = json!("once");
        one["agent"] = json!("my-helper");
        let n = check_add(&one).unwrap();
        assert!(n.once && n.now && n.agent.as_deref() == Some("my-helper"));
    }

    #[test]
    fn intervals_read_as_words() {
        assert_eq!(every_words(86_400), "every day");
        assert_eq!(every_words(7_200), "every 2 hours");
        assert_eq!(every_words(5_400), "every 90 minutes");
        assert_eq!(every_words(301), "every 301 seconds");
    }
}
