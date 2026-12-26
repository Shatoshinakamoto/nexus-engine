//! File: claude-rust/core/src/task_budget.rs
//!
//! Purpose: SHP-14, engine half (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md): a budget for a piece of agent work. One ledger
//! limits model calls (turns), tokens and model time, for one run or for many processes together. A run reserves a turn
//! before it asks the model, gives it back when the request was refused or never left, and settles with what the server
//! reported.
//! Used by: `nexus`, `nexus-develop work` and `runner` through [`BudgetedModel`], guards_cli (`nexus-develop budget`),
//! guards_bridge (the Budgets card).
//!
//! Rules:
//! - A child never gets a budget of its own. A process that was started by a budgeted run finds the ledger's id in
//!   `NEXUS_BUDGET_ID` and spends from it, or does not call a model at all ([`for_run`]).
//! - Turns never go over the limit, also not with several processes: a turn is taken under an operating-system lock
//!   before the call. Tokens are reserved from an estimate, so the calls that are in flight at the limit can end a
//!   little over it; the ledger then shows that. Time is cut off by a time limit on each request.
//! - What cannot be known counts as spent: a request that broke off, or a process that was killed.
//! - Only the person creates, pauses, resumes, extends and closes a budget.
//!
//! Inputs and trust boundaries: ids and numbers from the command line, the environment and the window; token counts from
//! the model server (it can report too little; the turn limit does not depend on it).
//! Outputs: `<data>/develop/budgets.json` and `budgets.audit.jsonl` beside it.
//!
//! Security controls:
//! - Resource limits that fail closed: no readable ledger, no model call (CWE-770, CWE-400, OWASP LLM10, NIST SC-5).
//! - Check and change happen in one step under `develop::exclusive_lock`, saved atomically (CWE-362, CWE-367).
//! - Ids from the operating system's random source and allow-listed before use (CWE-20, CWE-330); numbers are bounded
//!   and added without overflow (CWE-190).
//! - The person's actions and lost reservations are audited with ids and counts, no task text (NIST AU-2, CWE-532).
//! - This limits spending by NEXUS programs. A command that the person approves can still call a model by itself.
//!
//! Dependencies: crate::develop (lock file, text rules), crate::fsutil, crate::path_locks (audit writer), serde.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::develop::{exclusive_lock, is_id, now_ms, text};
use crate::fsutil::{read_text_capped, write_file_atomic};
use crate::path_locks::audit_append;
use crate::rng::random_hex;
use crate::work_loop::{Model, Sent};

type R<T> = Result<T, String>;

/// The environment variable that names the root ledger to child processes.
pub const BUDGET_ENV: &str = "NEXUS_BUDGET_ID";
/// Largest limits (and the smallest is 1).
pub const MAX_TURNS: u64 = 100_000;
pub const MAX_TOKENS: u64 = 10_000_000_000;
pub const MAX_SECONDS: u64 = 31_536_000;
/// Most budgets kept; the oldest closed ones make room.
const MAX_BUDGETS: usize = 200;
/// Most calls in flight on one budget, and most spenders listed by name.
const MAX_IN_FLIGHT: usize = 64;
const MAX_SPENDERS: usize = 64;
/// Largest ledger file.
const MAX_BYTES: usize = 2 * 1024 * 1024;
/// Longest single model call under a budget.
const CALL_MS: u64 = 900_000;
/// With other calls in flight a new one starts only when it gets at least this much time.
const MIN_SLICE_MS: u64 = 30_000;
/// A reservation this much older than its own time limit belongs to a process that is gone.
const STALE_MS: f64 = 60_000.0;
/// How often a call that has to wait for others asks again.
const POLL: Duration = Duration::from_millis(250);
const FILE: &str = "budgets.json";
const LOCK: &str = "budgets.lock";
const AUDIT: &str = "budgets.audit.jsonl";

/// Limits; None = no limit of that kind. Also used for what an extension adds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Limits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds: Option<u64>,
}

impl Limits {
    fn check(&self) -> R<()> {
        for (v, max, what) in [
            (self.turns, MAX_TURNS, "turns"),
            (self.tokens, MAX_TOKENS, "tokens"),
            (self.seconds, MAX_SECONDS, "seconds"),
        ] {
            if v.is_some_and(|n| n == 0 || n > max) {
                return Err(format!("A budget has 1 to {max} {what}."));
            }
        }
        if *self == Limits::default() {
            return Err("Name at least one limit: turns, tokens or seconds.".into());
        }
        Ok(())
    }
}

/// What was spent. `estimated` is the part of `tokens` that no server reported.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Used {
    pub turns: u64,
    pub tokens: u64,
    pub estimated: u64,
    pub ms: u64,
}

impl Used {
    fn add(&mut self, turns: u64, tokens: u64, estimated: u64, ms: u64) {
        self.turns = self.turns.saturating_add(turns);
        self.tokens = self.tokens.saturating_add(tokens);
        self.estimated = self.estimated.saturating_add(estimated);
        self.ms = self.ms.saturating_add(ms);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Active,
    Paused,
    Closed,
}

/// One call in flight.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ticket {
    pub id: String,
    /// Who asked: `nexus`, a worker's thread id, `runner`, ...
    pub by: String,
    pub tokens: u64,
    pub ms: u64,
    pub at: f64,
}

/// What one spender used of the shared ledger.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Spender {
    pub by: String,
    pub turns: u64,
    pub tokens: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Budget {
    pub id: String,
    pub label: String,
    /// The Develop project it belongs to, if any.
    #[serde(default)]
    pub project_id: Option<String>,
    pub state: State,
    pub limits: Limits,
    #[serde(default)]
    pub used: Used,
    #[serde(default)]
    pub in_flight: Vec<Ticket>,
    #[serde(default)]
    pub spenders: Vec<Spender>,
    pub created: f64,
    pub updated: f64,
}

/// The ledger file. Every field is required, so that `{}` or `[]` is a damaged file and not an empty ledger.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Book {
    pub rev: u64,
    pub budgets: Vec<Budget>,
}

/// The answer to a request for one call.
#[derive(Clone, Debug, PartialEq)]
pub enum Ask {
    Go(Ticket),
    /// Calls in flight hold what is left; ask again.
    Wait,
    /// No call. The text says why and what the person can do.
    Stop(String),
}

/// How a call ended, for [`Budgets::settle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Spent {
    /// The server refused it or it never left: nothing was used.
    Nothing,
    /// Tokens the server reported and the time the call took.
    Reported { tokens: u64, ms: u64 },
    /// An answer without a token count: our estimate.
    Estimated { tokens: u64, ms: u64 },
    /// Nobody knows whether the server did the work: the whole reservation counts.
    Unknown { ms: u64 },
}

/// True for a budget id: `bg_` and 16 lower-case hex digits.
pub fn is_budget_id(s: &str) -> bool {
    s.starts_with("bg_") && is_id(s)
}

/// A rough upper guess of the tokens in `bytes` of text or code.
pub fn estimate_tokens(bytes: usize) -> u64 {
    (bytes as u64) / 3 + 16
}

/// What is used up, in words; None = there is something left of everything.
fn exhausted(b: &Budget) -> Option<String> {
    let l = &b.limits;
    if let Some(n) = l.turns.filter(|n| b.used.turns >= *n) {
        return Some(format!("{} of {n} turns", b.used.turns));
    }
    if let Some(n) = l.tokens.filter(|n| b.used.tokens >= *n) {
        return Some(format!("{} of {n} tokens", b.used.tokens));
    }
    if let Some(n) = l.seconds.filter(|n| b.used.ms >= n * 1000) {
        return Some(format!("{} of {n} seconds of model time", b.used.ms / 1000));
    }
    None
}

/// Why this budget gives no call now, with the command that changes it; None = it does.
fn stopped(b: &Budget) -> Option<String> {
    let id = &b.id;
    match b.state {
        State::Paused => Some(format!(
            "Budget {id} is paused. Continue with: nexus-develop budget resume {id}"
        )),
        State::Closed => Some(format!(
            "Budget {id} is closed. Make a new one with: nexus-develop budget create"
        )),
        State::Active => exhausted(b).map(|what| {
            let flag = if what.contains("turns") {
                "--turns"
            } else if what.contains("tokens") {
                "--tokens"
            } else {
                "--seconds"
            };
            format!("Budget {id} is used up: {what}. Give it more with: nexus-develop budget extend {id} {flag} N")
        }),
    }
}

/// Counts reservations of processes that are gone as spent. Returns them for the audit file.
fn sweep(b: &mut Budget, now: f64) -> Vec<Ticket> {
    let (gone, live): (Vec<_>, Vec<_>) = std::mem::take(&mut b.in_flight)
        .into_iter()
        .partition(|t| now > t.at + t.ms as f64 + STALE_MS || t.at > now + STALE_MS);
    b.in_flight = live;
    for t in &gone {
        spend(b, &t.by, t.tokens, t.tokens, t.ms);
    }
    gone
}

/// Books one turn.
fn spend(b: &mut Budget, by: &str, tokens: u64, estimated: u64, ms: u64) {
    b.used.add(1, tokens, estimated, ms);
    let i = match b.spenders.iter().position(|s| s.by == by) {
        Some(i) => i,
        None => {
            // The last line collects everybody who comes after the list is full.
            let by = if b.spenders.len() + 1 < MAX_SPENDERS {
                by
            } else {
                "others"
            };
            match b.spenders.iter().position(|s| s.by == by) {
                Some(i) => i,
                None => {
                    b.spenders.push(Spender {
                        by: by.into(),
                        turns: 0,
                        tokens: 0,
                    });
                    b.spenders.len() - 1
                }
            }
        }
    };
    let s = &mut b.spenders[i];
    s.turns = s.turns.saturating_add(1);
    s.tokens = s.tokens.saturating_add(tokens);
}

/// Decides on one call that needs about `est` tokens. Changes `b` only for [`Ask::Go`].
fn ask_in(b: &mut Budget, by: &str, est: u64, now: f64) -> R<Ask> {
    if let Some(why) = stopped(b) {
        return Ok(Ask::Stop(why));
    }
    let others = b.in_flight.len() as u64;
    if others as usize >= MAX_IN_FLIGHT {
        return Ok(Ask::Wait);
    }
    if b.limits.turns.is_some_and(|n| b.used.turns + others >= n) {
        return Ok(Ask::Wait);
    }
    if let Some(n) = b.limits.tokens {
        let left = n - b.used.tokens; // stopped() made sure that something is left
        if est > left {
            return Ok(Ask::Stop(format!(
                "Budget {id} has {left} of {n} tokens left and the next call may need {est}. Give it more with: nexus-develop budget extend {id} --tokens N",
                id = b.id
            )));
        }
        let held: u64 = b.in_flight.iter().map(|t| t.tokens).sum();
        if held.saturating_add(est) > left {
            return Ok(Ask::Wait);
        }
    }
    let ms = match b.limits.seconds {
        None => CALL_MS,
        Some(n) => {
            let left = n * 1000 - b.used.ms;
            let held: u64 = b.in_flight.iter().map(|t| t.ms).sum();
            let free = left.saturating_sub(held);
            if others > 0 && free < MIN_SLICE_MS {
                return Ok(Ask::Wait);
            }
            free.min(CALL_MS)
        }
    };
    let t = Ticket {
        id: format!("tk_{}", random_hex(8).map_err(str::to_string)?),
        by: by.into(),
        tokens: est,
        ms,
        at: now,
    };
    b.in_flight.push(t.clone());
    b.updated = now;
    Ok(Ask::Go(t))
}

/// Checks a ledger that was read from disk, so that no later step meets an impossible value.
fn validate(k: &Book) -> R<()> {
    let ok = |b: &Budget| {
        is_budget_id(&b.id)
            && b.limits.check().is_ok()
            && b.project_id.as_deref().is_none_or(is_id)
            && b.label.len() <= 400
            && b.in_flight.len() <= MAX_IN_FLIGHT
            && b.spenders.len() <= MAX_SPENDERS
            && b.in_flight
                .iter()
                .all(|t| t.at.is_finite() && t.ms <= CALL_MS && t.tokens <= MAX_TOKENS)
    };
    if k.budgets.len() <= MAX_BUDGETS && k.budgets.iter().all(ok) {
        Ok(())
    } else {
        Err("The budget ledger is damaged.".into())
    }
}

/// The ledger on disk.
#[derive(Clone, Debug)]
pub struct Budgets {
    dir: PathBuf,
}

impl Budgets {
    /// The ledger under the Develop data folder `develop_dir`.
    pub fn open(develop_dir: &Path) -> Budgets {
        Budgets {
            dir: develop_dir.to_path_buf(),
        }
    }

    /// Reads the ledger (empty when there is none). A damaged file is an error, never an empty ledger.
    pub fn load(&self) -> R<Book> {
        let f = self.dir.join(FILE);
        let help = format!("Look at {FILE} in the NEXUS data folder, develop.");
        let Some(t) = read_text_capped(&f, MAX_BYTES)
            .map_err(|_| format!("The budget ledger could not be read. {help}"))?
        else {
            return Ok(Book::default());
        };
        let k: Book = serde_json::from_str(&t)
            .map_err(|_| format!("The budget ledger is damaged. {help}"))?;
        validate(&k).map_err(|e| format!("{e} {help}"))?;
        Ok(k)
    }

    /// Runs `change` on the freshly read ledger under the lock file and saves it. `change` returns its audit lines.
    fn update<T>(&self, change: impl FnOnce(&mut Book, f64) -> R<(T, Vec<Value>)>) -> R<T> {
        let _lock = exclusive_lock(
            &self.dir,
            LOCK,
            "The budget ledger is busy. Try again in a moment.",
        )?;
        let before = self.load()?;
        let mut k = before.clone();
        let now = now_ms();
        let (out, lines) = change(&mut k, now)?;
        audit_append(&self.dir.join(AUDIT), now, &lines)?;
        if k != before {
            k.rev += 1;
            let bytes = serde_json::to_vec_pretty(&k)
                .map_err(|_| "The budget ledger could not be saved.".to_string())?;
            if bytes.len() > MAX_BYTES {
                return Err("The budget ledger is full. Close some budgets first.".into());
            }
            write_file_atomic(&self.dir.join(FILE), &bytes)
                .map_err(|_| "The budget ledger could not be saved.".to_string())?;
        }
        Ok(out)
    }

    /// One change to budget `id`, after lost reservations were counted.
    fn on<T>(&self, id: &str, f: impl FnOnce(&mut Budget, f64) -> R<(T, Vec<Value>)>) -> R<T> {
        if !is_budget_id(id) {
            return Err("A budget id looks like bg_0123456789abcdef.".into());
        }
        self.update(|k, now| {
            let b = k
                .budgets
                .iter_mut()
                .find(|b| b.id == id)
                .ok_or("There is no such budget in this NEXUS data folder.")?;
            let mut lines: Vec<Value> = sweep(b, now)
                .iter()
                .map(|t| json!({ "kind": "lost", "budget": id, "by": t.by, "tokens": t.tokens }))
                .collect();
            let (out, more) = f(b, now)?;
            lines.extend(more);
            Ok((out, lines))
        })
    }

    /// Budget `id` as it is now.
    pub fn get(&self, id: &str) -> R<Budget> {
        self.on(id, |b, _| Ok((b.clone(), vec![])))
    }

    /// Why budget `id` gives no call now; None = it does (or a call has to wait for others).
    pub fn stop_reason(&self, id: &str) -> R<Option<String>> {
        Ok(stopped(&self.get(id)?))
    }

    /// Makes a budget. The caller acts for the person. `label` is a few words, never task text.
    pub fn create(&self, label: &str, project: Option<&str>, limits: Limits) -> R<Budget> {
        limits.check()?;
        if project.is_some_and(|p| !is_id(p)) {
            return Err("That is not a project id.".into());
        }
        let label = text(
            Some(&json!(label)),
            "The name of the budget",
            100,
            false,
            true,
        )?;
        let id = format!("bg_{}", random_hex(8).map_err(str::to_string)?);
        self.update(|k, now| {
            if k.budgets.len() >= MAX_BUDGETS {
                let old = k
                    .budgets
                    .iter()
                    .position(|b| b.state == State::Closed && b.in_flight.is_empty())
                    .ok_or("There are too many budgets. Close some first.")?;
                k.budgets.remove(old);
            }
            let b = Budget {
                id: id.clone(),
                label,
                project_id: project.map(str::to_string),
                state: State::Active,
                limits,
                used: Used::default(),
                in_flight: vec![],
                spenders: vec![],
                created: now,
                updated: now,
            };
            k.budgets.push(b.clone());
            Ok((
                b,
                vec![json!({ "kind": "create", "budget": id, "limits": limits })],
            ))
        })
    }

    fn set_state(&self, id: &str, to: State, kind: &str) -> R<Budget> {
        self.on(id, |b, now| {
            if b.state == State::Closed && to != State::Closed {
                return Err("This budget is closed. Make a new one.".into());
            }
            b.state = to;
            b.updated = now;
            Ok((b.clone(), vec![json!({ "kind": kind, "budget": id })]))
        })
    }

    /// No new calls until [`Budgets::resume`]; a call in flight ends normally. The person only.
    pub fn pause(&self, id: &str) -> R<Budget> {
        self.set_state(id, State::Paused, "pause")
    }
    /// The person only.
    pub fn resume(&self, id: &str) -> R<Budget> {
        self.set_state(id, State::Active, "resume")
    }
    /// Ends the budget for good. The person only.
    pub fn close(&self, id: &str) -> R<Budget> {
        self.set_state(id, State::Closed, "close")
    }

    /// Adds to limits the budget already has. The person only.
    pub fn extend(&self, id: &str, more: Limits) -> R<Budget> {
        more.check()?;
        self.on(id, |b, now| {
            if b.state == State::Closed {
                return Err("This budget is closed. Make a new one.".into());
            }
            let add = |have: Option<u64>, more: Option<u64>, what: &str| match (have, more) {
                (h, None) => Ok(h),
                (Some(h), Some(m)) => Ok(Some(h.saturating_add(m))),
                // More of something that was never limited would be a new limit, not an extension.
                (None, Some(_)) => Err(format!("This budget has no limit for {what}.")),
            };
            let new = Limits {
                turns: add(b.limits.turns, more.turns, "turns")?,
                tokens: add(b.limits.tokens, more.tokens, "tokens")?,
                seconds: add(b.limits.seconds, more.seconds, "seconds")?,
            };
            new.check()?;
            b.limits = new;
            b.updated = now;
            Ok((
                b.clone(),
                vec![json!({ "kind": "extend", "budget": id, "more": more })],
            ))
        })
    }

    /// Asks for one call that needs about `est` tokens.
    pub fn ask(&self, id: &str, by: &str, est: u64) -> R<Ask> {
        self.on(id, |b, now| Ok((ask_in(b, by, est, now)?, vec![])))
    }

    /// Books how a call ended. A ticket that is not there any more was already counted as lost.
    pub fn settle(&self, id: &str, ticket: &Ticket, how: Spent) -> R<()> {
        self.on(id, |b, now| {
            let Some(i) = b.in_flight.iter().position(|t| t.id == ticket.id) else {
                return Ok(((), vec![]));
            };
            let t = b.in_flight.remove(i);
            match how {
                Spent::Nothing => {}
                Spent::Reported { tokens, ms } => spend(b, &t.by, tokens, 0, ms),
                Spent::Estimated { tokens, ms } => spend(b, &t.by, tokens, tokens, ms),
                Spent::Unknown { ms } => spend(b, &t.by, t.tokens, t.tokens, ms),
            }
            b.updated = now;
            Ok(((), vec![]))
        })
    }

    /// The budgets of `project` and those without a project (all when None), newest first, for the window or a
    /// terminal. Does not write.
    pub fn view(&self, project: Option<&str>) -> R<Vec<Value>> {
        let mut k = self.load()?;
        let now = now_ms();
        Ok(k.budgets
            .iter_mut()
            .rev()
            .filter(|b| project.is_none() || b.project_id.is_none() || b.project_id.as_deref() == project)
            .map(|b| {
                sweep(b, now);
                json!({
                    "id": b.id, "label": b.label, "projectId": b.project_id, "state": b.state,
                    "limits": b.limits, "inFlight": b.in_flight.len(), "spenders": b.spenders,
                    "used": { "turns": b.used.turns, "tokens": b.used.tokens, "estimated": b.used.estimated,
                              "seconds": b.used.ms / 1000 },
                    "stopped": stopped(b), "created": b.created, "updated": b.updated,
                })
            })
            .collect())
    }
}

/// The budget this process has to use: the one it inherited, else the one the person named. A child that names another
/// one, or asks for a new one (`new`), is refused.
///
/// Security: a run that was started by a budgeted run cannot get a fresh budget (CWE-770, NIST AC-6). An inherited id
/// that is not well formed, or not in the ledger, stops the run (fail closed).
pub fn for_run(named: Option<&str>, new: bool) -> R<Option<String>> {
    inherited_or(std::env::var_os(BUDGET_ENV), named, new)
}

fn inherited_or(
    env: Option<std::ffi::OsString>,
    named: Option<&str>,
    new: bool,
) -> R<Option<String>> {
    let checked = |id: &str| {
        is_budget_id(id)
            .then(|| id.to_string())
            .ok_or("A budget id looks like bg_0123456789abcdef.".to_string())
    };
    match env {
        None => named.map(checked).transpose(),
        Some(v) => {
            let id = v.to_str().and_then(|s| checked(s).ok()).ok_or(format!(
                "{BUDGET_ENV} is set but names no budget, so no model is called."
            ))?;
            if new || named.is_some_and(|n| n != id) {
                return Err(format!("This run was started inside budget {id} and spends from it; it cannot use another one."));
            }
            Ok(Some(id))
        }
    }
}

/// True when this process was started by a budgeted run.
pub fn is_child() -> bool {
    std::env::var_os(BUDGET_ENV).is_some()
}

/// The budget of a run: the ledger and the id.
pub type Purse = (Budgets, String);

/// Runs `f` with `model`, paid from `purse` when there is one. The second value says why the budget ended the calls.
pub fn with_budget<T>(
    model: &mut dyn Model,
    purse: Option<&Purse>,
    who: &str,
    max_answer: u64,
    f: impl FnOnce(&mut dyn Model) -> T,
) -> R<(T, Option<String>)> {
    match purse {
        None => Ok((f(model), None)),
        Some((b, id)) => {
            let mut m = BudgetedModel::new(model, b.clone(), id, who, max_answer)?;
            let out = f(&mut m);
            Ok((out, m.stopped()))
        }
    }
}

/// A model whose every call is paid from one budget.
pub struct BudgetedModel<'a> {
    inner: &'a mut dyn Model,
    budgets: Budgets,
    id: String,
    /// Who spends, for calls that name no slot.
    who: String,
    /// The most tokens one answer can have.
    max_answer: u64,
    stopped: Option<String>,
    /// A call that [`Model::ready`] has already paid for.
    held: Option<Ticket>,
    say: fn(&str),
}

impl<'a> BudgetedModel<'a> {
    /// Wraps `inner`. Fails when the budget does not exist or gives no call now.
    pub fn new(
        inner: &'a mut dyn Model,
        budgets: Budgets,
        id: &str,
        who: &str,
        max_answer: u64,
    ) -> R<BudgetedModel<'a>> {
        if let Some(why) = budgets.stop_reason(id)? {
            return Err(why);
        }
        Ok(BudgetedModel {
            inner,
            budgets,
            id: id.into(),
            who: who.into(),
            max_answer,
            stopped: None,
            held: None,
            say: |s| eprintln!("{s}"),
        })
    }

    /// Takes one turn, waiting while calls in flight hold the rest.
    fn take(&mut self, by: &str, est: u64) -> R<Ticket> {
        let mut told = false;
        loop {
            // A ledger that cannot be read or written stops the run like a used-up budget: the work so far is kept.
            let ask = self
                .budgets
                .ask(&self.id, by, est)
                .unwrap_or_else(Ask::Stop);
            match ask {
                Ask::Go(t) => return Ok(t),
                Ask::Stop(why) => {
                    self.stopped = Some(why.clone());
                    return Err(why);
                }
                Ask::Wait => {
                    if !told {
                        told = true;
                        (self.say)(&format!(
                            "budget {}: waiting for other calls to end",
                            self.id
                        ));
                    }
                    std::thread::sleep(POLL);
                }
            }
        }
    }

    /// One paid call: reserve, send, settle.
    fn paid(
        &mut self,
        slot: &str,
        prompt_bytes: usize,
        send: &mut dyn FnMut(&mut dyn Model) -> R<String>,
    ) -> R<String> {
        let by = if slot.starts_with("th_") {
            slot
        } else {
            &self.who
        }
        .to_string();
        let est = (estimate_tokens(prompt_bytes) + self.max_answer).min(MAX_TOKENS);
        let ticket = match self.held.take() {
            Some(t) => t,
            None => self.take(&by, est)?,
        };
        self.inner
            .limit_call(Some(Duration::from_millis(ticket.ms)));
        let before = self.inner.usage();
        let start = Instant::now();
        let answer = send(&mut *self.inner);
        let ms = start.elapsed().as_millis() as u64;
        let after = self.inner.usage();
        let tokens =
            (after.0.saturating_sub(before.0)).saturating_add(after.1.saturating_sub(before.1));
        let how = match &answer {
            Ok(_) if tokens > 0 => Spent::Reported { tokens, ms },
            Ok(a) => Spent::Estimated {
                tokens: estimate_tokens(prompt_bytes) + estimate_tokens(a.len()),
                ms,
            },
            Err(_) => match self.inner.last_send() {
                Sent::NotSent | Sent::Refused => Spent::Nothing,
                Sent::Unknown => Spent::Unknown { ms },
            },
        };
        // When this fails the reservation stays in the ledger and is counted in full later.
        let settled = self.budgets.settle(&self.id, &ticket, how);
        match answer {
            Ok(a) => Ok(a),
            Err(e) => {
                // A request that was cut off because the time ran out is an end by budget, not a broken run.
                if let (Ok(()), Ok(Some(why))) = (settled, self.budgets.stop_reason(&self.id)) {
                    self.stopped = Some(format!("{why} (The last call: {e})"));
                }
                Err(e)
            }
        }
    }
}

impl Model for BudgetedModel<'_> {
    fn chat(&mut self, system: &str, user: &str) -> R<String> {
        self.paid("", system.len() + user.len(), &mut |m| m.chat(system, user))
    }
    fn chat_slot(&mut self, slot: &str, system: &str, user: &str) -> R<String> {
        self.paid(slot, system.len() + user.len(), &mut |m| {
            m.chat_slot(slot, system, user)
        })
    }
    fn chat_sample(
        &mut self,
        slot: &str,
        system: &str,
        user: &str,
        temperature: f32,
        seed: u64,
    ) -> R<String> {
        self.paid(slot, system.len() + user.len(), &mut |m| {
            m.chat_sample(slot, system, user, temperature, seed)
        })
    }
    fn chat_turns(&mut self, slot: &str, system: &str, turns: &[(String, String)]) -> R<String> {
        let bytes = system.len() + turns.iter().map(|(r, t)| r.len() + t.len()).sum::<usize>();
        self.paid(slot, bytes, &mut |m| m.chat_turns(slot, system, turns))
    }
    fn usage(&self) -> (u64, u64) {
        self.inner.usage()
    }
    fn take_notes(&mut self) -> Vec<String> {
        self.inner.take_notes()
    }
    fn stopped(&self) -> Option<String> {
        self.stopped.clone()
    }
    fn limit(&self) -> Option<crate::usage_limit::UsageLimit> {
        self.inner.limit()
    }
    fn ready(&mut self) -> R<()> {
        if self.held.is_none() {
            let who = self.who.clone();
            // The prompt is not known yet; 2,000 tokens is what a coordinator turn usually brings.
            self.held = Some(self.take(&who, self.max_answer.saturating_add(2000))?);
        }
        Ok(())
    }
}

impl Drop for BudgetedModel<'_> {
    fn drop(&mut self) {
        if let Some(t) = self.held.take() {
            let _ = self.budgets.settle(&self.id, &t, Spent::Nothing);
        }
        self.inner.limit_call(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (PathBuf, Budgets) {
        let d = crate::fsutil::test_dir("budget");
        let b = Budgets::open(&d);
        (d, b)
    }
    fn lim(turns: u64, tokens: u64, seconds: u64) -> Limits {
        let o = |n| (n > 0).then_some(n);
        Limits {
            turns: o(turns),
            tokens: o(tokens),
            seconds: o(seconds),
        }
    }
    fn go(a: R<Ask>) -> Ticket {
        match a {
            Ok(Ask::Go(t)) => t,
            other => panic!("{other:?}"),
        }
    }
    fn why(a: R<Ask>) -> String {
        match a {
            Ok(Ask::Stop(w)) => w,
            other => panic!("{other:?}"),
        }
    }

    /// Answers "ok", or the error with the given send state; reports tokens when told to.
    struct Fake {
        next: Vec<(R<String>, Sent)>,
        tokens: u64,
        usage: u64,
        last: Sent,
        limit: Vec<Option<Duration>>,
    }
    impl Fake {
        fn new(next: Vec<(R<String>, Sent)>, tokens: u64) -> Fake {
            Fake {
                next,
                tokens,
                usage: 0,
                last: Sent::Unknown,
                limit: vec![],
            }
        }
        fn ok(n: usize, tokens: u64) -> Fake {
            Fake::new(
                (0..n).map(|_| (Ok("ok".into()), Sent::Unknown)).collect(),
                tokens,
            )
        }
    }
    impl Model for Fake {
        fn chat(&mut self, _: &str, _: &str) -> R<String> {
            let (a, s) = self.next.remove(0);
            self.last = s;
            if a.is_ok() {
                self.usage += self.tokens;
            }
            a
        }
        fn usage(&self) -> (u64, u64) {
            (self.usage, 0)
        }
        fn last_send(&self) -> Sent {
            self.last
        }
        fn limit_call(&mut self, max: Option<Duration>) {
            self.limit.push(max);
        }
    }

    #[test]
    fn a_turn_is_reserved_settled_and_never_given_twice() {
        let (d, s) = store();
        let b = s.create("run", None, lim(2, 0, 0)).unwrap();
        let t1 = go(s.ask(&b.id, "nexus", 100));
        let t2 = go(s.ask(&b.id, "nexus", 100));
        assert_eq!(
            s.ask(&b.id, "nexus", 100),
            Ok(Ask::Wait),
            "the rest is in flight"
        );
        s.settle(&b.id, &t1, Spent::Nothing).unwrap();
        let t3 = go(s.ask(&b.id, "nexus", 100));
        s.settle(&b.id, &t2, Spent::Reported { tokens: 70, ms: 5 })
            .unwrap();
        s.settle(&b.id, &t3, Spent::Unknown { ms: 7 }).unwrap();
        // Settling again changes nothing.
        s.settle(
            &b.id,
            &t3,
            Spent::Reported {
                tokens: 9999,
                ms: 9999,
            },
        )
        .unwrap();
        let b = s.get(&b.id).unwrap();
        assert_eq!(
            b.used,
            Used {
                turns: 2,
                tokens: 170,
                estimated: 100,
                ms: 12
            }
        );
        let w = why(s.ask(&b.id, "nexus", 1));
        assert!(
            w.contains("2 of 2 turns") && w.contains(&format!("budget extend {} --turns N", b.id)),
            "{w}"
        );
        s.extend(&b.id, lim(1, 0, 0)).unwrap();
        go(s.ask(&b.id, "nexus", 1));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn many_threads_never_get_more_turns_than_the_limit() {
        let (d, s) = store();
        let id = s.create("run", None, lim(25, 0, 0)).unwrap().id;
        let n: usize = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..8)
                .map(|_| {
                    let (s, id) = (s.clone(), id.clone());
                    sc.spawn(move || {
                        let mut n = 0;
                        loop {
                            match s.ask(&id, "nexus", 1).unwrap() {
                                Ask::Go(t) => {
                                    n += 1;
                                    s.settle(&id, &t, Spent::Reported { tokens: 1, ms: 0 })
                                        .unwrap();
                                }
                                Ask::Wait => std::thread::sleep(Duration::from_millis(2)),
                                Ask::Stop(_) => return n,
                            }
                        }
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).sum()
        });
        assert_eq!(n, 25);
        assert_eq!(s.get(&id).unwrap().used.turns, 25);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn tokens_and_seconds_are_reserved_too() {
        let (d, s) = store();
        let t = s.create("t", None, lim(0, 1000, 0)).unwrap().id;
        assert!(why(s.ask(&t, "a", 1001)).contains("1000 of 1000 tokens left"));
        let one = go(s.ask(&t, "a", 600));
        assert_eq!(s.ask(&t, "a", 600), Ok(Ask::Wait));
        s.settle(
            &t,
            &one,
            Spent::Reported {
                tokens: 1200,
                ms: 1,
            },
        )
        .unwrap();
        assert!(
            why(s.ask(&t, "a", 1)).contains("1200 of 1000 tokens"),
            "an overrun is shown, then it stops"
        );

        let c = s.create("c", None, lim(0, 0, 40)).unwrap().id;
        let one = go(s.ask(&c, "a", 1));
        assert_eq!(
            one.ms, 40_000,
            "the call gets what is left as its time limit"
        );
        assert_eq!(s.ask(&c, "a", 1), Ok(Ask::Wait));
        s.settle(&c, &one, Spent::Unknown { ms: 39_000 }).unwrap();
        assert_eq!(go(s.ask(&c, "a", 1)).ms, 1000);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_call_of_a_killed_process_is_counted_as_spent() {
        let mut b = store_free();
        ask_in(&mut b, "gone", 50, 0.0).unwrap();
        assert!(
            sweep(&mut b, CALL_MS as f64).is_empty(),
            "it may still be running"
        );
        assert_eq!(sweep(&mut b, CALL_MS as f64 + STALE_MS + 1.0).len(), 1);
        assert_eq!(
            b.used,
            Used {
                turns: 1,
                tokens: 50,
                estimated: 50,
                ms: CALL_MS
            }
        );
        assert!(stopped(&b).unwrap().contains("1 of 1 turns"));
    }
    fn store_free() -> Budget {
        Budget {
            id: "bg_0000000000000001".into(),
            label: "x".into(),
            project_id: None,
            state: State::Active,
            limits: lim(1, 0, 0),
            used: Used::default(),
            in_flight: vec![],
            spenders: vec![],
            created: 0.0,
            updated: 0.0,
        }
    }

    #[test]
    fn pause_resume_extend_and_close() {
        let (d, s) = store();
        let id = s
            .create("run", Some("pj_0123456789abcdef"), lim(5, 0, 0))
            .unwrap()
            .id;
        s.pause(&id).unwrap();
        assert!(why(s.ask(&id, "a", 1)).contains("paused"));
        s.resume(&id).unwrap();
        let t = go(s.ask(&id, "a", 1));
        assert!(s
            .extend(&id, lim(0, 5, 0))
            .unwrap_err()
            .contains("no limit for tokens"));
        assert!(s.extend(&id, Limits::default()).is_err());
        assert!(
            s.extend(&id, lim(MAX_TURNS, 0, 0)).is_err(),
            "never past the largest limit"
        );
        s.close(&id).unwrap();
        s.settle(&id, &t, Spent::Reported { tokens: 3, ms: 1 })
            .unwrap();
        assert!(why(s.ask(&id, "a", 1)).contains("closed"));
        assert!(s.resume(&id).is_err() && s.extend(&id, lim(1, 0, 0)).is_err());
        assert_eq!(
            s.view(Some("pj_0123456789abcdef")).unwrap()[0]["used"]["tokens"],
            3
        );
        assert!(
            s.view(Some("pj_00000000000000ff")).unwrap().is_empty(),
            "another project's budget is not shown"
        );
        let audit = std::fs::read_to_string(d.join(AUDIT)).unwrap();
        for k in ["create", "pause", "resume", "close"] {
            assert!(audit.contains(&format!("\"kind\":\"{k}\"")), "{k}");
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn wrong_input_and_a_damaged_ledger_give_no_call() {
        let (d, s) = store();
        for l in [
            Limits::default(),
            Limits {
                turns: Some(0),
                ..Default::default()
            },
            lim(MAX_TURNS + 1, 0, 0),
            lim(0, u64::MAX, 0),
            lim(0, 0, MAX_SECONDS + 1),
        ] {
            assert!(s.create("x", None, l).is_err(), "{l:?}");
        }
        assert!(s.create("x", Some("../x"), lim(1, 0, 0)).is_err());
        for id in [
            "",
            "bg_",
            "../../etc/passwd",
            "bg_0123456789ABCDEF",
            "pj_0123456789abcdef",
            "bg_0123456789abcdef",
        ] {
            assert!(s.ask(id, "a", 1).is_err(), "{id}");
        }
        let id = s.create("x", None, lim(1, 0, 0)).unwrap().id;
        for bad in [
            "{",
            "{}",
            "[]",
            r#"{"budgets":[{"id":"x"}]}"#,
            &"x".repeat(MAX_BYTES + 1),
        ] {
            std::fs::write(d.join(FILE), bad).unwrap();
            assert!(s.ask(&id, "a", 1).is_err());
            assert!(s.create("y", None, lim(1, 0, 0)).is_err());
            assert_eq!(
                std::fs::read_to_string(d.join(FILE)).unwrap(),
                bad,
                "never reset by itself"
            );
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_child_uses_the_root_ledger_or_none() {
        let (a, b) = ("bg_00000000000000aa", "bg_00000000000000bb");
        let env = |s: &str| Some(std::ffi::OsString::from(s));
        assert_eq!(inherited_or(None, None, true), Ok(None));
        assert_eq!(inherited_or(None, Some(a), false), Ok(Some(a.into())));
        assert_eq!(inherited_or(env(a), None, false), Ok(Some(a.into())));
        assert_eq!(inherited_or(env(a), Some(a), false), Ok(Some(a.into())));
        assert!(
            inherited_or(env(a), Some(b), false).is_err(),
            "no other budget"
        );
        assert!(inherited_or(env(a), None, true).is_err(), "no fresh budget");
        assert!(inherited_or(env(""), None, false).is_err(), "fail closed");
        assert!(inherited_or(None, Some("x"), false).is_err());
    }

    #[test]
    fn the_wrapper_pays_for_every_kind_of_call() {
        let (d, s) = store();
        let id = s.create("run", None, lim(4, 0, 0)).unwrap().id;
        let mut f = Fake::ok(9, 7);
        {
            let mut m = BudgetedModel::new(&mut f, s.clone(), &id, "nexus", 100).unwrap();
            m.chat("s", "u").unwrap();
            m.chat_slot("compact", "s", "u").unwrap();
            m.chat_sample("th_0123456789abcdef", "s", "u", 0.5, 1)
                .unwrap();
            m.chat_turns("agent", "s", &[("user".into(), "u".into())])
                .unwrap();
            assert!(m.stopped().is_none());
            assert!(m.chat("s", "u").unwrap_err().contains("used up"));
            assert!(m.stopped().unwrap().contains("4 of 4 turns"));
        }
        assert_eq!(f.next.len(), 5, "the fifth call was never sent");
        assert_eq!(f.limit.first(), Some(&Some(Duration::from_millis(CALL_MS))));
        assert_eq!(
            f.limit.last(),
            Some(&None),
            "the time limit ends with the wrapper"
        );
        let b = s.get(&id).unwrap();
        assert_eq!((b.used.tokens, b.used.estimated), (28, 0));
        assert_eq!(
            b.spenders
                .iter()
                .map(|x| (x.by.as_str(), x.turns))
                .collect::<Vec<_>>(),
            [("nexus", 3), ("th_0123456789abcdef", 1)]
        );
        assert!(
            BudgetedModel::new(&mut f, s, &id, "nexus", 100).is_err(),
            "nothing left: not even started"
        );
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn refused_calls_are_given_back_and_uncertain_ones_are_not() {
        let (d, s) = store();
        let id = s.create("run", None, lim(3, 0, 0)).unwrap().id;
        let e = |x: Sent| (Err("no".to_string()), x);
        let mut f = Fake::new(
            vec![
                e(Sent::NotSent),
                e(Sent::Refused),
                e(Sent::Unknown),
                (Ok("abc".into()), Sent::Unknown),
            ],
            0,
        );
        let mut m = BudgetedModel::new(&mut f, s.clone(), &id, "nexus", 100).unwrap();
        for _ in 0..2 {
            assert_eq!(m.chat("s", "u"), Err("no".into()));
        }
        assert_eq!(s.get(&id).unwrap().used, Used::default());
        m.chat("s", "u").unwrap_err();
        assert!(
            m.stopped().is_none(),
            "a broken call alone is not the end of the budget"
        );
        let u = s.get(&id).unwrap().used;
        assert_eq!((u.turns, u.tokens, u.estimated), (1, 116, 116));
        // An answer without a token count is estimated and marked so.
        m.chat("s", "u").unwrap();
        let u = s.get(&id).unwrap().used;
        assert!(u.turns == 2 && u.tokens == u.estimated && u.tokens > 116);
        // `ready` pays in advance, once, and gives it back when no call follows.
        m.ready().unwrap();
        m.ready().unwrap();
        assert_eq!(s.get(&id).unwrap().in_flight.len(), 1);
        drop(m);
        let b = s.get(&id).unwrap();
        assert!(b.in_flight.is_empty() && b.used.turns == 2);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn more_spenders_than_the_list_holds_share_one_line() {
        let mut b = store_free();
        for i in 0..200 {
            spend(&mut b, &format!("w{i}"), 1, 0, 0);
        }
        assert_eq!(b.spenders.len(), MAX_SPENDERS);
        assert_eq!(b.spenders.iter().map(|s| s.turns).sum::<u64>(), 200);
        assert_eq!(b.spenders.last().unwrap().by, "others");
    }
}
