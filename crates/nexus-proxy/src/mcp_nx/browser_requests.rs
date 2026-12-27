// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/browser_requests.rs
// Purpose: NTI-110, browser runs that an agent asks for (CWE-862, CWE-770, NIST AC-3; the controls are listed below).
//          An agent (the `nexus` terminal agent, or any other client of the proxy's tools) may ASK for a run of the
//          NTI-10 browser agent; it can never start one. The request waits here until the person presses Start in
//          NEXUS Desktop (Tools › Browser agent). The desktop then runs `nexus-browse --approval-pipe` (NTI-78), asks
//          the person before every risky action, and puts the answer here, where the agent fetches it.
// Inputs:  task and start page from an agent (untrusted, checked by routes/mcp_nx.rs); state changes and answers from
//          the desktop's shell (the route checks its approver token); the answer's text was read from websites.
// Outputs: the waiting list for the shell; the state and answer of one request for whoever holds its id.
// Security controls:
//   - Asking starts nothing (OWASP LLM06 excessive agency, CWE-862, NIST AC-3, AC-5): only the shell, with a token
//     that no agent and no window has, moves a request on, and it does so after the person's answer in a native dialog.
//   - A request moves in one direction only (waiting, running, ended); an ended one never starts again (CWE-294).
//   - An id is 128 bits from the operating system's random source. It is all that is needed to read an answer, so it is
//     never listed to agents and cannot be guessed (CWE-330, CWE-639).
//   - Bounded (CWE-400, CWE-770, CWE-799): MAX_WAITING requests wait at once, the same request twice is one request, a
//     declined one is not asked again, MAX_KEPT are kept, each for a fixed time, answers are cut at MAX_ANSWER_CHARS.
//   - Nothing is written to disk or to a log: a task may hold a password (CWE-532).
// Dependencies: getrandom and serde_json, both used by this crate already.
// =============================================================================

use serde_json::{json, Value};
use std::sync::{Mutex, MutexGuard, OnceLock};

/// Most requests that wait for the person at once.
pub const MAX_WAITING: usize = 4;
/// Most requests kept, in any state.
pub const MAX_KEPT: usize = 16;
/// A request that nobody started ends after this time.
pub const WAIT_TTL_MS: u64 = 10 * 60_000;
/// A started run that the desktop never reported on ends after this time. The desktop's own limit is shorter: at most
/// an hour of work, two model replies of ten minutes and ten minutes for questions (`browse_bridge.rs`).
pub const RUN_TTL_MS: u64 = 95 * 60_000;
/// How long the answer of an ended run stays here for the agent.
pub const ANSWER_TTL_MS: u64 = 30 * 60_000;
/// Longest answer kept, in characters.
pub const MAX_ANSWER_CHARS: usize = 4_000;
/// Longest stop reason kept, in characters (`done`, `step_budget`, ...).
pub const MAX_STOP_CHARS: usize = 40;

/// Where a request stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunState {
    /// The person has not answered yet.
    Waiting,
    /// The person pressed Start and the browser agent works.
    Running,
    /// The run ended with a report.
    Done,
    /// The run ended without a report.
    Failed,
    /// The person stopped the run.
    Stopped,
    /// The person said no.
    Declined,
    /// Nobody answered in time, or the desktop went away during the run.
    Expired,
}

impl RunState {
    /// The word used in every answer.
    pub fn as_str(self) -> &'static str {
        match self {
            RunState::Waiting => "waiting",
            RunState::Running => "running",
            RunState::Done => "done",
            RunState::Failed => "failed",
            RunState::Stopped => "stopped",
            RunState::Declined => "declined",
            RunState::Expired => "expired",
        }
    }

    /// The state behind a word the shell sends; `None` for every other word, `waiting` and `expired` included: those
    /// two are set here only.
    pub fn from_shell(word: &str) -> Option<RunState> {
        Some(match word {
            "running" => RunState::Running,
            "done" => RunState::Done,
            "failed" => RunState::Failed,
            "stopped" => RunState::Stopped,
            "declined" => RunState::Declined,
            _ => return None,
        })
    }

    /// True when nothing will change any more.
    pub fn ended(self) -> bool {
        !matches!(self, RunState::Waiting | RunState::Running)
    }

    /// True when a request may go from `self` to `to`.
    fn may_become(self, to: RunState) -> bool {
        match self {
            RunState::Waiting => matches!(to, RunState::Running | RunState::Declined),
            RunState::Running => {
                matches!(to, RunState::Done | RunState::Failed | RunState::Stopped)
            }
            _ => false,
        }
    }
}

/// What the desktop reports about an ended run. No page address, step or typed value: the agent asked for an answer,
/// not for a browsing history (CWE-359).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Outcome {
    /// The browser agent's answer (text from websites and a model).
    pub answer: Option<String>,
    /// Why the run stopped (`done`, `step_budget`, `time_budget`, ...).
    pub stop: String,
    /// Steps taken.
    pub steps: u64,
    /// Risky actions the person was asked about.
    pub approvals_asked: u64,
    /// Risky actions the person allowed.
    pub approvals_allowed: u64,
}

/// Why a request was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskError {
    /// [`MAX_WAITING`] requests wait already.
    TooMany,
    /// The operating system gave no random id.
    NoId,
}

/// One request.
#[derive(Clone, Debug)]
struct Entry {
    id: String,
    task: String,
    start_url: String,
    state: RunState,
    created_ms: u64,
    /// When the state ends by itself; for an ended request, when it is dropped.
    until_ms: u64,
    outcome: Option<Outcome>,
}

/// The requests of one server process, oldest first.
#[derive(Default)]
pub struct Requests {
    list: Mutex<Vec<Entry>>,
}

/// True for an id in this module's form: 32 lower-case hex characters (CWE-20).
pub fn is_request_id(v: &str) -> bool {
    v.len() == 32
        && v.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Text from the desktop, cut and without control or direction-changing characters (CWE-150).
fn plain(text: &str, max: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .filter(|c| !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}'))
        .take(max)
        .collect()
}

impl Requests {
    /// The list, with every overdue request moved on or dropped.
    fn current(&self, now_ms: u64) -> MutexGuard<'_, Vec<Entry>> {
        // A panic elsewhere cannot leave a half-written entry behind (every change below is one assignment), so the
        // list stays usable.
        let mut list = self.list.lock().unwrap_or_else(|e| e.into_inner());
        list.retain_mut(|e| {
            if e.until_ms > now_ms {
                return true;
            }
            if e.state.ended() {
                return false;
            }
            e.state = RunState::Expired;
            e.until_ms = now_ms.saturating_add(ANSWER_TTL_MS);
            true
        });
        list
    }

    /// Takes a request. `task` and `start_url` were checked by the caller.
    ///
    /// Returns the id, and whether the same request is here already: waiting, running, or declined. Small models repeat
    /// themselves; the person is asked once, and a no stays a no for as long as the request is kept.
    ///
    /// # Errors
    /// [`AskError::TooMany`] when [`MAX_WAITING`] requests wait; [`AskError::NoId`] when no random id could be made.
    ///
    /// # Security
    /// SECURITY: nothing starts here (CWE-862). A flood of requests cannot fill the person's screen or the memory
    /// (CWE-770).
    pub fn ask(
        &self,
        task: &str,
        start_url: &str,
        now_ms: u64,
    ) -> Result<(String, bool), AskError> {
        let mut list = self.current(now_ms);
        if let Some(e) = list.iter().find(|e| {
            (!e.state.ended() || e.state == RunState::Declined)
                && e.task == task
                && e.start_url == start_url
        }) {
            return Ok((e.id.clone(), true));
        }
        if list.iter().filter(|e| e.state == RunState::Waiting).count() >= MAX_WAITING {
            return Err(AskError::TooMany);
        }
        let mut raw = [0u8; 16];
        // SECURITY: the id opens the answer, so it comes from the operating system's random source (CWE-330).
        getrandom::getrandom(&mut raw).map_err(|_| AskError::NoId)?;
        let id = hex::encode(raw);
        if list.len() >= MAX_KEPT {
            // At most MAX_WAITING wait and the desktop runs one at a time, so an ended request is there to drop.
            match list.iter().position(|e| e.state.ended()) {
                Some(i) => drop(list.remove(i)),
                None => return Err(AskError::TooMany),
            }
        }
        list.push(Entry {
            id: id.clone(),
            task: task.to_string(),
            start_url: start_url.to_string(),
            state: RunState::Waiting,
            created_ms: now_ms,
            until_ms: now_ms.saturating_add(WAIT_TTL_MS),
            outcome: None,
        });
        Ok((id, false))
    }

    /// The requests that wait for the person, oldest first, for the shell's list and its Start dialog.
    pub fn waiting(&self, now_ms: u64) -> Vec<Value> {
        self.current(now_ms)
            .iter()
            .filter(|e| e.state == RunState::Waiting)
            .map(|e| {
                json!({
                    "id": e.id,
                    "task": e.task,
                    "start_url": e.start_url,
                    "created_at": e.created_ms,
                    "expires_at": e.until_ms,
                })
            })
            .collect()
    }

    /// Moves a request on (shell only; the route checks the approver token). False when there is no such request or it
    /// cannot go to `to` from where it stands, for example a second Start of the same request.
    pub fn update(&self, id: &str, to: RunState, outcome: Option<Outcome>, now_ms: u64) -> bool {
        let mut list = self.current(now_ms);
        // SECURITY: one direction only, so one yes of the person is one run (CWE-294).
        let Some(e) = list
            .iter_mut()
            .find(|e| e.id == id && e.state.may_become(to))
        else {
            return false;
        };
        e.state = to;
        e.until_ms = now_ms.saturating_add(if to.ended() {
            ANSWER_TTL_MS
        } else {
            RUN_TTL_MS
        });
        e.outcome = outcome.map(|o| Outcome {
            answer: o.answer.map(|a| plain(&a, MAX_ANSWER_CHARS)),
            stop: plain(&o.stop, MAX_STOP_CHARS),
            ..o
        });
        true
    }

    /// State and answer of one request for whoever holds its id; `None` when there is none (or not any more).
    pub fn view(&self, id: &str, now_ms: u64) -> Option<(RunState, Value)> {
        let list = self.current(now_ms);
        let e = list.iter().find(|e| e.id == id)?;
        let o = e.outcome.clone().unwrap_or_default();
        Some((
            e.state,
            json!({
                "id": e.id,
                "state": e.state.as_str(),
                "start_url": e.start_url,
                "answer": o.answer,
                "stop": o.stop,
                "steps": o.steps,
                "approvals_asked": o.approvals_asked,
                "approvals_allowed": o.approvals_allowed,
            }),
        ))
    }
}

/// The requests of this process.
pub fn requests() -> &'static Requests {
    static R: OnceLock<Requests> = OnceLock::new();
    R.get_or_init(Requests::default)
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "https://shop.example/";

    #[test]
    fn a_request_waits_until_the_shell_moves_it_on_and_ends_once() {
        let r = Requests::default();
        let (id, again) = r.ask("read the opening hours", URL, 0).unwrap();
        assert!(is_request_id(&id) && !again);
        assert_eq!(r.view(&id, 1).unwrap().0, RunState::Waiting);
        // The same request again is the same request; the person sees one question.
        assert_eq!(
            r.ask("read the opening hours", URL, 2).unwrap(),
            (id.clone(), true)
        );
        assert_eq!(r.waiting(3).len(), 1);
        // An answer before the start is refused, and so is a second start.
        assert!(!r.update(&id, RunState::Done, None, 4));
        assert!(r.update(&id, RunState::Running, None, 5));
        assert!(!r.update(&id, RunState::Running, None, 6));
        assert!(r.waiting(7).is_empty());
        let out = Outcome {
            answer: Some("9 to 5\u{202e}\u{1b}[31m".into()),
            stop: "done".into(),
            steps: 3,
            approvals_asked: 1,
            approvals_allowed: 0,
        };
        assert!(r.update(&id, RunState::Done, Some(out), 8));
        let (state, v) = r.view(&id, 9).unwrap();
        assert_eq!(state, RunState::Done);
        assert_eq!(v["answer"], "9 to 5[31m");
        assert_eq!(
            (v["steps"].as_u64(), v["approvals_asked"].as_u64()),
            (Some(3), Some(1))
        );
        // Ended is ended.
        for to in [RunState::Running, RunState::Declined, RunState::Stopped] {
            assert!(!r.update(&id, to, None, 10));
        }
        // The same words after the end are a new request.
        let (next, again) = r.ask("read the opening hours", URL, 11).unwrap();
        assert!(next != id && !again);
    }

    #[test]
    fn requests_are_bounded_and_run_out() {
        let r = Requests::default();
        let ids: Vec<String> = (0..MAX_WAITING)
            .map(|i| r.ask(&format!("task {i}"), URL, 0).unwrap().0)
            .collect();
        assert_eq!(r.ask("one more", URL, 0), Err(AskError::TooMany));
        // A declined one makes room, and asking for it again gets the same no without a new question.
        assert!(r.update(&ids[0], RunState::Declined, None, 1));
        assert_eq!(r.ask("task 0", URL, 2).unwrap(), (ids[0].clone(), true));
        assert_eq!(r.waiting(2).len(), MAX_WAITING - 1);
        assert!(r.ask("one more", URL, 2).is_ok());
        // Nobody answered: expired, then forgotten.
        let late = WAIT_TTL_MS + 3;
        assert_eq!(r.view(&ids[1], late).unwrap().0, RunState::Expired);
        assert!(!r.update(&ids[1], RunState::Running, None, late));
        assert!(r.waiting(late).is_empty());
        assert!(r.view(&ids[1], late + ANSWER_TTL_MS).is_none());
        // A run whose desktop went away ends as well.
        let (id, _) = r.ask("lost", URL, late).unwrap();
        assert!(r.update(&id, RunState::Running, None, late));
        assert_eq!(r.view(&id, late + RUN_TTL_MS).unwrap().0, RunState::Expired);
    }

    #[test]
    fn many_ended_requests_do_not_pile_up() {
        let r = Requests::default();
        for i in 0..3 * MAX_KEPT {
            let (id, _) = r.ask(&format!("task {i}"), URL, 0).unwrap();
            assert!(r.update(&id, RunState::Declined, None, 0));
        }
        assert!(r.list.lock().unwrap().len() <= MAX_KEPT);
    }

    #[test]
    fn ids_and_words_are_checked() {
        assert!(!is_request_id("0123456789ABCDEF0123456789ABCDEF"));
        assert!(!is_request_id("0123"));
        assert!(!is_request_id("../../etc/passwd/../../etc/passw"));
        assert_eq!(RunState::from_shell("waiting"), None);
        assert_eq!(RunState::from_shell("expired"), None);
        assert_eq!(RunState::from_shell("declined"), Some(RunState::Declined));
        let r = Requests::default();
        assert!(r.view(&"a".repeat(32), 0).is_none());
        assert!(!r.update(&"a".repeat(32), RunState::Declined, None, 0));
        // A long answer is cut, not refused.
        let (id, _) = r.ask("t", URL, 0).unwrap();
        assert!(r.update(&id, RunState::Running, None, 0));
        let out = Outcome {
            answer: Some("x".repeat(3 * MAX_ANSWER_CHARS)),
            ..Outcome::default()
        };
        assert!(r.update(&id, RunState::Done, Some(out), 0));
        let v = r.view(&id, 0).unwrap().1;
        assert_eq!(v["answer"].as_str().unwrap().len(), MAX_ANSWER_CHARS);
    }
}
