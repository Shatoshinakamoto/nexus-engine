//! File: crates/nexus-router9/src/status.rs
//!
//! Purpose: the status 9router never gave: every request's live phase (queued, loading model X, waiting for
//! first token, streaming, falling back, done, failed and why), kept in a small in-memory ring the desktop
//! 9router tab and `GET /api/status` read.
//! Inputs: router events. Outputs: JSON snapshots.
//! Security:
//!  - Holds no prompt or answer text and no keys: only model names, phases, timings and short error reasons
//!    (CWE-532, CWE-200; NIST AU-3 content without sensitive payload).
//!  - Status text is stripped of control characters and capped (log injection, CWE-117).
//!  - The ring is bounded (CWE-400).
//! Dependencies: serde_json, std.

use serde_json::{json, Value};
use std::collections::VecDeque;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_RECENT: usize = 200;
const MAX_ATTEMPTS: usize = 40;

/// Cleans text for the status log: one line, printable, at most 300 characters (CWE-117).
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(300)
        .collect()
}

#[derive(Clone, Debug)]
pub struct Attempt {
    pub model: String,
    pub outcome: String,
    pub ms: u128,
}

#[derive(Clone, Debug)]
pub struct Req {
    pub id: String,
    pub api: &'static str,
    pub requested: String,
    pub route: String,
    pub phase: String,
    pub model: Option<String>,
    pub attempts: Vec<Attempt>,
    pub started_unix: u64,
    started: Instant,
    pub ms: Option<u128>,
    pub ok: Option<bool>,
    pub tokens_in: u64,
    pub tokens_out: u64,
}

#[derive(Default)]
pub struct Status {
    active: Vec<Req>,
    recent: VecDeque<Req>,
    pub served: u64,
    pub failed: u64,
    pub fallbacks: u64,
    pub loads: u64,
}

impl Status {
    pub fn begin(&mut self, id: &str, api: &'static str, requested: &str) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if self.active.len() > 512 {
            self.active.remove(0);
        }
        self.active.push(Req {
            id: id.into(),
            api,
            requested: clean(requested),
            route: String::new(),
            phase: "queued".into(),
            model: None,
            attempts: Vec::new(),
            started_unix: now,
            started: Instant::now(),
            ms: None,
            ok: None,
            tokens_in: 0,
            tokens_out: 0,
        });
    }

    fn get(&mut self, id: &str) -> Option<&mut Req> {
        self.active.iter_mut().find(|r| r.id == id)
    }

    pub fn route(&mut self, id: &str, why: &str) {
        if let Some(r) = self.get(id) {
            r.route = clean(why);
        }
    }

    pub fn phase(&mut self, id: &str, model: &str, phase: &str) {
        if let Some(r) = self.get(id) {
            r.model = Some(clean(model));
            r.phase = clean(phase);
        }
    }

    pub fn attempt(&mut self, id: &str, model: &str, outcome: &str, ms: u128) {
        let mut fb = false;
        if let Some(r) = self.get(id) {
            if r.attempts.len() < MAX_ATTEMPTS {
                r.attempts.push(Attempt {
                    model: clean(model),
                    outcome: clean(outcome),
                    ms,
                });
            }
            // "ok", "ok (lead turn)", "ok (helper)" are successes; anything else moved on to another model.
            fb = !outcome.starts_with("ok");
        }
        if fb {
            self.fallbacks += 1;
        }
    }

    pub fn finish(&mut self, id: &str, ok: bool, tokens_in: u64, tokens_out: u64, note: &str) {
        if let Some(pos) = self.active.iter().position(|r| r.id == id) {
            let mut r = self.active.remove(pos);
            r.ok = Some(ok);
            r.ms = Some(r.started.elapsed().as_millis());
            r.phase = clean(note);
            r.tokens_in = tokens_in;
            r.tokens_out = tokens_out;
            if ok {
                self.served += 1;
            } else {
                self.failed += 1;
            }
            if self.recent.len() >= MAX_RECENT {
                self.recent.pop_front();
            }
            self.recent.push_back(r);
        }
    }

    fn req_json(r: &Req) -> Value {
        json!({"id":r.id,"api":r.api,"requested":r.requested,"route":r.route,"phase":r.phase,"model":r.model,
               "attempts": r.attempts.iter().map(|a| json!({"model":a.model,"outcome":a.outcome,"ms":a.ms})).collect::<Vec<_>>(),
               "started_unix":r.started_unix,"elapsed_ms": r.ms.unwrap_or_else(|| r.started.elapsed().as_millis()),
               "ok":r.ok,"tokens_in":r.tokens_in,"tokens_out":r.tokens_out})
    }

    pub fn snapshot(&self) -> Value {
        json!({
            "active": self.active.iter().map(Self::req_json).collect::<Vec<_>>(),
            "recent": self.recent.iter().rev().take(50).map(Self::req_json).collect::<Vec<_>>(),
            "counters": {"served":self.served,"failed":self.failed,"fallbacks":self.fallbacks,"loads":self.loads},
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_and_log_injection() {
        let mut s = Status::default();
        s.begin("r1", "openai", "combo\nX");
        s.phase("r1", "o/a", "loading o/a\r\n[fake] line");
        s.attempt("r1", "o/a", "load timed out", 10);
        s.finish("r1", true, 5, 6, "done");
        let v = s.snapshot();
        assert_eq!(v["counters"]["served"], 1);
        assert_eq!(v["counters"]["fallbacks"], 1);
        assert!(!v["recent"][0]["requested"].as_str().unwrap().contains('\n'));
    }
}
