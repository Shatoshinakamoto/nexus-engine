//! File: crates/nexus-proxy/src/ledger.rs
//!
//! Purpose: the token ledger (plan section 8, idea 10). Every packed chat or generate turn adds its token counts
//! (before packing, after packing, saved) to running totals for the whole process, for its model and for its
//! session. `GET /nexus/metrics/tokens` returns those totals so the desktop app can show what packing saved.
//!
//! Inputs/outputs: [`record`] is called by the chat routes after the prompt is packed; [`tokens_handler`]
//! answers local HTTP clients. Trust boundary: the session id and model name come from the request body.
//!
//! Security controls:
//! - CWE-200: totals are numbers only; no prompt text is kept. A client must name a session to see that
//!   session's totals; the endpoint never lists session ids.
//! - CWE-400 / CWE-770: at most [`MAX_SESSIONS`] sessions and [`MAX_MODELS`] models are tracked; the one updated
//!   longest ago is dropped first. Counts use saturating adds (CWE-190).
//! - CWE-117: names pass through [`crate::events::clean_label`] before they are stored.
//!
//! Dependencies: the standard library only. The ledger lives in memory and starts empty when the proxy starts.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use axum::extract::Query;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::events::clean_label;

/// Sessions tracked at once.
pub const MAX_SESSIONS: usize = 1024;
/// Models tracked at once.
pub const MAX_MODELS: usize = 256;

/// Running totals for one scope.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenTotals {
    /// Packed turns counted.
    pub turns: u64,
    /// Estimated tokens before packing.
    pub original_tokens: u64,
    /// Estimated tokens sent upstream after packing.
    pub packed_tokens: u64,
    /// `original - packed`, never below zero per turn.
    pub tokens_saved: u64,
    /// Last update, milliseconds since the Unix epoch.
    pub last_at_ms: i64,
}

impl TokenTotals {
    fn add(&mut self, original: usize, packed: usize, saved: usize, at_ms: i64) {
        // SECURITY: saturating adds so a long-running proxy can never overflow and wrap (CWE-190).
        self.turns = self.turns.saturating_add(1);
        self.original_tokens = self.original_tokens.saturating_add(original as u64);
        self.packed_tokens = self.packed_tokens.saturating_add(packed as u64);
        self.tokens_saved = self.tokens_saved.saturating_add(saved as u64);
        self.last_at_ms = at_ms;
    }
}

#[derive(Default)]
struct Ledger {
    all: TokenTotals,
    by_model: HashMap<String, TokenTotals>,
    by_session: HashMap<String, TokenTotals>,
}

fn ledger() -> &'static Mutex<Ledger> {
    static LEDGER: OnceLock<Mutex<Ledger>> = OnceLock::new();
    LEDGER.get_or_init(|| Mutex::new(Ledger::default()))
}

/// Adds to `map[key]`, first dropping the entry updated longest ago when the map is full and `key` is new.
fn bump(
    map: &mut HashMap<String, TokenTotals>,
    cap: usize,
    key: String,
    o: usize,
    p: usize,
    s: usize,
    at: i64,
) {
    if !map.contains_key(&key) && map.len() >= cap {
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, t)| t.last_at_ms)
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
    }
    map.entry(key).or_default().add(o, p, s, at);
}

/// Records one packed turn and sends a `tokens.recorded` event.
pub fn record(session_id: &str, model: &str, original: usize, packed: usize, saved: usize) {
    let at = crate::cache::now_epoch_ms();
    let session = clean_label(session_id);
    let model_name = clean_label(model);
    if let Ok(mut l) = ledger().lock() {
        l.all.add(original, packed, saved, at);
        bump(
            &mut l.by_model,
            MAX_MODELS,
            model_name.clone(),
            original,
            packed,
            saved,
            at,
        );
        bump(
            &mut l.by_session,
            MAX_SESSIONS,
            session.clone(),
            original,
            packed,
            saved,
            at,
        );
    }
    crate::events::tokens_recorded(&session, &model_name, original, packed, saved);
}

/// Totals for one session, if it is tracked.
pub fn session_totals(session_id: &str) -> Option<TokenTotals> {
    ledger()
        .lock()
        .ok()?
        .by_session
        .get(&clean_label(session_id))
        .copied()
}

/// Query of `GET /nexus/metrics/tokens`.
#[derive(Debug, Default, Deserialize)]
pub struct TokensQuery {
    /// When given, the reply also has this session's totals (`null` when it is not tracked).
    pub session_id: Option<String>,
}

/// `GET /nexus/metrics/tokens`: totals for the process and per model, plus one session's when asked.
///
/// # Security
/// Numbers and model names only; session ids are never listed (see the module notes).
pub async fn tokens_handler(Query(q): Query<TokensQuery>) -> Json<Value> {
    let (all, mut models, sessions) = match ledger().lock() {
        Ok(l) => (
            l.all,
            l.by_model
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect::<Vec<_>>(),
            l.by_session.len(),
        ),
        Err(_) => (TokenTotals::default(), Vec::new(), 0),
    };
    models.sort_by(|a, b| a.0.cmp(&b.0));
    let by_model: Vec<Value> = models
        .into_iter()
        .map(|(model, t)| json!({ "model": model, "totals": t }))
        .collect();
    let session = q
        .session_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|s| json!({ "session_id": clean_label(s), "totals": session_totals(s) }));
    Json(json!({
        "since": "proxy start",
        "totals": all,
        "by_model": by_model,
        "sessions_tracked": sessions,
        "session": session,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totals_add_up_per_session_and_model() {
        let sid = "ledger-unit-test-session";
        record(sid, "ledger-test-model", 100, 30, 70);
        record(sid, "ledger-test-model", 50, 50, 0);
        let t = session_totals(sid).expect("tracked");
        assert_eq!(
            (t.turns, t.original_tokens, t.packed_tokens, t.tokens_saved),
            (2, 150, 80, 70)
        );
    }

    #[test]
    fn full_map_drops_the_oldest_entry() {
        let mut m = HashMap::new();
        bump(&mut m, 2, "a".into(), 1, 1, 0, 10);
        bump(&mut m, 2, "b".into(), 1, 1, 0, 20);
        bump(&mut m, 2, "c".into(), 1, 1, 0, 30);
        assert_eq!(m.len(), 2);
        assert!(!m.contains_key("a"));
    }

    #[test]
    fn counts_saturate() {
        let mut t = TokenTotals {
            original_tokens: u64::MAX,
            ..Default::default()
        };
        t.add(usize::MAX, 0, 0, 1);
        assert_eq!(t.original_tokens, u64::MAX);
    }
}
