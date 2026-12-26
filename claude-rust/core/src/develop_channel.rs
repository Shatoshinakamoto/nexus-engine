//! File: claude-rust/core/src/develop_channel.rs
//!
//! Purpose: Reach the Develop board from other channels (plan DEV-20, OpenClaw-style personal assistant). A chat bot
//! on another channel (a local Matrix, Telegram or Slack bridge, a shell script) runs `nexus-develop mcp
//! --channel=NAME` and talks MCP to it. Channels are OFF by default: the person allows each one by name from the
//! terminal (`nexus-develop channel allow NAME`), with the board actions it may use (default: add goals and notes).
//!
//! Inputs: `<data>/develop/channels.json` (written only by the person's CLI), the channel name and action of each
//! call. Outputs: allow/refuse decisions; an append-only log `<data>/develop/channel-log.jsonl` (time, channel,
//! action, result; never the payload).
//!
//! Security controls:
//! - Deny by default (NIST AC-3): an unknown channel gets nothing; a known one only its listed actions, and only
//!   from CHANNEL_SAFE_ACTIONS (adds and updates; never removes, checks, credits, routing or projects) (AC-6) and
//!   CHANNEL_SERVICES (SHP-10: read the Quality hub, hand in findings), which are never a default.
//! - The channel acts as the board's *model* actor on top of that (crate::develop limits still apply).
//! - Rate limit on disk ([`take_slot`]): RATE_PER_MINUTE actions a minute from a channel, MCP_RATE_PER_MINUTE from
//!   other MCP servers (CWE-770). A restart does not reset it.
//! - Every board write that comes over MCP goes through [`act_outside`]: no secrets, and nothing that would enter a
//!   thread's prompt (OWASP LLM01).
//! - Names are a closed pattern (CWE-20); the file is size-capped (CWE-400) and written with a temp file + rename.
//! - Every call is logged without its payload (NIST AU-2, CWE-532); the log is capped and rotated once.
//!
//! Dependencies: serde_json (already in the crate); crate::develop (board, lock), crate::coord (secret check).

use crate::develop::{apply, exclusive_lock, Actor, DevelopStore};
use crate::fsutil::{read_text_capped, write_file_atomic};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Board actions a channel can ever be allowed (adds and updates only).
pub const CHANNEL_SAFE_ACTIONS: [&str; 5] = ["itemAdd", "itemUpdate", "itemMove", "noteAdd", "noteUpdate"];
/// Tools beside the board actions that the person can allow a channel by name (SHP-10, crate::review_service). Never a
/// default: `quality` shows what is in a project's folder.
pub const CHANNEL_SERVICES: [&str; 2] = ["quality", "reviewFindings"];
/// What `channel allow NAME` grants when no actions are named.
pub const CHANNEL_DEFAULT_ACTIONS: [&str; 2] = ["itemAdd", "noteAdd"];
/// Most channels.
pub const MAX_CHANNELS: usize = 16;
/// Board actions one channel may take in a minute.
pub const RATE_PER_MINUTE: usize = 20;
/// Board and coordinator actions all other MCP servers of one data folder may take together in a minute (FQK-7).
pub const MCP_RATE_PER_MINUTE: usize = 60;
/// Largest channels.json and channel log before rotation.
const MAX_FILE: u64 = 64 * 1024;
const MAX_LOG: u64 = 1024 * 1024;

/// `^[a-z0-9][a-z0-9-]{0,31}$`.
pub fn valid_name(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty() && b.len() <= 32 && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// True for what the person can allow a channel at all.
fn can_allow(action: &str) -> bool {
    CHANNEL_SAFE_ACTIONS.contains(&action) || CHANNEL_SERVICES.contains(&action)
}

/// One allowed channel.
#[derive(Clone, Debug, PartialEq)]
pub struct Channel {
    pub name: String,
    pub actions: Vec<String>,
    pub added_at: u64,
}

/// The allowed channels in a develop folder.
pub struct Channels {
    file: PathBuf,
    log: PathBuf,
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Channels {
    /// The channel files inside `develop_dir` (`<data>/develop`).
    pub fn new(develop_dir: &Path) -> Self {
        Channels { file: develop_dir.join("channels.json"), log: develop_dir.join("channel-log.jsonl") }
    }

    /// The allowed channels (an absent file means none; a damaged or oversized one also means none: fail closed).
    pub fn list(&self) -> Vec<Channel> {
        let Ok(meta) = std::fs::metadata(&self.file) else { return vec![] };
        if meta.len() > MAX_FILE {
            return vec![];
        }
        let Ok(text) = std::fs::read_to_string(&self.file) else { return vec![] };
        let Ok(v) = serde_json::from_str::<Value>(&text) else { return vec![] };
        v.get("channels")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|c| {
                        let name = c.get("name")?.as_str()?.to_string();
                        let actions: Vec<String> = c
                            .get("actions")?
                            .as_array()?
                            .iter()
                            .filter_map(Value::as_str)
                            .filter(|x| can_allow(x))
                            .map(str::to_string)
                            .collect();
                        valid_name(&name).then_some(Channel { name, actions, added_at: c.get("addedAt").and_then(Value::as_u64).unwrap_or(0) })
                    })
                    .take(MAX_CHANNELS)
                    .collect()
            })
            .unwrap_or_default()
    }

    fn save(&self, list: &[Channel]) -> Result<(), String> {
        let v = json!({ "v": 1, "channels": list.iter().map(|c| json!({ "name": c.name, "actions": c.actions, "addedAt": c.added_at })).collect::<Vec<_>>() });
        if let Some(dir) = self.file.parent() {
            std::fs::create_dir_all(dir).map_err(|_| "Could not create the develop folder.".to_string())?;
        }
        let tmp = self.file.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&v).unwrap_or_default()).map_err(|_| "Could not save the channels.".to_string())?;
        std::fs::rename(&tmp, &self.file).map_err(|_| "Could not save the channels.".to_string())
    }

    /// Allows (or re-allows) channel `name` for `actions` (default CHANNEL_DEFAULT_ACTIONS). Person only: the CLI.
    pub fn allow(&self, name: &str, actions: &[&str]) -> Result<Channel, String> {
        if !valid_name(name) {
            return Err("A channel name is 1 to 32 lowercase letters, digits or dashes.".into());
        }
        let wanted: Vec<&str> = if actions.is_empty() { CHANNEL_DEFAULT_ACTIONS.to_vec() } else { actions.to_vec() };
        if let Some(bad) = wanted.iter().find(|a| !can_allow(a)) {
            return Err(format!("A channel cannot be allowed {bad}. Allowed: {}, {}.", CHANNEL_SAFE_ACTIONS.join(", "), CHANNEL_SERVICES.join(", ")));
        }
        let mut list = self.list();
        list.retain(|c| c.name != name);
        if list.len() >= MAX_CHANNELS {
            return Err(format!("At most {MAX_CHANNELS} channels."));
        }
        let mut acts: Vec<String> = wanted.iter().map(|s| s.to_string()).collect();
        acts.dedup();
        let ch = Channel { name: name.into(), actions: acts, added_at: now_secs() };
        list.push(ch.clone());
        self.save(&list)?;
        self.log_event(name, "allow", true);
        Ok(ch)
    }

    /// Removes channel `name`. @returns whether it was there.
    pub fn revoke(&self, name: &str) -> Result<bool, String> {
        let mut list = self.list();
        let before = list.len();
        list.retain(|c| c.name != name);
        if list.len() == before {
            return Ok(false);
        }
        self.save(&list)?;
        self.log_event(name, "revoke", true);
        Ok(true)
    }

    /// The channel's allowed actions, or why it may not connect.
    pub fn get(&self, name: &str) -> Result<Channel, String> {
        if !valid_name(name) {
            return Err("Not a channel name.".into());
        }
        self.list()
            .into_iter()
            .find(|c| c.name == name)
            .ok_or_else(|| format!("Channel {name} is not allowed. The person can allow it with: nexus-develop channel allow {name}"))
    }

    /// Appends one line to the channel log (no payload); rotates once past MAX_LOG.
    ///
    /// SECURITY: a name that is not a known action is written as `unknown`. It is text of the channel, so it could hold
    /// anything, a secret included (CWE-532).
    pub fn log_event(&self, channel: &str, action: &str, ok: bool) {
        use std::io::Write;
        if std::fs::metadata(&self.log).map(|m| m.len() > MAX_LOG).unwrap_or(false) {
            let _ = std::fs::rename(&self.log, self.log.with_extension("jsonl.1"));
        }
        let known = ["allow", "revoke", "develop_read", "develop_act"].contains(&action) || CHANNEL_SERVICES.contains(&action) || crate::develop::ACTIONS.contains(&action);
        let action = if known { action } else { "unknown" };
        let line = json!({ "at": now_secs(), "channel": channel, "action": action, "ok": ok });
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&self.log) {
            let _ = writeln!(f, "{line}");
        }
    }
}

/// Takes one of `limit` places in the last 60 s, or says why there is none (FQK-7).
///
/// @param dir the develop folder; the times are kept there in `file`, so a restart does not reset the limit.
/// @param now the time in milliseconds since 1970.
/// Every attempt that gets a place counts, also when the action itself is refused later.
///
/// SECURITY: fails closed (CWE-770). One lock covers read and write, so two servers cannot take the same place
/// (CWE-362). A damaged file counts as full; it is written new and is usable again after a minute. A time in the
/// future (the clock went back) counts as now, so it does not open the limit and does not close it for hours.
/// This limits a runaway agent. It does not stop a program that can delete the file.
pub fn take_slot(dir: &Path, file: &str, limit: usize, now: f64) -> Result<(), String> {
    const MINUTE: f64 = 60_000.0;
    let failed = |_| "The rate limit could not be saved, so the change was refused.".to_string();
    let _lock = exclusive_lock(dir, "mcp-rate.lock", "Another agent is writing. Try again in a moment.")?;
    let path = dir.join(file);
    let mut times: Vec<f64> = match read_text_capped(&path, MAX_FILE as usize) {
        Ok(None) => Vec::new(),
        Ok(Some(text)) => serde_json::from_str(&text).unwrap_or_else(|_| vec![now; limit]),
        Err(_) => vec![now; limit],
    };
    times.iter_mut().for_each(|t| *t = t.min(now));
    times.retain(|t| now - *t < MINUTE);
    let free = times.len() < limit;
    if free {
        times.push(now);
    }
    // Also saved when refused: the corrected times must age from here on.
    write_file_atomic(&path, &serde_json::to_vec(&times).unwrap_or_default()).map_err(failed)?;
    if free {
        Ok(())
    } else {
        Err(format!("Rate limit: at most {limit} changes a minute. Wait a moment."))
    }
}

/// One board action of an agent outside the app, as the *model* actor (FQK-7, FQK-13).
///
/// Refuses what the app would put into a thread's prompt without the person's look at it: a note attached to a thread
/// (an artifact is not part of the prompt and stays allowed) and a thread's summary.
///
/// `thread` is the thread the program was started for, if any; it only names the author in the event file.
///
/// SECURITY: an outside agent works on text from anywhere, so nothing it writes steers a thread by itself (OWASP
/// LLM01). Secrets are refused before they reach the board (CWE-312). The check runs under the board's lock, on the
/// result, so an artifact cannot be turned into an attached note either.
pub fn act_outside(
    store: &DevelopStore,
    thread: Option<&str>,
    action: &str,
    p: &Value,
) -> Result<(Value, u64), String> {
    crate::coord::refuse_secrets(p)?;
    if action == "threadUpdate" && p.get("summary").is_some() {
        return Err("Only the app writes a thread's summary: it goes into that thread's prompt.".into());
    }
    store.act_with(Actor::Model, thread, action, p, |b, now| {
        let v = apply(b, Actor::Model, action, p, now)?;
        if matches!(action, "noteAdd" | "noteUpdate") && v["threadId"].is_string() && v["kind"] != "artifact" {
            return Err("A note attached to a thread goes into that thread's prompt, so only the person writes those. Leave threadId out.".into());
        }
        Ok(v)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-chan-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn channels_are_off_until_allowed_and_only_get_safe_actions() {
        let d = tmp("allow");
        let c = Channels::new(&d);
        assert!(c.get("matrix").unwrap_err().contains("not allowed"));
        let ch = c.allow("matrix", &[]).unwrap();
        assert_eq!(ch.actions, vec!["itemAdd", "noteAdd"]);
        assert!(c.allow("matrix", &["itemRemove"]).unwrap_err().contains("cannot be allowed itemRemove"));
        assert!(c.allow("matrix", &["checkRun"]).is_err());
        assert!(c.allow("Bad Name", &[]).is_err());
        assert!(c.allow("../x", &[]).is_err());
        c.allow("tg", &["itemAdd", "itemMove"]).unwrap();
        assert_eq!(c.get("tg").unwrap().actions, vec!["itemAdd", "itemMove"]);
        assert!(c.revoke("tg").unwrap());
        assert!(!c.revoke("tg").unwrap());
        assert!(c.get("tg").is_err());
        // A tampered file cannot grant an unsafe action, and a damaged one grants nothing.
        std::fs::write(d.join("channels.json"), r#"{"v":1,"channels":[{"name":"evil","actions":["projectRemove","itemAdd"]}]}"#).unwrap();
        assert_eq!(c.get("evil").unwrap().actions, vec!["itemAdd"]);
        std::fs::write(d.join("channels.json"), "not json").unwrap();
        assert!(c.list().is_empty());
        let log = std::fs::read_to_string(d.join("channel-log.jsonl")).unwrap();
        assert!(log.contains("\"allow\"") && log.contains("\"revoke\""));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn channel_names_are_a_closed_pattern() {
        assert!(valid_name("a") && valid_name("slack-bot-2"));
        assert!(!valid_name("-a") && !valid_name("") && !valid_name(&"a".repeat(33)));
    }

    /// The limit is on disk: a new process (here: a new call, nothing is kept in memory) finds the used places.
    #[test]
    fn mcp_rate_limit_survives_restarts_clock_changes_and_a_damaged_file() {
        let d = tmp("rate");
        let slot = |now: f64| take_slot(&d, "rate.json", 3, now);
        let t0 = 1_000_000.0;
        for i in 0..3 {
            slot(t0 + f64::from(i)).unwrap();
        }
        assert!(slot(t0 + 59_999.0).unwrap_err().contains("at most 3"));
        // Another file is another limit.
        take_slot(&d, "other.json", 3, t0).unwrap();
        // The clock goes back an hour: still full, for one minute of the new time.
        let back = t0 - 3_600_000.0;
        assert!(slot(back).is_err());
        assert!(slot(back + 59_999.0).is_err());
        slot(back + 60_000.0).unwrap();
        // Damaged, wrong shape or too large: refused, then usable again after a minute.
        for (i, bad) in ["not json", "{}", "[1e999]", &"1,".repeat(40_000)].iter().enumerate() {
            let t = t0 * (i + 2) as f64;
            std::fs::write(d.join("rate.json"), bad).unwrap();
            assert!(slot(t).is_err(), "{i}");
            assert!(slot(t + 59_999.0).is_err(), "{i}");
            slot(t + 60_000.0).unwrap();
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn two_servers_never_take_more_places_than_there_are() {
        let d = tmp("race");
        let taken: usize = std::thread::scope(|s| {
            let runs: Vec<_> = (0..4).map(|_| s.spawn(|| (0..10).filter(|_| take_slot(&d, "rate.json", 12, 5.0).is_ok()).count())).collect();
            runs.into_iter().map(|h| h.join().unwrap()).sum()
        });
        assert_eq!(taken, 12);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// What the window puts into a thread's prompt (its notes and its summary) cannot come from outside.
    #[test]
    fn outside_board_writes_stay_out_of_thread_prompts() {
        let d = tmp("outside");
        let store = DevelopStore::new(d.clone());
        let id = |v: (Value, u64)| v.0["id"].as_str().unwrap().to_string();
        let pj = id(store.act(Actor::Person, "projectCreate", &json!({"name": "P"})).unwrap());
        let th = id(store.act(Actor::Person, "threadCreate", &json!({"projectId": pj, "title": "T"})).unwrap());
        let note = json!({"projectId": pj, "title": "n", "body": "do this", "threadId": th});
        assert!(act_outside(&store, None, "noteAdd", &note).unwrap_err().contains("prompt"));
        let mine = id(store.act(Actor::Person, "noteAdd", &note).unwrap());
        assert!(act_outside(&store, None, "noteUpdate", &json!({"id": mine, "body": "new orders"})).is_err());
        assert!(act_outside(&store, None, "threadUpdate", &json!({"id": th, "summary": "new orders"})).is_err());
        // An artifact is allowed, but cannot become a note of the thread.
        let art = json!({"projectId": pj, "title": "a", "body": "x", "kind": "artifact", "threadId": th});
        let art = id(act_outside(&store, None, "noteAdd", &art).unwrap());
        assert!(act_outside(&store, None, "noteUpdate", &json!({"id": art, "kind": "research"})).is_err());
        let b = store.load().unwrap();
        assert_eq!(b.notes.iter().map(|n| (n.body.as_str(), n.kind.as_str())).collect::<Vec<_>>(), [("do this", "brainstorm"), ("x", "artifact")]);
        assert_eq!(b.threads[0].summary, "");
        // Free notes and thread titles are fine.
        act_outside(&store, None, "noteAdd", &json!({"projectId": pj, "title": "n", "body": "free"})).unwrap();
        act_outside(&store, None, "threadUpdate", &json!({"id": th, "title": "T2"})).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }
}
