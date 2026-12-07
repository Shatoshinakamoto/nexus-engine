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
//!   from CHANNEL_SAFE_ACTIONS (adds and updates; never removes, checks, credits, routing or projects) (AC-6).
//! - The channel acts as the board's *model* actor on top of that (crate::develop limits still apply).
//! - Rate limit per process: RATE_PER_MINUTE actions a minute (CWE-770).
//! - Names are a closed pattern (CWE-20); the file is size-capped (CWE-400) and written with a temp file + rename.
//! - Every call is logged without its payload (NIST AU-2, CWE-532); the log is capped and rotated once.
//!
//! Dependencies: serde_json (already in the crate).

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Board actions a channel can ever be allowed (adds and updates only).
pub const CHANNEL_SAFE_ACTIONS: [&str; 5] = ["itemAdd", "itemUpdate", "itemMove", "noteAdd", "noteUpdate"];
/// What `channel allow NAME` grants when no actions are named.
pub const CHANNEL_DEFAULT_ACTIONS: [&str; 2] = ["itemAdd", "noteAdd"];
/// Most channels.
pub const MAX_CHANNELS: usize = 16;
/// Board actions one channel process may take in a minute.
pub const RATE_PER_MINUTE: usize = 20;
/// Largest channels.json and channel log before rotation.
const MAX_FILE: u64 = 64 * 1024;
const MAX_LOG: u64 = 1024 * 1024;

/// `^[a-z0-9][a-z0-9-]{0,31}$`.
pub fn valid_name(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty() && b.len() <= 32 && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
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
                            .filter(|x| CHANNEL_SAFE_ACTIONS.contains(x))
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
        if let Some(bad) = wanted.iter().find(|a| !CHANNEL_SAFE_ACTIONS.contains(a)) {
            return Err(format!("A channel cannot be allowed {bad}. Allowed: {}.", CHANNEL_SAFE_ACTIONS.join(", ")));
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
    pub fn log_event(&self, channel: &str, action: &str, ok: bool) {
        use std::io::Write;
        if std::fs::metadata(&self.log).map(|m| m.len() > MAX_LOG).unwrap_or(false) {
            let _ = std::fs::rename(&self.log, self.log.with_extension("jsonl.1"));
        }
        let line = json!({ "at": now_secs(), "channel": channel, "action": action, "ok": ok });
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&self.log) {
            let _ = writeln!(f, "{line}");
        }
    }
}

/// A per-process limiter: at most RATE_PER_MINUTE calls in any 60 s.
#[derive(Default)]
pub struct RateLimit {
    times: std::collections::VecDeque<Instant>,
}

impl RateLimit {
    /// True when one more call fits now (and counts it).
    pub fn allow(&mut self, now: Instant) -> bool {
        while self.times.front().is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60)) {
            self.times.pop_front();
        }
        if self.times.len() >= RATE_PER_MINUTE {
            return false;
        }
        self.times.push_back(now);
        true
    }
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
    fn rate_limit_allows_twenty_a_minute() {
        let mut r = RateLimit::default();
        let t0 = Instant::now();
        for _ in 0..RATE_PER_MINUTE {
            assert!(r.allow(t0));
        }
        assert!(!r.allow(t0 + Duration::from_secs(59)));
        assert!(r.allow(t0 + Duration::from_secs(60)));
        assert!(valid_name("a") && valid_name("slack-bot-2") && !valid_name("-a") && !valid_name("") && !valid_name(&"a".repeat(33)));
    }
}
