//! File: claude-rust/core/src/service_logs.rs
//!
//! Purpose: per-service log handling for the supervisor: splits child output into lines, cleans and redacts each
//! line, keeps the last 4,000 lines per service in memory (ring buffer) for the Activity view, writes them to
//! `<data>/logs/<service>.log` with size rotation, and limits how many live log events reach the window per
//! second. Port of claude-electron `src/main/service-logs.ts`.
//! Inputs: raw stdout/stderr bytes from supervised services (local programs, but their output can contain
//!         anything: tokens, paths, terminal escapes).
//! Outputs: LogEntry values and log files.
//! Security:
//!  - Every line is redacted before it is kept, written or shown (crate::redact: tokens, keys, passwords, emails,
//!    home folder names, private addresses; CWE-532, NIST AU-9).
//!  - Terminal escape sequences and control characters are removed, so a service cannot spoof log lines or
//!    inject terminal commands into a copied log (CWE-117, CWE-150).
//!  - Lines are capped at 2,000 characters, pending partial lines at 16 KiB, the buffer at 4,000 lines, files at
//!    5 MB × 4 and 7 days, live events at 200 per second per service (CWE-400, CWE-779).
//!  - Log files are created with mode 0600 inside the owner-only data folder and never follow links (CWE-276,
//!    CWE-59).
//!
//! Dependencies: regex (linear time), crate::redact, crate::fsutil, crate::js, crate::limits.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::{json, Value};

use crate::fsutil::{open_append_private, remove_file_force};
use crate::js::{is_js_whitespace, iso_string, number_value, utf16_len, utf16_prefix};
use crate::limits::{
    LOG_FILE_KEEP, LOG_FILE_MAX_AGE_MS, LOG_FILE_ROTATE_BYTES, MAX_LOG_EVENTS_PER_SECOND,
    MAX_LOG_LINES, MAX_LOG_LINE_CHARS,
};
use crate::redact::redact;

/// Where a log line came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LogStream {
    Stdout,
    Stderr,
    /// Lines the app writes about a service (start, stop, crash).
    System,
}

impl LogStream {
    pub fn as_str(self) -> &'static str {
        match self {
            LogStream::Stdout => "stdout",
            LogStream::Stderr => "stderr",
            LogStream::System => "system",
        }
    }
}

/// One cleaned log line (`LogEntry` in the bridge contract).
#[derive(Clone, Debug, PartialEq)]
pub struct LogEntry {
    pub ts: f64,
    /// "proxy" | "runtime" | "gateway" | "ollama".
    pub service: &'static str,
    pub stream: LogStream,
    pub line: String,
}

impl LogEntry {
    pub fn to_value(&self) -> Value {
        json!({ "ts": number_value(self.ts), "service": self.service, "stream": self.stream.as_str(), "line": self.line })
    }

    /// The line as it is written to a log file and to support bundles.
    pub fn file_line(&self) -> String {
        format!(
            "{} {} {}",
            iso_string(self.ts),
            self.stream.as_str(),
            self.line
        )
    }
}

// ANSI/VT escape sequences (CSI, OSC and two-character escapes); the regex crate is linear time (CWE-1333).
static ANSI: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]{0,512}(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")
        .expect("static pattern")
});
static CONTROLS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x08\x0b-\x1f\x7f-\x{9f}]").expect("static pattern"));

/// Cleans one line of service output for display and storage.
pub fn clean_log_line(raw: &str) -> String {
    // SECURITY: escapes first (they contain ESC, a control character), then every other control character
    // (CWE-117, CWE-150).
    let text = ANSI.replace_all(raw, "");
    let text = CONTROLS.replace_all(&text, "");
    let text = text.replace('\t', "  ");
    let text = text.trim_end_matches(is_js_whitespace);
    let capped = if utf16_len(text) > MAX_LOG_LINE_CHARS {
        format!("{}…", utf16_prefix(text, MAX_LOG_LINE_CHARS - 1))
    } else {
        text.to_string()
    };
    // SECURITY: redaction of tokens, keys and personal data before the line is kept anywhere (CWE-532).
    redact(&capped)
}

/// Splits a byte stream into lines without buffering an endless line (flushes at `max_pending` bytes). Unlike a
/// per-chunk decode, a character split across two reads is kept whole.
pub struct LineSplitter {
    buffer: Vec<u8>,
    max_pending: usize,
}

impl Default for LineSplitter {
    fn default() -> Self {
        LineSplitter {
            buffer: Vec::new(),
            max_pending: 16 * 1024,
        }
    }
}

impl LineSplitter {
    pub fn new(max_pending: usize) -> Self {
        LineSplitter {
            buffer: Vec::new(),
            max_pending,
        }
    }

    /// Adds bytes and returns every complete line (without `\n` or a trailing `\r`).
    pub fn push(&mut self, chunk: &[u8]) -> Vec<String> {
        self.buffer.extend_from_slice(chunk);
        let mut out = Vec::new();
        while let Some(i) = self.buffer.iter().position(|b| *b == b'\n') {
            let mut line: Vec<u8> = self.buffer.drain(..=i).collect();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            out.push(String::from_utf8_lossy(&line).into_owned());
        }
        // SECURITY: a child that never prints a newline cannot grow memory without bound (CWE-400).
        if self.buffer.len() > self.max_pending {
            out.push(String::from_utf8_lossy(&std::mem::take(&mut self.buffer)).into_owned());
        }
        out
    }

    /// The last partial line, if any.
    pub fn end(&mut self) -> Option<String> {
        if self.buffer.is_empty() {
            return None;
        }
        Some(String::from_utf8_lossy(&std::mem::take(&mut self.buffer)).into_owned())
    }
}

/// Fixed-size ring buffer of log entries for one service.
pub struct LogRing {
    items: VecDeque<LogEntry>,
    capacity: usize,
}

impl Default for LogRing {
    fn default() -> Self {
        LogRing::new(MAX_LOG_LINES)
    }
}

impl LogRing {
    pub fn new(capacity: usize) -> Self {
        LogRing {
            items: VecDeque::new(),
            capacity,
        }
    }

    pub fn push(&mut self, entry: LogEntry) {
        self.items.push_back(entry);
        while self.items.len() > self.capacity {
            self.items.pop_front();
        }
    }

    /// The newest `limit` entries, oldest first; none when `limit` is 0.
    pub fn tail(&self, limit: usize) -> Vec<LogEntry> {
        let skip = self.items.len().saturating_sub(limit);
        self.items.iter().skip(skip).cloned().collect()
    }
}

/// Allows at most `per_second` events per second; `allow` returns false when an event should be dropped.
pub struct RateGate {
    window_start: Option<Instant>,
    count: usize,
    per_second: usize,
}

impl Default for RateGate {
    fn default() -> Self {
        RateGate::new(MAX_LOG_EVENTS_PER_SECOND)
    }
}

impl RateGate {
    pub fn new(per_second: usize) -> Self {
        RateGate {
            window_start: None,
            count: 0,
            per_second,
        }
    }

    /// `now` is a monotonic instant (tokio's clock in the supervisor, so tests can move time).
    pub fn allow(&mut self, now: Instant) -> bool {
        if self
            .window_start
            .is_none_or(|start| now.duration_since(start) >= Duration::from_secs(1))
        {
            self.window_start = Some(now);
            self.count = 0;
        }
        self.count += 1;
        self.count <= self.per_second
    }
}

/// `^[a-z]+(\.\d)?\.log$`: a log file this app wrote.
fn is_log_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".log") else {
        return false;
    };
    let (base, num) = match stem.rsplit_once('.') {
        Some((b, n)) => (b, Some(n)),
        None => (stem, None),
    };
    !base.is_empty()
        && base.bytes().all(|c| c.is_ascii_lowercase())
        && num.is_none_or(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
}

/// Appends cleaned lines to `<dir>/<service>.log`, rotating by size. Errors are swallowed: logging must never
/// stop a service.
pub struct LogFiles {
    dir: PathBuf,
    open: Mutex<HashMap<&'static str, (File, u64)>>,
}

impl LogFiles {
    pub fn new(dir: PathBuf) -> Self {
        LogFiles {
            dir,
            open: Mutex::new(HashMap::new()),
        }
    }

    /// Deletes log files older than 7 days (called at start-up).
    pub fn prune(&self, now: std::time::SystemTime) {
        let Ok(names) = fs::read_dir(&self.dir) else {
            return;
        };
        for entry in names.filter_map(Result::ok) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !is_log_name(&name) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            let old = meta
                .modified()
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .is_some_and(|age| age.as_millis() as u64 > LOG_FILE_MAX_AGE_MS);
            if meta.is_file() && old {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    fn path(&self, service: &str, i: usize) -> PathBuf {
        if i == 0 {
            self.dir.join(format!("{service}.log"))
        } else {
            self.dir.join(format!("{service}.{i}.log"))
        }
    }

    fn rotate(&self, service: &str) {
        let _ = remove_file_force(&self.path(service, LOG_FILE_KEEP));
        for i in (1..LOG_FILE_KEEP).rev() {
            let _ = fs::rename(self.path(service, i), self.path(service, i + 1));
        }
        let _ = fs::rename(self.path(service, 0), self.path(service, 1));
    }

    /// Writes one already-cleaned entry.
    pub fn write(&self, entry: &LogEntry) {
        let line = format!("{}\n", entry.file_line());
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        if !open.contains_key(entry.service) {
            let path = self.path(entry.service, 0);
            let size = fs::symlink_metadata(&path).map(|m| m.len()).unwrap_or(0);
            // SECURITY: owner-only, append-only, no link following (CWE-276, CWE-59).
            let Ok(file) = open_append_private(&path) else {
                return;
            };
            open.insert(entry.service, (file, size));
        }
        let Some((file, size)) = open.get_mut(entry.service) else {
            return;
        };
        if file.write_all(line.as_bytes()).is_err() {
            open.remove(entry.service);
            return;
        }
        *size += line.len() as u64;
        if *size > LOG_FILE_ROTATE_BYTES {
            open.remove(entry.service);
            self.rotate(entry.service);
        }
    }

    /// Flushes and closes every file (app quit).
    pub fn close(&self) {
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        for (file, _) in open.values_mut() {
            let _ = file.flush();
        }
        open.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_escapes_controls_and_secrets() {
        assert_eq!(
            clean_log_line("\u{1b}[31mred\u{1b}[0m\tok \u{7}\r"),
            "red  ok"
        );
        assert_eq!(clean_log_line("\u{1b}]0;title\u{7}x"), "x");
        assert_eq!(clean_log_line("token=abcdef123"), "token=[REDACTED]");
        let long = clean_log_line(&"a".repeat(5000));
        assert_eq!(utf16_len(&long), MAX_LOG_LINE_CHARS);
        assert!(long.ends_with('…'));
    }

    #[test]
    fn splits_lines_across_chunks() {
        let mut s = LineSplitter::new(8);
        assert_eq!(s.push(b"ab\r\ncd"), vec!["ab"]);
        assert_eq!(s.push("é\n".as_bytes()), vec!["cdé"]);
        // A character split across reads stays whole.
        let bytes = "ü\n".as_bytes();
        assert!(s.push(&bytes[..1]).is_empty());
        assert_eq!(s.push(&bytes[1..]), vec!["ü"]);
        // An endless line is flushed at the cap.
        assert_eq!(s.push(b"123456789"), vec!["123456789"]);
        assert_eq!(s.end(), None);
    }

    #[test]
    fn ring_gate_and_names() {
        let mut ring = LogRing::new(2);
        for i in 0..3 {
            ring.push(LogEntry {
                ts: i as f64,
                service: "proxy",
                stream: LogStream::Stdout,
                line: i.to_string(),
            });
        }
        assert_eq!(
            ring.tail(5)
                .iter()
                .map(|e| e.line.as_str())
                .collect::<Vec<_>>(),
            vec!["1", "2"]
        );
        assert!(ring.tail(0).is_empty());
        let mut gate = RateGate::new(2);
        let t = Instant::now();
        assert!(gate.allow(t) && gate.allow(t) && !gate.allow(t));
        assert!(gate.allow(t + Duration::from_secs(1)));
        assert!(is_log_name("proxy.log") && is_log_name("proxy.2.log"));
        assert!(!is_log_name("Proxy.log") && !is_log_name("proxy.12.log") && !is_log_name("x.txt"));
    }
}
