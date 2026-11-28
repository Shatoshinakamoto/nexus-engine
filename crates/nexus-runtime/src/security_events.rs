// =============================================================================
// File: crates/nexus-runtime/src/security_events.rs
// Purpose: Security event logging for the new components (`UNX-SEC-10`,
//          `UNX-SR-17`): refusals, integrity and signature failures, policy
//          blocks, backend crashes and exposure changes are logged with time
//          and cause, without sensitive content (`CWE-778`), with log input
//          sanitised (`CWE-117`).
//
// Shape:
//   - Every event is `{kind, at, component, cause, detail}`. `at` is RFC 3339
//     UTC (`YYYY-MM-DDTHH:MM:SSZ`, the record convention) from a std-only
//     civil-from-days conversion - no new dependency.
//   - `component` and `cause` are reduced to a strict id charset
//     (`[a-z0-9._-]`, capped); anything else becomes `unknown` - a hostile
//     string cannot smuggle structure into the log (`CWE-117`, `CWE-138`).
//   - `detail` goes through the audited `nexus_detect::text::display_safe`
//     (control, bidi and invisible characters removed) and is capped, so a
//     model-supplied error string cannot forge log lines or switch text
//     direction in a viewer.
//   - The log keeps a bounded in-memory ring (`SECURITY_EVENT_RING`) and an
//     optional JSONL sink file. The sink stops appending at
//     `MAX_SINK_BYTES` (`CWE-400`, `CWE-778`: bounded disk use; at the cap
//     events stay in the memory ring only) and reports that state via
//     [`sink_capped`] instead of failing silently.
//   - Recording never panics and never blocks callers on IO: the global log
//     works memory-only before `init_sink`, and a poisoned mutex is recovered
//     with its inner value rather than unwrapped.
//
// Not yet provided (honest): a viewer route or desktop surface; the log is
// queryable in-process via [`snapshot`] and readable as JSONL at the sink
// path. That surface is a later slice.
// =============================================================================

//! Security event logging (`UNX-SEC-10`, `UNX-SR-17`).

use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

/// Events kept in the memory ring (`CWE-400`).
pub const SECURITY_EVENT_RING: usize = 512;
/// Largest JSONL sink size; appending stops at the cap (`CWE-400`, `CWE-778`).
pub const MAX_SINK_BYTES: u64 = 16 * 1024 * 1024;
/// Largest `detail` length in characters after sanitising.
pub const MAX_DETAIL_CHARS: usize = 200;
/// Largest `component`/`cause` length in characters.
pub const MAX_ID_FIELD_CHARS: usize = 64;

/// The page 08 `UNX-SR-17` event kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventKind {
    /// A request or operation was refused (fail-closed path).
    Refusal,
    /// A digest, signature or structural integrity check failed.
    IntegrityFailure,
    /// A policy (offline mode, safeguards, licence flags) blocked the action.
    PolicyBlock,
    /// A backend or helper process crashed or was killed.
    BackendCrash,
    /// The exposure surface changed (offline mode toggled, LAN opened).
    ExposureChange,
}

/// One logged security event.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SecurityEvent {
    pub kind: EventKind,
    /// RFC 3339 UTC instant, `YYYY-MM-DDTHH:MM:SSZ`.
    pub at: String,
    /// Reduced id: which component logged it (`tags`, `composites`, ...).
    pub component: String,
    /// Reduced id: short cause code (`verify-mismatch`, `offline-updated`).
    pub cause: String,
    /// Sanitised, capped human context - never sensitive content.
    pub detail: String,
}

/// Reduces a component or cause to the strict log-id charset. Anything that
/// does not fit becomes `unknown` (`CWE-117`, `CWE-138`).
fn id_field(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    for c in raw.chars() {
        if out.chars().count() >= MAX_ID_FIELD_CHARS {
            break;
        }
        if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == '-' {
            out.push(c);
        }
    }
    if out.is_empty() {
        fallback.to_string()
    } else {
        out
    }
}

/// Days-since-epoch to `(year, month, day)`: the standard civil-from-days
/// algorithm (valid over the whole `u64` second range shown in tests).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

/// Formats unix seconds as `YYYY-MM-DDTHH:MM:SSZ` (the record convention).
pub fn unix_to_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    unix_to_rfc3339(secs)
}

/// The security log: a bounded memory ring plus an optional JSONL sink.
#[derive(Debug, Default)]
pub struct SecurityLog {
    ring: VecDeque<SecurityEvent>,
    sink: Option<PathBuf>,
    sink_bytes: u64,
    sink_capped: bool,
}

impl SecurityLog {
    /// Points the log at a JSONL sink. Creates the file if missing and reads
    /// its size; a sink already at or over [`MAX_SINK_BYTES`] is marked
    /// capped and never appended to.
    pub fn set_sink(&mut self, path: &Path) -> Result<(), String> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("security event sink: {e}"))?;
        let len = file
            .metadata()
            .map_err(|e| format!("security event sink size: {e}"))?
            .len();
        self.sink = Some(path.to_path_buf());
        self.sink_bytes = len;
        self.sink_capped = len >= MAX_SINK_BYTES;
        Ok(())
    }

    /// Records one event: sanitised fields, ring push (oldest dropped at the
    /// cap), JSONL append while under the sink cap. Never panics.
    pub fn record(&mut self, kind: EventKind, component: &str, cause: &str, detail: &str) {
        let (sanitised, _) = nexus_detect::text::display_safe(detail);
        let detail = match sanitised.chars().count() {
            n if n > MAX_DETAIL_CHARS => {
                let cut: String = sanitised.chars().take(MAX_DETAIL_CHARS).collect();
                cut
            }
            _ => sanitised,
        };
        let event = SecurityEvent {
            kind,
            at: now_rfc3339(),
            component: id_field(component, "unknown"),
            cause: id_field(cause, "unspecified"),
            detail,
        };
        if self.ring.len() >= SECURITY_EVENT_RING {
            self.ring.pop_front();
        }
        self.ring.push_back(event.clone());
        if let (Some(path), false) = (&self.sink, self.sink_capped) {
            if let Ok(line) = serde_json::to_string(&event) {
                if let Ok(mut f) = OpenOptions::new().append(true).open(path) {
                    let mut bytes = line.into_bytes();
                    bytes.push(b'\n');
                    if f.write_all(&bytes).is_ok() {
                        self.sink_bytes += bytes.len() as u64;
                        if self.sink_bytes >= MAX_SINK_BYTES {
                            self.sink_capped = true;
                        }
                    }
                }
            }
        }
    }

    /// The memory ring, oldest first.
    pub fn snapshot(&self) -> Vec<SecurityEvent> {
        self.ring.iter().cloned().collect()
    }

    #[allow(clippy::len_without_is_empty)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    /// Events currently retained in the ring.
    pub fn len(&self) -> usize {
        self.ring.len()
    }

    /// True when the process log has a JSONL sink.
    pub fn has_sink(&self) -> bool {
        self.sink.is_some()
    }

    /// True when the sink reached [`MAX_SINK_BYTES`] and stopped appending.
    pub fn sink_capped(&self) -> bool {
        self.sink_capped
    }
}

static LOG: OnceLock<Mutex<SecurityLog>> = OnceLock::new();

fn global() -> &'static Mutex<SecurityLog> {
    LOG.get_or_init(|| Mutex::new(SecurityLog::default()))
}

/// Points the process log at a JSONL sink (called once at server startup).
/// Fails only when the file cannot be opened; the log stays memory-only.
pub fn init_sink(path: &Path) -> Result<(), String> {
    global()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .set_sink(path)
}

/// Records one security event on the process log. Memory-only before
/// `init_sink`; never panics and never returns an error.
pub fn record(kind: EventKind, component: &str, cause: &str, detail: &str) {
    global()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .record(kind, component, cause, detail);
}

/// The process log's ring, oldest first (for tests and later viewers).
pub fn snapshot() -> Vec<SecurityEvent> {
    global()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .snapshot()
}

/// Whether the process log has a JSONL sink attached.
pub fn has_sink() -> bool {
    global()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .has_sink()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_sink(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir();
        dir.join(format!(
            "nexus-sec-events-{}-{tag}.jsonl",
            std::process::id()
        ))
    }

    #[test]
    fn rfc3339_matches_known_instants() {
        assert_eq!(unix_to_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_to_rfc3339(1), "1970-01-01T00:00:01Z");
        assert_eq!(unix_to_rfc3339(86_399), "1970-01-01T23:59:59Z");
        assert_eq!(unix_to_rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(unix_to_rfc3339(1_104_518_400), "2004-12-31T18:40:00Z");
        assert_eq!(unix_to_rfc3339(1_234_567_890), "2009-02-13T23:31:30Z");
        assert_eq!(unix_to_rfc3339(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(unix_to_rfc3339(1_761_504_000), "2025-10-26T18:40:00Z");
        assert_eq!(unix_to_rfc3339(1_793_227_199), "2026-10-28T22:39:59Z");
        assert_eq!(unix_to_rfc3339(1_793_227_200), "2026-10-28T22:40:00Z");
        assert_eq!(unix_to_rfc3339(1_830_302_400), "2028-01-01T01:20:00Z");
        assert_eq!(unix_to_rfc3339(1_907_836_799), "2030-06-16T10:39:59Z");
        assert_eq!(unix_to_rfc3339(2_145_916_800), "2038-01-01T00:00:00Z");
        assert_eq!(unix_to_rfc3339(4_102_444_799), "2099-12-31T23:59:59Z");
        assert_eq!(unix_to_rfc3339(253_402_300_799), "9999-12-31T23:59:59Z");
    }

    #[test]
    fn log_fields_are_sanitised_not_raw() {
        let mut log = SecurityLog::default();
        // Injection attempt: newlines would forge a second line, the bidi
        // override would flip direction, the escape would attack a terminal.
        log.record(
            EventKind::Refusal,
            "composites",
            "verify\u{202E}mismatch\nINJECTED LINE",
            "blob 'x'\nEVIL\u{202E}evil\u{1B}[31m\u{0000}tail",
        );
        let ev = log.snapshot().last().expect("event").clone();
        assert_eq!(ev.kind, EventKind::Refusal);
        assert_eq!(ev.component, "composites");
        assert_eq!(
            ev.cause, "verifymismatch",
            "bidi removed; newline split refused"
        );
        assert!(!ev.detail.contains('\n'), "no forged lines");
        assert!(!ev.detail.contains('\u{202E}'), "no direction override");
        assert!(!ev.detail.contains('\u{1B}'), "no terminal escape");
        assert!(!ev.detail.contains('\u{0000}'), "no control byte");
        // Hostile component/cause collapse to their fallbacks, not raw text.
        let mut log2 = SecurityLog::default();
        log2.record(EventKind::PolicyBlock, "BAD COMPONENT!", "A B", "x");
        let ev2 = log2.snapshot().last().expect("event2").clone();
        assert_eq!(ev2.component, "unknown");
        assert_eq!(ev2.cause, "unspecified");
    }

    #[test]
    fn ring_is_bounded_and_drops_the_oldest() {
        let mut log = SecurityLog::default();
        for i in 0..(SECURITY_EVENT_RING + 100) {
            log.record(EventKind::Refusal, "test", "ring", &format!("event {i}"));
        }
        assert_eq!(log.len(), SECURITY_EVENT_RING);
        let snap = log.snapshot();
        assert!(snap[0].detail.ends_with("100"), "oldest dropped");
        assert!(snap
            .last()
            .expect("last")
            .detail
            .ends_with(&format!("{}", SECURITY_EVENT_RING + 99)));
    }

    #[test]
    fn sink_writes_jsonl_and_stops_at_the_cap() {
        let path = temp_sink("jsonl");
        let _ = std::fs::remove_file(&path);
        let mut log = SecurityLog::default();
        log.set_sink(&path).expect("sink");
        assert!(log.has_sink());
        for i in 0..3 {
            log.record(
                EventKind::IntegrityFailure,
                "tags",
                "digest",
                &format!("e{i}"),
            );
        }
        let text = std::fs::read_to_string(&path).expect("read sink");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        for (i, l) in lines.iter().enumerate() {
            let v: serde_json::Value = serde_json::from_str(l).expect("valid JSON per line");
            assert_eq!(v["kind"], "integrity-failure");
            assert_eq!(v["component"], "tags");
            assert_eq!(v["detail"], format!("e{i}"));
            let at = v["at"].as_str().expect("at");
            assert_eq!(at.len(), 20, "YYYY-MM-DDTHH:MM:SSZ");
            assert!(at.ends_with('Z'));
        }
        // A sink that starts at the cap is never appended to.
        let capped = temp_sink("capped");
        std::fs::write(&capped, vec![b'x'; MAX_SINK_BYTES as usize]).expect("capped file");
        let mut log2 = SecurityLog::default();
        log2.set_sink(&capped).expect("capped sink opens");
        assert!(log2.sink_capped());
        log2.record(EventKind::Refusal, "t", "cap", "should not land");
        let after = std::fs::metadata(&capped).expect("meta").len();
        assert_eq!(after, MAX_SINK_BYTES, "no append past the cap");
        assert_eq!(log2.len(), 1, "event still kept in the ring");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&capped);
    }

    #[test]
    fn global_log_records_before_any_sink() {
        // Memory-only operation before init: never fails, never panics.
        record(EventKind::ExposureChange, "offline", "global-test", "wired");
        let snap = snapshot();
        let ev = snap.last().expect("global event");
        assert_eq!(ev.cause, "global-test");
        assert_eq!(ev.detail, "wired");
    }

    #[test]
    fn detail_is_capped_in_characters() {
        let mut log = SecurityLog::default();
        let long = "a".repeat(MAX_DETAIL_CHARS + 500);
        log.record(EventKind::BackendCrash, "helpers", "exit", &long);
        let snap = log.snapshot();
        let ev = snap.last().expect("capped event");
        assert_eq!(ev.detail.chars().count(), MAX_DETAIL_CHARS);
    }
}
