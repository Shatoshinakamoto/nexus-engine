//! File: claude-rust/core/src/audit_log.rs
//!
//! Purpose: the append-only activity (audit) log: one JSON object per line in `audit.jsonl`, each linked to the
//! one before it by SHA-256 (crate::audit). Rotated at 5 MB with 5 old files kept; the first entry of a new file
//! links to the last entry of the old one, so the chain continues across files. Port of claude-electron
//! `src/main/audit-log.ts` (same file format, same rotation and verification rules).
//! Inputs: decisions and actions recorded by the app (approvals, service starts, saved settings, keys).
//! Outputs: entries for the Activity view, a verification result, and an `on_entry` callback for live events.
//! Security:
//!  - Records who-what-when for every security-relevant action and every approval decision with a timestamp
//!    (NIST SP 800-53 AU-2, AU-3, AU-8, AU-12; STIG APSC-DV-000830).
//!  - Tamper evidence through the hash chain (AU-9, AU-10); verification re-reads every kept file, and a line
//!    that is not a well-formed entry counts as a break.
//!  - Fields are cleaned of control characters and capped by `chain_entry` (CWE-117 log injection, CWE-400).
//!  - The file is opened with O_APPEND|O_NOFOLLOW and mode 0600 and flushed with fsync after every entry
//!    (CWE-59, CWE-276); one writer at a time (single-instance app plus a mutex), so entries never interleave.
//!  - Files larger than twice the rotation size are not read (CWE-400) and count as broken.
//!
//! Dependencies: std::fs, crate::audit (chain rules), crate::fsutil, crate::js (JSON.stringify order).

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::audit::{
    chain_entry, parse_audit_line, verify_chain, AuditEntry, ChainCheck, NewAuditEntry,
};
use crate::fsutil::{open_append_private, remove_file_force};
use crate::js::to_js_json;
use crate::limits::{AUDIT_KEEP_FILES, AUDIT_ROTATE_BYTES};

/// Wall-clock milliseconds since the epoch (injectable for tests).
pub type NowFn = Arc<dyn Fn() -> f64 + Send + Sync>;
/// Called after each entry is written (the shell forwards it to the window as an `audit` event).
pub type EntryFn = Arc<dyn Fn(&AuditEntry) + Send + Sync>;

/// Wall-clock milliseconds since the Unix epoch, as `Date.now()` returns them.
pub fn now_ms() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as f64)
        .unwrap_or(0.0)
}

/// Options of one log.
#[derive(Clone)]
pub struct AuditOptions {
    /// Path of the current file, for example `<data>/audit.jsonl`.
    pub path: PathBuf,
    pub rotate_bytes: u64,
    pub keep_files: usize,
    pub now: NowFn,
    pub on_entry: Option<EntryFn>,
}

impl AuditOptions {
    /// The app's defaults for a log at `path`.
    pub fn new(path: PathBuf) -> Self {
        AuditOptions {
            path,
            rotate_bytes: AUDIT_ROTATE_BYTES,
            keep_files: AUDIT_KEEP_FILES,
            now: Arc::new(now_ms),
            on_entry: None,
        }
    }
}

/// Archive name for rotation index `i` (1 = newest archive): `audit.jsonl` → `audit.1.jsonl`.
pub fn archive_path(path: &Path, i: usize) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = name.strip_suffix(".jsonl").unwrap_or(&name);
    path.with_file_name(format!("{stem}.{i}.jsonl"))
}

/// One parsed file.
struct ParsedFile {
    entries: Vec<AuditEntry>,
    /// Position (1-based line number) of the first line that could not be parsed, or None.
    bad_line: Option<usize>,
}

/// Reads and parses one log file; a missing file is empty.
fn read_audit_file(path: &Path) -> io::Result<ParsedFile> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(ParsedFile {
                entries: vec![],
                bad_line: None,
            })
        }
        Err(error) => return Err(error),
    };
    // SECURITY: files are rotated at AUDIT_ROTATE_BYTES; anything far larger, or anything that is not a regular
    // file (a link), was not written by this app and is not read (CWE-400, CWE-59).
    if !meta.is_file() || meta.len() > AUDIT_ROTATE_BYTES * 2 {
        return Ok(ParsedFile {
            entries: vec![],
            bad_line: Some(1),
        });
    }
    let bytes = fs::read(path)?;
    let text = String::from_utf8_lossy(&bytes);
    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    let mut entries = Vec::with_capacity(lines.len());
    let mut bad_line = None;
    for (i, line) in lines.iter().enumerate() {
        match parse_audit_line(line) {
            Some(e) => entries.push(e),
            None if bad_line.is_none() => bad_line = Some(i + 1),
            None => {}
        }
    }
    Ok(ParsedFile { entries, bad_line })
}

struct State {
    /// Entries of the current file (or only the archive's last entry right after a rotation or restart).
    entries: Vec<AuditEntry>,
    /// True when `entries` holds only the previous file's last entry, kept to continue the chain.
    tail_from_archive: bool,
    /// Size of the current file in bytes.
    size: u64,
}

/// The activity log. Methods block on file I/O; async callers go through [`AuditLog::append`] and friends,
/// which run them on the blocking pool.
pub struct AuditLog {
    opts: AuditOptions,
    state: Mutex<State>,
}

impl AuditLog {
    /// Opens the log at `opts.path` (the file is created on the first append).
    /// @throws io::Error when an existing file cannot be read.
    pub fn open(opts: AuditOptions) -> io::Result<Arc<AuditLog>> {
        let parsed = read_audit_file(&opts.path)?;
        let size = fs::symlink_metadata(&opts.path)
            .map(|m| m.len())
            .unwrap_or(0);
        let mut state = State {
            entries: parsed.entries,
            tail_from_archive: false,
            size,
        };
        if state.entries.is_empty() {
            // A fresh file after a rotation continues from the newest archive, so the chain is unbroken.
            let archive = read_audit_file(&archive_path(&opts.path, 1))?;
            if let Some(last) = archive.entries.last() {
                state.entries = vec![last.clone()];
                state.tail_from_archive = true;
            }
        }
        Ok(Arc::new(AuditLog {
            opts,
            state: Mutex::new(state),
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // A panic while holding the lock leaves consistent data (each step either completed or not), so the
        // poison flag is cleared instead of propagating the panic.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Appends one entry and returns it with `seq`, `ts` and `prev` filled in (blocking).
    pub fn append_blocking(&self, fields: &NewAuditEntry) -> io::Result<AuditEntry> {
        let mut st = self.lock();
        let entry = chain_entry(st.entries.last(), fields, (self.opts.now)());
        let line = format!("{}\n", to_js_json(&entry.to_value()));
        let bytes = line.len() as u64;
        if st.size > 0 && st.size + bytes > self.opts.rotate_bytes {
            self.rotate(&mut st)?;
        }
        // SECURITY: append-only, no link following, owner-only mode on create, flushed to disk (CWE-59, CWE-276,
        // AU-9).
        let mut file = open_append_private(&self.opts.path)?;
        file.write_all(line.as_bytes())?;
        file.sync_all()?;
        st.size += bytes;
        if st.tail_from_archive {
            st.entries.clear();
            st.tail_from_archive = false;
        }
        st.entries.push(entry.clone());
        drop(st);
        if let Some(cb) = &self.opts.on_entry {
            cb(&entry);
        }
        Ok(entry)
    }

    fn rotate(&self, st: &mut State) -> io::Result<()> {
        let path = &self.opts.path;
        let keep = self.opts.keep_files;
        remove_file_force(&archive_path(path, keep))?;
        for i in (1..keep).rev() {
            match fs::rename(archive_path(path, i), archive_path(path, i + 1)) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
        }
        fs::rename(path, archive_path(path, 1))?;
        // Keep only the newest entry in memory: the next entry links to it.
        let last = st.entries.last().cloned();
        st.tail_from_archive = last.is_some();
        st.entries = last.into_iter().collect();
        st.size = 0;
        Ok(())
    }

    /// Newest entries first, at most `limit` (current file only; older entries are in the archives).
    pub fn list_blocking(&self, limit: usize) -> Vec<AuditEntry> {
        let st = self.lock();
        let own: &[AuditEntry] = if st.tail_from_archive {
            &[]
        } else {
            &st.entries
        };
        own.iter().rev().take(limit).cloned().collect()
    }

    /// Re-reads every kept file, oldest first, and checks the whole chain (blocking).
    pub fn verify_blocking(&self) -> io::Result<ChainCheck> {
        // Holding the lock keeps a rotation from moving files while they are read.
        let _st = self.lock();
        let mut all: Vec<AuditEntry> = Vec::new();
        for i in (0..=self.opts.keep_files).rev() {
            let file = if i == 0 {
                self.opts.path.clone()
            } else {
                archive_path(&self.opts.path, i)
            };
            let parsed = read_audit_file(&file)?;
            if let Some(bad) = parsed.bad_line {
                // A line that is not a valid entry is a break at the entry that should have been there.
                let before = parsed.entries[..bad - 1].last().or(all.last());
                return Ok(ChainCheck {
                    ok: false,
                    entries: all.len() + parsed.entries.len(),
                    broken_at: Some(before.map(|e| e.seq).unwrap_or(0) + 1),
                });
            }
            all.extend(parsed.entries);
        }
        Ok(verify_chain(&all))
    }

    /// Async [`Self::append_blocking`] on the blocking pool.
    pub async fn append(self: &Arc<Self>, fields: NewAuditEntry) -> io::Result<AuditEntry> {
        let me = Arc::clone(self);
        tokio::task::spawn_blocking(move || me.append_blocking(&fields))
            .await
            .map_err(io::Error::other)?
    }

    /// Async [`Self::list_blocking`].
    pub async fn list(self: &Arc<Self>, limit: usize) -> io::Result<Vec<AuditEntry>> {
        let me = Arc::clone(self);
        tokio::task::spawn_blocking(move || me.list_blocking(limit))
            .await
            .map_err(io::Error::other)
    }

    /// Async [`Self::verify_blocking`].
    pub async fn verify(self: &Arc<Self>) -> io::Result<ChainCheck> {
        let me = Arc::clone(self);
        tokio::task::spawn_blocking(move || me.verify_blocking())
            .await
            .map_err(io::Error::other)?
    }
}

/// Shorthand for an entry with the all-zero digest (actions that carry no request body).
pub fn entry(action: &str, target: &str, decision: &str, detail: &str) -> NewAuditEntry {
    NewAuditEntry {
        action: action.into(),
        target: target.into(),
        decision: decision.into(),
        detail: detail.into(),
        digest: NO_DIGEST.into(),
    }
}

/// The digest recorded for actions without a request body.
pub const NO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::test_dir;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn opts(path: PathBuf, rotate: u64) -> AuditOptions {
        let clock = Arc::new(AtomicU64::new(1_000));
        AuditOptions {
            path,
            rotate_bytes: rotate,
            keep_files: 2,
            now: Arc::new(move || clock.fetch_add(1, Ordering::SeqCst) as f64),
            on_entry: None,
        }
    }

    #[test]
    fn appends_rotates_and_verifies_across_files() {
        let dir = test_dir("audit");
        let path = dir.join("audit.jsonl");
        let log = AuditLog::open(opts(path.clone(), 600)).unwrap();
        for i in 0..8 {
            log.append_blocking(&entry(
                "services.start",
                &format!("proxy{i}"),
                "auto",
                "Started",
            ))
            .unwrap();
        }
        assert!(archive_path(&path, 1).exists(), "rotated");
        let check = log.verify_blocking().unwrap();
        assert!(check.ok, "{check:?}");
        // Newest first, current file only.
        let listed = log.list_blocking(100);
        assert!(listed.len() < 8 && listed[0].seq == 8);
        // Re-opening continues the chain.
        drop(log);
        let log = AuditLog::open(opts(path.clone(), 600)).unwrap();
        let e = log
            .append_blocking(&entry("services.stop", "proxy", "auto", "Stopped"))
            .unwrap();
        assert_eq!(e.seq, 9);
        assert!(log.verify_blocking().unwrap().ok);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn edited_and_garbage_lines_break_the_chain() {
        let dir = test_dir("audit-edit");
        let path = dir.join("audit.jsonl");
        let log = AuditLog::open(opts(path.clone(), 1 << 20)).unwrap();
        for _ in 0..3 {
            log.append_blocking(&entry("config.set", "settings", "auto", "Saved"))
                .unwrap();
        }
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replacen("Saved", "Saveé", 1)).unwrap();
        assert_eq!(log.verify_blocking().unwrap().broken_at, Some(2));
        fs::write(&path, format!("{text}not json\n")).unwrap();
        let check = log.verify_blocking().unwrap();
        assert_eq!((check.ok, check.broken_at), (false, Some(4)));
        fs::remove_dir_all(&dir).unwrap();
    }
}
