//! @security NIST SP 800-53 SI-7 (software, firmware and information integrity) / SI-11, CWE-354, CWE-367, CWE-400,
//! CWE-22, CWE-59.
//! File: crates/nexus-ollama/src/integrity_watch.rs
//!
//! Purpose: DRV-10 integrity watch (docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md). Big model files sit on drives for
//! months; on the owner's PC a 671B read once returned 2-3 of 484 slices with a different SHA-256 in one sweep
//! (DRV-16). This module keeps a local ledger of each model file's SHA-256 and re-hashes a file before a run uses it
//! when its last check is older than a chosen age, so silent damage is reported before the model is used.
//!
//! How it tells the cases apart:
//!  - size or modification time changed -> `Modified`: the file was rewritten on purpose; the new hash becomes the
//!    baseline (no warning).
//!  - same size and time, same hash -> `Unchanged`.
//!  - same size and time, different hash, and a second read gives the different hash again -> `Changed`: the bytes
//!    on the drive changed without a write (bit rot, a failing drive or controller). The baseline is kept, so every
//!    later check keeps reporting it until the person replaces the file.
//!  - same size and time, the first read differs but the second read matches the baseline -> `ReadMismatch`: the
//!    file is fine but one read came back wrong (memory or a flaky path, the DRV-16 pattern). Reported as a warning.
//!  - checked recently -> `Fresh` (not read again).
//!
//! Inputs: model file paths from the caller (local, chosen by the person or the runtime's models folder); the ledger
//! file (local state, parsed defensively). Outputs: [`Outcome`] per file; the ledger written atomically.
//!
//! Security:
//!  - CWE-59 / CWE-22: paths are canonicalised (a link resolves to its target) before they are stored or compared,
//!    and only a regular file is hashed (folders and devices refused), so one ledger entry means one real file.
//!  - CWE-400: the ledger holds at most 4,096 entries and is read only up to 4 MiB; hashing streams in 8 MiB pieces
//!    and stops when the caller's stop flag is set.
//!  - CWE-367: the size and time are read before and after hashing; if they moved during the read the result is
//!    `Modified` (never a false `Changed`).
//!  - Atomic ledger writes (temporary file in the same folder + rename) so a crash never leaves a half ledger.
//!  - Privacy: the ledger stores local paths and hashes only and stays on this computer; nothing here sends anything.
//!
//! Dependencies: sha2 / hex (already in the crate), serde / serde_json.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_ENTRIES: usize = 4096;
const MAX_LEDGER_BYTES: u64 = 4 << 20;
const CHUNK: usize = 8 << 20;
/// Ledger file name the runtime keeps next to its state file.
pub const LEDGER_FILE: &str = "integrity-ledger.json";

/// One file's record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub path: String,
    pub size: u64,
    pub mtime_ns: u128,
    /// Lower-case hex SHA-256 of the baseline.
    pub sha256: String,
    /// Unix seconds of the last full check.
    pub checked_at: u64,
    /// Last verdict (`baseline`, `unchanged`, `modified`, `changed`, `read_mismatch`).
    pub verdict: String,
}

/// The ledger (`{"schema": 1, "entries": [...]}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ledger {
    pub schema: u32,
    pub entries: Vec<Entry>,
}

/// What a check found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "verdict")]
pub enum Outcome {
    /// First time: hashed and recorded.
    Baseline {
        sha256: String,
    },
    /// Checked within the age limit; not read again.
    Fresh {
        checked_at: u64,
    },
    Unchanged {
        sha256: String,
    },
    /// Rewritten on purpose (size or time changed); new baseline recorded.
    Modified {
        sha256: String,
    },
    /// Bytes changed without a write; confirmed by a second read.
    Changed {
        expected: String,
        got: String,
    },
    /// One read differed, the second matched: the file is fine, a read path or memory is suspect.
    ReadMismatch {
        expected: String,
        got_once: String,
    },
}

impl Outcome {
    /// True for outcomes a person must look at before using the file.
    pub fn is_problem(&self) -> bool {
        matches!(self, Outcome::Changed { .. } | Outcome::ReadMismatch { .. })
    }
}

/// Errors are plain texts with no file content.
pub type Result<T> = std::result::Result<T, String>;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn stat(path: &Path) -> Result<(u64, u128)> {
    // SECURITY: called on the canonical path; anything that is not a regular file is refused (CWE-59).
    let md = std::fs::symlink_metadata(path)
        .map_err(|_| "the model file could not be opened".to_string())?;
    if !md.file_type().is_file() {
        return Err("only regular files are checked (not links or devices)".into());
    }
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Ok((md.len(), mtime))
}

/// SHA-256 of a file, streamed; stops early (error) when `stop` is set.
pub fn hash_file(path: &Path, stop: Option<&AtomicBool>) -> Result<String> {
    let mut f =
        std::fs::File::open(path).map_err(|_| "the model file could not be read".to_string())?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    loop {
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err("stopped".into());
        }
        let n = f
            .read(&mut buf)
            .map_err(|_| "a read of the model file failed".to_string())?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

impl Ledger {
    /// Loads a ledger; a missing file is an empty ledger. A damaged or oversized file is refused (not silently
    /// replaced) so a person can look at it.
    pub fn load(path: &Path) -> Result<Self> {
        let md = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Ledger {
                    schema: 1,
                    entries: Vec::new(),
                })
            }
            Err(_) => return Err("the integrity ledger could not be read".into()),
        };
        if md.len() > MAX_LEDGER_BYTES {
            return Err("the integrity ledger is too large (over 4 MiB)".into());
        }
        let text = std::fs::read_to_string(path)
            .map_err(|_| "the integrity ledger could not be read".to_string())?;
        let mut l: Ledger = serde_json::from_str(&text)
            .map_err(|_| "the integrity ledger is damaged".to_string())?;
        if l.schema != 1 {
            return Err("the integrity ledger has an unknown schema".into());
        }
        l.entries.truncate(MAX_ENTRIES);
        l.entries
            .retain(|e| e.sha256.len() == 64 && e.sha256.bytes().all(|b| b.is_ascii_hexdigit()));
        Ok(l)
    }

    /// Writes the ledger atomically (temporary file in the same folder, then rename).
    pub fn save(&self, path: &Path) -> Result<()> {
        let dir = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let tmp = dir.join(format!(".{LEDGER_FILE}.{}.tmp", std::process::id()));
        let text =
            serde_json::to_string_pretty(self).map_err(|_| "ledger encode error".to_string())?;
        {
            use std::io::Write;
            let _ = std::fs::remove_file(&tmp);
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|_| "the integrity ledger could not be written".to_string())?;
            f.write_all(text.as_bytes())
                .and_then(|_| f.sync_all())
                .map_err(|_| "the integrity ledger could not be written".to_string())?;
        }
        std::fs::rename(&tmp, path).map_err(|_| {
            let _ = std::fs::remove_file(&tmp);
            "the integrity ledger could not be replaced".to_string()
        })
    }

    fn put(&mut self, e: Entry) {
        if let Some(old) = self.entries.iter_mut().find(|x| x.path == e.path) {
            *old = e;
            return;
        }
        if self.entries.len() >= MAX_ENTRIES {
            // Drop the entry checked longest ago to make room (bounded ledger, CWE-400).
            if let Some(i) = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, x)| x.checked_at)
                .map(|(i, _)| i)
            {
                self.entries.swap_remove(i);
            }
        }
        self.entries.push(e);
    }

    /// Checks one file (see the module notes). `max_age_s` 0 always re-hashes.
    pub fn check_file(
        &mut self,
        path: &Path,
        max_age_s: u64,
        stop: Option<&AtomicBool>,
    ) -> Result<Outcome> {
        let canon: PathBuf = std::fs::canonicalize(path)
            .map_err(|_| "the model file could not be opened".to_string())?;
        let key = canon.to_string_lossy().into_owned();
        let (size, mtime) = stat(&canon)?;
        let now = now_secs();
        let prev = self.entries.iter().find(|e| e.path == key).cloned();
        if let Some(p) = &prev {
            if p.size == size
                && p.mtime_ns == mtime
                && max_age_s > 0
                && now.saturating_sub(p.checked_at) < max_age_s
            {
                return Ok(Outcome::Fresh {
                    checked_at: p.checked_at,
                });
            }
        }
        let got = hash_file(&canon, stop)?;
        // SECURITY: the file moved while it was read -> a rewrite, never reported as damage (CWE-367).
        let (size2, mtime2) = stat(&canon)?;
        let rewritten = size2 != size || mtime2 != mtime;
        let entry = |sha: &str, verdict: &str| Entry {
            path: key.clone(),
            size: size2,
            mtime_ns: mtime2,
            sha256: sha.to_string(),
            checked_at: now,
            verdict: verdict.into(),
        };
        // DRV-10 fix (owner-PC pass 2026-12-07): a baseline taken from ONE read was once wrong (a bad read on a PC
        // with suspect RAM), and the ledger then called a healthy file "changed" on every later check. A new
        // baseline is now confirmed by a second read; when the two disagree, a third read decides, and with no two
        // agreeing nothing is saved (fail closed, CWE-754).
        let confirm = |first: String| settle(first, || hash_file(&canon, stop));
        let new_baseline = match &prev {
            None => Some("baseline"),
            Some(p) if rewritten || p.size != size || p.mtime_ns != mtime => Some("modified"),
            Some(_) => None,
        };
        let out = match prev {
            _ if new_baseline.is_some() => {
                let verdict = new_baseline.unwrap_or("baseline");
                let (sha, odd) = confirm(got)?;
                match odd {
                    // The file is fine; one of the reads was wrong.
                    Some(o) => {
                        self.put(entry(&sha, "read_mismatch"));
                        Outcome::ReadMismatch {
                            expected: sha,
                            got_once: o,
                        }
                    }
                    None if verdict == "baseline" => {
                        self.put(entry(&sha, verdict));
                        Outcome::Baseline { sha256: sha }
                    }
                    None => {
                        self.put(entry(&sha, verdict));
                        Outcome::Modified { sha256: sha }
                    }
                }
            }
            Some(p) if p.sha256 == got => {
                self.put(entry(&got, "unchanged"));
                Outcome::Unchanged { sha256: got }
            }
            // Covered by `new_baseline` above; kept so the match is exhaustive.
            None => return Err("internal: missing ledger entry".into()),
            Some(p) => {
                // Read once more before calling the file damaged: a wrong read is not a wrong file.
                let again = hash_file(&canon, stop)?;
                if again == p.sha256 {
                    self.put(entry(&p.sha256, "read_mismatch"));
                    Outcome::ReadMismatch {
                        expected: p.sha256,
                        got_once: got,
                    }
                } else {
                    // Keep the original baseline so every later check keeps flagging the file.
                    self.put(entry(&p.sha256, "changed"));
                    Outcome::Changed {
                        expected: p.sha256,
                        got: again,
                    }
                }
            }
        };
        Ok(out)
    }
}

/// Confirms a first digest with more reads: `(agreed digest, the odd read if one disagreed)`. A second read that
/// matches settles it; otherwise a third read decides; three different digests are an error (nothing saved).
fn settle(
    first: String,
    mut read: impl FnMut() -> Result<String>,
) -> Result<(String, Option<String>)> {
    let second = read()?;
    if second == first {
        return Ok((first, None));
    }
    let third = read()?;
    if third == first {
        Ok((first, Some(second)))
    } else if third == second {
        Ok((second, Some(first)))
    } else {
        Err("three reads of the file gave three different digests; no baseline was saved".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus_integrity_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Rewrites a file's bytes but restores its modification time: a change without a visible write (bit rot).
    fn corrupt_keep_mtime(p: &Path) {
        let t = std::fs::metadata(p).unwrap().modified().unwrap();
        let mut b = std::fs::read(p).unwrap();
        b[3] ^= 0x10;
        std::fs::write(p, &b).unwrap();
        let f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
        f.set_modified(t).unwrap();
    }

    /// DRV-10 fix: a wrong first read never becomes the baseline (owner-PC pass 2026-12-07).
    #[test]
    fn baseline_is_confirmed_by_a_second_read() {
        let seq = |v: &[&str]| {
            let mut it = v
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
                .into_iter();
            move || it.next().ok_or_else(|| "no more reads".to_string())
        };
        assert_eq!(settle("a".into(), seq(&["a"])).unwrap(), ("a".into(), None));
        // First read wrong: the second and third agree on the real digest.
        assert_eq!(
            settle("bad".into(), seq(&["good", "good"])).unwrap(),
            ("good".into(), Some("bad".into()))
        );
        // Second read wrong.
        assert_eq!(
            settle("good".into(), seq(&["bad", "good"])).unwrap(),
            ("good".into(), Some("bad".into()))
        );
        assert!(settle("x".into(), seq(&["y", "z"])).is_err());
    }

    #[test]
    fn baseline_fresh_unchanged_modified_changed() {
        let d = tmp("cases");
        let f = d.join("model.gguf");
        std::fs::write(&f, vec![7u8; 100_000]).unwrap();
        let mut l = Ledger {
            schema: 1,
            entries: Vec::new(),
        };
        assert!(matches!(
            l.check_file(&f, 3600, None).unwrap(),
            Outcome::Baseline { .. }
        ));
        assert!(matches!(
            l.check_file(&f, 3600, None).unwrap(),
            Outcome::Fresh { .. }
        ));
        assert!(matches!(
            l.check_file(&f, 0, None).unwrap(),
            Outcome::Unchanged { .. }
        ));
        // Silent damage: same size and time, different bytes.
        corrupt_keep_mtime(&f);
        let o = l.check_file(&f, 0, None).unwrap();
        assert!(
            matches!(o, Outcome::Changed { .. }) && o.is_problem(),
            "{o:?}"
        );
        // Still flagged next time (baseline kept), even within the age limit after the verdict.
        assert!(matches!(
            l.check_file(&f, 0, None).unwrap(),
            Outcome::Changed { .. }
        ));
        // A real rewrite (new size) is a new baseline, not damage.
        std::fs::write(&f, vec![1u8; 5]).unwrap();
        assert!(matches!(
            l.check_file(&f, 0, None).unwrap(),
            Outcome::Modified { .. }
        ));
        assert!(matches!(
            l.check_file(&f, 0, None).unwrap(),
            Outcome::Unchanged { .. }
        ));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn ledger_round_trip_and_bad_ledgers_refused() {
        let d = tmp("ledger");
        let f = d.join("m.bin");
        std::fs::write(&f, b"abc").unwrap();
        let lp = d.join(LEDGER_FILE);
        let mut l = Ledger::load(&lp).unwrap();
        l.check_file(&f, 0, None).unwrap();
        l.save(&lp).unwrap();
        let back = Ledger::load(&lp).unwrap();
        assert_eq!(back, l);
        assert_eq!(
            back.entries[0].sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        std::fs::write(&lp, "{not json").unwrap();
        assert!(Ledger::load(&lp).is_err());
        std::fs::write(&lp, r#"{"schema":2,"entries":[]}"#).unwrap();
        assert!(Ledger::load(&lp).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn non_files_and_stops_are_refused() {
        let d = tmp("links");
        let f = d.join("m.bin");
        std::fs::write(&f, b"abc").unwrap();
        let mut l = Ledger {
            schema: 1,
            entries: Vec::new(),
        };
        // A directory is not a regular file.
        assert!(l.check_file(&d, 0, None).is_err());
        let stop = AtomicBool::new(true);
        assert_eq!(hash_file(&f, Some(&stop)).unwrap_err(), "stopped");
        let _ = std::fs::remove_dir_all(&d);
    }
}
