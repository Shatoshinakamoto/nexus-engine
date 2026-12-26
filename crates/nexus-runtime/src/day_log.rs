//! File: crates/nexus-runtime/src/day_log.rs
//!
//! Purpose: how long this machine has trained on each day, kept in a file. The daily limits of `distil-auto` (row DST-7)
//! and of the LoRA provider mode (row LTS-3) both read it, so two programs that share a ledger folder share one budget.
//!
//! Inputs: the file `.minutes` in a ledger folder (written here; UNTRUSTED when read back). Outputs: the same file.
//!
//! Security (CWE and NIST references):
//!  - CWE-400 / NIST SC-5: time counts from the start of a step, also of one that was stopped, failed or killed.
//!  - CWE-636: a damaged file uses up the day it is found on; a write that fails tells the work to stop.
//!  - CWE-59: links are neither followed nor replaced. CWE-362: the caller holds the ledger lock for the whole step.
//!
//! Dependencies: std, serde, `nexus-distil` (the signed records).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use nexus_distil::ledger::Store;
use nexus_distil::record::Body;

/// File in the ledger folder with the minutes of the last days. It is not a record, so its name does not end in `.json`.
const MINUTES_FILE: &str = ".minutes";
/// Time between two writes of that file while a lesson runs.
pub(crate) const NOTE_EVERY: Duration = Duration::from_secs(15);
/// Days kept in that file.
const DAYS_KEPT: usize = 8;
/// The minutes of one whole day, in milliseconds: more than any daily limit allows.
const WHOLE_DAY_MS: u64 = 86_400_000;

/// The time spent on one day, an entry of [`MINUTES_FILE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Spent {
    /// UTC day, `YYYY-MM-DD`.
    day: String,
    ms: u64,
}

/// The time that steps took on each day, kept in a file. A signed result exists only for a finished lesson, so the
/// ledger alone would give a lesson that was stopped, failed or killed its minutes back, and the next start could spend
/// the whole daily budget again.
///
/// The file is written when a lesson starts, every [`NOTE_EVERY`] while it runs ([`counting`], also while a model is
/// loaded or hashed) and when the value is dropped, so every way out of a step is counted and a killed program loses
/// only the time since the last write. The ledger lock, held for the whole step, keeps a second program away from it
/// (CWE-362).
pub(crate) struct DayLog<'a> {
    path: PathBuf,
    now: &'a (dyn Fn() -> String + Sync),
    /// The day written last is at the end. Several days are kept, because a clock that is wrong for a moment must not
    /// erase what was counted under the right day.
    spent: Vec<Spent>,
    /// Start of the time that is not in `spent` yet; `None` before training starts.
    since: Option<Instant>,
}

impl<'a> DayLog<'a> {
    /// Reads the file of the ledger folder `dir`; no file means no time spent. A damaged file (a power cut, a full disk)
    /// is replaced by one that says today's minutes are used up.
    ///
    /// # Errors
    /// A fixed text when the file is a link, too large, or damaged and cannot be replaced.
    ///
    /// # Security
    /// What was spent is unknown when the file is damaged, so nothing trains today (fail closed, CWE-636). The next day
    /// has its own minutes, so one damaged file does not end training for good.
    pub(crate) fn open(dir: &Path, now: &'a (dyn Fn() -> String + Sync)) -> Result<Self, String> {
        let mut log = DayLog {
            path: dir.join(MINUTES_FILE),
            now,
            spent: Vec::new(),
            since: None,
        };
        match std::fs::symlink_metadata(&log.path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            // SECURITY: a planted link or a large file is not followed, read or replaced (CWE-59, CWE-400).
            Ok(m) if m.is_file() && m.len() <= 1024 => {
                let read = std::fs::read(&log.path).ok();
                match read.and_then(|b| serde_json::from_slice(&b).ok()) {
                    Some(spent) => log.spent = spent,
                    None => {
                        log.add(WHOLE_DAY_MS);
                        log.write()?;
                    }
                }
            }
            _ => return Err(
                "the file .minutes in the ledger folder is not an ordinary small file; remove it"
                    .into(),
            ),
        }
        Ok(log)
    }

    /// Minutes on the day of `now`, rounded up.
    fn minutes(&self, now: &str) -> u64 {
        let today = self.spent.iter().find(|s| s.day == day(now));
        today.map_or(0, |s| s.ms.div_ceil(60_000))
    }

    /// Adds `ms` to the current day. Time over midnight goes to the new day.
    fn add(&mut self, ms: u64) {
        let now = (self.now)();
        let old = self.spent.iter().position(|s| s.day == day(&now));
        let mut today = old.map_or_else(
            || Spent {
                day: day(&now).into(),
                ms: 0,
            },
            |i| self.spent.remove(i),
        );
        today.ms = today.ms.saturating_add(ms);
        self.spent.push(today);
        let extra = self.spent.len().saturating_sub(DAYS_KEPT);
        self.spent.drain(..extra);
    }

    /// Adds the time since the last call to the current day and writes the file. The first call starts the clock.
    ///
    /// # Errors
    /// A fixed text; the caller then stops, because uncounted training must not go on (CWE-400).
    fn note(&mut self) -> Result<(), String> {
        let at = Instant::now();
        self.add(self.since.map_or(0, |t| (at - t).as_millis() as u64));
        self.since = Some(at);
        self.write()
    }

    fn write(&self) -> Result<(), String> {
        let tmp = self.path.with_extension("tmp");
        let put = || -> std::io::Result<()> {
            // The rename makes the file appear whole or not at all, also after a power cut, because the bytes are on the
            // disk first. A link left at the temporary name is removed, not followed (CWE-59).
            let _ = std::fs::remove_file(&tmp);
            let mut f = std::fs::File::options()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            std::io::Write::write_all(&mut f, &serde_json::to_vec(&self.spent)?)?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.path)
        };
        put().map_err(|_| "the minutes of today cannot be saved".into())
    }
}

impl Drop for DayLog<'_> {
    fn drop(&mut self) {
        // Counts the rest of a step on every way out of it, errors included. Nothing to add if training never started.
        if self.since.is_some() {
            let _ = self.note();
        }
    }
}

/// Locks the log; the count stays right when another thread panicked while it held the lock.
fn lock<'l, 'a>(log: &'l Mutex<DayLog<'a>>) -> MutexGuard<'l, DayLog<'a>> {
    log.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs `work` and writes its time to `log` before it, every `every` while it runs, whatever it does, and after it.
/// `work` gets a flag that is set when a write failed; it should then stop, because uncounted training must not go on.
///
/// # Errors
/// The first write failed: `work` did not run.
pub(crate) fn counting<T>(
    log: DayLog,
    every: Duration,
    work: impl FnOnce(&AtomicBool) -> T,
) -> Result<T, String> {
    let log = Mutex::new(log);
    let failed = AtomicBool::new(false);
    lock(&log).note()?;
    Ok(std::thread::scope(|t| {
        // The sender lives as long as `work`, also when that panics; then the thread below ends at once.
        let (_running, ended) = channel::<()>();
        t.spawn(|| {
            let ended = ended;
            while ended.recv_timeout(every) == Err(RecvTimeoutError::Timeout) {
                if lock(&log).note().is_err() {
                    failed.store(true, Ordering::Relaxed);
                }
            }
        });
        work(&failed)
    }))
}

/// Minutes spent on the day of `now`: the larger of the file's count and the count from the own signed results.
///
/// # Security
/// Neither a deleted file nor an unfinished lesson gives minutes back (CWE-400). The file covers finished lessons too;
/// the ledger also covers those from before the file existed.
pub(crate) fn minutes_spent(log: &DayLog, store: &Store, own: &str, now: &str) -> u64 {
    let signed: u64 = store
        .ledger
        .counted()
        .filter(|e| e.key == own && e.chain.created_at.starts_with(day(now)))
        .map(|e| match &e.body {
            Body::Result(r) => r.run.wall_ms,
            Body::Trained(r) => r.wall_ms,
            _ => 0,
        })
        .sum();
    log.minutes(now).max(signed.div_ceil(60_000))
}

/// The day of a record time (`YYYY-MM-DD`).
fn day(now: &str) -> &str {
    now.get(..10).unwrap_or(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The day's file adds up over steps, survives a killed program, keeps other days and is never a new budget.
    #[test]
    fn the_minutes_of_a_day_are_kept_in_a_file() {
        let d = std::env::temp_dir().join(format!("distil-minutes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let day_one = || "2026-12-22T23:59:00Z".to_string();
        let day_two = || "2026-12-23T00:01:00Z".to_string();
        let ago = |s: u64| Instant::now().checked_sub(Duration::from_secs(s));

        // No file yet; looking alone writes nothing.
        assert_eq!(DayLog::open(&d, &day_one).unwrap().minutes(&day_one()), 0);
        assert!(!d.join(MINUTES_FILE).exists());

        // 90 seconds, noted while the lesson runs; then the program is killed (no `Drop`).
        let mut l = DayLog::open(&d, &day_one).unwrap();
        l.since = ago(90);
        l.note().unwrap();
        std::mem::forget(l);
        let mut l = DayLog::open(&d, &day_one).unwrap();
        assert_eq!(l.minutes(&day_one()), 2);

        // A step that ends with an error adds its time when the value is dropped.
        l.since = ago(60);
        drop(l);
        let l = DayLog::open(&d, &day_one).unwrap();
        assert_eq!(l.minutes(&day_one()), 3);
        assert_eq!(l.minutes(&day_two()), 0);

        // Time noted after midnight belongs to the new day. The day before stays, so a clock that is wrong for a while
        // gives nothing back; the oldest entries go.
        let mut l = DayLog::open(&d, &day_two).unwrap();
        l.since = ago(30);
        l.note().unwrap();
        assert_eq!((l.minutes(&day_two()), l.minutes(&day_one())), (1, 3));
        drop(l);
        for k in 1..=DAYS_KEPT {
            let wrong = move || format!("1970-01-0{k}T00:00:00Z");
            DayLog::open(&d, &wrong).unwrap().note().unwrap();
            let l = DayLog::open(&d, &day_one).unwrap();
            assert_eq!(l.minutes(&day_one()), if k < DAYS_KEPT - 1 { 3 } else { 0 });
            assert!(l.spent.len() <= DAYS_KEPT);
        }
        assert!(std::fs::metadata(d.join(MINUTES_FILE)).unwrap().len() < 1024);

        // SECURITY: a damaged file uses up the day it is found on, and only that day (CWE-636).
        for damaged in [
            &b""[..],
            b"[{\"day\":\"2026",
            &[0; 40],
            b"{\"day\":\"2026-12-22\",\"ms\":0}",
        ] {
            std::fs::write(d.join(MINUTES_FILE), damaged).unwrap();
            let l = DayLog::open(&d, &day_one).unwrap();
            assert_eq!(l.minutes(&day_one()), 1440);
            let again = DayLog::open(&d, &day_one).unwrap();
            assert_eq!(again.minutes(&day_one()), 1440);
            assert_eq!(again.minutes(&day_two()), 0);
        }
        // SECURITY: a planted file is not read or replaced (CWE-59, CWE-400).
        std::fs::write(d.join(MINUTES_FILE), vec![b' '; 2000]).unwrap();
        assert!(DayLog::open(&d, &day_one).is_err());
        #[cfg(unix)]
        {
            std::fs::remove_file(d.join(MINUTES_FILE)).unwrap();
            std::os::unix::fs::symlink(d.join("elsewhere"), d.join(MINUTES_FILE)).unwrap();
            assert!(DayLog::open(&d, &day_one).is_err());
            assert!(!d.join("elsewhere").exists());
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The time is on the disk while the work does something that cannot be asked to stop, such as loading a model.
    #[test]
    fn the_time_of_a_long_load_is_written_while_it_runs() {
        let d = std::env::temp_dir().join(format!("distil-beat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let now = || "2026-12-22T12:00:00Z".to_string();
        let on_disk = || {
            let b = std::fs::read(d.join(MINUTES_FILE)).unwrap_or_default();
            serde_json::from_slice::<Vec<Spent>>(&b).map_or(0, |s| s[0].ms)
        };
        let wait = |ok: &dyn Fn() -> bool| {
            let begun = Instant::now();
            while !ok() {
                assert!(begun.elapsed() < Duration::from_secs(10));
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        let log = DayLog::open(&d, &now).unwrap();
        let during = counting(log, Duration::from_millis(20), |failed| {
            wait(&|| on_disk() >= 40);
            assert!(!failed.load(Ordering::Relaxed));
            on_disk()
        });
        assert!(on_disk() >= during.unwrap());
        // SECURITY: the work learns that its time cannot be written, and nothing starts without a first write.
        let log = DayLog::open(&d, &now).unwrap();
        counting(log, Duration::from_millis(20), |failed| {
            std::fs::remove_dir_all(&d).unwrap();
            wait(&|| failed.load(Ordering::Relaxed));
        })
        .unwrap();
        let log = DayLog::open(&d, &now).unwrap();
        assert!(counting(log, NOTE_EVERY, |_| panic!("must not run")).is_err());
    }
}
