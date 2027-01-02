//! File: crates/nexus-runtime/src/distil_resume.rs
//!
//! Purpose: lets a distillation run that was cut off (power, restart, a stopped program) go on where it was instead of
//! from the beginning (plan row DST-17). `distil_job` writes what it has finished into a folder:
//!  - logs of finished parts in their fixed order (lessons of the teacher, losses, answers): [`Replay`];
//!  - the state of the training every few steps, in two files that are written in turn: [`Checkpoint::save`].
//!
//! Inputs: the folder (local person), written by an earlier run of the same program. Outputs: files in that folder. It holds
//! training text, so it is as private as the training rows.
//!
//! Security (CWE and NIST references):
//!  - CWE-345: every file names the job (settings, rows and models by SHA-256); a folder of another job is refused, never
//!    overwritten. Every record carries a SHA-256; a half-written one is made again.
//!    SECURITY-WARNING: a hash finds damage, not a forger. Who can write this folder can decide the result, exactly like
//!    somebody who can write the row files or the report.
//!  - CWE-732 / CWE-200: a new folder is private to the user. CWE-59: links are refused.
//!  - CWE-400: a record is read only up to the size the caller allows. CWE-362: a lock keeps a second run out.
//!  - CWE-209: errors are fixed texts.
//!
//! Dependencies: `sha2`, `nexus-pq-sign` (private folders), std files.

use std::cell::Cell;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use sha2::{Digest, Sha256};

/// Length, milliseconds, SHA-256.
const HEAD: usize = 4 + 8 + 32;
const OTHER_JOB: &str =
    "the checkpoint folder belongs to another job (settings, rows, models or program differ)";
const UNUSABLE: &str = "the checkpoint folder cannot be used";
/// Said by the job when a part has a good hash and still does not fit.
pub(crate) const BAD_PART: &str = "a part in the checkpoint folder does not fit this job";

/// Whether `error` says that the folder itself is no use to this job. Then only a new folder helps.
pub(crate) fn needs_new_folder(error: &str) -> bool {
    [OTHER_JOB, UNUSABLE, BAD_PART].contains(&error)
}

fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// How long a folder that looks busy is asked again before the job is refused.
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// Opens a file of the folder for reading and writing. Links are refused (CWE-59).
fn open(path: &Path) -> Result<File, String> {
    if std::fs::symlink_metadata(path).is_ok_and(|m| !m.is_file()) {
        return Err(UNUSABLE.into());
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|_| UNUSABLE.into())
}

/// A log of finished parts in a fixed order. While it still holds parts of an earlier run it gives those back; then it
/// makes and keeps new ones.
#[derive(Debug, Default)]
pub struct Replay {
    /// `None`: nothing is kept and everything is made.
    file: Option<File>,
    /// End of the last good record.
    end: u64,
    /// The file may hold more parts.
    more: bool,
    /// Milliseconds an earlier run spent on the parts given back so far.
    pub earlier_ms: u64,
}

impl Replay {
    /// Keeps nothing.
    pub fn off() -> Self {
        Self::default()
    }

    fn read(&mut self, max: usize) -> Option<(u64, Vec<u8>)> {
        let f = self.file.as_mut()?;
        let mut head = [0; HEAD];
        f.read_exact(&mut head).ok()?;
        let len = u32::from_le_bytes(head[..4].try_into().ok()?) as usize;
        // SECURITY: a damaged length must not ask for gigabytes (CWE-400, CWE-770).
        if len > max {
            return None;
        }
        let mut body = vec![0; len];
        f.read_exact(&mut body).ok()?;
        (digest(&[&head[..12], &body]) == head[12..]).then_some(())?;
        self.end += (HEAD + len) as u64;
        Some((u64::from_le_bytes(head[4..12].try_into().ok()?), body))
    }

    /// The next part: from the file when an earlier run finished it, else from `make`, and then it is on the disk before
    /// this returns.
    ///
    /// * `max` - largest part in bytes; a larger one in the file counts as damaged.
    ///
    /// # Errors
    /// Those of `make`, or a fixed text when the part cannot be saved.
    pub fn next(
        &mut self,
        max: usize,
        make: impl FnOnce() -> Result<Vec<u8>, String>,
    ) -> Result<Vec<u8>, String> {
        if self.more {
            if let Some((ms, body)) = self.read(max) {
                self.earlier_ms += ms;
                return Ok(body);
            }
            // The rest is missing or damaged, for example cut off in the middle of a write: made again from here on.
            self.more = false;
            if let Some(f) = &mut self.file {
                f.set_len(self.end)
                    .and_then(|()| f.seek(SeekFrom::Start(self.end)))
                    .map_err(|_| UNUSABLE)?;
            }
        }
        let started = Instant::now();
        let body = make()?;
        if let Some(f) = &mut self.file {
            let mut rec = Vec::with_capacity(HEAD + body.len());
            rec.extend(
                u32::try_from(body.len())
                    .map_err(|_| UNUSABLE)?
                    .to_le_bytes(),
            );
            rec.extend((started.elapsed().as_millis() as u64).to_le_bytes());
            let sum = digest(&[&rec, &body]);
            rec.extend(sum);
            rec.extend(&body);
            f.write_all(&rec)
                .and_then(|()| f.sync_data())
                .map_err(|_| "the checkpoint cannot be written")?;
            self.end += rec.len() as u64;
        }
        Ok(body)
    }
}

/// The folder of one run.
#[derive(Debug, Default)]
pub struct Checkpoint {
    dir: Option<PathBuf>,
    job: [u8; 32],
    /// Which of the two state files is written next.
    slot: Cell<usize>,
    /// Held as long as the run; the system lets go of it when the program dies.
    _lock: Option<File>,
}

const STATES: [&str; 2] = ["train-0.state", "train-1.state"];

impl Checkpoint {
    /// Opens or makes the folder for the job named by `job`; without a folder nothing is ever saved.
    ///
    /// # Errors
    /// A fixed text: the folder cannot be used or is in use.
    pub fn open(dir: Option<&Path>, job: [u8; 32]) -> Result<Self, String> {
        let Some(dir) = dir else {
            return Ok(Self::default());
        };
        let existed = dir.exists();
        std::fs::create_dir_all(dir).map_err(|_| UNUSABLE)?;
        // SECURITY: the folder holds training text (CWE-732).
        nexus_pq_sign::key_file::lock_new_dir(dir, existed).map_err(|_| UNUSABLE)?;
        let lock = open(&dir.join("lock"))?;
        // A program that this process starts holds a copy of every open file until it has replaced itself (fork, then
        // exec), so the lock of a run that just ended can stand for a moment longer. Ask again before refusing.
        // SECURITY: bounded, and it still refuses when the lock stays (CWE-362, CWE-400).
        let until = std::time::Instant::now() + LOCK_WAIT;
        while lock.try_lock().is_err() {
            if std::time::Instant::now() >= until {
                return Err("another run uses this checkpoint folder".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        Ok(Self {
            dir: Some(dir.to_path_buf()),
            job,
            slot: Cell::new(0),
            _lock: Some(lock),
        })
    }

    /// The log `name`.
    ///
    /// # Errors
    /// The log is of another job, or cannot be used.
    pub fn log(&self, name: &str) -> Result<Replay, String> {
        let Some(dir) = &self.dir else {
            return Ok(Replay::off());
        };
        let mut log = Replay {
            file: Some(open(&dir.join(name))?),
            more: true,
            ..Replay::default()
        };
        // SECURITY: the first part names the job, so results of other rows or models never count here (CWE-345).
        if log.next(32, || Ok(self.job.to_vec()))? != self.job {
            return Err(OTHER_JOB.into());
        }
        Ok(log)
    }

    /// Saves the training state after `step` steps. The older of the two files is replaced, so a cut in the middle of this
    /// write leaves the other one.
    ///
    /// # Errors
    /// A fixed text when it cannot be written.
    pub fn save(&self, step: u64, state: &[u8]) -> Result<(), String> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let step = step.to_le_bytes();
        let sum = digest(&[&self.job, &step, state]);
        let mut f = open(&dir.join(STATES[self.slot.get()]))?;
        f.set_len(0)
            .and_then(|()| f.write_all(&[&self.job[..], &step, &sum].concat()))
            .and_then(|()| f.write_all(state))
            .and_then(|()| f.sync_all())
            .map_err(|_| "the checkpoint cannot be written")?;
        self.slot.set(1 - self.slot.get());
        Ok(())
    }

    /// The newest complete state and its step.
    ///
    /// * `max` - largest state in bytes.
    ///
    /// # Errors
    /// A state file is of another job, or cannot be read.
    pub fn load(&self, max: usize) -> Result<Option<(u64, Vec<u8>)>, String> {
        let Some(dir) = &self.dir else {
            return Ok(None);
        };
        let mut best: Option<(u64, Vec<u8>)> = None;
        for (i, name) in STATES.iter().enumerate() {
            let path = dir.join(name);
            if std::fs::symlink_metadata(&path).is_err() {
                continue;
            }
            let mut all = Vec::new();
            // SECURITY: read up to the expected size and not further (CWE-400).
            open(&path)?
                .take(max as u64 + 73)
                .read_to_end(&mut all)
                .map_err(|_| UNUSABLE)?;
            let Some((head, state)) = all.split_at_checked(72) else {
                continue;
            };
            let sum = digest(&[&head[..40], state]);
            // An unfinished write is no foreign file.
            if state.len() > max || sum != head[40..] {
                continue;
            }
            if head[..32] != self.job {
                return Err(OTHER_JOB.into());
            }
            let step = u64::from_le_bytes(head[32..40].try_into().map_err(|_| UNUSABLE)?);
            if best.as_ref().is_none_or(|(s, _)| step > *s) {
                best = Some((step, state.to_vec()));
                self.slot.set(1 - i);
            }
        }
        Ok(best)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);
    impl Dir {
        fn new(tag: &str) -> Dir {
            let d = std::env::temp_dir().join(format!("dst17-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            Dir(d)
        }
        fn open(&self, job: u8) -> Checkpoint {
            Checkpoint::open(Some(&self.0), [job; 32]).unwrap()
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Asks for parts `0..n` and says which of them had to be made.
    fn made(log: &mut Replay, n: u8) -> Vec<u8> {
        let mut made = Vec::new();
        for i in 0..n {
            let got = log.next(100, || {
                made.push(i);
                Ok(vec![i; usize::from(i)])
            });
            assert_eq!(got.unwrap(), vec![i; usize::from(i)]);
        }
        made
    }

    #[test]
    fn a_cut_at_any_byte_costs_only_the_part_it_hit() {
        let d = Dir::new("cut");
        assert_eq!(made(&mut d.open(1).log("a").unwrap(), 4), [0, 1, 2, 3]);
        assert_eq!(made(&mut d.open(1).log("a").unwrap(), 6), [4, 5]);
        let whole = std::fs::read(d.0.join("a")).unwrap();
        // Name of the job and part 0 to 5, each with its head.
        let ends: Vec<usize> = (0..6)
            .scan(HEAD + 32, |at, i| {
                *at += HEAD + i;
                Some(*at)
            })
            .collect();
        assert_eq!(ends[5], whole.len());
        for cut in 0..whole.len() {
            std::fs::write(d.0.join("a"), &whole[..cut]).unwrap();
            let kept = ends.iter().filter(|e| **e <= cut).count() as u8;
            let again = made(&mut d.open(1).log("a").unwrap(), 6);
            assert_eq!(again, (kept..6).collect::<Vec<_>>(), "cut at {cut}");
        }
        // A damaged byte in part 2: it and all after it are made again.
        let mut hurt = whole;
        hurt[ends[2] - 1] ^= 1;
        std::fs::write(d.0.join("a"), hurt).unwrap();
        assert_eq!(made(&mut d.open(1).log("a").unwrap(), 6), [2, 3, 4, 5]);
    }

    #[test]
    fn a_lock_that_ends_in_a_moment_is_waited_for_and_one_that_stays_is_refused() {
        let d = Dir::new("lock");
        let first = d.open(1);
        let busy = Checkpoint::open(Some(&d.0), [1; 32]).unwrap_err();
        assert_eq!(busy, "another run uses this checkpoint folder");
        let ends = std::thread::spawn(move || {
            std::thread::sleep(LOCK_WAIT / 10);
            drop(first);
        });
        drop(d.open(1));
        ends.join().unwrap();
    }

    #[test]
    fn a_part_that_failed_is_not_kept_and_no_folder_keeps_nothing() {
        let d = Dir::new("fail");
        let c = d.open(1);
        let mut log = c.log("a").unwrap();
        assert_eq!(
            log.next(9, || Err("stopped".into())).unwrap_err(),
            "stopped"
        );
        drop((log, c));
        assert_eq!(made(&mut d.open(1).log("a").unwrap(), 1), [0]);
        let off = Checkpoint::open(None, [1; 32]).unwrap();
        assert_eq!(made(&mut off.log("a").unwrap(), 2), [0, 1]);
        off.save(1, b"x").unwrap();
        assert!(off.load(9).unwrap().is_none());
    }

    #[test]
    fn the_newest_complete_state_counts() {
        let d = Dir::new("state");
        let c = d.open(1);
        assert!(c.load(9).unwrap().is_none());
        for (step, s) in [(25, b"one"), (50, b"two"), (75, b"six")] {
            c.save(step, s).unwrap();
        }
        assert_eq!(c.load(9).unwrap().unwrap(), (75, b"six".to_vec()));
        drop(c);
        // The newest file was cut off: the one before it counts and is not the next to be replaced.
        let f = d.0.join(STATES[0]);
        let whole = std::fs::read(&f).unwrap();
        std::fs::write(&f, &whole[..whole.len() - 1]).unwrap();
        let c = d.open(1);
        assert_eq!(c.load(9).unwrap().unwrap(), (50, b"two".to_vec()));
        c.save(75, b"six").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), whole);
        // Larger than allowed.
        assert!(c.load(2).unwrap().is_none());
    }

    #[test]
    fn another_job_and_a_second_run_are_refused() {
        let d = Dir::new("other");
        let c = d.open(1);
        made(&mut c.log("a").unwrap(), 1);
        c.save(25, b"one").unwrap();
        assert!(Checkpoint::open(Some(&d.0), [1; 32]).is_err(), "in use");
        drop(c);
        let before = std::fs::read(d.0.join("a")).unwrap();
        let c = d.open(2);
        assert_eq!(c.log("a").unwrap_err(), OTHER_JOB);
        assert_eq!(c.load(9).unwrap_err(), OTHER_JOB);
        assert_eq!(std::fs::read(d.0.join("a")).unwrap(), before);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&d.0).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0);
            std::os::unix::fs::symlink(d.0.join("a"), d.0.join("b")).unwrap();
            assert!(c.log("b").is_err());
        }
    }
}
