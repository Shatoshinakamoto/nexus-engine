//! File: crates/nexus-runtime/src/dp_ledger.rs
//!
//! Purpose: one privacy budget across several differentially private `train-lora` runs (and `lora-train` jobs) on the
//! same training data (roadmap NT-06 follow-up, 2026-12-05). Every DP run on a data file is recorded under the file's
//! SHA-256; before a new run starts, the epsilon of all earlier runs plus this one is computed with the RDP accountant
//! (`dp::epsilon_composed`, RDP added per order, one conversion) and the run is refused when it would pass the budget.
//! Passive training already keeps such a budget per model (`passive_train.rs`); this ledger does the same for LLM runs.
//!
//! Inputs: the data file's SHA-256 (computed by the caller from the exact bytes trained on), the planned run
//! (sampling rate, noise, steps), delta and the budget. Ledger files live in a folder the caller picks (default
//! `<config>/nexus/dp-ledger/`, next to the growth limits file).
//! Outputs: the spent and planned epsilon; an updated ledger file, written before the first step of a run.
//!
//! What the ledger does not cover: the loss values a run shows. They are computed from the rows without noise, so
//! they are outside epsilon; [`LOSS_NOTE`] says so next to them.
//!
//! Security:
//!  - The key is the content hash, so renaming or copying the data file does not reset its budget (NIST SP 800-226).
//!  - Fail closed: an unreadable, oversized, linked or malformed ledger refuses the run instead of treating the data as
//!    unspent (CWE-636); every recorded run is range-checked again by the accountant.
//!  - Booked first: the whole planned run is written before its first step ([`Booking`]). A run that the norm limit
//!    refuses, that fails or that is killed is therefore in the ledger (NIST SP 800-226, CWE-636). A run that ends
//!    early is corrected down to the steps it started, never below them.
//!  - Bounded: at most 4096 runs per data file and a 256 KiB file cap (CWE-400); atomic writes (temp + rename).
//!  - Accepted risk: the ledger is local and unsigned; deleting it resets the budget, as for passive training. Treat a
//!    data set as spent when its budget runs out. `TODO(security)`: sign ledgers with the node key.
//!  - Accepted risk: there is no lock between processes. Two runs that start on the same data in the same moment can
//!    overwrite each other's entry (CWE-362); start them one after the other.
//!
//! Dependencies: `dp` (accountant), `passive_train` (small-file read and atomic write helpers), serde_json.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::dp::DpRun;

/// Most runs recorded for one data file.
pub const MAX_LEDGER_RUNS: usize = 4096;

/// The default budget for one data file (the design's per-model default).
pub const DEFAULT_MAX_EPSILON: f64 = 8.0;

/// Shown next to the loss values of a DP run (command line and job report).
///
/// SECURITY: the losses come straight from the training rows, so a person who shares them shares something the
/// signed epsilon does not bound (CWE-359).
pub const LOSS_NOTE: &str =
    "the loss values shown carry no noise and are not covered by epsilon; do not share them";

/// The ledger of one data file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ledger {
    pub version: u32,
    /// SHA-256 of the data file (64 lowercase hex).
    pub data_sha256: String,
    /// Every DP run on that data, oldest first.
    pub runs: Vec<DpRun>,
}

/// The default ledger folder: `dp-ledger` next to the growth limits file.
pub fn default_dir() -> Option<PathBuf> {
    Some(
        crate::growth_limits::default_policy_path()?
            .parent()?
            .join("dp-ledger"),
    )
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn path_for(dir: &Path, data_sha256: &str) -> Result<PathBuf, String> {
    // SECURITY: the file name is a validated hash, never caller text (CWE-22).
    if !is_hex64(data_sha256) {
        return Err("the data hash must be 64 lowercase hex characters".into());
    }
    Ok(dir.join(format!("{data_sha256}.json")))
}

/// Reads the ledger of `data_sha256` (empty when none exists yet).
///
/// # Errors
/// A linked, oversized or malformed file, or one recorded for another hash (fail closed).
pub fn load(dir: &Path, data_sha256: &str) -> Result<Ledger, String> {
    let path = path_for(dir, data_sha256)?;
    let Some(text) = crate::passive_train::read_small(&path, "privacy ledger")? else {
        return Ok(Ledger {
            version: 1,
            data_sha256: data_sha256.into(),
            runs: Vec::new(),
        });
    };
    let l: Ledger = serde_json::from_str(&text)
        .map_err(|_| "the privacy ledger file is not valid".to_string())?;
    // SECURITY: a ledger copied over from other data must not lend this data its (smaller) spend (CWE-345).
    if l.version != 1 || l.data_sha256 != data_sha256 || l.runs.len() > MAX_LEDGER_RUNS {
        return Err("the privacy ledger file is not valid".into());
    }
    Ok(l)
}

/// What a planned run would spend.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Plan {
    /// Epsilon of the earlier runs together (0 when there are none).
    pub spent: f64,
    /// Epsilon of the earlier runs and this one together.
    pub total: f64,
    pub max_epsilon: f64,
    /// Earlier runs on this data.
    pub earlier_runs: usize,
}

/// Checks that `run` fits the budget `max_epsilon` on top of the ledger.
///
/// # Errors
/// The budget would be passed, the ledger is full, the budget is out of range (0.1..=100), or the accountant fails.
///
/// # Security
/// Refuses before any training, so a run that would pass the budget never touches the data (fail closed).
pub fn check(ledger: &Ledger, run: DpRun, delta: f64, max_epsilon: f64) -> Result<Plan, String> {
    if !(0.1..=100.0).contains(&max_epsilon) {
        return Err("the DP budget (max epsilon) must be within 0.1..=100".into());
    }
    if ledger.runs.len() >= MAX_LEDGER_RUNS {
        return Err("the privacy ledger for this data is full".into());
    }
    let spent = if ledger.runs.is_empty() {
        0.0
    } else {
        crate::dp::epsilon_composed(&ledger.runs, delta)?.0
    };
    let mut all = ledger.runs.clone();
    all.push(run);
    let total = crate::dp::epsilon_composed(&all, delta)?.0;
    if total > max_epsilon {
        return Err(format!(
            "this run would bring the privacy spend on this data to epsilon {total:.2}, above the budget of \
             {max_epsilon:.2} (already spent {spent:.2} in {} earlier runs); use new data, more noise or fewer steps",
            ledger.runs.len()
        ));
    }
    Ok(Plan {
        spent,
        total,
        max_epsilon,
        earlier_runs: ledger.runs.len(),
    })
}

/// Writes the ledger file of `ledger.data_sha256` (atomic replace).
fn save(dir: &Path, ledger: &Ledger) -> Result<(), String> {
    let path = path_for(dir, &ledger.data_sha256)?;
    let body = serde_json::to_string(ledger)
        .map_err(|_| "the privacy ledger could not be written".to_string())?;
    crate::passive_train::write_atomic(&path, &body, "privacy ledger")
}

/// A run that is in the ledger from before its first step until after its last one.
///
/// [`Booking::open`] writes the whole planned run. The caller then calls [`Booking::step_starts`] before every step.
/// Dropping the booking corrects the entry when fewer steps were started than planned (cancel, failure): to the
/// started steps, or away when there were none.
///
/// # Security
/// The spend is on disk before the data is used, so no later refusal, error or crash can lose it (fail closed,
/// CWE-636, NIST SP 800-226). When the correction cannot be written, the full planned run stays: the ledger may then
/// count too much, never too little.
#[derive(Debug)]
pub struct Booking {
    dir: PathBuf,
    data_sha256: String,
    planned: DpRun,
    started: u64,
}

impl Booking {
    /// Adds `run` to `ledger` (as read by [`load`] and accepted by [`check`]) and writes it to `dir`.
    ///
    /// # Errors
    /// The ledger is full or cannot be written. The caller must then not train.
    pub fn open(dir: &Path, mut ledger: Ledger, run: DpRun) -> Result<Self, String> {
        if ledger.runs.len() >= MAX_LEDGER_RUNS {
            return Err("the privacy ledger for this data is full".into());
        }
        ledger.version = 1;
        ledger.runs.push(run);
        save(dir, &ledger)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            data_sha256: ledger.data_sha256,
            planned: run,
            started: 0,
        })
    }

    /// Counts one more step. Call it right before the step, so a step that fails half-way still counts.
    pub fn step_starts(&mut self) {
        self.started = self.started.saturating_add(1);
    }

    /// Whether `r` is this booking's entry. The two rates are compared with a small tolerance, because a number can
    /// change in its last digit when it goes through the JSON file.
    fn is_entry(&self, r: &DpRun) -> bool {
        r.steps == self.planned.steps
            && (r.q - self.planned.q).abs() <= 1e-9
            && (r.sigma - self.planned.sigma).abs() <= 1e-9
    }
}

impl Drop for Booking {
    fn drop(&mut self) {
        if self.started >= self.planned.steps {
            return;
        }
        // Read again: another run may have added its own entry since. SECURITY: on any problem the full planned run
        // stays in the ledger (fail closed, CWE-636).
        let Ok(mut l) = load(&self.dir, &self.data_sha256) else {
            return;
        };
        let Some(i) = l.runs.iter().rposition(|r| self.is_entry(r)) else {
            return;
        };
        if self.started == 0 {
            l.runs.remove(i);
        } else {
            l.runs[i].steps = self.started;
        }
        let _ = save(&self.dir, &l);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12";

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("dp-ledger-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn runs_compose_and_the_budget_stops_the_next_one() {
        let d = dir("compose");
        let run = DpRun {
            q: 0.25,
            sigma: 1.0,
            steps: 16,
        };
        let l = load(&d, SHA).unwrap();
        assert!(l.runs.is_empty());
        let one = check(&l, run, 1e-5, 50.0).unwrap();
        assert_eq!(one.spent, 0.0);
        assert!((one.total - crate::dp::epsilon(0.25, 1.0, 16, 1e-5).unwrap().0).abs() < 1e-9);
        let mut b = Booking::open(&d, l, run).unwrap();
        for _ in 0..run.steps {
            b.step_starts();
        }
        drop(b);
        let l2 = load(&d, SHA).unwrap();
        assert_eq!(l2.runs, vec![run]);
        let two = check(&l2, run, 1e-5, 50.0).unwrap();
        assert!((two.spent - one.total).abs() < 1e-9);
        // Composition through RDP is tighter than adding the epsilons, and larger than one run.
        assert!(
            two.total > one.total && two.total < 2.0 * one.total,
            "{two:?}"
        );
        // A budget between one and two runs refuses the second, before training.
        let err = check(&l2, run, 1e-5, (one.total + two.total) / 2.0).unwrap_err();
        assert!(err.contains("above the budget"), "{err}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_run_is_booked_before_its_first_step_and_corrected_when_it_ends_early() {
        let d = dir("booking");
        // A rate that has no short decimal form, as a real `batch / rows` has.
        let run = DpRun {
            q: 4.0 / 13.0,
            sigma: 1.1,
            steps: 10,
        };
        let steps = || -> Vec<u64> {
            let l = load(&d, SHA).unwrap();
            l.runs.iter().map(|r| r.steps).collect()
        };
        // On disk before any step.
        let mut first = Booking::open(&d, load(&d, SHA).unwrap(), run).unwrap();
        assert_eq!(steps(), [10]);
        // Cancelled in the third step: the started steps stay.
        for _ in 0..3 {
            first.step_starts();
        }
        drop(first);
        assert_eq!(steps(), [3]);
        // Stopped before the first step: nothing was spent.
        drop(Booking::open(&d, load(&d, SHA).unwrap(), run).unwrap());
        assert_eq!(steps(), [3]);
        // Killed (the correction never runs): the whole planned run counts.
        std::mem::forget(Booking::open(&d, load(&d, SHA).unwrap(), run).unwrap());
        assert_eq!(steps(), [3, 10]);
        // SECURITY: when the ledger cannot be written, there is no booking and so no training.
        let blocked = d.join("a-file");
        std::fs::write(&blocked, "x").unwrap();
        assert!(Booking::open(&blocked, load(&d, SHA).unwrap(), run).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn bad_ledgers_and_settings_fail_closed() {
        let d = dir("bad");
        std::fs::create_dir_all(&d).unwrap();
        assert!(load(&d, "../etc/passwd").is_err());
        assert!(load(&d, &SHA.to_uppercase()).is_err());
        let p = d.join(format!("{SHA}.json"));
        std::fs::write(&p, "not json").unwrap();
        assert!(load(&d, SHA).is_err());
        // A ledger recorded for other data is refused, not reused.
        let other = "cd".repeat(32);
        std::fs::write(
            &p,
            format!("{{\"version\":1,\"data_sha256\":\"{other}\",\"runs\":[]}}"),
        )
        .unwrap();
        assert!(load(&d, SHA).is_err());
        // An out-of-range recorded run stops the accountant.
        std::fs::write(&p, format!("{{\"version\":1,\"data_sha256\":\"{SHA}\",\"runs\":[{{\"q\":2.0,\"sigma\":1.0,\"steps\":1}}]}}"))
            .unwrap();
        let l = load(&d, SHA).unwrap();
        assert!(check(
            &l,
            DpRun {
                q: 0.5,
                sigma: 1.0,
                steps: 1
            },
            1e-5,
            8.0
        )
        .is_err());
        let empty = Ledger {
            version: 1,
            data_sha256: SHA.into(),
            runs: Vec::new(),
        };
        assert!(check(
            &empty,
            DpRun {
                q: 0.5,
                sigma: 1.0,
                steps: 1
            },
            1e-5,
            0.0
        )
        .is_err());
        assert!(check(
            &empty,
            DpRun {
                q: 0.5,
                sigma: 1.0,
                steps: 1
            },
            1e-5,
            1000.0
        )
        .is_err());
        #[cfg(unix)]
        {
            std::fs::remove_file(&p).unwrap();
            std::os::unix::fs::symlink("/etc/hostname", &p).unwrap();
            assert!(load(&d, SHA).is_err(), "a linked ledger is refused");
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
