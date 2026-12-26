//! File: crates/nexus-runtime/src/lora_provider.rs
//!
//! Purpose: the provider side of the LoRA training service (plan row LTS-3, docs/roadmap/
//! AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md section 6): a machine whose owner switched it on takes signed jobs
//! from an inbox folder, claims the ones it may and can do, trains them when the sealed data arrives, and puts the
//! signed adapter, its replay receipt and a signed result into an outbox folder. `nexus-runtime lora-provider` runs it.
//!
//! Inputs: a configuration file of the local person (trusted); jobs and sealed data packages (UNTRUSTED).
//! Outputs: `outbox/<job cid>/` and records in the ledger; with `board` also `outbox/offer.json`, the signed advert for a
//! training board (plan row LTS-6). Other programs move the files between machines.
//!
//! Security (CWE and NIST references):
//!  - NIST AC-3 / CWE-862: `level` is `off` by default; named requesters or, on `open`, public data only. Every job is
//!    checked against its own signed rule before the claim and again when the package is opened.
//!  - CWE-400 / NIST SC-5: one job at a time under the ledger lock; caps on hours per job, minutes per day, memory, data,
//!    open claims, starts per job, adapter size and free disk space; switching off stops a running job.
//!  - CWE-226 / CWE-459: plain data lives in owner-only files in the work folder, only while a job trains, and is
//!    overwritten and removed afterwards, also after a crash, also when the switch is off. The trainer reads the data:
//!    what the owner of this machine does with it cannot be enforced, and the requester is told so.
//!  - CWE-20: rows are strict text pairs, so a row can name no file on this machine. The locked child-safety rule runs on
//!    every row.
//!  - CWE-209: strangers get fixed codes, never texts or paths of this machine. NIST AU-10: every claim and result is
//!    signed, failures included.
//!
//! Dependencies: `lora_job` (training), `day_log` (daily minutes), `growth_limits`, `nexus-distil` (records, sealed data).

use std::cell::Cell;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};

use nexus_bench::decentral::{unix_secs, utc_text};
use nexus_distil::advert::{
    account_ok, board_ok, open_advert, Advert, MAX_ADVERT_DAYS, MAX_BASES, MAX_PRICE,
};
use nexus_distil::claim::{
    claim_holds, job_of, passes, split_rows, LoraClaim, LoraResult, Loss, MAX_CLAIM_SECS,
};
use nexus_distil::handover::{
    key_hex, load_local, local_key, open_file, wipe_own, write_private, KeyStatement,
    DEFAULT_KEY_DAYS,
};
use nexus_distil::keys;
use nexus_distil::ledger::{read_record, Store};
use nexus_distil::licence::may_serve;
use nexus_distil::record::{self, Body, Entry, Settings};
use nexus_distil::scores::{json_files, Scores};
use nexus_distil::service::{LoraJob, Placement};
use nexus_pq_sign::hybrid::Policy;
use nexus_pq_sign::PqSigningKey;
use nexus_share::cid::{Cid, CODEC_RAW};

use crate::day_log::{counting, minutes_spent, DayLog, NOTE_EVERY};
use crate::distil_auto::{adapter_params, folder_bytes, read_config, same_file};
use crate::distil_job::{hardware, micro, parse_rows, MAX_HELDOUT};
use crate::growth_limits::{free_disk_bytes, GrowthLimits};
use crate::lora_job::{train_lora_job, LoraJobSettings, NORM_TOO_LARGE};
use crate::lora_train::{auto_resident_budget_bytes, MAX_DATA_BYTES, MAX_DATA_ROWS};
use crate::nxu;

/// Times one job may start. A second start covers a restart of the machine; a job that ends the program twice is given
/// up, so it cannot use up every day (CWE-400).
const MAX_STARTS: u64 = 2;
/// Time between two looks at the switch while a job trains.
const LOOK_EVERY: Duration = Duration::from_secs(5);
/// Most refusals listed by one step.
const MAX_LISTED: usize = 20;
/// Files with plain data in a job's work folder.
const PLAIN: [&str; 3] = ["data.jsonl", "train.jsonl", "heldout.jsonl"];
/// The advert for the training board, in the outbox.
const OFFER: &str = "offer.json";
/// One byte per start of a job, in its work folder.
const STARTS: &str = "starts";
/// Room for the small files of a step (records, offers, notes) above the free-space floor.
const ROOM: u64 = 16 << 20;
/// The job waits because the drive is too full.
const NO_DISK: &str = "not_enough_disk";
/// Most claims in 24 hours for requesters the owner did not name, so that jobs which are posted and taken back at once cannot
/// fill the ledger (CWE-400, CWE-770).
const MAX_STRANGER_CLAIMS: usize = 48;
/// Reasons why a job ended, as signed for the requester.
const TIME_LIMIT: &str = "time_limit";
const STOPPED: &str = "provider_stopped";

/// Whom this machine works for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServeLevel {
    #[default]
    Off,
    /// The keys in `requesters` only.
    Trusted,
    /// Also strangers' jobs with public data.
    Open,
}

/// A base model this machine trains on.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServedModel {
    pub path: PathBuf,
    pub cid: String,
    pub licence: String,
}

/// The training board of a P2P gateway where this machine offers its work.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Board {
    /// Id of the board, as `GET /v1/training` shows it.
    pub id: String,
    /// Key id at that gateway that posts for this machine and receives its credits.
    pub account: String,
    /// Credits for an accepted adapter.
    #[serde(default)]
    pub price: u64,
    /// Life of one advert; it is written again after half of it.
    #[serde(default = "a_week")]
    pub days: u32,
}

fn a_week() -> u32 {
    7
}
fn yes() -> bool {
    true
}
fn minutes() -> u32 {
    240
}
/// Hours of one job, for a provider file and for an order that name none, so that the two fit.
pub(crate) const DEFAULT_JOB_HOURS: u32 = 2;
fn job_hours() -> u32 {
    DEFAULT_JOB_HOURS
}
fn two() -> u32 {
    2
}
fn data_mb() -> u64 {
    MAX_DATA_BYTES >> 20
}
fn a_day() -> u32 {
    24
}

/// The person's configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    #[serde(default)]
    pub level: ServeLevel,
    /// Signed jobs (`*.json`) and sealed data (`<job cid>.nxl`) arrive here.
    pub inbox: PathBuf,
    /// One folder per claimed job goes back to its requester.
    pub outbox: PathBuf,
    /// Plain data lives here while a job trains. Only this program may use the folder.
    pub work: PathBuf,
    pub ledger: PathBuf,
    /// Folder of the ledger key and of the data key.
    pub keys: PathBuf,
    /// Key that signs the adapters.
    pub adapter_key: PathBuf,
    pub models: Vec<ServedModel>,
    /// Keys whose jobs this machine takes.
    #[serde(default)]
    pub requesters: BTreeSet<String>,
    /// Own signed host cards and benchmark results, for jobs that ask for a score.
    #[serde(default)]
    pub scores: Vec<PathBuf>,
    /// Keys whose measurements confirm those results.
    #[serde(default)]
    pub admitted: BTreeSet<String>,
    #[serde(default = "yes")]
    pub require_ac_power: bool,
    #[serde(default = "minutes")]
    pub max_minutes_per_day: u32,
    #[serde(default = "job_hours")]
    pub max_hours_per_job: u32,
    /// Memory for one job; without it three quarters of what is free.
    #[serde(default)]
    pub max_ram_mb: Option<u64>,
    #[serde(default = "data_mb")]
    pub max_data_mb: u64,
    #[serde(default = "two")]
    pub max_open_claims: u32,
    /// How long a claim waits for its data.
    #[serde(default = "a_day")]
    pub claim_hours: u32,
    /// Also sign with ML-DSA-65.
    #[serde(default)]
    pub pq: bool,
    /// Without it this machine offers itself nowhere.
    #[serde(default)]
    pub board: Option<Board>,
}

/// Reads and checks the configuration.
///
/// # Errors
/// A fixed text naming the field.
pub fn load_config(path: &Path) -> Result<ProviderConfig, String> {
    let c: ProviderConfig = read_config(path)?;
    let folders = [&c.inbox, &c.outbox, &c.work, &c.ledger, &c.keys];
    let checks = [
        (
            (1..=1440).contains(&c.max_minutes_per_day),
            "max_minutes_per_day must be 1..=1440",
        ),
        (
            // A job that starts gets all its hours, so they must fit in one day's budget.
            (1..=24).contains(&c.max_hours_per_job)
                && c.max_hours_per_job * 60 <= c.max_minutes_per_day,
            "max_hours_per_job must be 1..=24 and fit in max_minutes_per_day",
        ),
        (
            (1..=data_mb()).contains(&c.max_data_mb),
            "max_data_mb must be 1..=16",
        ),
        (c.max_ram_mb != Some(0), "max_ram_mb must be above 0"),
        (
            (1..=16).contains(&c.max_open_claims),
            "max_open_claims must be 1..=16",
        ),
        (
            (1..=168).contains(&c.claim_hours),
            "claim_hours must be 1..=168",
        ),
        (
            c.board.as_ref().is_none_or(|b| {
                board_ok(&b.id)
                    && account_ok(&b.account)
                    && b.price <= MAX_PRICE
                    && (1..=MAX_ADVERT_DAYS).contains(&b.days)
            }),
            "board needs the board's id, an account there, a price below 2^53 and 1..=30 days",
        ),
        (
            // SECURITY: files are removed from `work`, and outsiders reach `inbox` and `outbox`; none of them may be the
            // folder of the keys or of the ledger (CWE-73).
            (1..folders.len()).all(|i| !folders[..i].contains(&folders[i])),
            "inbox, outbox, work, ledger and keys must be five different folders",
        ),
    ];
    checks
        .iter()
        .find(|(ok, _)| !ok)
        .map_or(Ok(c), |(_, why)| Err((*why).into()))
}

/// A file in the inbox that this machine does not work on, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Left {
    pub file: String,
    pub reason: String,
}

/// What one step did.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Step {
    /// `off`, `on_battery`, `power_unknown`, `not_enough_disk`, `daily_budget_spent`, `nothing_to_do`, `waiting_for_data`, `claimed`, or for
    /// a finished job `kept`, `dropped` (training did not help enough) or `failed`.
    pub state: &'static str,
    pub job_cid: Option<String>,
    pub claim_cid: Option<String>,
    pub result_cid: Option<String>,
    pub reason: Option<String>,
    /// The folder to send back to the requester.
    pub folder: Option<PathBuf>,
    pub refused: Vec<Left>,
}

/// Why a lesson produced no numbers.
enum End {
    /// The package cannot be opened (yet): it may still be arriving. Asked again until the claim runs out.
    Package(String),
    /// The job is over with this reason.
    Over(String),
}

fn over(code: &str) -> End {
    End::Over(code.into())
}

/// The open ledger, the keys and the clock of one step.
struct Provider<'a> {
    c: &'a ProviderConfig,
    limits: &'a GrowthLimits,
    policy: Policy,
    now: &'a (dyn Fn() -> String + Sync),
    store: Store,
    ed: Ed25519KeyPair,
    pq: Option<PqSigningKey>,
    own: String,
}

/// Runs one step: clean up, then train one job whose data is here, or else claim one job.
///
/// * `on_ac` - mains power, `None` when unknown.
/// * `now` - the current UTC time as in records.
/// * `still_on` - asked every few seconds while a job trains; `false` ends the job.
///
/// # Errors
/// Fixed codes of the ledger and the keys, or of files of this machine that cannot be read or written. Nothing a
/// stranger sends causes an error: it is listed in `refused` or ends in a signed result.
///
/// # Security
/// See the module header. The ledger lock is held for the whole step, so two programs cannot train the same job.
pub fn tick(
    c: &ProviderConfig,
    limits: &GrowthLimits,
    on_ac: Option<bool>,
    now: &(dyn Fn() -> String + Sync),
    still_on: &dyn Fn() -> bool,
    progress: &dyn Fn(usize, usize, f64),
) -> Result<Step, String> {
    let state = |state| Step {
        state,
        ..Step::default()
    };
    if c.level == ServeLevel::Off && !c.work.is_dir() {
        return Ok(state("off"));
    }
    let policy = Policy::from_env();
    let (ed, pq) = keys::load(&c.keys, c.pq)?;
    let mut p = Provider {
        c,
        limits,
        policy,
        now,
        store: Store::open(&c.ledger, policy)?,
        own: key_hex(&ed),
        ed,
        pq,
    };
    for dir in [&c.inbox, &c.outbox, &c.work] {
        std::fs::create_dir_all(dir).map_err(|_| "a provider folder cannot be created")?;
    }
    let open = p.open_claims();
    // SECURITY: first of all, whatever the switch says: plain data that a killed program left behind goes (CWE-459).
    let room = limits
        .check_free(ROOM, free_disk_bytes(&c.outbox))
        .and(limits.check_free(ROOM, free_disk_bytes(&c.ledger)))
        .is_ok();
    p.clean(&open, room)?;
    if room || c.level == ServeLevel::Off {
        p.advertise(open.is_empty())?;
    }
    if c.level == ServeLevel::Off {
        return Ok(state("off"));
    }
    if !room {
        // A state and no error: the loop goes on when the person has made room, and no claim ends because of it.
        return Ok(state("not_enough_disk"));
    }
    if c.require_ac_power && on_ac != Some(true) {
        return Ok(state(if on_ac.is_none() {
            "power_unknown"
        } else {
            "on_battery"
        }));
    }
    let mut refused = Vec::new();
    let mut spent_out = false;
    for (claim, job) in &open {
        if !p.package(claim).is_file() {
            continue;
        }
        let Some(job) = job else {
            // The requester contradicted itself since the claim, so its job no longer counts.
            return p.finish(claim, Err("requester_forked".into()), 0);
        };
        if let Err(why) = claim_holds(job, claim, p.secs()?) {
            return p.finish(claim, Err(why), 0);
        }
        let log = DayLog::open(&c.ledger, now)?;
        let spent = minutes_spent(&log, &p.store, &p.own, &now());
        let hours = u64::from(job_of(job)?.needs.max_hours);
        // A job that starts gets all the hours its requester asked for, or it does not start today.
        if spent + hours * 60 > u64::from(c.max_minutes_per_day) {
            spent_out = true;
            continue;
        }
        let t0 = Instant::now();
        let looked = Cell::new(Instant::now());
        let done = counting(log, NOTE_EVERY, |failed| {
            let stop = || {
                if t0.elapsed() >= Duration::from_secs(hours * 3600) {
                    return Some(TIME_LIMIT);
                }
                let off = looked.get().elapsed() >= LOOK_EVERY && {
                    looked.set(Instant::now());
                    !still_on()
                };
                (off || failed.load(Ordering::Relaxed)).then_some(STOPPED)
            };
            p.lesson(claim, job, &stop, progress)
        })?;
        let ms = t0.elapsed().as_millis() as u64;
        match done {
            Ok(loss) => return p.finish(claim, Ok(loss), ms),
            Err(End::Over(why)) => return p.finish(claim, Err(why), ms),
            Err(End::Package(reason)) => refused.push(Left {
                file: format!("{}.nxl", job.cid),
                reason,
            }),
        }
    }
    let waiting = !open.is_empty();
    let mut step = p
        .claim_one(&open, &mut refused)?
        .unwrap_or(state(match (spent_out, waiting) {
            (true, _) => "daily_budget_spent",
            (_, true) => "waiting_for_data",
            _ => "nothing_to_do",
        }));
    refused.truncate(MAX_LISTED);
    step.refused = refused;
    Ok(step)
}

impl Provider<'_> {
    fn secs(&self) -> Result<i64, String> {
        unix_secs(&(self.now)()).ok_or_else(|| "bad_clock".into())
    }

    fn package(&self, claim: &Entry) -> PathBuf {
        self.c.inbox.join(format!("{}.nxl", job_id(claim)))
    }

    /// Own claims without a result whose data can still come or is here, with their jobs.
    fn open_claims(&self) -> Vec<(Entry, Option<Entry>)> {
        let l = &self.store.ledger;
        let own = || l.counted().filter(|e| e.key == self.own);
        let done: BTreeSet<&str> = own()
            .filter_map(|e| match &e.body {
                Body::Trained(r) => Some(r.claim_cid.as_str()),
                _ => None,
            })
            .collect();
        let now = self.secs().unwrap_or(i64::MAX);
        own()
            .filter(|e| match &e.body {
                Body::Claim(c) => {
                    let late = unix_secs(&c.valid_until).is_none_or(|t| now >= t);
                    !done.contains(e.cid.as_str()) && (!late || self.package(e).is_file())
                }
                _ => false,
            })
            .map(|e| (e.clone(), l.held(job_id(e)).cloned()))
            .collect()
    }

    /// Removes what earlier steps left: plain data, work folders of finished jobs, packages that are no longer needed.
    /// With `room` on the drive it also writes offers and results again that a killed program signed but did not hand over.
    fn clean(&self, open: &[(Entry, Option<Entry>)], room: bool) -> Result<(), String> {
        let list = std::fs::read_dir(&self.c.work).map_err(|_| "the work folder cannot be read")?;
        for dir in list.filter_map(|e| Some(e.ok()?.path())) {
            let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
            // SECURITY: only folders this program names itself, no link and nothing else that lies there (CWE-73, CWE-59).
            let real = std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir());
            if !real || Cid::parse(name).is_err() {
                continue;
            }
            wipe(&dir).map_err(|_| "plain data of an earlier job cannot be removed")?;
            if !open.iter().any(|(e, _)| job_id(e) == name) {
                close(&dir);
            }
        }
        if !room {
            return Ok(());
        }
        for (claim, _) in open {
            self.offer(claim)?;
        }
        for e in self.store.ledger.counted() {
            if let (Body::Trained(r), true) = (&e.body, e.key == self.own) {
                let out = self.c.outbox.join(&r.job_cid);
                let _ = std::fs::remove_file(self.c.inbox.join(format!("{}.nxl", r.job_cid)));
                // A person who removed the folder does not get it back.
                if out.is_dir() {
                    self.put(&out.join("result.json"), &self.store.bytes(&e.cid)?)?;
                }
            }
        }
        Ok(())
    }

    /// Writes a new file for the requester; an existing one stays.
    fn put(&self, path: &Path, bytes: &[u8]) -> Result<(), String> {
        if std::fs::symlink_metadata(path).is_ok() {
            return Ok(());
        }
        // A part file of a killed program would block the name; the ledger lock says that nobody else writes here.
        let _ = std::fs::remove_file(format!("{}.part", path.display()));
        nxu::write_update_file(path, bytes)
    }

    /// Puts the claim, the data key and the benchmark proof into the job's outbox folder. The claim comes last, so a
    /// folder with a claim is complete.
    fn offer(&self, claim: &Entry) -> Result<(), String> {
        let Body::Claim(c) = &claim.body else {
            return Ok(());
        };
        let out = self.c.outbox.join(&c.job_cid);
        if out.join("claim.json").is_file() {
            return Ok(());
        }
        std::fs::create_dir_all(&out).map_err(|_| "the outbox cannot be written")?;
        let local = load_local(&self.c.keys, &self.ed, self.policy)?;
        if local.statement.cid == c.data_key {
            self.put(&out.join("data-key.json"), &local.statement_bytes)?;
        }
        if let Some(card) = &c.host_card {
            let scores = Scores::load(&self.c.scores, self.policy)?;
            for (cid, bytes) in scores.evidence(card) {
                self.put(&out.join(format!("{cid}.json")), bytes)?;
            }
        }
        self.put(&out.join("claim.json"), &self.store.bytes(&claim.cid)?)
    }

    /// Keeps `outbox/offer.json` true: the signed advert for the training board, or no file when this machine is switched
    /// off, names no board or has no model it may train for others.
    ///
    /// The file is written again when the terms change, when memory or disk differ by more than half, and after half of
    /// its life. A job is still judged by [`Self::takes`], so an advert never obliges this machine.
    fn advertise(&self, idle: bool) -> Result<(), String> {
        let path = self.c.outbox.join(OFFER);
        let price = self.c.board.as_ref().map_or(0, |b| b.price);
        let mut bases: Vec<String> = self
            .c
            .models
            .iter()
            .filter(|m| may_serve(&m.licence, price > 0).is_ok() && Cid::parse(&m.cid).is_ok())
            .map(|m| m.cid.clone())
            .collect();
        bases.sort();
        bases.dedup();
        bases.truncate(MAX_BASES);
        let board = match &self.c.board {
            Some(b) if self.c.level != ServeLevel::Off && !bases.is_empty() => b,
            _ => {
                // The program that moves the files withdraws the advert when this file is gone.
                return match std::fs::remove_file(&path) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                        Err("the offer cannot be removed".into())
                    }
                    _ => Ok(()),
                };
            }
        };
        let now = self.secs()?;
        let life = i64::from(board.days) * 86_400;
        // `None`: the data key ends soon, but a package may still arrive for it. The next step tries again.
        let Some(key) = self.data_key(now + life / 2, idle)? else {
            return Ok(());
        };
        // An advert never outlives the key it names.
        let until = unix_secs(&key.body.expires_at).map_or(now, |t| t.min(now + life));
        let ram = self
            .c
            .max_ram_mb
            .or_else(|| auto_resident_budget_bytes().map(|b| b >> 20));
        let disk = free_disk_bytes(&self.c.work).unwrap_or(0) >> 20;
        let want = Advert {
            board: board.id.clone(),
            account: board.account.clone(),
            data_key: key.cid,
            host_card: Scores::load(&self.c.scores, self.policy)?
                .card_for(&self.own, &bases)
                .map(String::from),
            bases,
            open: self.c.level == ServeLevel::Open,
            price: board.price,
            max_hours: self.c.max_hours_per_job,
            // Unknown memory is offered as none.
            ram_mb: ram.unwrap_or(0),
            // This program trains on the processor only.
            vram_mb: 0,
            disk_mb: disk,
            created_at: utc_text(now).ok_or("bad_clock")?,
            expires_at: utc_text(until).ok_or("bad_clock")?,
        };
        let held = read_record(&path).and_then(|b| open_advert(&b, self.policy));
        let still_true = held.is_ok_and(|h| {
            let near = |a: u64, b: u64| a <= b.saturating_mul(2) && b <= a.saturating_mul(2);
            let same = Advert {
                ram_mb: want.ram_mb,
                disk_mb: want.disk_mb,
                created_at: want.created_at.clone(),
                expires_at: want.expires_at.clone(),
                ..h.body.clone()
            };
            h.signer == self.own
                && same == want
                && near(h.body.ram_mb, want.ram_mb)
                && near(h.body.disk_mb, want.disk_mb)
                && unix_secs(&h.body.expires_at).is_some_and(|t| t - now > life / 2 && t <= until)
        });
        if still_true {
            return Ok(());
        }
        // A reader sees the old advert or the new one, never half of one.
        let new = self.c.outbox.join(format!("{OFFER}.new"));
        let _ = std::fs::remove_file(&new);
        self.put(&new, &want.sign(&self.ed, self.pq.as_ref())?)?;
        // On Windows a scanner or the reader itself can hold the file for a moment (seen on the PC, 2026-12-26).
        nexus_distil::files::replace(&new, &path).map_err(|_| "the outbox cannot be written".into())
    }

    fn model(&self, job: &LoraJob) -> Option<&ServedModel> {
        self.c.models.iter().find(|m| m.cid == job.base_cid)
    }

    /// Whether this machine takes the job; the host card that shows the score it asks for.
    ///
    /// # Errors
    /// The code of the first rule that says no.
    ///
    /// # Security
    /// The order puts "who" before "what", so a stranger learns nothing about this machine's models or size from a
    /// refusal; refusals are shown to the owner only and never sent.
    fn takes(&self, e: &Entry, scores: &Scores, now: i64) -> Result<Option<String>, String> {
        let (c, j) = (self.c, job_of(e)?);
        let ensure = |ok: bool, code: &str| ok.then_some(()).ok_or_else(|| code.to_string());
        ensure(j.placement != Placement::Local, "local_job")?;
        // SECURITY: named by the owner of this machine, or `open` for a job whose data its requester calls public (AC-3).
        ensure(
            c.requesters.contains(&e.key)
                || (c.level == ServeLevel::Open && j.placement == Placement::Open),
            "requester_not_admitted",
        )?;
        j.may_train(&e.key, &self.own, now)?;
        ensure(j.distil.is_none(), "distil_job_not_supported")?;
        let heldout = j.data.heldout_rows.ok_or("no_heldout_rows")?;
        let m = self.model(j).ok_or("base_not_served")?;
        may_serve(&m.licence, j.price_cap > 0)?;
        // The board refuses such a claim too: one price for everybody, as the advert says.
        ensure(
            c.board.as_ref().is_none_or(|b| j.price_cap >= b.price),
            "price_too_low",
        )?;
        ensure(
            j.data.bytes <= c.max_data_mb << 20
                && j.data.rows <= MAX_DATA_ROWS as u64
                && heldout <= MAX_HELDOUT as u64,
            "data_too_large",
        )?;
        ensure(
            settings(&j.settings, c, None).validate().is_ok(),
            "settings_not_supported",
        )?;
        let n = &j.needs;
        ensure(n.max_hours <= c.max_hours_per_job, "too_many_hours")?;
        ensure(n.vram_mb == 0, "no_gpu_offered")?;
        let ram = c
            .max_ram_mb
            .or_else(|| auto_resident_budget_bytes().map(|b| b >> 20));
        // SECURITY: unknown memory is not enough memory (CWE-636).
        ensure(ram.is_some_and(|mb| n.ram_mb <= mb), "not_enough_memory")?;
        self.room_for(j)?;
        Ok(scores
            .proof(j, &self.own, &c.admitted, now)?
            .map(|(card, _)| card))
    }

    /// Whether the drive has room for the job above the free-space floor of the growth limits.
    ///
    /// # Errors
    /// `not_enough_disk`, also when the free space cannot be read (CWE-636).
    fn room_for(&self, j: &LoraJob) -> Result<(), String> {
        self.limits
            .check_free(
                // The plain data exists twice for a moment.
                (j.needs.disk_mb << 20).max(3 * j.data.bytes),
                free_disk_bytes(&self.c.work),
            )
            .map_err(|_| NO_DISK.into())
    }

    /// The caps on model and adapter size (CWE-400).
    fn within_limits(&self, j: &LoraJob) -> Result<(), String> {
        let m = self.model(j).ok_or("base_not_served")?;
        let (base, extra) =
            adapter_params(&m.path, j.settings.rank as usize).map_err(|_| "base_not_usable")?;
        // BF16, two bytes per value, and room for names and signatures.
        let (bytes, free) = (extra * 2 + (1 << 20), free_disk_bytes(&self.c.outbox));
        // Said apart from the caps, because it can pass.
        self.limits.check_free(bytes, free).map_err(|_| NO_DISK)?;
        self.limits
            .check_planned(base.saturating_add(extra), bytes, self.outbox_bytes(), free)
            .map_err(|_| "over_the_growth_limits".into())
    }

    /// Bytes in the outbox folders: what the storage cap counts.
    fn outbox_bytes(&self) -> u64 {
        std::fs::read_dir(&self.c.outbox)
            .map(|list| {
                list.filter_map(|e| folder_bytes(&e.ok()?.path()).ok())
                    .sum()
            })
            .unwrap_or(0)
    }

    /// Claims the best job of the inbox: named requesters first, then the job that expires first.
    fn claim_one(
        &mut self,
        open: &[(Entry, Option<Entry>)],
        refused: &mut Vec<Left>,
    ) -> Result<Option<Step>, String> {
        let now = self.secs()?;
        let scores = Scores::load(&self.c.scores, self.policy)?;
        let claimed: BTreeSet<String> = self
            .store
            .ledger
            .counted()
            .filter(|e| e.key == self.own && matches!(e.body, Body::Claim(_)))
            .map(|e| job_id(e).to_string())
            .collect();
        let known = |key: &str| self.c.requesters.contains(key);
        let strangers = self
            .store
            .ledger
            .counted()
            .filter(|e| e.key == self.own && matches!(e.body, Body::Claim(_)))
            .filter(|e| unix_secs(&e.chain.created_at).is_none_or(|t| now - t < 86_400))
            .filter(|e| {
                let job = self.store.ledger.held(job_id(e));
                !job.is_some_and(|j| known(&j.key))
            })
            .count();
        let mut jobs = Vec::new();
        for f in json_files(&self.c.inbox)? {
            let file = f
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            let judged = read_record(&f).and_then(|b| {
                let e = record::open(&b, self.policy)?;
                if claimed.contains(&e.cid) {
                    // Each job is claimed once: a claim that ran out without data is not repeated.
                    return Ok(None);
                }
                let card = self.takes(&e, &scores, now)?;
                Ok(Some((e, b, card)))
            });
            match judged {
                Ok(Some((e, b, card))) => jobs.push((file, e, b, card)),
                Ok(None) => {}
                Err(reason) => refused.push(Left { file, reason }),
            }
        }
        jobs.sort_by_cached_key(|(_, e, _, _)| {
            let until = job_of(e).ok().and_then(|j| unix_secs(&j.expires_at));
            (!known(&e.key), until, e.cid.clone())
        });
        // SECURITY: strangers' claims never take the places of named requesters, and one stranger holds one place at
        // most, so a flood of jobs cannot shut others out (CWE-400). A claim whose job left the inbox holds no place: the
        // requester took the job back or chose another provider. If its data comes after all, the job is still done.
        let holders: Vec<Option<&str>> = open
            .iter()
            .filter(|(claim, _)| {
                let job = job_id(claim);
                self.package(claim).is_file() || self.c.inbox.join(format!("{job}.json")).is_file()
            })
            .map(|(_, j)| j.as_ref().map(|j| j.key.as_str()))
            .collect();
        let held = |by_known: bool| {
            let n = holders
                .iter()
                .filter(|k| k.is_some_and(known) == by_known)
                .count();
            n as u32
        };
        let mut found = None;
        for (file, e, b, card) in jobs {
            let full = held(known(&e.key)) >= self.c.max_open_claims
                || (!known(&e.key)
                    && (strangers >= MAX_STRANGER_CLAIMS
                        || holders.contains(&Some(e.key.as_str()))));
            let ok = if full {
                Err("too_many_open_claims".into())
            } else {
                self.within_limits(job_of(&e)?)
            };
            match ok {
                Ok(()) => {
                    found = Some((file, e, b, card));
                    break;
                }
                Err(reason) => refused.push(Left { file, reason }),
            }
        }
        let Some((file, job, bytes, host_card)) = found else {
            return Ok(None);
        };
        let expires = unix_secs(&job_of(&job)?.expires_at).ok_or("bad_expires_at")?;
        let until = (now + (i64::from(self.c.claim_hours) * 3600).min(MAX_CLAIM_SECS)).min(expires);
        let Some(key) = self.data_key(until, open.is_empty())? else {
            refused.push(Left {
                file,
                reason: "data_key_renewed_first".into(),
            });
            return Ok(None);
        };
        // SECURITY: a requester that signed two histories is not worked for (NIST AU-10).
        if let Err(reason) = self.store.import(&bytes) {
            refused.push(Left { file, reason });
            return Ok(None);
        }
        if self.store.ledger.held(&job.cid).is_none() {
            refused.push(Left {
                file,
                reason: "requester_forked".into(),
            });
            return Ok(None);
        }
        let claim = Body::Claim(LoraClaim {
            job_cid: job.cid.clone(),
            data_key: key.cid,
            valid_until: utc_text(until).ok_or("bad_clock")?,
            host_card,
        });
        let cid = self
            .store
            .append(&claim, &(self.now)(), &self.ed, self.pq.as_ref())?;
        let entry = self.store.ledger.held(&cid).ok_or("claim_not_kept")?;
        self.offer(entry)?;
        Ok(Some(Step {
            state: "claimed",
            folder: Some(self.c.outbox.join(&job.cid)),
            job_cid: Some(job.cid),
            claim_cid: Some(cid),
            ..Step::default()
        }))
    }

    /// A data key that is valid until `until`. The key is only replaced when no package can still be sealed to the
    /// old one; `None` means: wait until the open claims are done.
    fn data_key(&self, until: i64, idle: bool) -> Result<Option<KeyStatement>, String> {
        let get = |renew| {
            local_key(
                &self.c.keys,
                &self.ed,
                self.pq.as_ref(),
                &(self.now)(),
                DEFAULT_KEY_DAYS,
                renew,
                self.policy,
            )
        };
        let mut k = get(false)?;
        if unix_secs(&k.statement.body.expires_at).is_none_or(|t| t <= until) {
            if !idle {
                return Ok(None);
            }
            k = get(true)?;
        }
        Ok(Some(k.statement))
    }

    /// Opens the package, checks the rows and trains. The adapter and its receipt are in the outbox folder afterwards,
    /// whatever the numbers say; `finish` removes them when the job is not kept.
    fn lesson(
        &self,
        claim: &Entry,
        job: &Entry,
        stop: &dyn Fn() -> Option<&'static str>,
        progress: &dyn Fn(usize, usize, f64),
    ) -> Result<Loss, End> {
        let j = job_of(job).map_err(End::Over)?;
        // A full drive is this machine's trouble and can pass, so the job waits; it is looked at before the package is
        // opened and before the start is counted.
        self.room_for(j)
            .and_then(|()| self.within_limits(j))
            .map_err(|why| {
                if why == NO_DISK {
                    End::Package(why)
                } else {
                    End::Over(why)
                }
            })?;
        let dir = self.c.work.join(&job.cid);
        std::fs::create_dir_all(&dir).map_err(|_| over(STOPPED))?;
        let [data, train, heldout] = PLAIN.map(|n| dir.join(n));

        let bytes = self.store.bytes(&job.cid).map_err(End::Over)?;
        let local = load_local(&self.c.keys, &self.ed, self.policy).map_err(End::Over)?;
        open_file(
            &bytes,
            &self.package(claim),
            &local,
            &self.own,
            &data,
            self.c.max_data_mb << 20,
            &(self.now)(),
            self.policy,
        )
        .map_err(End::Package)?;
        // Counted after the package opened, so one that is still arriving costs no start.
        if start(&dir).map_err(|_| over(STOPPED))? > MAX_STARTS {
            return Err(over("interrupted"));
        }
        let text = std::fs::read_to_string(&data).map_err(|_| over("bad_rows"))?;
        let held = j.data.heldout_rows.unwrap_or_default();
        let (first, last) = split_rows(&text, j.data.rows, held).map_err(End::Over)?;
        for (part, path) in [(first, &train), (last, &heldout)] {
            // SECURITY: strict prompt/answer pairs; a row that names a picture or sound file is refused, because that
            // name would be looked up on this machine (CWE-73).
            let rows = parse_rows(part, MAX_DATA_ROWS, true).map_err(|_| over("bad_rows"))?;
            // SECURITY: the locked child-safety rule also holds for what this machine trains for others.
            if rows.iter().any(|r| {
                [Some(&r.prompt), r.answer.as_ref()]
                    .into_iter()
                    .flatten()
                    .any(|t| crate::media_minor_detector::core_hit(t))
            }) {
                return Err(over("data_refused"));
            }
            write_private(path, part.as_bytes()).map_err(End::Over)?;
        }
        drop(text);

        let m = self.model(j).ok_or_else(|| over("base_not_served"))?;
        // SECURITY: the adapter must fit the exact file the requester has (CWE-345).
        same_file(&m.path, &m.cid).map_err(|_| over("base_not_usable"))?;
        let out = self.c.outbox.join(&job.cid);
        std::fs::create_dir_all(&out).map_err(|_| over(STOPPED))?;
        // Files of an earlier start.
        remove_adapter(&out);
        let r = train_lora_job(
            &m.path,
            &train,
            Some(&heldout),
            &out.join("adapter.nxu"),
            &self.c.adapter_key,
            &settings(&j.settings, self.c, Some(out.join("adapter.nxr"))),
            stop,
            progress,
        )
        .map_err(|why| {
            // SECURITY: the trainer's own words may name rows or sizes; only a fixed code leaves (CWE-209).
            over(match why.as_str() {
                TIME_LIMIT => TIME_LIMIT,
                STOPPED => STOPPED,
                w if w.contains(NORM_TOO_LARGE) => NORM_TOO_LARGE,
                w if w.contains("is longer than") => "row_too_long",
                // The drive filled up while the job ran: it is done again, at most MAX_STARTS times.
                w if w.starts_with("disk-floor:") => {
                    remove_adapter(&out);
                    return End::Package(NO_DISK.into());
                }
                _ => "training_failed",
            })
        })?;
        match (r.eval_loss_before, r.eval_loss_after) {
            (Some(b), Some(a)) if b.is_finite() && a.is_finite() => Ok(Loss {
                before_micro: micro(b),
                after_micro: micro(a),
            }),
            _ => Err(over("training_failed")),
        }
    }

    /// Ends a claim: removes data and package, signs what happened and hands it over.
    fn finish(
        &mut self,
        claim: &Entry,
        done: Result<Loss, String>,
        wall_ms: u64,
    ) -> Result<Step, String> {
        let job = job_id(claim).to_string();
        let (work, out) = (self.c.work.join(&job), self.c.outbox.join(&job));
        let (loss, failed) = match done {
            Ok(l) => (Some(l), None),
            // Only fixed codes are signed; a system message of this machine is not one (CWE-209).
            Err(why) => {
                let code = why.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
                (
                    None,
                    Some(if code { why } else { "training_failed".into() }),
                )
            }
        };
        let kept = passes(loss, None);
        let cid_of = |name: &str| -> Result<String, String> {
            let b = std::fs::read(out.join(name)).map_err(|_| "the adapter cannot be read")?;
            Ok(Cid::of(CODEC_RAW, &b).to_string())
        };
        let (adapter_cid, receipt_cid) = if kept {
            (Some(cid_of("adapter.nxu")?), Some(cid_of("adapter.nxr")?))
        } else {
            remove_adapter(&out);
            (None, None)
        };
        let gone = |p: &Path| match std::fs::remove_file(p) {
            Ok(()) => true,
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        };
        // The package is sealed, but the key that opens it is on this machine.
        let data_wiped = wipe(&work).is_ok() & gone(&self.package(claim));
        let reason =
            failed.unwrap_or_else(|| if kept { "kept" } else { "loss_gain_too_small" }.into());
        let result = Body::Trained(LoraResult {
            job_cid: job.clone(),
            claim_cid: claim.cid.clone(),
            loss,
            kept,
            reason: reason.clone(),
            adapter_cid,
            receipt_cid,
            data_wiped,
            hardware: hardware(),
            wall_ms,
        });
        let signed = self
            .store
            .append(&result, &(self.now)(), &self.ed, self.pq.as_ref());
        let cid = signed.inspect_err(|_| {
            // SECURITY: an adapter nobody signed for must not stay behind and look like a result (NIST AU-10).
            remove_adapter(&out);
        })?;
        if data_wiped {
            close(&work);
        }
        std::fs::create_dir_all(&out).map_err(|_| "the outbox cannot be written")?;
        self.put(&out.join("result.json"), &self.store.bytes(&cid)?)?;
        Ok(Step {
            state: match (kept, loss) {
                (true, _) => "kept",
                (_, Some(_)) => "dropped",
                _ => "failed",
            },
            job_cid: Some(job),
            claim_cid: Some(claim.cid.clone()),
            result_cid: Some(cid),
            reason: Some(reason),
            folder: Some(out),
            refused: Vec::new(),
        })
    }
}

/// The job a claim is for; empty for any other record.
fn job_id(claim: &Entry) -> &str {
    match &claim.body {
        Body::Claim(c) => &c.job_cid,
        _ => "",
    }
}

/// The trainer's settings for a job. What a job cannot choose (projections, number format) is the trainer's default, and
/// the receipt names it.
fn settings(s: &Settings, c: &ProviderConfig, receipt: Option<PathBuf>) -> LoraJobSettings {
    LoraJobSettings {
        rank: s.rank as usize,
        alpha: (s.alpha_milli as f64 / 1000.0) as f32,
        lr: s.lr_nano as f64 / 1e9,
        steps: s.steps as usize,
        batch: s.batch as usize,
        seed: s.seed,
        max_seq: Some(s.max_seq as usize),
        max_resident_mb: c.max_ram_mb,
        // The longest the verifier accepts: the requester still has to fetch, check and use it.
        lifetime_hours: 720,
        receipt,
        ..LoraJobSettings::default()
    }
}

/// Overwrites and removes the plain data files of a work folder.
fn wipe(dir: &Path) -> Result<(), String> {
    for name in PLAIN {
        wipe_own(&dir.join(name))?;
        wipe_own(&dir.join(format!("{name}.part")))?;
    }
    Ok(())
}

/// Removes a work folder without plain data.
fn close(dir: &Path) {
    let _ = std::fs::remove_file(dir.join(STARTS));
    let _ = std::fs::remove_dir(dir);
}

/// Counts a start of the job and returns how many there were.
fn start(dir: &Path) -> std::io::Result<u64> {
    use std::io::Write;
    let mut f = std::fs::File::options()
        .append(true)
        .create(true)
        .open(dir.join(STARTS))?;
    f.write_all(b".")?;
    f.sync_all()?;
    Ok(f.metadata()?.len())
}

fn remove_adapter(out: &Path) {
    for name in ["adapter.nxu", "adapter.nxr"] {
        let _ = std::fs::remove_file(out.join(name));
        let _ = std::fs::remove_file(out.join(format!("{name}.part")));
    }
}
