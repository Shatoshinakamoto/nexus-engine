//! File: crates/nexus-runtime/src/distil_auto.rs
//!
//! Purpose: one autonomous distillation step on this machine (plan row DST-7, docs/roadmap/
//! AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md section 8): read signed benchmark results, find the pair that is worth
//! most, sign a plan, try several teachers briefly when there are several, train, keep or drop, and sign the result.
//! `nexus-runtime distil-auto` runs it once or on a timer.
//!
//! Inputs: a configuration file written by the local person (trusted), benchmark and ledger records (UNTRUSTED until
//! verified), row files (untrusted text). Outputs: ledger records and signed adapters, which stay switched off.
//!
//! Security (CWE and NIST references):
//!  - NIST AC-3 / CWE-636: the default level is `off`; unknown power state, licence or free space means no training.
//!  - CWE-400 / NIST SC-5: daily minutes, parameter cap, storage cap and free-space floor; one step at a time, because the
//!    ledger folder is locked while a step runs. The minutes are written to a file while a lesson runs ([`DayLog`]), so
//!    a lesson that is stopped, fails or is killed counts too.
//!  - CWE-345: a model file whose content id differs from the benchmarked one never trains; training rows are always
//!    compared with the benchmark.
//!  - NIST AU-10: a signed plan exists before training starts, and dropped runs are recorded too.
//!
//! Dependencies: `distil_job`, `growth_limits`, `passive_train` (power state), `nexus-distil` (choice, ledger).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ring::signature::KeyPair;
use serde::{Deserialize, Serialize};

use nexus_bench::registry::Registry;
use nexus_distil::auto::{candidates, pilot_group, Candidate, ModelInfo, Options};
use nexus_distil::keys;
use nexus_distil::ledger::Store;
use nexus_distil::priority::{best_pilot, default_ladder};
use nexus_distil::record::{Body, Outcome, Plan, Reach, Run};
use nexus_distil::select::{findings, load_results, Missing};
use nexus_pq_sign::hybrid::Policy;
use nexus_share::unixfs::{add_file, NullSink};

use crate::distil_job::{distil_job, DistilJob, DistilSettings};
use crate::growth_limits::{free_disk_bytes, GrowthLimits};

/// Largest configuration file.
const MAX_CONFIG: u64 = 1 << 20;
/// Teachers tried before the full run (plan DST-D3).
const PILOTS: usize = 3;
/// File in the ledger folder with the minutes of the last days. It is not a record, so its name does not end in `.json`.
const MINUTES_FILE: &str = ".minutes";
/// Time between two writes of that file while a lesson runs.
const NOTE_EVERY: Duration = Duration::from_secs(15);
/// Days kept in that file.
const DAYS_KEPT: usize = 8;
/// The minutes of one whole day, in milliseconds: more than any daily limit allows.
const WHOLE_DAY_MS: u64 = 86_400_000;

/// How far the machine may go alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    #[default]
    Off,
    /// Say what it would do and which benchmarks are missing.
    Suggest,
    /// Train, check and keep adapters on this machine. Nothing is sent anywhere.
    Local,
}

/// One owned model.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoModel {
    pub path: PathBuf,
    pub cid: String,
    pub name: String,
    pub licence: String,
    #[serde(default)]
    pub rung: usize,
    /// Any id of the word list; equal ids allow `logits` mode.
    #[serde(default)]
    pub vocabulary: Option<String>,
}

/// Row files for one skill.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AxisData {
    pub train: PathBuf,
    pub heldout: PathBuf,
    /// Required here: nobody watches an autonomous run, so it never trains without the overlap check.
    pub benchmark: PathBuf,
}

fn yes() -> bool {
    true
}
fn default_minutes() -> u32 {
    240
}
fn default_pilot_steps() -> usize {
    20
}

/// The person's configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoConfig {
    #[serde(default)]
    pub level: Level,
    /// Signed benchmark results: files, or folders of them.
    pub results: Vec<PathBuf>,
    pub ledger: PathBuf,
    /// Folder of the ledger key.
    pub keys: PathBuf,
    /// Folder for kept adapters; the storage cap counts what is in it.
    pub adapters: PathBuf,
    /// Key that signs the adapters.
    pub adapter_key: PathBuf,
    pub models: Vec<AutoModel>,
    /// Skill (`math`, `coding`, ...) to row files. A skill without rows is never trained.
    pub data: BTreeMap<String, AxisData>,
    /// Share of your requests per skill, 0..=1.
    #[serde(default)]
    pub demand: BTreeMap<String, f64>,
    /// Other signers whose finished runs count as done.
    #[serde(default)]
    pub believe: BTreeSet<String>,
    #[serde(default = "yes")]
    pub require_ac_power: bool,
    #[serde(default = "default_minutes")]
    pub max_minutes_per_day: u32,
    #[serde(default = "default_pilot_steps")]
    pub pilot_steps: usize,
    #[serde(default)]
    pub max_resident_mb: Option<u64>,
    #[serde(default)]
    pub settings: DistilSettings,
}

/// Reads the configuration.
///
/// # Errors
/// A fixed text; the parser's message is not repeated because it can quote the file (CWE-209).
pub fn load_config(path: &Path) -> Result<AutoConfig, String> {
    let m = std::fs::symlink_metadata(path).map_err(|_| "the configuration cannot be read")?;
    if !m.is_file() || m.len() > MAX_CONFIG {
        return Err("the configuration is a link, not a file, or too large".into());
    }
    let text = std::fs::read_to_string(path).map_err(|_| "the configuration cannot be read")?;
    let c: AutoConfig = serde_json::from_str(&text).map_err(|e| {
        format!(
            "the configuration has an unknown or wrong field near line {}",
            e.line()
        )
    })?;
    c.settings.validate()?;
    if !(1..=1440).contains(&c.max_minutes_per_day) || c.pilot_steps == 0 {
        return Err("max_minutes_per_day must be 1..=1440 and pilot_steps above 0".into());
    }
    Ok(c)
}

/// What one step did.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Tick {
    /// `off`, `suggested`, `on_battery`, `power_unknown`, `daily_budget_spent`, `nothing_to_do`, `kept` or `dropped`.
    pub state: &'static str,
    /// The pair that is next (or was trained).
    pub plan: Option<Plan>,
    pub plan_cid: Option<String>,
    pub result_cid: Option<String>,
    pub adapter: Option<PathBuf>,
    pub run: Option<Run>,
    /// What the checked answers of `run` prove: `better`, `worse` or `no_clear_difference`. Absent when no answers
    /// were checked. A kept adapter is proven better only when this says `better`.
    pub answers: Option<&'static str>,
    /// Largest share by which the lesson's adapter changes one weight matrix; the verifier allows 0.05. Absent when
    /// the loss check already dropped the lesson.
    pub largest_change: Option<f64>,
    /// Benchmark runs that would let more pairs be judged.
    pub missing: Vec<Missing>,
    pub refused_records: usize,
}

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
struct DayLog<'a> {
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
    fn open(dir: &Path, now: &'a (dyn Fn() -> String + Sync)) -> Result<Self, String> {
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
fn counting<T>(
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

/// The day of a record time (`YYYY-MM-DD`).
fn day(now: &str) -> &str {
    now.get(..10).unwrap_or(now)
}

/// Minutes this key's finished lessons took on the day of `now`, from its own signed records.
fn minutes_today(store: &Store, key: &str, now: &str) -> u64 {
    let day = day(now);
    let ms: u64 = store
        .ledger
        .counted()
        .filter(|e| e.key == key && e.chain.created_at.starts_with(day))
        .filter_map(|e| match &e.body {
            Body::Result(r) => Some(r.run.wall_ms),
            _ => None,
        })
        .sum();
    ms.div_ceil(60_000)
}

/// Checks that `m` is the file that was benchmarked, and returns its size.
fn same_file(m: &AutoModel) -> Result<u64, String> {
    let f = std::fs::File::open(&m.path).map_err(|_| "a model file cannot be read")?;
    let built = add_file(f, &mut NullSink)?;
    // SECURITY: scores belong to one exact file; another file under the same name proves nothing (CWE-345).
    if built.cid.to_string() != m.cid {
        return Err("a model file is not the one that was benchmarked".into());
    }
    Ok(built.filesize)
}

/// Bytes of the files directly in `dir`.
fn folder_bytes(dir: &Path) -> Result<u64, String> {
    let list = std::fs::read_dir(dir).map_err(|_| "the adapter folder cannot be read")?;
    Ok(list
        .filter_map(|e| e.ok()?.metadata().ok())
        .filter(std::fs::Metadata::is_file)
        .map(|m| m.len())
        .sum())
}

/// Upper bound of an adapter's parameters: every projection of every layer at the full rank.
fn adapter_params(path: &Path, rank: usize) -> Result<(u64, u64), String> {
    let e = crate::NexusEngine::load(path, None).map_err(|e| e.to_string())?;
    let a = &e.manifest().architecture;
    let (h, m) = (a.hidden_size as u64, a.intermediate_size as u64);
    // Four attention and three feed-forward projections.
    let per_layer = 4 * 2 * h + 3 * (h + m);
    let adapter = per_layer * rank as u64 * e.manifest().layers.len() as u64;
    let base = crate::lora_overlay::NexusBase::new(e.file(), String::new()).param_count();
    Ok((base, adapter))
}

/// Runs one step.
///
/// * `on_ac` - mains power, `None` when unknown.
/// * `now` - the current UTC time as in records; asked again for every record, because training takes hours.
///
/// # Errors
/// Fixed codes of the ledger and choice, or the texts of [`distil_job`].
///
/// # Security
/// See the module header. The ledger lock is held for the whole step, so two steps cannot train the same pair.
pub fn tick(
    c: &AutoConfig,
    limits: &GrowthLimits,
    on_ac: Option<bool>,
    now: &(dyn Fn() -> String + Sync),
    progress: &dyn Fn(&str, usize, usize),
) -> Result<Tick, String> {
    let state = |state| Tick {
        state,
        ..Tick::default()
    };
    if c.level == Level::Off {
        return Ok(state("off"));
    }
    let policy = Policy::from_env();
    let (ed, pq) = keys::load(&c.keys, false)?;
    let own = hex::encode(ed.public_key().as_ref());
    let mut store = Store::open(&c.ledger, policy)?;
    let (evidence, refused) = load_results(&c.results, policy)?;
    let found = findings(&Registry::builtin(), "t2t", &evidence, &Reach::Local.rule())?;
    let models: Vec<ModelInfo> = c
        .models
        .iter()
        .map(|m| ModelInfo {
            cid: m.cid.clone(),
            name: m.name.clone(),
            licence: m.licence.clone(),
            hosted_api: false,
            rung: m.rung,
            vocabulary: m.vocabulary.clone(),
        })
        .collect();
    // Results of models that are not owned cannot be trained here.
    let owned = |cid: &str| models.iter().any(|m| m.cid == cid);
    let found: Vec<_> = found
        .into_iter()
        .filter(|f| owned(&f.a) && owned(&f.b))
        .collect();
    let mut believed = c.believe.clone();
    believed.insert(own.clone());
    let mut list = candidates(
        "t2t",
        &found,
        &models,
        &store.ledger,
        &Options {
            reach: Reach::Local,
            ladder: default_ladder(),
            demand: c.demand.clone(),
            operator_ok: false,
            believed,
        },
    )?;
    list.retain(|k| c.data.contains_key(&k.plan.axis));
    let group: Vec<Candidate> = pilot_group(&list, PILOTS).into_iter().cloned().collect();
    let base = Tick {
        plan: group.first().map(|k| k.plan.clone()),
        missing: found.iter().flat_map(|f| f.missing.clone()).collect(),
        refused_records: refused.len(),
        ..Tick::default()
    };
    let state = |state| {
        Ok(Tick {
            state,
            ..base.clone()
        })
    };
    if c.level == Level::Suggest {
        return state("suggested");
    }
    if c.require_ac_power && on_ac != Some(true) {
        return state(if on_ac.is_none() {
            "power_unknown"
        } else {
            "on_battery"
        });
    }
    // SECURITY: the larger of both counts, so neither a deleted file nor an unfinished lesson gives minutes back
    // (CWE-400). The file covers finished lessons too; the ledger also covers those from before the file existed.
    let log = DayLog::open(&c.ledger, now)?;
    let today = now();
    let spent = log.minutes(&today).max(minutes_today(&store, &own, &today));
    let left = u64::from(c.max_minutes_per_day).saturating_sub(spent);
    if left == 0 {
        return state("daily_budget_spent");
    }
    let Some(first) = group.first() else {
        return state("nothing_to_do");
    };

    let model = |cid: &str| {
        c.models
            .iter()
            .find(|m| m.cid == cid)
            .ok_or("model_not_listed")
    };
    let student = model(&first.plan.student.cid)?;
    // From here on the time counts, also when the step fails or is killed.
    counting(log, NOTE_EVERY, |failed| {
        let started = Instant::now();
        let stop = || {
            if failed.load(Ordering::Relaxed) {
                return Some("the minutes of today cannot be saved");
            }
            (started.elapsed().as_secs() >= left * 60).then_some("the daily time budget is spent")
        };
        // Between two long steps that cannot be stopped (hashing or loading a model).
        let go_on = || stop().map_or(Ok(()), |why| Err(why.to_string()));
        same_file(student)?;
        go_on()?;
        std::fs::create_dir_all(&c.adapters).map_err(|_| "the adapter folder cannot be created")?;
        // SECURITY: both growth caps and the free-space floor hold before anything is trained (CWE-400).
        let (base_params, extra) = adapter_params(&student.path, c.settings.rank)?;
        limits.check_planned(
            base_params.saturating_add(extra),
            // BF16, two bytes per value, and room for names and signatures.
            extra * 2 + (1 << 20),
            folder_bytes(&c.adapters)?,
            free_disk_bytes(&c.adapters),
        )?;
        let data = &c.data[&first.plan.axis];
        let train = |plan: &Plan, out: &Path, steps: usize| {
            let teacher = model(&plan.teacher.cid)?;
            go_on()?;
            same_file(teacher)?;
            go_on()?;
            distil_job(
                &DistilJob {
                    student: &student.path,
                    teacher: &teacher.path,
                    train: &data.train,
                    heldout: &data.heldout,
                    benchmark: Some(&data.benchmark),
                    out,
                    key: &c.adapter_key,
                },
                &DistilSettings {
                    // The signed plan names the mode.
                    mode: Some(plan.mode),
                    steps,
                    ..c.settings.clone()
                },
                c.max_resident_mb,
                &stop,
                progress,
            )
        };
        // Every plan is signed before its training starts, so an unfinished run leaves a trace as well.
        let mut plans = Vec::new();
        for k in &group {
            plans.push(store.append(&Body::Plan(k.plan.clone()), &now(), &ed, pq.as_ref())?);
        }
        let mut record = |i: usize, run: Run, adapter: Option<PathBuf>| -> Result<Tick, String> {
            let plan: &Plan = &group[i].plan;
            plan.fits(&run)?;
            let outcome = Outcome {
                plan_cid: plans[i].clone(),
                run: run.clone(),
            };
            let cid = store.append(&Body::Result(outcome), &now(), &ed, pq.as_ref())?;
            Ok(Tick {
                state: if run.kept { "kept" } else { "dropped" },
                plan: Some(plan.clone()),
                plan_cid: Some(plans[i].clone()),
                result_cid: Some(cid),
                adapter,
                answers: run.answers.as_ref().map(|a| a.verdict()),
                run: Some(run),
                ..base.clone()
            })
        };

        let mut best = Some(0);
        if group.len() > 1 {
            // The trial adapter only answers "who helps most". The ledger lock makes this name ours; a leftover of a killed
            // run goes first.
            let out = c.adapters.join(".pilot.nxu");
            let mut runs = Vec::new();
            for k in &group {
                let _ = std::fs::remove_file(&out);
                runs.push(train(&k.plan, &out, c.pilot_steps.min(c.settings.steps))?.run);
            }
            let _ = std::fs::remove_file(&out);
            best = best_pilot(&runs)?;
            // Teachers that lost are recorded as finished, so the next step does not start with them again.
            let mut last = None;
            for (i, mut run) in runs.into_iter().enumerate() {
                if Some(i) == best {
                    continue;
                }
                if run.kept {
                    run.kept = false;
                    run.adapter_cid = None;
                    run.reason = "pilot_lost".into();
                }
                last = Some(record(i, run, None)?);
            }
            if let (None, Some(t)) = (best, last) {
                return Ok(t);
            }
        }
        let i = best.unwrap_or(0);
        let out = c.adapters.join(format!("{}.nxu", plans[i]));
        let report = train(&group[i].plan, &out, c.settings.steps)?;
        let (run, largest_change) = (report.run, report.largest_change);
        let kept = run.kept.then_some(out);
        let done = record(i, run, kept.clone());
        if let (Err(_), Some(file)) = (&done, kept) {
            // SECURITY: an adapter nobody signed for must not stay behind and look like a kept one (NIST AU-10).
            let _ = std::fs::remove_file(file);
        }
        done.map(|t| Tick {
            largest_change,
            ..t
        })
    })?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(edit: impl Fn(&mut serde_json::Value)) -> Result<AutoConfig, String> {
        let mut v = serde_json::json!({
            "level": "local", "results": ["r"], "ledger": "l", "keys": "k", "adapters": "a", "adapter_key": "a.pk8",
            "models": [{"path": "m.gguf", "cid": "c", "name": "M", "licence": "mit"}],
            "data": {"math": {"train": "t", "heldout": "h", "benchmark": "b"}},
        });
        edit(&mut v);
        let d = std::env::temp_dir().join(format!(
            "distil-auto-{}-{}",
            std::process::id(),
            v.to_string().len()
        ));
        std::fs::write(&d, v.to_string()).unwrap();
        let c = load_config(&d);
        std::fs::remove_file(&d).unwrap();
        c
    }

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

    #[test]
    fn a_configuration_is_strict_and_off_by_default() {
        let c = config(|v| drop(v.as_object_mut().unwrap().remove("level"))).unwrap();
        assert_eq!(c.level, Level::Off);
        assert!(c.require_ac_power);
        let t = tick(
            &c,
            &GrowthLimits::default(),
            Some(true),
            &|| "2026-12-22T08:00:00Z".into(),
            &|_, _, _| {},
        );
        // Off touches nothing: the folders of this configuration do not exist.
        assert_eq!(t.unwrap().state, "off");
        assert!(!Path::new("l").exists() && !Path::new("k").exists());
        let bad: [fn(&mut serde_json::Value); 6] = [
            |v| v["level"] = "network".into(),
            |v| v["max_minutes_per_dya"] = 5.into(),
            |v| v["max_minutes_per_day"] = 0.into(),
            |v| v["settings"] = serde_json::json!({"rank": 0}),
            |v| v["settings"] = serde_json::json!({"rnak": 8}),
            |v| {
                drop(
                    v["data"]["math"]
                        .as_object_mut()
                        .unwrap()
                        .remove("benchmark"),
                )
            },
        ];
        for (i, f) in bad.iter().enumerate() {
            let e = config(f).err();
            assert!(e.is_some_and(|e| !e.contains("dya")), "case {i}");
        }
    }
}
