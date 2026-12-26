//! File: crates/nexus-runtime/src/distil_auto.rs
//!
//! Purpose: one autonomous distillation step on this machine (plan row DST-7, docs/roadmap/
//! AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md section 8): read signed benchmark results, find the pair that is worth
//! most, sign a plan, try several teachers briefly when there are several, train, keep or drop, and sign the result.
//! `nexus-runtime distil-auto` runs it once or on a timer, the server while it is idle (`lessons.rs`).
//!
//! Inputs: a configuration file written by the local person (trusted), benchmark and ledger records (UNTRUSTED until
//! verified), row files (untrusted text). Outputs: ledger records and signed adapters, which stay switched off.
//!
//! Security (CWE and NIST references):
//!  - NIST AC-3 / CWE-636: the default level is `off`; unknown power state, licence or free space means no training.
//!  - CWE-400 / NIST SC-5: daily minutes, parameter cap, storage cap and free-space floor; one step at a time, because the
//!    ledger folder is locked while a step runs. The minutes are written to a file while a lesson runs (`day_log`), so
//!    a lesson that is stopped, fails or is killed counts too.
//!  - CWE-345: a model file whose content id differs from the benchmarked one never trains; training rows are always
//!    compared with the benchmark.
//!  - NIST AU-10: a signed plan exists before training starts, and dropped runs are recorded too.
//!
//! Dependencies: `distil_job`, `growth_limits`, `passive_train` (power state), `nexus-distil` (choice, ledger).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Instant;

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

use crate::day_log::{counting, minutes_spent, DayLog, NOTE_EVERY};
use crate::distil_job::{distil_job, DistilJob, DistilSettings};
use crate::distil_resume::needs_new_folder;
use crate::growth_limits::{free_disk_bytes, GrowthLimits};

/// Largest configuration file.
const MAX_CONFIG: u64 = 1 << 20;
/// Teachers tried before the full run (plan DST-D3).
const PILOTS: usize = 3;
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
fn default_idle() -> u32 {
    10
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
    /// The answer of a gateway's `GET /v1/training/demand`, saved by `p2pai train demand`. `demand` goes first.
    #[serde(default)]
    pub demand_file: Option<PathBuf>,
    /// Other signers whose finished runs count as done.
    #[serde(default)]
    pub believe: BTreeSet<String>,
    #[serde(default = "yes")]
    pub require_ac_power: bool,
    #[serde(default = "default_minutes")]
    pub max_minutes_per_day: u32,
    /// Minutes without a request before the server starts a step by itself. The command `distil-auto` does not use it.
    #[serde(default = "default_idle")]
    pub idle_minutes: u32,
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
    let c: AutoConfig = read_config(path)?;
    c.settings.validate()?;
    if !(1..=1440).contains(&c.max_minutes_per_day) || c.pilot_steps == 0 || c.idle_minutes > 1440 {
        return Err(
            "max_minutes_per_day must be 1..=1440, idle_minutes 0..=1440 and pilot_steps above 0"
                .into(),
        );
    }
    Ok(c)
}

/// Reads a configuration file of any shape; the caller checks the values.
///
/// # Errors
/// A fixed text; the parser's message is not repeated because it can quote the file (CWE-209).
pub(crate) fn read_config<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, String> {
    let m = std::fs::symlink_metadata(path).map_err(|_| "the configuration cannot be read")?;
    if !m.is_file() || m.len() > MAX_CONFIG {
        return Err("the configuration is a link, not a file, or too large".into());
    }
    let text = std::fs::read_to_string(path).map_err(|_| "the configuration cannot be read")?;
    serde_json::from_str(&text).map_err(|e| {
        format!(
            "the configuration has an unknown or wrong field near line {}",
            e.line()
        )
    })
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
    /// `used`, or `unusable`: then the skills are ordered without the gateway's numbers. Absent without such a file.
    pub demand_file: Option<&'static str>,
}

/// Shares of the work per skill: the person's own numbers first, then the gateway's file.
fn demand(c: &AutoConfig) -> (BTreeMap<String, f64>, Option<&'static str>) {
    let Some(path) = &c.demand_file else {
        return (c.demand.clone(), None);
    };
    let read = crate::passive_train::read_small(path, "demand").and_then(|t| {
        nexus_distil::demand::shares(t.unwrap_or_default().as_bytes(), c.data.keys())
    });
    // The file only changes the order of lessons, so a missing or half-written one is reported and does not stop them.
    let Ok(mut all) = read else {
        return (c.demand.clone(), Some("unusable"));
    };
    all.extend(c.demand.clone());
    (all, Some("used"))
}

/// Checks that the file at `path` has the content id `cid` (the file that was benchmarked, or that a job names), and
/// returns its size.
pub(crate) fn same_file(path: &Path, cid: &str) -> Result<u64, String> {
    let f = std::fs::File::open(path).map_err(|_| "a model file cannot be read")?;
    let built = add_file(f, &mut NullSink)?;
    // SECURITY: scores belong to one exact file; another file under the same name proves nothing (CWE-345).
    if built.cid.to_string() != cid {
        return Err("a model file is not the one that was benchmarked".into());
    }
    Ok(built.filesize)
}

/// Bytes of the files directly in `dir`.
pub(crate) fn folder_bytes(dir: &Path) -> Result<u64, String> {
    let list = std::fs::read_dir(dir).map_err(|_| "the adapter folder cannot be read")?;
    Ok(list
        .filter_map(|e| e.ok()?.metadata().ok())
        .filter(std::fs::Metadata::is_file)
        .map(|m| m.len())
        .sum())
}

/// Upper bound of an adapter's parameters: every projection of every layer at the full rank.
pub(crate) fn adapter_params(path: &Path, rank: usize) -> Result<(u64, u64), String> {
    let e = crate::NexusEngine::load(path, None).map_err(|e| e.to_string())?;
    let base = crate::lora_overlay::NexusBase::new(e.file(), String::new()).param_count();
    Ok((base, adapter_bound(&e, rank)))
}

/// The bound of [`adapter_params`] for a model that is already loaded.
pub(crate) fn adapter_bound(e: &crate::NexusEngine, rank: usize) -> u64 {
    let a = &e.manifest().architecture;
    let (h, m) = (a.hidden_size as u64, a.intermediate_size as u64);
    // Four attention and three feed-forward projections.
    let per_layer = 4 * 2 * h + 3 * (h + m);
    per_layer * rank as u64 * e.manifest().layers.len() as u64
}

/// Runs one step.
///
/// * `on_ac` - mains power, `None` when unknown.
/// * `now` - the current UTC time as in records; asked again for every record, because training takes hours.
/// * `hold` - asked between two training steps. It may block, for example while the server answers people, and ends the
///   lesson when it gives a reason. Waiting counts as time of the day, because the models stay in memory.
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
    hold: &dyn Fn() -> Option<&'static str>,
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
    let (demand, demand_file) = demand(c);
    let mut list = candidates(
        "t2t",
        &found,
        &models,
        &store.ledger,
        &Options {
            reach: Reach::Local,
            ladder: default_ladder(),
            demand,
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
        demand_file,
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
    let log = DayLog::open(&c.ledger, now)?;
    let spent = minutes_spent(&log, &store, &own, &now());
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
    // What a lesson has finished, so that one the limits end goes on the next time (DST-17). The ledger lock makes it ours.
    let unfinished = c.ledger.join(".unfinished");
    // From here on the time counts, also when the step fails or is killed.
    let done = counting(log, NOTE_EVERY, |failed| {
        let started = Instant::now();
        let stop = || {
            if failed.load(Ordering::Relaxed) {
                return Some("the minutes of today cannot be saved");
            }
            // First the wait, then the clock, so that a long wait cannot run over the limit.
            hold().or_else(|| {
                (started.elapsed().as_secs() >= left * 60)
                    .then_some("the daily time budget is spent")
            })
        };
        // Between two long steps that cannot be stopped (hashing or loading a model).
        let go_on = || stop().map_or(Ok(()), |why| Err(why.to_string()));
        same_file(&student.path, &student.cid)?;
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
        let train = |i: usize, out: &Path, steps: usize, check_answers: usize| {
            let plan: &Plan = &group[i].plan;
            let saved = unfinished.join(format!("{i}-{steps}"));
            let teacher = model(&plan.teacher.cid)?;
            go_on()?;
            same_file(&teacher.path, &teacher.cid)?;
            go_on()?;
            let job = || {
                distil_job(
                    &DistilJob {
                        student: &student.path,
                        teacher: &teacher.path,
                        train: &data.train,
                        heldout: &data.heldout,
                        benchmark: Some(&data.benchmark),
                        out,
                        key: &c.adapter_key,
                        checkpoint: Some(&saved),
                    },
                    &DistilSettings {
                        // The signed plan names the mode.
                        mode: Some(plan.mode),
                        steps,
                        check_answers,
                        ..c.settings.clone()
                    },
                    c.max_resident_mb,
                    &stop,
                    progress,
                )
            };
            match job() {
                // Left by a lesson that was chosen earlier, with other models, rows or settings.
                Err(e) if needs_new_folder(&e) => {
                    std::fs::remove_dir_all(&saved)
                        .map_err(|_| "the folder of an unfinished lesson cannot be removed")?;
                    job()
                }
                r => r,
            }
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
            for k in 0..group.len() {
                let _ = std::fs::remove_file(&out);
                // Trials are compared by their loss; only the lesson itself is worth the time of the answers.
                runs.push(train(k, &out, c.pilot_steps.min(c.settings.steps), 0)?.run);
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
        let s = &c.settings;
        let report = train(i, &out, s.steps, s.check_answers)?;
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
    })?;
    if done.is_ok() {
        // SECURITY: it holds training text and is of no more use (CWE-459).
        let _ = std::fs::remove_dir_all(&unfinished);
    }
    done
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
            &|| None,
            &|_, _, _| {},
        );
        // Off touches nothing: the folders of this configuration do not exist.
        assert_eq!(t.unwrap().state, "off");
        assert!(!Path::new("l").exists() && !Path::new("k").exists());
        let bad: [fn(&mut serde_json::Value); 7] = [
            |v| v["idle_minutes"] = 1441.into(),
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
