//! File: crates/nexus-runtime/src/lessons.rs
//!
//! Security summary: CWE-862, CWE-636, CWE-400, CWE-200, CWE-209, NIST AC-3, AU-2, SC-5 (details below).
//!
//! Purpose: autonomous distillation inside the runtime server (plan row DST-7). The step itself is `distil_auto::tick`;
//! this file decides when the server may take one, lets a running lesson wait while the server answers people, keeps the
//! last outcomes, stores a kept adapter as a switched-off generation of its model, and serves the two routes
//! `GET` and `POST /v1/nexus/training/lessons`.
//!
//! Inputs and trust boundaries: the configuration file of the local person (the same one as `nexus-runtime distil-auto`),
//! the activity counters of the server, and small JSON bodies over HTTP (UNTRUSTED). Outputs: status JSON without any
//! path, one changed key (`level`) in the configuration, ledger records and adapters written by the step.
//!
//! Security (CWE and NIST references):
//!  - NIST AC-3 / CWE-862: without a configuration file, or with the level `off`, nothing runs. HTTP can change the level
//!    and ask for a step; it can never name a model, a path or a limit. Changing needs the management token.
//!  - CWE-636: a configuration that is gone or broken counts as "off", also in the middle of a lesson.
//!  - CWE-400 / NIST SC-5: one training at a time in the whole server (shared with passive training); a lesson waits
//!    while requests are served; after an error there is no new try before the next UTC day unless the person asks.
//!  - CWE-200 / CWE-209: names and numbers only; an error text that could hold a path is replaced.
//!  - NIST AU-2: a level change is a security event.
//!
//! Dependencies: `distil_auto`, `passive_scheduler` (activity, the one-training latch), `adapter_generations`, tokio, axum.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::adapter_generations::{Source, Store};
use crate::distil_auto::{load_config, tick, AutoConfig, Level, Tick};
use crate::growth_limits::GrowthLimits;
use crate::passive_scheduler::PassiveRuntime;
use crate::served_model::ServedModel;

/// `NEXUS_DISTIL_AUTO` names the configuration file; else `distil-auto.json` in the per-user settings folder.
pub const ENV_CONFIG: &str = "NEXUS_DISTIL_AUTO";
/// Seconds between two looks at the configuration and the idle time.
const LOOK_SECONDS: u64 = 30;
/// Seconds before the next step when the last one trained nothing: scores do not change every minute.
const PAUSE_SECONDS: i64 = 900;
/// Seconds without a request before a waiting lesson goes on.
const QUIET_SECONDS: u64 = 3;
/// Outcomes kept for the status route.
const MAX_RECENT: usize = 16;

/// Where a running lesson is.
#[derive(Debug, Clone, Default, Serialize)]
struct Progress {
    phase: String,
    step: usize,
    of: usize,
    /// The lesson stands still because the server is answering requests.
    waiting: bool,
}

/// What the server knows about its lessons.
#[derive(Debug)]
pub struct Lessons {
    /// `None`: no place for the file is known, so nothing runs.
    pub config: Option<PathBuf>,
    /// The person asked for a step now.
    asked: AtomicBool,
    /// Unix time before which the loop does not look again by itself.
    not_before: AtomicI64,
    progress: Mutex<Option<Progress>>,
    recent: Mutex<VecDeque<Value>>,
    wake: tokio::sync::Notify,
}

/// Locks `m`; a panic elsewhere leaves the last value, which is still true.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether the loop takes a step now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Due {
    Yes,
    No,
}

/// The place of the configuration from the environment or the per-user default.
pub fn config_path() -> Option<PathBuf> {
    let named = std::env::var_os(ENV_CONFIG).filter(|p| !p.is_empty());
    named.map(PathBuf::from).or_else(|| {
        let dir = crate::growth_limits::default_policy_path()?;
        Some(dir.parent()?.join("distil-auto.json"))
    })
}

impl Lessons {
    /// With the configuration of [`config_path`].
    pub fn from_env() -> Self {
        Self::new(config_path())
    }

    /// With an explicit file; `None` switches lessons off (unit tests of the server).
    pub fn new(config: Option<PathBuf>) -> Self {
        Self {
            config,
            asked: AtomicBool::new(false),
            not_before: AtomicI64::new(0),
            progress: Mutex::new(None),
            recent: Mutex::new(VecDeque::new()),
            wake: tokio::sync::Notify::new(),
        }
    }

    /// The configuration, when there is a file. `Ok(None)` means that lessons were never set up.
    fn load(&self) -> Result<Option<AutoConfig>, String> {
        match &self.config {
            // A link or a folder counts as "there", so that `load_config` can refuse it.
            Some(p) if std::fs::symlink_metadata(p).is_ok() => load_config(p).map(Some),
            _ => Ok(None),
        }
    }

    /// Adds an outcome. The same outcome again only gets the new time, so that "nothing to do" every quarter of an
    /// hour does not push out the lessons.
    fn record(&self, v: Value) {
        let mut r = lock(&self.recent);
        if let Some(last) = r.back_mut() {
            let at = std::mem::replace(&mut last["at"], v["at"].clone());
            if *last == v {
                return;
            }
            last["at"] = at;
        }
        r.push_back(v);
        while r.len() > MAX_RECENT {
            r.pop_front();
        }
    }

    /// Whether a step is due: asked for, or the server has been idle long enough and the last step was long enough ago.
    fn due(&self, c: &AutoConfig, rt: &PassiveRuntime, now: i64) -> Due {
        if c.level == Level::Off {
            return Due::No;
        }
        if self.asked.swap(false, Ordering::SeqCst) {
            return Due::Yes;
        }
        let idle = rt.in_flight() == 0
            && rt.idle_secs(now) >= u64::from(c.idle_minutes).saturating_mul(60);
        if idle && now >= self.not_before.load(Ordering::SeqCst) {
            Due::Yes
        } else {
            Due::No
        }
    }

    /// Holds a lesson while the server serves requests. Called between two training steps.
    ///
    /// Returns the reason to stop when the person switched lessons off, or when the configuration is gone or broken.
    fn hold(&self, rt: &PassiveRuntime) -> Option<&'static str> {
        loop {
            // SECURITY: read again every time, so "off" ends a lesson within one step (AC-3, CWE-636).
            let on = matches!(self.load(), Ok(Some(c)) if c.level == Level::Local);
            if !on {
                return Some("switched_off");
            }
            // SECURITY: people come first; the processor is theirs while a request runs (CWE-400).
            let quiet =
                rt.in_flight() == 0 && rt.idle_secs(crate::nxu::unix_now()) >= QUIET_SECONDS;
            if let Some(p) = lock(&self.progress).as_mut() {
                p.waiting = !quiet;
            }
            if quiet {
                return None;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// Takes one step when one is due. Blocking: a lesson takes minutes to hours.
    ///
    /// Returns the outcome for the status list, or `None` when nothing was due or another training runs.
    pub fn step(
        &self,
        rt: &PassiveRuntime,
        limits: &Result<GrowthLimits, String>,
        models_dir: &Path,
        on_ac: Option<bool>,
    ) -> Option<Value> {
        let now = crate::nxu::unix_now();
        let c = match self.load() {
            Ok(c) => c?,
            Err(e) => {
                // Said once a day, not every half minute.
                if now < self.not_before.load(Ordering::SeqCst) {
                    return None;
                }
                self.not_before.store(next_day(now), Ordering::SeqCst);
                return Some(json!({"at": now, "state": "failed", "reason": public(&e)}));
            }
        };
        if self.due(&c, rt, now) == Due::No {
            return None;
        }
        // SECURITY: one training at a time in this server, passive training included (CWE-400).
        let _running = rt.begin()?;
        let limits = match limits {
            Ok(l) => l,
            // SECURITY: unknown limits mean no training (CWE-636).
            Err(_) => {
                self.not_before.store(next_day(now), Ordering::SeqCst);
                return Some(
                    json!({"at": now, "state": "failed", "reason": "growth_limits_invalid"}),
                );
            }
        };
        *lock(&self.progress) = Some(Progress::default());
        let done = tick(
            &c,
            limits,
            on_ac,
            &nexus_share::publish::now_utc,
            &|| self.hold(rt),
            &|phase, step, of| {
                *lock(&self.progress) = Some(Progress {
                    phase: phase.to_string(),
                    step,
                    of,
                    waiting: false,
                });
            },
        );
        *lock(&self.progress) = None;
        let end = crate::nxu::unix_now();
        Some(match done {
            Ok(t) => {
                // A finished lesson may be followed by the next one at once; the daily minutes end the row.
                let trained = matches!(t.state, "kept" | "dropped");
                let pause = if trained { 0 } else { PAUSE_SECONDS };
                self.not_before.store(end + pause, Ordering::SeqCst);
                let stored = t.adapter.as_deref().map(|a| {
                    let student = t.plan.as_ref().map(|p| p.student.cid.as_str());
                    let path = c.models.iter().find(|m| Some(m.cid.as_str()) == student);
                    path.ok_or_else(|| "model_not_listed".to_string())
                        .and_then(|m| store_generation(models_dir, &m.path, a, limits, end))
                });
                view(&t, end, stored)
            }
            Err(e) => {
                // SECURITY: a broken setup must not train or sign again and again (CWE-400). Another program at the same
                // ledger is no broken setup.
                let again = match e.as_str() {
                    "ledger_in_use" => end + PAUSE_SECONDS,
                    _ => next_day(end),
                };
                self.not_before.store(again, Ordering::SeqCst);
                json!({"at": end, "state": "failed", "reason": public(&e)})
            }
        })
    }

    /// The status for `GET`.
    fn status(&self, rt: &PassiveRuntime) -> Value {
        let now = crate::nxu::unix_now();
        let mut v = json!({
            "ok": true, "configured": false, "level": Level::Off,
            "loop_enabled": rt.loop_enabled, "running": lock(&self.progress).clone(),
            "idle_seconds": rt.idle_secs(now), "on_ac_power": crate::passive_train::on_ac_power(),
            "recent": lock(&self.recent).iter().rev().collect::<Vec<_>>(),
            "sharing": crate::distil_swarm::status(),
        });
        match self.load() {
            Ok(None) => {}
            Err(e) => {
                v["ok"] = false.into();
                v["configured"] = true.into();
                v["error"] = public(&e).into();
            }
            Ok(Some(c)) => {
                v["configured"] = true.into();
                v["level"] = json!(c.level);
                v["idle_minutes"] = c.idle_minutes.into();
                v["require_ac_power"] = c.require_ac_power.into();
                v["max_minutes_per_day"] = c.max_minutes_per_day.into();
                // SECURITY: names, never the paths beside them (CWE-200).
                let models = c
                    .models
                    .iter()
                    .map(|m| json!({"cid": m.cid, "name": m.name}));
                v["models"] = models.collect();
                v["skills"] = json!(c.data.keys().collect::<Vec<_>>());
            }
        }
        v
    }

    /// Writes the level into the configuration and leaves everything else in it alone.
    ///
    /// # Errors
    /// `not_set_up`, the text of [`load_config`], or a fixed text when the file cannot be written.
    fn set_level(&self, level: Level) -> Result<(), String> {
        // The whole file has to be right before anything in it is changed.
        self.load()?.ok_or("not_set_up")?;
        let path = self.config.as_deref().ok_or("not_set_up")?;
        let text = crate::passive_train::read_small(path, "lessons")?.ok_or("not_set_up")?;
        let mut v: Value =
            serde_json::from_str(&text).map_err(|_| "the configuration cannot be read")?;
        v["level"] = json!(level);
        let body =
            serde_json::to_string_pretty(&v).map_err(|_| "the configuration cannot be written")?;
        crate::passive_train::write_atomic(path, &(body + "\n"), "lessons")
    }
}

/// Unix time of the next UTC midnight.
fn next_day(now: i64) -> i64 {
    (now.div_euclid(86_400) + 1) * 86_400
}

/// An error text for the window: the step's own fixed texts, or one word when the text could hold a path.
pub(crate) fn public(e: &str) -> String {
    // SECURITY: a file name of the person never leaves through the status route (CWE-200, CWE-209).
    let plain = e.len() <= 160
        && e.chars()
            .all(|c| c.is_ascii_alphanumeric() || " ,.;:_()'-%=".contains(c))
        && !e.contains(":\\");
    if plain { e } else { "lesson_failed" }.to_string()
}

/// A finished step in names and numbers.
fn view(t: &Tick, at: i64, stored: Option<Result<(String, String), String>>) -> Value {
    let mut v = json!({
        "at": at, "state": t.state, "refused_records": t.refused_records, "missing": t.missing,
        "result_cid": t.result_cid, "answers": t.answers, "largest_change": t.largest_change, "demand_file": t.demand_file,
    });
    if let Some(p) = &t.plan {
        v["teacher"] = json!(p.teacher.name);
        v["student"] = json!(p.student.name);
        v["skill"] = json!(p.axis);
        v["lead_micro"] = json!(p.gain_micro);
    }
    if let Some(r) = &t.run {
        v["reason"] = json!(r.reason);
        v["loss_micro"] = json!([r.loss_before_micro, r.loss_after_micro]);
        v["minutes"] = json!(r.wall_ms.div_ceil(60_000));
    }
    match stored {
        Some(Ok((model, id))) => v["generation"] = json!({"model": model, "update_id": id}),
        Some(Err(e)) => v["not_stored"] = json!(public(&e)),
        None => {}
    }
    v
}

/// Stores a kept adapter as a generation of the model the server knows the student by, **switched off**. Returns the
/// model's name and the update id.
///
/// # Errors
/// `not_served` when the server does not list that file, else the reason of the store.
///
/// # Security
/// The store runs the full update verifier against the model file and applies the growth limits (CWE-345, CWE-400). The
/// person switches the adapter on, never this program (NIST AC-3).
pub(crate) fn store_generation(
    models_dir: &Path,
    student: &Path,
    adapter: &Path,
    limits: &GrowthLimits,
    now: i64,
) -> Result<(String, String), String> {
    let want = std::fs::canonicalize(student).map_err(|_| "not_served")?;
    let is_it = |m: &ServedModel| std::fs::canonicalize(m.path()).is_ok_and(|p| p == want);
    let stem = student.file_stem().and_then(|s| s.to_str());
    let by_stem = stem.and_then(|s| Some((s.to_string(), ServedModel::find(models_dir, s).ok()?)));
    let (name, served) = by_stem
        .filter(|(_, m)| is_it(m))
        .or_else(|| {
            let list = crate::direct_load::list_direct_models(models_dir);
            let mut all = list
                .into_iter()
                .map(|m| (m.name.clone(), ServedModel::Direct(m)));
            all.find(|(_, m)| is_it(m))
        })
        .ok_or("not_served")?;
    let bytes = crate::nxu::read_update_file(adapter, crate::nxu::DEFAULT_MAX_UPDATE_BYTES)
        .map_err(|r| r.code().to_string())?;
    let file = served.open(models_dir).map_err(|_| "model_unreadable")?;
    let base = crate::lora_overlay::NexusBase::new(&file, served.identity(models_dir)?);
    let store = Store::for_models_dir(models_dir);
    let g = store.add(&name, &base, &bytes, Source::Job, false, limits, now)?;
    Ok((name, g.update_id))
}

/// The loop of the server. Never returns; without a configuration it only looks for one.
pub async fn run_loop(state: Arc<crate::server::RuntimeAppState>) {
    let (rt, lessons) = (Arc::clone(&state.passive), Arc::clone(&state.lessons));
    // One switch for all background training of the server (`NEXUS_PASSIVE_SCHEDULER=0`).
    if !rt.loop_enabled || lessons.config.is_none() {
        return;
    }
    let mut every = tokio::time::interval(Duration::from_secs(LOOK_SECONDS));
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = every.tick() => {}
            () = lessons.wake.notified() => {}
        }
        let limits = state.growth_limits.read().await.clone();
        // DRV-15: adapters and records are written under the drive safeguards of the person's settings.
        let writes = state.safeguards.read().await.drive_write_config();
        let (rt, l, dir) = (
            Arc::clone(&rt),
            Arc::clone(&lessons),
            state.models_dir.clone(),
        );
        let done = tokio::task::spawn_blocking(move || {
            // A setting that the guard refuses means no training (fail closed), as in passive training.
            let guard = nexus_ollama::write_guard::WriteGuard::new(writes).ok()?;
            let _scope = nexus_ollama::write_guard::enter_scope(Arc::new(guard));
            l.step(&rt, &limits, &dir, crate::passive_train::on_ac_power())
        })
        .await;
        if let Ok(Some(v)) = done {
            lessons.record(v);
        }
        // A lesson that panicked must not look as if it still ran.
        *lock(&lessons.progress) = None;
    }
}

/// `GET /v1/nexus/training/lessons`: level, limits, model names, the running lesson and the last outcomes.
pub async fn handle_get(State(state): State<Arc<crate::server::RuntimeAppState>>) -> Json<Value> {
    let v = tokio::task::spawn_blocking(move || state.lessons.status(&state.passive)).await;
    Json(v.unwrap_or_else(|_| json!({"ok": false, "error": "internal"})))
}

/// Body of `POST /v1/nexus/training/lessons`: a new level, or one step now. Exactly one of the two.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    level: Option<Level>,
    #[serde(default)]
    run: bool,
}

/// `POST /v1/nexus/training/lessons` (management token): changes the level, or asks for one step now.
///
/// # Security
/// Models, row files, limits and folders can only be changed in the file, never over HTTP (CWE-22, NIST AC-6). "Now"
/// skips the idle time only; power, daily minutes, growth limits and every check of the step stay.
pub async fn handle_post(
    State(state): State<Arc<crate::server::RuntimeAppState>>,
    Json(req): Json<Change>,
) -> Response {
    let refuse = |code: StatusCode, e: &str| {
        (code, Json(json!({"ok": false, "error": public(e)}))).into_response()
    };
    let l = Arc::clone(&state.lessons);
    match (req.level, req.run) {
        (Some(level), false) => {
            let done = tokio::task::spawn_blocking(move || l.set_level(level)).await;
            match done.unwrap_or_else(|_| Err("internal".into())) {
                Err(e) if e == "not_set_up" => refuse(StatusCode::CONFLICT, &e),
                Err(e) => refuse(StatusCode::UNPROCESSABLE_ENTITY, &e),
                Ok(()) => {
                    let word = match level {
                        Level::Off => "level-off",
                        Level::Suggest => "level-suggest",
                        Level::Local => "level-local",
                    };
                    crate::security_events::record(
                        crate::security_events::EventKind::ExposureChange,
                        "lessons",
                        word,
                        "",
                    );
                    // A new level is a fresh start after an error.
                    state.lessons.not_before.store(0, Ordering::SeqCst);
                    Json(json!({"ok": true, "level": level})).into_response()
                }
            }
        }
        (None, true) => {
            if !state.passive.loop_enabled {
                return refuse(StatusCode::CONFLICT, "background_training_disabled");
            }
            let loaded = tokio::task::spawn_blocking(move || l.load()).await;
            match loaded.unwrap_or_else(|_| Err("internal".into())) {
                Err(e) => refuse(StatusCode::UNPROCESSABLE_ENTITY, &e),
                Ok(None) => refuse(StatusCode::CONFLICT, "not_set_up"),
                Ok(Some(c)) if c.level == Level::Off => {
                    refuse(StatusCode::CONFLICT, "switched_off")
                }
                Ok(Some(_)) if state.passive.is_running() => {
                    refuse(StatusCode::CONFLICT, "training_already_running")
                }
                Ok(Some(_)) => {
                    state.lessons.asked.store(true, Ordering::SeqCst);
                    state.lessons.wake.notify_one();
                    (
                        StatusCode::ACCEPTED,
                        Json(json!({"ok": true, "started": true})),
                    )
                        .into_response()
                }
            }
        }
        _ => refuse(StatusCode::BAD_REQUEST, "give level or run, not both"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);
    impl Dir {
        fn new(tag: &str) -> Self {
            let d =
                std::env::temp_dir().join(format!("nexus-lessons-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Dir(d)
        }
        /// A configuration whose files do not exist.
        fn lessons(&self, level: &str) -> Lessons {
            let at = |n: &str| self.0.join(n);
            let v = json!({
                "level": level, "results": [at("scores")], "ledger": at("l"), "keys": at("k"), "adapters": at("a"),
                "adapter_key": at("a.pk8"), "idle_minutes": 5,
                "models": [{"path": at("secret-name.gguf"), "cid": "c", "name": "M", "licence": "mit"}],
                "data": {"math": {"train": at("t"), "heldout": at("h"), "benchmark": at("b")}},
            });
            std::fs::write(at("auto.json"), v.to_string()).unwrap();
            Lessons::new(Some(at("auto.json")))
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_step_is_due_only_when_switched_on_and_idle_or_asked_for() {
        let d = Dir::new("due");
        let rt = PassiveRuntime::disabled();
        let now = crate::nxu::unix_now();
        let off = d.lessons("off");
        off.asked.store(true, Ordering::SeqCst);
        let c = off.load().unwrap().unwrap();
        assert_eq!(
            off.due(&c, &rt, now + 9999),
            Due::No,
            "off is off, also when asked"
        );
        let l = d.lessons("suggest");
        let c = l.load().unwrap().unwrap();
        assert_eq!(
            l.due(&c, &rt, now + 200),
            Due::No,
            "not idle for five minutes"
        );
        assert_eq!(l.due(&c, &rt, now + 400), Due::Yes);
        l.not_before.store(now + 500, Ordering::SeqCst);
        assert_eq!(l.due(&c, &rt, now + 400), Due::No, "looked a moment ago");
        l.asked.store(true, Ordering::SeqCst);
        assert_eq!(l.due(&c, &rt, now), Due::Yes);
        assert_eq!(l.due(&c, &rt, now), Due::No, "asking counts once");
    }

    #[test]
    fn switching_off_or_a_broken_file_ends_a_lesson() {
        let d = Dir::new("hold");
        let rt = PassiveRuntime::disabled();
        rt.quiet_since(0);
        let l = d.lessons("local");
        assert_eq!(l.hold(&rt), None);
        // Somebody just asked something: the lesson waits until it is quiet again.
        let t = std::time::Instant::now();
        rt.quiet_since(crate::nxu::unix_now());
        assert_eq!(l.hold(&rt), None);
        assert!(t.elapsed() >= Duration::from_secs(QUIET_SECONDS - 1));
        l.set_level(Level::Off).unwrap();
        assert_eq!(l.hold(&rt), Some("switched_off"));
        l.set_level(Level::Local).unwrap();
        assert_eq!(l.hold(&rt), None);
        std::fs::write(l.config.as_ref().unwrap(), "{").unwrap();
        assert_eq!(l.hold(&rt), Some("switched_off"));
        assert!(
            l.set_level(Level::Local).is_err(),
            "a broken file is not rewritten"
        );
        std::fs::remove_file(l.config.as_ref().unwrap()).unwrap();
        assert_eq!(l.hold(&rt), Some("switched_off"));
        assert_eq!(l.set_level(Level::Local).unwrap_err(), "not_set_up");
    }

    #[test]
    fn a_failed_step_waits_for_the_next_day_and_names_no_path() {
        let d = Dir::new("fail");
        let rt = PassiveRuntime::disabled();
        let l = d.lessons("suggest");
        let step = |limits: &Result<GrowthLimits, String>| l.step(&rt, limits, &d.0, Some(true));
        assert!(step(&Ok(GrowthLimits::default())).is_none(), "not idle");
        // One training at a time.
        l.asked.store(true, Ordering::SeqCst);
        let other = rt.begin().unwrap();
        assert!(step(&Ok(GrowthLimits::default())).is_none());
        drop(other);
        l.asked.store(true, Ordering::SeqCst);
        let v = step(&Err("broken".into())).unwrap();
        assert_eq!(v["reason"], "growth_limits_invalid");
        let now = crate::nxu::unix_now();
        assert!(l.not_before.load(Ordering::SeqCst) > now);
        l.asked.store(true, Ordering::SeqCst);
        // The ledger is a file, not a folder.
        std::fs::write(d.0.join("l"), "x").unwrap();
        let v = step(&Ok(GrowthLimits::default())).unwrap();
        assert_eq!(v["state"], "failed", "{v}");
        l.record(v.clone());
        // The same outcome again is one line with the new time.
        let mut later = v.clone();
        later["at"] = json!(now + 900);
        l.record(later.clone());
        assert_eq!(*lock(&l.recent), [later]);
        l.record(json!({"at": now + 901, "state": "suggested"}));
        assert_eq!(lock(&l.recent).len(), 2);
        let s = l.status(&rt).to_string();
        assert!(
            !s.contains("secret-name") && !s.contains("nexus-lessons"),
            "{s}"
        );
        assert!(!rt.is_running());
    }

    #[test]
    fn texts_with_paths_are_replaced() {
        assert_eq!(
            public("the daily time budget is spent"),
            "the daily time budget is spent"
        );
        for e in [
            "cannot open /home/me/x",
            "C:\\Users\\me",
            "a\nb",
            &"x".repeat(300),
        ] {
            assert_eq!(public(e), "lesson_failed");
        }
    }
}
