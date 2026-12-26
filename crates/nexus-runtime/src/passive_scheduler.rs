// =============================================================================
// File: crates/nexus-runtime/src/passive_scheduler.rs
// Purpose: The background loop of passive training inside the runtime server
//          (roadmap NT-03b, design docs/architecture/network-training-design.md
//          section 4.1). It tracks server activity (requests in flight, time of
//          the last request), and once a minute asks `passive_train::gate`
//          whether one enabled model may train now; if so it runs
//          `passive_train::run_once` on a blocking thread. It also keeps the
//          last 32 outcomes for `GET /v1/nexus/training/runs`.
// Inputs:  Every HTTP request (only counted, never read), the passive policy
//          file, the server's growth limits, the update signing key.
// Outputs: Outcome records (stable codes and measured numbers only; no paths,
//          no data), generations written by `passive_train`.
// Trust boundary: the policy file is local user input (validated by
//          `passive_train::load_policy`); HTTP callers cannot add models or
//          paths, only toggle an existing entry through a management route.
// Security controls:
//   - Deny by default (NIST AC-3): an empty policy does nothing; the loop can
//     also be switched off with `NEXUS_PASSIVE_SCHEDULER=0`.
//   - Resource limits (CWE-400, NIST SC-5): at most one run at a time
//     (`running` latch), one model per tick, training never starts while a
//     request is in flight; the growth limits and daily budget are enforced
//     by `run_once`; a broken growth limits policy blocks every run
//     (fail closed, CWE-636).
//   - CWE-532 / CWE-209: outcome records hold codes and numbers, never paths
//     or dataset contents.
// Dependencies: tokio (already in the tree), `passive_train`,
//          `growth_limits`, `media_signing`, `nxu`. No new crate.
// =============================================================================

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;

use crate::growth_limits::GrowthLimits;
use crate::passive_train::{self as pt, Gate, GateInputs};

/// Default seconds between ticks of the loop.
pub const TICK_SECONDS: u64 = 60;
/// `NEXUS_PASSIVE_TICK_SECONDS` overrides the tick (5 to 3600; other values
/// fall back to the default).
pub const ENV_TICK: &str = "NEXUS_PASSIVE_TICK_SECONDS";

/// The tick interval in seconds (bounded, CWE-400: no busy loop).
pub fn tick_seconds() -> u64 {
    std::env::var(ENV_TICK)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| (5..=3600).contains(v))
        .unwrap_or(TICK_SECONDS)
}
/// Outcomes kept for the runs route.
const MAX_RECENT: usize = 32;
/// `NEXUS_PASSIVE_SCHEDULER=0` turns the loop off.
pub const ENV_SWITCH: &str = "NEXUS_PASSIVE_SCHEDULER";

/// Activity tracking and scheduler state shared by the server.
#[derive(Debug)]
pub struct PassiveRuntime {
    in_flight: AtomicUsize,
    last_activity: AtomicI64,
    running: AtomicBool,
    recent: Mutex<VecDeque<serde_json::Value>>,
    /// Policy file (`None` = no location: the loop does nothing).
    pub policy_path: Option<PathBuf>,
    /// State root for generations.
    pub state_dir: Option<PathBuf>,
    /// Signing key file.
    pub key_path: Option<PathBuf>,
    /// Whether the loop is allowed to start (env switch).
    pub loop_enabled: bool,
}

impl PassiveRuntime {
    /// From the environment and the per-user defaults.
    pub fn from_env() -> Self {
        let policy_path = pt::default_policy_path();
        let state_dir = policy_path.as_deref().map(pt::default_state_dir);
        Self::new(
            policy_path,
            state_dir,
            crate::nxu::default_key_path(),
            std::env::var(ENV_SWITCH)
                .map(|v| v.trim() != "0")
                .unwrap_or(true),
        )
    }

    /// With explicit locations (tests and embedding).
    pub fn new(
        policy_path: Option<PathBuf>,
        state_dir: Option<PathBuf>,
        key_path: Option<PathBuf>,
        loop_enabled: bool,
    ) -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
            last_activity: AtomicI64::new(crate::nxu::unix_now()),
            running: AtomicBool::new(false),
            recent: Mutex::new(VecDeque::new()),
            policy_path,
            state_dir,
            key_path,
            loop_enabled,
        }
    }

    /// No files, loop off (unit tests of the server never touch the user's files).
    pub fn disabled() -> Self {
        Self::new(None, None, None, false)
    }

    /// Requests being served now.
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }

    /// Seconds since the last request started or ended.
    pub fn idle_secs(&self, now: i64) -> u64 {
        now.saturating_sub(self.last_activity.load(Ordering::SeqCst))
            .max(0) as u64
    }

    /// Whether a run is in progress.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Claims the server's one place for background training, for passive training and for lessons (`lessons.rs`).
    /// `None` while another one runs. The place is free again when the value is dropped, also after a panic.
    ///
    /// SECURITY: one training at a time (CWE-400).
    pub fn begin(&self) -> Option<Running<'_>> {
        (!self.running.swap(true, Ordering::SeqCst)).then_some(Running(&self.running))
    }

    /// Sets the time of the last request (tests).
    #[cfg(test)]
    pub(crate) fn quiet_since(&self, at: i64) {
        self.last_activity.store(at, Ordering::SeqCst);
    }

    fn touch(&self) {
        self.last_activity
            .store(crate::nxu::unix_now(), Ordering::SeqCst);
    }

    /// Adds an outcome record (bounded ring).
    pub fn record(&self, v: serde_json::Value) {
        let mut r = self.recent.lock().unwrap_or_else(|p| p.into_inner());
        if r.len() >= MAX_RECENT {
            r.pop_front();
        }
        r.push_back(v);
    }

    /// Outcomes, oldest first.
    pub fn recent(&self) -> Vec<serde_json::Value> {
        self.recent
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .cloned()
            .collect()
    }
}

/// The place claimed by [`PassiveRuntime::begin`].
#[derive(Debug)]
pub struct Running<'a>(&'a AtomicBool);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Counts requests for the idle gate. The training read routes and `/health`
/// are not counted, so a dashboard polling them does not keep training off.
pub async fn activity_middleware(
    State(rt): State<Arc<PassiveRuntime>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let counted = !(path == "/health" || path.starts_with("/v1/nexus/training/"));
    if !counted {
        return next.run(req).await;
    }
    rt.in_flight.fetch_add(1, Ordering::SeqCst);
    rt.touch();
    // SECURITY: the guard decrements even if the handler panics or the client
    // disconnects, so the count cannot stick and block or unblock training wrongly.
    struct Done<'a>(&'a PassiveRuntime);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
            self.0.touch();
        }
    }
    let _done = Done(&rt);
    next.run(req).await
}

/// One tick: picks the first model whose gate says `Run` and runs it.
/// Returns the outcome record, or `None` when nothing was due.
///
/// Synchronous (call it on a blocking thread). `limits` is the server's
/// growth limits: an `Err` blocks every run (fail closed).
pub fn tick(
    rt: &PassiveRuntime,
    limits: &Result<GrowthLimits, String>,
    now: i64,
    on_ac: Option<bool>,
) -> Option<serde_json::Value> {
    let (Some(policy_path), Some(state_dir)) = (&rt.policy_path, &rt.state_dir) else {
        return None;
    };
    let policy = match pt::load_policy(policy_path) {
        Ok(p) => p,
        Err(_) => {
            return Some(
                serde_json::json!({"at": now, "outcome": "skipped", "reason": "policy_invalid"}),
            )
        }
    };
    if !policy.models.iter().any(|m| m.enabled) {
        return None;
    }
    let inputs = GateInputs {
        idle_secs: rt.idle_secs(now),
        on_ac_power: on_ac,
        requests_in_flight: rt.in_flight(),
    };
    let mut due = None;
    for m in policy.models.iter().filter(|m| m.enabled) {
        let state = pt::load_state(state_dir, &m.id).unwrap_or_default();
        match pt::gate(&policy, &state, &m.id, now, inputs) {
            Gate::Run => {
                due = Some(m.id.clone());
                break;
            }
            // Waiting on idle or power is normal: not recorded, so the ring
            // keeps real outcomes.
            Gate::Skip(_) => {}
        }
    }
    let id = due?;
    let limits = match limits {
        Ok(l) => *l,
        Err(_) => {
            return Some(
                serde_json::json!({"at": now, "model": id, "outcome": "skipped", "reason": "growth_limits_invalid"}),
            )
        }
    };
    let Some(key_path) = &rt.key_path else {
        return Some(
            serde_json::json!({"at": now, "model": id, "outcome": "skipped", "reason": "no_key_location"}),
        );
    };
    // SECURITY: one run at a time (CWE-400).
    let _running = rt.begin()?;
    // SECURITY: both update keys (Ed25519 and ML-DSA-65), so a generation is format v2 (FIPS 204, NIST SC-13).
    let key = match crate::nxu::load_update_key(key_path) {
        Ok(k) => k,
        Err(_) => {
            return Some(
                serde_json::json!({"at": now, "model": id, "outcome": "skipped", "reason": "key_unavailable"}),
            )
        }
    };
    Some(
        // SECURITY: a real request arriving mid-run stops training (CWE-400).
        match pt::run_once_with_stop(&policy, &limits, state_dir, &key, &id, now, &|| {
            (rt.in_flight() > 0).then_some(pt::PREEMPTED)
        }) {
            Ok(rep) => {
                serde_json::json!({"at": now, "model": id, "outcome": if rep.kept { "kept" } else { "dropped" }, "report": rep})
            }
            Err(e) if e.contains(pt::PREEMPTED) => {
                serde_json::json!({"at": now, "model": id, "outcome": "preempted", "reason": "request_arrived"})
            }
            // SECURITY: refusal texts from run_once are fixed and path-free (CWE-209).
            Err(e) => {
                serde_json::json!({"at": now, "model": id, "outcome": "refused", "reason": e})
            }
        },
    )
}

/// The loop: every minute, one tick on a blocking thread. Never returns.
pub async fn run_loop(state: Arc<crate::server::RuntimeAppState>) {
    let rt = Arc::clone(&state.passive);
    if !rt.loop_enabled || rt.policy_path.is_none() {
        return;
    }
    let mut iv = tokio::time::interval(std::time::Duration::from_secs(tick_seconds()));
    iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        iv.tick().await;
        if rt.is_running() {
            continue;
        }
        let limits = state.growth_limits.read().await.clone();
        // DRV-15: passive training writes signed generation files (.nxu); they get the drive write safeguards
        // switched on in the Safeguards page (never from a policy or request file: CWE-20). A config the guard
        // refuses skips the tick (fail closed), like the other jobs.
        let write_cfg = state.safeguards.read().await.drive_write_config();
        let rt2 = Arc::clone(&rt);
        let res = tokio::task::spawn_blocking(move || {
            let Ok(guard) = nexus_ollama::write_guard::WriteGuard::new(write_cfg) else {
                return Some(serde_json::json!({
                    "at": crate::nxu::unix_now(), "outcome": "skipped", "reason": "drive_safeguard_settings_refused"
                }));
            };
            let _scope = nexus_ollama::write_guard::enter_scope(Arc::new(guard));
            tick(&rt2, &limits, crate::nxu::unix_now(), pt::on_ac_power())
        })
        .await;
        if let Ok(Some(rec)) = res {
            if rec["outcome"] == "refused" {
                crate::security_events::record(
                    crate::security_events::EventKind::Refusal,
                    "passive-training",
                    rec["outcome"].as_str().unwrap_or(""),
                    rec["model"].as_str().unwrap_or(""),
                );
            }
            rt.record(rec);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_and_in_flight_are_tracked() {
        let rt = PassiveRuntime::disabled();
        rt.last_activity.store(1000, Ordering::SeqCst);
        assert_eq!(rt.idle_secs(1600), 600);
        assert_eq!(rt.idle_secs(900), 0, "clock going back never underflows");
        rt.in_flight.fetch_add(1, Ordering::SeqCst);
        assert_eq!(rt.in_flight(), 1);
    }

    #[test]
    fn the_recent_ring_is_bounded() {
        let rt = PassiveRuntime::disabled();
        for i in 0..40 {
            rt.record(serde_json::json!({ "i": i }));
        }
        let r = rt.recent();
        assert_eq!(r.len(), MAX_RECENT);
        assert_eq!(r[0]["i"], 8);
    }

    #[test]
    fn tick_does_nothing_without_a_policy_and_fails_closed_on_bad_files() {
        let d = std::env::temp_dir().join(format!("nexus_sched_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let rt = PassiveRuntime::new(
            Some(d.join("p.json")),
            Some(d.join("s")),
            Some(d.join("k.pk8")),
            true,
        );
        let ok = Ok(GrowthLimits::default());
        assert!(
            tick(&rt, &ok, 2_000_000_000, Some(true)).is_none(),
            "missing policy = nothing"
        );
        std::fs::write(d.join("p.json"), "{oops").unwrap();
        assert_eq!(
            tick(&rt, &ok, 2_000_000_000, Some(true)).unwrap()["reason"],
            "policy_invalid"
        );
        // An enabled model with a broken growth limits policy is blocked.
        let mut p = pt::PassivePolicy {
            require_ac_power: false,
            ..Default::default()
        };
        p.models.push(pt::PassiveModel {
            id: "m".into(),
            enabled: true,
            kind: "mlp_lora".into(),
            base: "/nope.safetensors".into(),
            dataset: "/nope.jsonl".into(),
            rank: 4,
            alpha: 4.0,
            epochs: 1,
            lr: 0.001,
            batch: 8,
            auto_tune: false,
            dp: None,
            max_steps_per_run: None,
        });
        pt::save_policy(&d.join("p.json"), &p).unwrap();
        rt.last_activity.store(0, Ordering::SeqCst);
        let bad: Result<GrowthLimits, String> = Err("broken".into());
        assert_eq!(
            tick(&rt, &bad, 2_000_000_000, None).unwrap()["reason"],
            "growth_limits_invalid"
        );
        // Busy server: nothing is due.
        rt.in_flight.fetch_add(1, Ordering::SeqCst);
        assert!(tick(&rt, &ok, 2_000_000_000, None).is_none());
        rt.in_flight.fetch_sub(1, Ordering::SeqCst);
        // Due, but the files do not exist: refused with a fixed, path-free reason.
        let r = tick(&rt, &ok, 2_000_000_000, None).unwrap();
        assert_eq!(r["outcome"], "refused");
        assert!(
            !r["reason"].as_str().unwrap().contains("nope"),
            "no paths in outcomes: {r}"
        );
        assert!(!rt.is_running(), "the latch is released");
        let _ = std::fs::remove_dir_all(&d);
    }
}
