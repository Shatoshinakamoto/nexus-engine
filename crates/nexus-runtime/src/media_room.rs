// File: crates/nexus-runtime/src/media_room.rs
// @security CWE-400 / CWE-770, CWE-362, CWE-532, NIST SP 800-53 SC-5 / SC-6 (details below).
// =============================================================================
// Purpose: LTX-E6 (docs/roadmap/LTX-CONCEPTS-PLAN.md): room for a picture that the media job planner would refuse. The
//          runtime keeps every engine and chat model loaded after use, so a picture can be refused although most of
//          the memory is held by something nobody is using. Before the refusal counts, the idle picture, music and
//          speech engines are dropped and the planner is asked once more; with a second switch idle chat models
//          follow. Each of them loads again when it is asked for. Manual: docs/features/media-job-planner.md, 2m.
// Opt-in:  only the planner's hook asks (`NEXUS_MEDIA_PLAN_HOOK`), and chat models are touched only with
//          `NEXUS_MEDIA_PLAN_FREE_MODELS=1`, `true` or `on`.
// Inputs:  the loaded engines and their locks, the free memory; nothing from a request.
// Outputs: dropped engines, one log line for each.
// Security controls:
//   - CWE-400 / CWE-770: memory is freed before anything new is loaded, and each step runs at most once per request, so
//     a job that does not fit cannot make the server load and drop in a circle.
//   - CWE-362: an engine is dropped only while its own lock is held and nobody else holds it; one that is working is
//     skipped, never waited for.
//   - CWE-532: the log has fixed names and validated model names, no path and no prompt.
//   - CPU only: no GPU is touched (owner GPU rule 2026-12-01).
// Dependencies: the crate's own `ogec_lazy` (engine slots) and `residency` (idle chat models). No new dependency.
// Removal: delete this file, its `pub mod` line, `RuntimeAppState::unload_idle_models` and the loop in
//          `media_plan_hook::begin_with_room`.
// =============================================================================

use std::time::Duration;

use crate::ogec_lazy::{release_pass, ReleasePolicy};
use crate::server::RuntimeAppState;

/// What can be given up for a picture, in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Loaded picture, music and speech engines that are not working.
    Engines,
    /// Loaded chat models that nobody is using.
    Models,
}

/// The memory a job may count on.
pub trait Room {
    /// Bytes that are free now.
    fn available(&self) -> u64;
    /// Gives `step` up. `fits` says whether the job would be admitted with that many free bytes, so nothing is given
    /// up for a job that would be refused all the same. Returns true when something was freed.
    fn free(&mut self, step: Step, fits: &dyn Fn(u64) -> bool) -> bool;
}

/// A fixed amount with nothing to give up (measuring tools and tests).
impl Room for u64 {
    fn available(&self) -> u64 {
        *self
    }
    fn free(&mut self, _: Step, _: &dyn Fn(u64) -> bool) -> bool {
        false
    }
}

/// The running server.
pub struct ServerRoom<'a> {
    state: &'a RuntimeAppState,
    models: bool,
}

impl<'a> ServerRoom<'a> {
    /// The room of `state`; chat models only when the operator allows it.
    ///
    /// SECURITY: three fixed words turn it on, anything else leaves chat models alone (CWE-20).
    pub fn new(state: &'a RuntimeAppState) -> Self {
        let models = std::env::var("NEXUS_MEDIA_PLAN_FREE_MODELS")
            .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "on"));
        Self { state, models }
    }

    /// As [`Self::new`] with the choice given (tests).
    pub fn with_models(state: &'a RuntimeAppState, models: bool) -> Self {
        Self { state, models }
    }
}

impl ServerRoom<'_> {
    /// Whether something idle could be given up for a job of the engine `own`. How much memory that would free is
    /// not known, so this is a hint for the person and never an admission: the planner's hook decides.
    ///
    /// Call it on a blocking thread: it waits for the lock around the loaded models.
    pub fn has_idle(&self, own: Option<crate::ogec_lazy::Kind>) -> bool {
        crate::ogec_lazy::has_idle_other(self.state, own)
            || (self.models && self.state.has_idle_models())
    }
}

impl Room for ServerRoom<'_> {
    fn available(&self) -> u64 {
        crate::media_plan_route::available_now()
    }

    /// Call it on a blocking thread: dropping gigabytes takes time, and the chat models are behind an async lock.
    fn free(&mut self, step: Step, fits: &dyn Fn(u64) -> bool) -> bool {
        match step {
            // The engine this job is for is locked by its caller, so it is skipped like any engine that is working.
            // What an engine holds is not known exactly, so there is no question beforehand: at worst an idle engine
            // loads again.
            Step::Engines => {
                let now = ReleasePolicy {
                    idle: Some(Duration::ZERO),
                    free_floor_bytes: None,
                };
                release_pass(self.state, &now) > 0
            }
            Step::Models => self.models && self.state.unload_idle_models(fits) > 0,
        }
    }
}
