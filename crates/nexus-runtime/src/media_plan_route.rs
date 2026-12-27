// =============================================================================
// File: crates/nexus-runtime/src/media_plan_route.rs
// Purpose: read-only `POST /v1/nexus/media/plan` (LTX-E1..E4): asks the media job planner (`media_plan.rs`)
//          whether a picture or video request would run on this machine right now and how long it would take.
//          Nothing is generated, loaded or written. Manual: docs/features/media-job-planner.md.
// Request: JSON `{ "job": { "engine", "width", "height", "steps", "frames"?, "decode"?, "attention"? },
//          "mode"?: "cautious"|"brave", "confirmed"?: bool, "allow_preview"?: bool, "resident"?: bool,
//          "allow_sliced"?: bool, "decoders_loaded"?: [bool, bool, bool] }` (LTX-E29 / LTX-E30: the last two
//          and `attention`; `decoders_loaded` is full, banded, tiny).
// Response: the `media_plan::Plan` as JSON (verdict, basis, admit, numbers, reasons, time estimate).
// Opt-in:  off unless `NEXUS_MEDIA_PLAN_ROUTE=1` (or `true` / `on`); when off the route answers 404.
// Trust boundary: the body comes from a client and is untrusted; the state file is this machine's own.
// Security controls:
//   - CWE-20 / NIST SP 800-53 SI-10: unknown JSON fields are refused; every number is range-checked by
//     `media_plan::validate` against the engine's own limits; a bad body gets a fixed 400 text.
//   - CWE-22 / CWE-200: the request names no file. The only path used is the server's own
//     `<models>/media_plan/state.json` (`state-fast.json` with `NEXUS_SD_KERNELS=fast`); the answer carries numbers
//     and fixed sentences, never a path.
//   - CWE-400: the body is bounded by the server's body limit; the state file is size-capped; the work runs on
//     a blocking thread so a slow disk cannot stall the async runtime.
//   - NIST AC-3: deny by default (404 until switched on); the route sits behind the server's normal auth layer.
//   - Fail closed: when the operating system cannot say how much memory is free, a small fixed amount is
//     assumed, so the answer errs toward "won't fit".
// Dependencies: axum, serde (already in the crate). Removal: delete this file, its `pub mod` line and the route.
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::image_diffusion_candle::Kernels;
use crate::media_plan::{self, MediaJob, Mode, Options};
use crate::media_room::ServerRoom;
use crate::ogec_lazy::Kind;
use crate::server::RuntimeAppState;

static FORCED_ON: AtomicBool = AtomicBool::new(false);

/// Turns the route on for this process (embedders and tests; same effect as `NEXUS_MEDIA_PLAN_ROUTE=1`).
pub fn enable() {
    FORCED_ON.store(true, Ordering::SeqCst);
}

/// True when [`enable`] was called or `NEXUS_MEDIA_PLAN_ROUTE` turns the route on.
pub fn enabled() -> bool {
    FORCED_ON.load(Ordering::SeqCst)
        || matches!(
            std::env::var("NEXUS_MEDIA_PLAN_ROUTE")
                .ok()
                .as_deref()
                .map(str::trim),
            Some("1") | Some("true") | Some("on")
        )
}

/// Where this machine's planner state lives: `<models>/media_plan/state.json`, or `state-fast.json` when SD-Turbo
/// runs on NEXUS's kernels (`NEXUS_SD_KERNELS=fast`, LTX-E32).
///
/// SECURITY: CWE-400 - a finished job is a proof that such a job fits. The two kernel sets need different amounts of
/// memory and time, so a proof made with one must never count for the other.
pub fn state_path(models_dir: &Path) -> PathBuf {
    state_path_for(models_dir, Kernels::from_env())
}

/// The rule behind [`state_path`].
fn state_path_for(models_dir: &Path, kernels: Kernels) -> PathBuf {
    models_dir.join("media_plan").join(match kernels {
        Kernels::Candle => "state.json",
        Kernels::Fast => "state-fast.json",
    })
}

/// Memory that is free right now, in bytes. When the operating system gives no reading, the small fallback of
/// `ram_ceiling` is used (fail closed).
pub fn available_now() -> u64 {
    let avail = nexus_ollama::big_model::mem_sample().avail_phys;
    if avail > 0 {
        avail
    } else {
        (crate::ram_ceiling::UNKNOWN_FREE_FALLBACK_MB * 1024.0 * 1024.0) as u64
    }
}

/// Body of `POST /v1/nexus/media/plan`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanRequest {
    /// The job to price.
    pub job: MediaJob,
    /// `cautious` (default) or `brave`.
    #[serde(default)]
    pub mode: Mode,
    /// The person's explicit yes to a Brave attempt.
    #[serde(default)]
    pub confirmed: bool,
    /// The tiny preview decoder (a different picture) may be offered.
    #[serde(default)]
    pub allow_preview: bool,
    /// The engine is already loaded.
    #[serde(default)]
    pub resident: bool,
    /// LTX-E29: sliced attention (the same picture up to float rounding) may be offered.
    #[serde(default)]
    pub allow_sliced: bool,
    /// LTX-E30: which decoders the loaded engine holds (full, banded, tiny); absent = the job's decoder is
    /// loaded. Exactly three booleans or the body is refused.
    #[serde(default)]
    pub decoders_loaded: Option<[bool; 3]>,
}

/// The plan, and whether a refusal may still change (LTX-E6).
#[derive(Serialize)]
struct PlanAnswer {
    #[serde(flatten)]
    plan: media_plan::Plan,
    /// The hook is on and something idle is loaded: a picture request would drop it and ask the planner again, so a
    /// job that does not fit now may be admitted. Nothing is dropped by this route.
    may_make_room: bool,
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(serde_json::json!({ "error": msg }))).into_response()
}

/// Handler for `POST /v1/nexus/media/plan`.
///
/// Answers 404 while the route is off, 400 for a body that is not the documented JSON or breaks an engine
/// limit, otherwise 200 with the plan.
///
/// # Security
/// See the module header: deny by default, strict body, no request path, bounded work, no path in the answer.
pub async fn handle_media_plan_post(
    State(state): State<Arc<RuntimeAppState>>,
    body: Result<Json<PlanRequest>, JsonRejection>,
) -> Response {
    if !enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    // SECURITY: a fixed message; the parser's own text could echo request content (CWE-209).
    let Ok(Json(req)) = body else {
        return err(StatusCode::BAD_REQUEST, "invalid request body");
    };
    // SECURITY: the path is built from the server's own folder only (CWE-22).
    let path = state_path(&state.models_dir);
    let work = tokio::task::spawn_blocking(move || {
        let st = media_plan::State::load(&path);
        let opts = Options {
            mode: req.mode,
            confirmed: req.confirmed,
            allow_preview: req.allow_preview,
            resident: req.resident,
            allow_sliced: req.allow_sliced,
            decoders_loaded: req.decoders_loaded,
        };
        let plan = media_plan::plan(&req.job, opts, available_now(), &st)?;
        let own = match req.job.engine.as_str() {
            "sd-turbo" => Some(Kind::ImageTurbo),
            "sana-sprint" => Some(Kind::ImageSana),
            _ => None,
        };
        let may_make_room =
            crate::media_plan_hook::switch().is_some() && ServerRoom::new(&state).has_idle(own);
        Ok(PlanAnswer {
            plan,
            may_make_room,
        })
    })
    .await;
    match work {
        Ok(Ok(plan)) => Json(plan).into_response(),
        Ok(Err(media_plan::Invalid(msg))) => err(StatusCode::BAD_REQUEST, &msg),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "plan failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// LTX-E32: what was learned with one set of kernels is never read for the other.
    #[test]
    fn each_kernel_set_keeps_its_own_state() {
        let dir = Path::new("models");
        let (candle, fast) = (
            state_path_for(dir, Kernels::Candle),
            state_path_for(dir, Kernels::Fast),
        );
        // The default keeps the file it always had.
        assert_eq!(candle, dir.join("media_plan").join("state.json"));
        assert_ne!(candle, fast);
        assert_eq!(candle.parent(), fast.parent());
    }
}
