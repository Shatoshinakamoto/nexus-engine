// =============================================================================
// File: crates/nexus-runtime/src/image_produce.rs
// Purpose: Connects the image routes to the real native backends: SD-Turbo
//          (`image_diffusion_candle.rs`, 1-8 steps) and, NRT-7, the multi-step
//          SD 2 pipeline (`image_diffusion_sd.rs`, 1-100 steps, guidance,
//          negative prompt, DDIM/UniPC): consent check, prompt gate, generation,
//          output gate, PNG encoding, provenance mark, stored and consent-linked
//          output. Used by `POST /v1/nexus/image/generate` and the OpenAI-shaped
//          `POST /v1/images/generations`. Real-run findings W5-F12, F6, F3.
// Inputs:  The validated request fields and the installed model folders.
// Outputs: A stored, marked PNG and its record, or a named refusal; `None` when
//          no backend folder fits the request (the caller keeps the honest refusal).
// Trust boundary: prompt, size, steps, seed and consent id come from the client.
// Security controls:
//   - W5-F6 / UNX-SEC-15: the prompt passes the gate as an Image prompt (locked
//     child-safety rule, switchable intimate rule) BEFORE the model runs; the
//     pixels pass `check_image_for_prompt` AFTER. With no image classifier
//     installed the output cannot be checked, so generation is refused (fail
//     closed, NIST SC-24) instead of returning an unchecked image.
//   - W5-F3 / UNX-SEC-18: an offered consent id must be valid; the output is
//     linked to it so revoking the consent quarantines the file.
//   - EU AI Act Art. 50: `finish_output` embeds the mark in the PNG and writes the
//     sidecar; the returned bytes are the marked file.
//   - CWE-400: one generation at a time per backend (engine mutex), size, step,
//     guidance and prompt caps; both backends pass the SAME gates in the same order.
//   - A blocked image is never stored and never returned; the log names the rule
//     and stage only (CWE-532).
//   - LTX-E30 (opt-in, CWE-400): with `NEXUS_MEDIA_PLAN_HOOK` set, an SD-Turbo
//     text-to-image job is priced by the media job planner first
//     (`media_plan_hook.rs`) and refused with 503 before anything is loaded when
//     it would not fit in the free memory. The gates above and below are the
//     same either way. Off by default: the path is then unchanged.
// Dependencies: workspace crates only.
// =============================================================================

use std::sync::Arc;

use axum::http::StatusCode;

use crate::image_diffusion_candle::{self as sd, SdTurbo};
use crate::image_diffusion_sd::{self as sdm, SdPipeline, SdRequest, SdScheduler};
use crate::media_content_gate::{GateDecision, Stage};
use crate::media_output_registry::OutputRecord;
use crate::media_produce::{consent_gate, finish_output, gate_text, log_block};
use crate::media_safeguards::{ConsentScope, MediaKind};
use crate::server::RuntimeAppState;

/// One text-to-image request, already shape-checked by the route.
pub struct ImageRequest {
    pub prompt: String,
    pub width: u32,
    pub height: u32,
    /// Denoising steps; `None` takes the backend default (SD-Turbo 1, multi-step 25).
    pub steps: Option<u32>,
    pub seed: Option<u64>,
    pub consent_id: Option<String>,
    /// Image-to-image: the starting picture, or `None` for text-to-image.
    pub init: Option<InitSource>,
    /// Image-to-image noise strength, 0.05..=1.0 (higher changes more).
    pub strength: f64,
    /// NRT-7: what to steer away from (multi-step backend only).
    pub negative: Option<String>,
    /// NRT-7: classifier-free guidance scale (multi-step backend; default 7.5).
    pub guidance: Option<f64>,
    /// NRT-7: an AUTOMATIC1111 sampler name; "DDIM" runs DDIM, every other name UniPC
    /// (the two deterministic schedulers the native backend has).
    pub sampler: Option<String>,
    /// OGEC-14: decode with the TAESD tiny decoder (quick, lower-quality
    /// preview). SD-Turbo only; the multi-step backend refuses it
    /// (`preview-needs-sd-turbo`) rather than ignoring it.
    pub preview: bool,
    /// UNX-RUN-09 G3: `Some(picture guidance)` makes this an instruction edit of `init` on the InstructPix2Pix
    /// backend (the prompt is the instruction); `None` for every other task.
    pub instruct: Option<f64>,
    /// UNX-RUN-09 G4: LoRA adapters (name in `<models>/image-adapters/`, weight 0..=2) merged into the multi-step
    /// SD 2 backend; empty for the plain base. Any other backend refuses a request that names adapters.
    pub adapters: Vec<(String, f64)>,
    /// LTX-E12: the engine to use ([`Backend::name`]), as media recipes name it. It serves the request even when
    /// another installed engine would be the first choice, and when it can't, the request is refused. `None` leaves
    /// the choice to [`pick_backend`].
    pub engine: Option<String>,
}

/// Which native backend serves a request, with its model folder.
pub enum Backend {
    /// SD-Turbo, 1-8 steps, no guidance; also the only image-to-image backend.
    Turbo(std::path::PathBuf),
    /// NRT-7 multi-step SD 2 (text-to-image only).
    MultiStep(std::path::PathBuf),
    /// UNX-RUN-09 G3: InstructPix2Pix instruction editing (needs a starting picture).
    Instruct(std::path::PathBuf),
    /// PRC-20: native SDXL (text-to-image only), opt-in with `NEXUS_SDXL=1`.
    Sdxl(std::path::PathBuf),
    /// LTX-E31: native Sana-Sprint (text-to-image in 1 to 4 steps), opt-in with `NEXUS_SANA=1`.
    Sana(std::path::PathBuf),
}

impl Backend {
    /// The engine's name in media recipes and queued jobs (LTX-E12, LTX-E14).
    pub fn name(&self) -> &'static str {
        match self {
            Self::Turbo(_) => "sd-turbo",
            Self::MultiStep(_) => "sd2",
            Self::Instruct(_) => "instruct-pix2pix",
            Self::Sdxl(_) => "sdxl",
            Self::Sana(_) => "sana",
        }
    }

    /// The backend's own limits for `req`, as a named refusal or `None`; nothing is loaded (CWE-20, CWE-400).
    pub fn limits(&self, req: &ImageRequest) -> Option<String> {
        match self {
            Self::Turbo(_) => {
                check_limits(&req.prompt, req.width, req.height, req.steps.unwrap_or(1))
            }
            Self::MultiStep(_) => check_limits_multistep(req),
            Self::Sdxl(_) => check_limits_sdxl(req),
            Self::Sana(_) => check_limits_sana(req),
            Self::Instruct(_) => check_limits_multistep(req).or_else(|| {
                if req.init.is_none() {
                    Some("instruction-editing-needs-a-picture".into())
                } else if req
                    .steps
                    .is_some_and(|s| s > crate::image_instruct_edit::MAX_STEPS)
                {
                    Some(format!(
                        "steps-out-of-range:1..={}",
                        crate::image_instruct_edit::MAX_STEPS
                    ))
                } else {
                    let g = req
                        .instruct
                        .unwrap_or(crate::image_instruct_edit::DEFAULT_IMAGE_GUIDANCE);
                    // SECURITY: NaN/inf fail the range check (CWE-20).
                    (!(1.0..=crate::image_instruct_edit::MAX_IMAGE_GUIDANCE).contains(&g)).then(
                        || {
                            format!(
                                "image-guidance-out-of-range:1.0..={}",
                                crate::image_instruct_edit::MAX_IMAGE_GUIDANCE
                            )
                        },
                    )
                }
            }),
        }
    }

    /// The licence gate for one picture job (LTX-E34): the model folder and every adapter the job names, checked
    /// before the engine, the planner or an adapter reads a weight. With the gate off (the default) nothing is read.
    ///
    /// # Errors
    /// `licence-gate-refused:<outcome>:<licence ids>`.
    ///
    /// Security: NIST AC-3 / CWE-863 - one place in front of all five engines, so none of them can be reached around
    /// the operator's list. An adapter has its own licence, so it is checked on its own.
    fn licence_check(&self, adapters: &[crate::image_lora::Adapter]) -> Result<(), String> {
        let (dir, parts): (_, &[&str]) = match self {
            Self::Turbo(d) | Self::MultiStep(d) | Self::Instruct(d) | Self::Sdxl(d) => (d, &[]),
            // The text model inside every Sana folder is Gemma 2, under the Gemma Terms of Use.
            Self::Sana(d) => (d, &["gemma"]),
        };
        crate::licence_gate::enforce_media("picture-model", dir, parts)?;
        for a in adapters {
            crate::licence_gate::enforce_media("picture-adapter", &a.path, &[])?;
        }
        Ok(())
    }
}

/// LTX-E31: the Sana-Sprint backend is opt-in. SECURITY: only the literal `1` turns it on (allow-list, CWE-20); it
/// loads about 6 GB, so it never starts by surprise (CWE-400).
pub fn sana_enabled() -> bool {
    std::env::var("NEXUS_SANA").is_ok_and(|v| v.trim() == "1")
}

/// LTX-E31: true when Sana-Sprint can do everything the request asks for: it has no negative prompt and no choice
/// of sampler, and it paints in at most [`image_diffusion_sana::MAX_STEPS`](crate::image_diffusion_sana::MAX_STEPS)
/// steps. A request that asks for more goes to the backend that has it.
fn sana_serves(req: &ImageRequest) -> bool {
    check_limits_sana(req).is_none()
}

/// LTX-E31: limits of the Sana-Sprint backend, as a named refusal or `None` (CWE-20, CWE-400).
pub fn check_limits_sana(req: &ImageRequest) -> Option<String> {
    // SECURITY: what the model can't do is refused by name, never left out in silence.
    if req
        .negative
        .as_deref()
        .is_some_and(|n| !n.trim().is_empty())
    {
        return Some("negative-prompt-unsupported-by-sana-backend".into());
    }
    if req.sampler.is_some() {
        return Some("sampler-unsupported-by-sana-backend".into());
    }
    sana_request(req, 0).check().err().or_else(|| {
        (req.init.is_some() || req.instruct.is_some())
            .then(|| "image-to-image-unsupported-by-sana-backend".into())
    })
}

/// LTX-E31: the request in the engine's words, with the authors' defaults for what it leaves open.
fn sana_request(req: &ImageRequest, seed: u64) -> crate::image_diffusion_sana::SanaRequest<'_> {
    use crate::image_diffusion_sana as sana;
    sana::SanaRequest {
        prompt: &req.prompt,
        width: req.width,
        height: req.height,
        steps: req.steps.unwrap_or(sana::DEFAULT_STEPS),
        guidance: req.guidance.unwrap_or(sana::DEFAULT_GUIDANCE),
        seed,
    }
}

/// PRC-20: SDXL default guidance (diffusers' SDXL default).
pub const SDXL_DEFAULT_GUIDANCE: f64 = 5.0;

/// PRC-20: the SDXL backend is opt-in. SECURITY: only the literal `1` turns it on (allow-list, CWE-20); it is a
/// PC-sized load (~14 GB of float32 weights), so it never starts by surprise (CWE-400).
pub fn sdxl_enabled() -> bool {
    std::env::var("NEXUS_SDXL").is_ok_and(|v| v.trim() == "1")
}

/// PRC-20: `NEXUS_SDXL_LOW_MEMORY=1` loads one SDXL component at a time per request (peak ~10.5 GB instead of
/// ~14 GB resident, slower); anything else keeps the pipeline resident.
fn sdxl_low_memory() -> bool {
    std::env::var("NEXUS_SDXL_LOW_MEMORY").is_ok_and(|v| v.trim() == "1")
}

/// PRC-20: maps an AUTOMATIC1111 sampler name to an SDXL scheduler: "DDIM" -> DDIM, names starting "UniPC" ->
/// UniPC, anything else (or none) -> Euler, the scheduler SDXL ships with.
pub fn sdxl_scheduler_for(sampler: Option<&str>) -> crate::image_diffusion_sdxl::SdxlScheduler {
    use crate::image_diffusion_sdxl::SdxlScheduler;
    match sampler {
        Some("DDIM") => SdxlScheduler::Ddim,
        Some(s) if s.starts_with("UniPC") => SdxlScheduler::UniPc,
        _ => SdxlScheduler::Euler,
    }
}

/// PRC-20: limits of the SDXL backend (sides up to 1024), as a named refusal or `None`.
pub fn check_limits_sdxl(req: &ImageRequest) -> Option<String> {
    use crate::image_diffusion_sdxl as xl;
    if req.prompt.trim().is_empty() || req.prompt.chars().count() > 2000 {
        return Some("prompt-length-invalid".into());
    }
    if req
        .negative
        .as_deref()
        .is_some_and(|n| n.chars().count() > MAX_NEGATIVE_CHARS)
    {
        return Some("negative-prompt-too-long".into());
    }
    let (w, h) = (req.width, req.height);
    if !(sd::MIN_SIDE..=xl::MAX_SDXL_SIDE).contains(&w)
        || !(sd::MIN_SIDE..=xl::MAX_SDXL_SIDE).contains(&h)
        || !w.is_multiple_of(64)
        || !h.is_multiple_of(64)
    {
        return Some(format!(
            "size-unsupported:this backend makes multiples of 64 from {} to {}",
            sd::MIN_SIDE,
            xl::MAX_SDXL_SIDE
        ));
    }
    let steps = req.steps.unwrap_or(MULTISTEP_DEFAULT_STEPS);
    if steps == 0 || steps > xl::MAX_SDXL_STEPS {
        return Some(format!("steps-out-of-range:1..={}", xl::MAX_SDXL_STEPS));
    }
    let g = req.guidance.unwrap_or(SDXL_DEFAULT_GUIDANCE);
    // SECURITY: NaN and infinities fail the range check too.
    if !(1.0..=xl::MAX_SDXL_GUIDANCE).contains(&g) {
        return Some(format!(
            "guidance-out-of-range:1.0..={}",
            xl::MAX_SDXL_GUIDANCE
        ));
    }
    None
}

/// Default steps of the multi-step backend (UniPC gives clean pictures at 20-25).
pub const MULTISTEP_DEFAULT_STEPS: u32 = 25;
/// Default guidance of the multi-step backend.
pub const MULTISTEP_DEFAULT_GUIDANCE: f64 = 7.5;
/// Longest negative prompt accepted, in characters (CWE-400).
const MAX_NEGATIVE_CHARS: usize = 2000;

/// True when the request asks for something only the multi-step backend does: more steps than SD-Turbo runs,
/// guidance above 1, a negative prompt, or a sampler. Image-to-image never does (SD-Turbo serves it).
pub fn wants_multistep(req: &ImageRequest) -> bool {
    req.init.is_none()
        && (req.steps.is_some_and(|s| s > sd::MAX_STEPS)
            || req.guidance.is_some_and(|g| g > 1.0)
            || req
                .negative
                .as_deref()
                .is_some_and(|n| !n.trim().is_empty())
            || req.sampler.is_some()
            || !req.adapters.is_empty())
}

/// The backend named `engine`, when it is installed, switched on and made for this kind of request.
///
/// SECURITY: nothing a request asks for is dropped to please the name (CWE-20): SD-Turbo is not given a request with
/// guidance or words to avoid, and a starting picture or an adapter only goes where it is used.
fn named_backend(
    models_dir: &std::path::Path,
    engine: &str,
    req: &ImageRequest,
) -> Option<Backend> {
    let words_only = req.init.is_none();
    let plain = words_only && req.adapters.is_empty() && !req.preview;
    match engine {
        "sd-turbo" if !wants_multistep(req) => sd::find_sd_dir(models_dir).map(Backend::Turbo),
        "sd2" if words_only => sdm::find_sd2_multistep_dir(models_dir).map(Backend::MultiStep),
        "sana" if plain && sana_enabled() => {
            crate::image_diffusion_sana::find_sana_dir(models_dir).map(Backend::Sana)
        }
        "sdxl" if plain && sdxl_enabled() => {
            crate::image_diffusion_sdxl::find_sdxl_dir(models_dir).map(Backend::Sdxl)
        }
        _ => None,
    }
}

/// Chooses the backend from the installed folders: the multi-step one when the request wants it (or when it is the
/// only text-to-image backend installed), else SD-Turbo. `None` when nothing installed can serve the request.
pub fn pick_backend(models_dir: &std::path::Path, req: &ImageRequest) -> Option<Backend> {
    // SECURITY: an instruction edit only ever runs on the edit model (never silently as img2img, CWE-20).
    if req.instruct.is_some() {
        return crate::image_instruct_edit::find_dir(models_dir).map(Backend::Instruct);
    }
    // LTX-E12: a named engine comes first. When it can't serve the request the usual choice follows, so that callers
    // can say which engine would; `run` refuses it, so nothing is painted by an engine the person did not pick.
    let named = req.engine.as_deref();
    if let Some(b) = named.and_then(|e| named_backend(models_dir, e, req)) {
        return Some(b);
    }
    // LTX-E31: with NEXUS_SANA=1, a text-to-image request that Sana-Sprint can fulfil goes to it when its folder is
    // installed. When it is the only installed model it also gets the others, and refuses them by name.
    let plain = req.init.is_none() && req.adapters.is_empty() && !req.preview;
    let sana = (sana_enabled() && plain)
        .then(|| crate::image_diffusion_sana::find_sana_dir(models_dir))
        .flatten();
    if sana.is_some() && sana_serves(req) {
        return sana.map(Backend::Sana);
    }
    // PRC-20: with NEXUS_SDXL=1, plain text-to-image (no starting picture, no adapters, no preview) goes to SDXL
    // when an SDXL folder is installed; everything else keeps its backend.
    if sdxl_enabled() && plain {
        if let Some(d) = crate::image_diffusion_sdxl::find_sdxl_dir(models_dir) {
            return Some(Backend::Sdxl(d));
        }
    }
    let turbo = sd::find_sd_dir(models_dir);
    // SECURITY: only text-to-image goes to the multi-step backend; it has no image-to-image path to misuse.
    let multi = if req.init.is_none() {
        sdm::find_sd2_multistep_dir(models_dir)
    } else {
        None
    };
    match (turbo, multi) {
        (Some(t), Some(m)) => Some(if wants_multistep(req) {
            Backend::MultiStep(m)
        } else {
            Backend::Turbo(t)
        }),
        (Some(t), None) => Some(Backend::Turbo(t)),
        (None, Some(m)) => Some(Backend::MultiStep(m)),
        (None, None) => sana.map(Backend::Sana),
    }
}

/// Maps an AUTOMATIC1111 sampler name to a native scheduler ("DDIM" -> DDIM, anything else -> UniPC).
pub fn scheduler_for(sampler: Option<&str>) -> SdScheduler {
    match sampler {
        Some("DDIM") => SdScheduler::Ddim,
        _ => SdScheduler::UniPc,
    }
}

/// The multi-step backend's limits, as a named refusal or `None` (CWE-20, CWE-400).
pub fn check_limits_multistep(req: &ImageRequest) -> Option<String> {
    if req.prompt.trim().is_empty() || req.prompt.chars().count() > 2000 {
        return Some("prompt-length-invalid".into());
    }
    if req
        .negative
        .as_deref()
        .is_some_and(|n| n.chars().count() > MAX_NEGATIVE_CHARS)
    {
        return Some("negative-prompt-too-long".into());
    }
    let (w, h) = (req.width, req.height);
    if !(sd::MIN_SIDE..=sd::MAX_SIDE).contains(&w)
        || !(sd::MIN_SIDE..=sd::MAX_SIDE).contains(&h)
        || !w.is_multiple_of(64)
        || !h.is_multiple_of(64)
    {
        return Some(format!(
            "size-unsupported:this backend makes multiples of 64 from {} to {}",
            sd::MIN_SIDE,
            sd::MAX_SIDE
        ));
    }
    let steps = req.steps.unwrap_or(MULTISTEP_DEFAULT_STEPS);
    if steps == 0 || steps > sdm::MAX_SD_STEPS {
        return Some(format!("steps-out-of-range:1..={}", sdm::MAX_SD_STEPS));
    }
    let g = req.guidance.unwrap_or(MULTISTEP_DEFAULT_GUIDANCE);
    // SECURITY: NaN and infinities fail the range check too (CWE-1077 style float misuse).
    if !(1.0..=sdm::MAX_GUIDANCE).contains(&g) {
        return Some(format!("guidance-out-of-range:1.0..={}", sdm::MAX_GUIDANCE));
    }
    None
}

/// Where the starting picture of an image-to-image run comes from.
pub enum InitSource {
    /// A PNG sent by the caller (base64). External: needs a face-identity consent.
    Base64(String),
    /// One of this product's own live outputs (an image). Needs no extra consent.
    Output(String),
}

/// Largest starting picture accepted, in bytes (after base64 decoding).
const MAX_INIT_BYTES: usize = 8 * 1024 * 1024;

/// Maps a backend's error code to the answer the route gives.
///
/// Security: only fixed codes leave the server (CWE-209). A broken or mismatched adapter file is the caller's
/// input, not a server fault: 400 with the allow-listed refusal (only the checked adapter name is echoed).
/// LTX-E30: a refusal of the opt-in planner hook means the job does not fit in the memory that is free right
/// now and nothing was loaded: 503 (try again later) with the hook's fixed code. Everything else is a 500
/// with the code behind `generation-failed:`. LTX-E34: a licence refusal is a 403 (the operator's policy).
fn generation_error(e: String) -> (StatusCode, String) {
    if let Some(refusal) = crate::licence_gate::media_answer(&e) {
        return refusal;
    }
    if e.starts_with("part-does-not-fit-base:") || e.starts_with("adapter-") {
        return (StatusCode::BAD_REQUEST, e);
    }
    if e.starts_with(crate::media_plan_hook::REFUSED) {
        return (StatusCode::SERVICE_UNAVAILABLE, e);
    }
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        format!("generation-failed:{e}"),
    )
}

/// A finished image.
pub struct ImageOut {
    pub record: OutputRecord,
    /// The marked PNG bytes as stored.
    pub png: Vec<u8>,
    pub seed: u64,
    pub checked_by: Vec<String>,
    /// UNX-RUN-09 G4: (name, SHA-256, weight) of each merged LoRA adapter (empty without adapters).
    pub adapters: Vec<(String, String, f64)>,
}

/// Standard base64 (RFC 4648, with padding); small and dependency-free.
pub fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// True when an SD-Turbo or a multi-step SD 2 folder is installed.
pub fn backend_installed(state: &RuntimeAppState) -> bool {
    sd::find_sd_dir(&state.models_dir).is_some()
        || sdm::find_sd2_multistep_dir(&state.models_dir).is_some()
        || crate::image_instruct_edit::find_dir(&state.models_dir).is_some()
        || (sdxl_enabled()
            && crate::image_diffusion_sdxl::find_sdxl_dir(&state.models_dir).is_some())
        || (sana_enabled()
            && crate::image_diffusion_sana::find_sana_dir(&state.models_dir).is_some())
}

/// The size, steps and prompt limits of the backend, as a named refusal or `None`.
pub fn check_limits(prompt: &str, width: u32, height: u32, steps: u32) -> Option<String> {
    if prompt.trim().is_empty() || prompt.chars().count() > 2000 {
        return Some("prompt-length-invalid".into());
    }
    if !(sd::MIN_SIDE..=sd::MAX_SIDE).contains(&width)
        || !(sd::MIN_SIDE..=sd::MAX_SIDE).contains(&height)
        || !width.is_multiple_of(64)
        || !height.is_multiple_of(64)
    {
        return Some(format!(
            "size-unsupported:this backend makes multiples of 64 from {} to {}",
            sd::MIN_SIDE,
            sd::MAX_SIDE
        ));
    }
    if steps == 0 || steps > sd::MAX_STEPS {
        return Some(format!(
            "steps-out-of-range:1..={} (SD-Turbo needs 1 to 4)",
            sd::MAX_STEPS
        ));
    }
    None
}

/// Runs the whole pipeline. `None` when no backend is installed.
pub async fn produce_image(
    state: &Arc<RuntimeAppState>,
    req: ImageRequest,
) -> Option<Result<ImageOut, (StatusCode, String)>> {
    let backend = pick_backend(&state.models_dir, &req)?;
    Some(run(state, backend, req).await)
}

/// Everything that can be checked about a request before a model is loaded: whether the chosen backend can do what was
/// asked and its limits. The routes and the desktop task call it, so both refuse the same way.
///
/// Security: refusals are fixed, named codes (CWE-209); nothing is dropped in silence (CWE-20, CWE-400).
pub fn check_request(backend: &Backend, req: &ImageRequest) -> Result<(), (StatusCode, String)> {
    // SECURITY: a named engine that can't serve this is a refusal, never a quiet change to a model with another
    // licence (CWE-20). The name is not echoed.
    if req.engine.as_deref().is_some_and(|e| e != backend.name()) {
        return Err((
            StatusCode::BAD_REQUEST,
            "engine-cannot-serve-this-request".into(),
        ));
    }
    // SECURITY: each backend's own limits are checked before any consent, gate or model work (CWE-20, CWE-400).
    // SECURITY: a preview the backend cannot make is refused, never silently
    // turned into a full decode (CWE-20, honest refusal).
    if req.preview
        && matches!(
            backend,
            Backend::MultiStep(_) | Backend::Sdxl(_) | Backend::Sana(_)
        )
    {
        return Err((StatusCode::BAD_REQUEST, "preview-needs-sd-turbo".into()));
    }
    // SECURITY: adapters are merged only into the multi-step SD 2 backend; any other backend refuses them rather
    // than silently rendering without them (CWE-20, honest refusal).
    if !req.adapters.is_empty() && !matches!(backend, Backend::MultiStep(_)) {
        return Err((
            StatusCode::BAD_REQUEST,
            "adapters-need-multistep-text-to-image".into(),
        ));
    }
    if req.adapters.len() > crate::image_lora::MAX_ADAPTERS {
        return Err((StatusCode::BAD_REQUEST, "adapters-cap-hit".into()));
    }
    if let Some(r) = backend.limits(req) {
        return Err((StatusCode::BAD_REQUEST, r));
    }
    Ok(())
}

async fn run(
    state: &Arc<RuntimeAppState>,
    backend: Backend,
    req: ImageRequest,
) -> Result<ImageOut, (StatusCode, String)> {
    check_request(&backend, &req)?;
    // SECURITY: names are allow-listed and resolved inside <models>/image-adapters only; symlinks, missing files,
    // oversize files and out-of-range weights are refused by name before any model work (CWE-22, CWE-59, CWE-20).
    let adapters: Vec<crate::image_lora::Adapter> = req
        .adapters
        .iter()
        .map(|(n, w)| crate::image_lora::resolve(&state.models_dir, n, *w))
        .collect::<Result<_, _>>()
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    // Consent: an image from text needs none, but an offered id must be valid.
    if let Some(c) = req.consent_id.as_deref() {
        if state
            .media_safety
            .read()
            .await
            .consents
            .check(c, ConsentScope::FaceIdentity)
            .is_err()
        {
            return Err((StatusCode::FORBIDDEN, "consent-invalid-or-revoked".into()));
        }
    }
    // An outside picture can show a real person, so it takes the face-identity
    // scope; our own output or plain text-to-image takes the ordinary path.
    let external_init = matches!(req.init, Some(InitSource::Base64(_)));
    let job = if external_init {
        "face-identity"
    } else {
        "image-generate"
    };
    if external_init && req.consent_id.is_none() {
        return Err((
            StatusCode::FORBIDDEN,
            "consent-required:an outside starting picture needs a face-identity consent".into(),
        ));
    }
    if req.init.is_some() && req.instruct.is_none() && !(0.05..=1.0).contains(&req.strength) {
        return Err((
            StatusCode::BAD_REQUEST,
            "strength-out-of-range:0.05..=1.0".into(),
        ));
    }
    consent_gate(state, job, MediaKind::Image, req.consent_id.as_deref())
        .await
        .map_err(|e| (StatusCode::FORBIDDEN, e))?;
    // Fail closed before any work when the pixels could not be checked afterwards.
    if !state.content_gate.read().await.has_image_classifier() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "content-blocked:ms-child-safety-block:no-image-classifier-installed".into(),
        ));
    }
    // 1. Prompt gate.
    gate_text(
        state,
        MediaKind::Image,
        &req.prompt,
        Stage::Prompt,
        "production-image",
    )
    .await
    .map_err(|r| (StatusCode::FORBIDDEN, r))?;
    // 1b. Starting picture: decode (hostile input is refused by name), fit to the
    // requested size, and run the same pixel gate on it before it is used.
    let init_px: Option<Vec<u8>> = match &req.init {
        None => None,
        Some(src) => {
            let (w0, h0) = (req.width, req.height);
            let bytes = match src {
                InitSource::Base64(b) => crate::image_codec::base64_decode(b, MAX_INIT_BYTES)
                    .map_err(|e| (StatusCode::BAD_REQUEST, format!("init-image-invalid:{e}")))?,
                InitSource::Output(id) => {
                    let (d2, id2) = (state.models_dir.clone(), id.clone());
                    let (rec, bytes) = tokio::task::spawn_blocking(move || {
                        crate::media_output_registry::read_output(&d2, &id2)
                    })
                    .await
                    .map_err(|_| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "init-task-failed".to_string(),
                        )
                    })?
                    .map_err(|e| {
                        (
                            StatusCode::NOT_FOUND,
                            format!("init-output-unavailable:{e}"),
                        )
                    })?;
                    if rec.media != "image" {
                        return Err((StatusCode::BAD_REQUEST, "init-output-not-an-image".into()));
                    }
                    bytes
                }
            };
            let rgb = crate::image_codec::decode_png_rgb(&bytes)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("init-image-invalid:{e}")))?;
            let rgb = crate::image_codec::resize_rgb(&rgb, w0, h0)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("init-image-invalid:{e}")))?;
            let gate = state.content_gate.read().await.clone();
            let registry = state.media_safety.read().await.registry.clone();
            let (px2, p2) = (rgb.pixels.clone(), req.prompt.clone());
            let d = tokio::task::spawn_blocking(move || {
                gate.check_image_for_prompt(&registry, &px2, w0, h0, false, &p2)
            })
            .await
            .map_err(|_| {
                (
                    StatusCode::FORBIDDEN,
                    "content-blocked:ms-child-safety-block:gate-task-failed".to_string(),
                )
            })?;
            if let GateDecision::Allow { .. } = d {
            } else {
                return Err((
                    StatusCode::FORBIDDEN,
                    log_block(&d, "production-image-input"),
                ));
            }
            Some(rgb.pixels)
        }
    };
    // 2. Generate (one at a time; the engine loads on first use and stays resident).
    let seed = match req.seed {
        Some(s) => s,
        None => {
            let mut b = [0u8; 8];
            getrandom::getrandom(&mut b).map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "random-source-unavailable".to_string(),
                )
            })?;
            u64::from_le_bytes(b)
        }
    };
    let st = state.clone();
    let (prompt, w, h, strength) = (req.prompt.clone(), req.width, req.height, req.strength);
    let negative = req.negative.clone().unwrap_or_default();
    let guidance = req.guidance.unwrap_or(match backend {
        Backend::Sdxl(_) => SDXL_DEFAULT_GUIDANCE,
        Backend::Sana(_) => crate::image_diffusion_sana::DEFAULT_GUIDANCE,
        _ => MULTISTEP_DEFAULT_GUIDANCE,
    });
    let sdxl_scheduler = sdxl_scheduler_for(req.sampler.as_deref());
    let scheduler = scheduler_for(req.sampler.as_deref());
    let preview = req.preview;
    let (model_name, runtime_name): (&str, &str) = match &backend {
        // OGEC-14: the provenance record names the preview decoder.
        Backend::Turbo(_) if preview => ("sd-turbo", "candle-sd-turbo-tiny-decode"),
        Backend::Turbo(_) => ("sd-turbo", "candle-sd-turbo"),
        Backend::MultiStep(_) if !adapters.is_empty() => {
            ("sd2-multistep+lora", "candle-sd2-multistep-lora")
        }
        Backend::MultiStep(_) => ("sd2-multistep", "candle-sd2-multistep"),
        Backend::Instruct(_) => ("instruct-pix2pix", "candle-instruct-pix2pix"),
        Backend::Sdxl(_) => ("sdxl", "nexus-sdxl-native"),
        Backend::Sana(_) => ("sana-sprint", "nexus-sana-native"),
    };
    let image_guidance = req.instruct;
    let req_steps = req.steps;
    let generated = tokio::task::spawn_blocking(
        move || -> Result<(Vec<u8>, String, Vec<(String, String, f64)>), String> {
            backend.licence_check(&adapters)?;
            match backend {
                Backend::Turbo(dir) => {
                    let steps = req_steps.unwrap_or(1);
                    // OGEC-7: marks the engine in use now and when this request ends (idle release timer).
                    let _in_use = st
                        .generator_use
                        .touch_guard(crate::ogec_lazy::Kind::ImageTurbo);
                    let mut slot = st
                        .image_engine
                        .lock()
                        .map_err(|_| "engine-lock-poisoned".to_string())?;
                    // LTX-E30 (opt-in): with NEXUS_MEDIA_PLAN_HOOK set, a text-to-image job is first priced by
                    // the media job planner, which picks the decoder and refuses a job that would not fit
                    // BEFORE anything is loaded. With the switch off (the default) this branch is skipped and
                    // everything below runs exactly as before. Image-to-image jobs are never planned.
                    // SECURITY: CWE-400 - the refusal happens before the engine or a decoder takes memory.
                    if let (Some(sw), None) = (crate::media_plan_hook::switch(), init_px.as_deref())
                    {
                        let rgb = crate::media_plan_hook::run_turbo(
                            sw,
                            &crate::media_plan_route::state_path(&st.models_dir),
                            &mut slot,
                            &dir,
                            &prompt,
                            w,
                            h,
                            steps,
                            seed,
                            preview,
                            &mut crate::media_room::ServerRoom::new(&st),
                        )?;
                        let sha = slot.as_ref().ok_or("engine-missing")?.model_sha256.clone();
                        return Ok((rgb, sha, Vec::new()));
                    }
                    if slot.is_none() {
                        *slot = Some(SdTurbo::load(&dir)?);
                    }
                    let engine = slot.as_ref().ok_or("engine-missing")?;
                    let rgb = match init_px.as_deref() {
                        Some(px) if preview => engine.generate_preview(
                            &prompt,
                            w,
                            h,
                            steps,
                            seed,
                            Some((px, strength)),
                        )?,
                        None if preview => {
                            engine.generate_preview(&prompt, w, h, steps, seed, None)?
                        }
                        Some(px) => {
                            engine.generate_img2img(&prompt, w, h, steps, seed, px, strength)?
                        }
                        None => engine.generate(&prompt, w, h, steps, seed)?,
                    };
                    Ok((rgb, engine.model_sha256.clone(), Vec::new()))
                }
                Backend::Instruct(dir) => {
                    // SECURITY: the picture was decoded, resized and pixel-gated above; refuse rather than guess.
                    let px = init_px
                        .as_deref()
                        .ok_or("instruction-editing-needs-a-picture")?;
                    // OGEC-7: marks the engine in use now and when this request ends (idle release timer).
                    let _in_use = st
                        .generator_use
                        .touch_guard(crate::ogec_lazy::Kind::ImageInstruct);
                    let mut slot = crate::image_instruct_edit::ENGINE
                        .lock()
                        .map_err(|_| "engine-lock-poisoned".to_string())?;
                    if slot.is_none() {
                        *slot = Some(crate::image_instruct_edit::Pix2Pix::load(&dir)?);
                    }
                    let engine = slot.as_ref().ok_or("engine-missing")?;
                    let rgb = engine.edit(&crate::image_instruct_edit::EditRequest {
                        instruction: &prompt,
                        picture: px,
                        width: w,
                        height: h,
                        steps: req_steps.unwrap_or(crate::image_instruct_edit::DEFAULT_STEPS),
                        text_guidance: guidance,
                        image_guidance: image_guidance
                            .unwrap_or(crate::image_instruct_edit::DEFAULT_IMAGE_GUIDANCE),
                        seed,
                    })?;
                    Ok((rgb, engine.model_sha256.clone(), Vec::new()))
                }
                Backend::MultiStep(dir) => {
                    // SECURITY: pick_backend never sends a starting picture here; refuse rather than ignore one (CWE-20).
                    if init_px.is_some() {
                        return Err("image-to-image-unsupported-by-multistep-backend".into());
                    }
                    // OGEC-7: marks the engine in use now and when this request ends (idle release timer).
                    let _in_use = st
                        .generator_use
                        .touch_guard(crate::ogec_lazy::Kind::ImageMultiStep);
                    let mut slot = st
                        .image_sd2_engine
                        .lock()
                        .map_err(|_| "engine-lock-poisoned".to_string())?;
                    // UNX-RUN-09 G4: one SD 2 pipeline stays loaded; a request with a different adapter set drops it
                    // FIRST (so two copies never sit in memory, CWE-400) and loads the merged one.
                    let key = crate::image_lora::cache_key(&adapters);
                    if slot.as_ref().is_some_and(|e| e.adapter_key != key) {
                        *slot = None;
                    }
                    if slot.is_none() {
                        *slot = Some(SdPipeline::load_with_adapters(&dir, &adapters)?);
                    }
                    let engine = slot.as_ref().ok_or("engine-missing")?;
                    // NNS-7 step cache: off unless NEXUS_NNS_STEP_CACHE turns it on (NNS-SR-1); `off` runs every step,
                    // exactly like `generate`. An invalid value leaves it off with a warning (NNS-SR-2).
                    let rgb = crate::neuro_step_cache::generate_cached(
                        engine,
                        &SdRequest {
                            prompt: &prompt,
                            negative: &negative,
                            width: w,
                            height: h,
                            steps: req_steps.unwrap_or(MULTISTEP_DEFAULT_STEPS),
                            guidance,
                            scheduler,
                            seed,
                        },
                        crate::neuro_step_cache::StepCacheMode::from_env(),
                    )?
                    .pixels;
                    Ok((rgb, engine.model_sha256.clone(), engine.adapters.clone()))
                }
                Backend::Sdxl(dir) => {
                    use crate::image_diffusion_sdxl as xl;
                    // SECURITY: pick_backend never sends a starting picture here; refuse rather than ignore one (CWE-20).
                    if init_px.is_some() {
                        return Err("image-to-image-unsupported-by-sdxl-backend".into());
                    }
                    let _in_use = st
                        .generator_use
                        .touch_guard(crate::ogec_lazy::Kind::ImageSdxl);
                    let xreq = xl::SdxlRequest {
                        prompt: &prompt,
                        negative: &negative,
                        width: w,
                        height: h,
                        steps: req_steps.unwrap_or(MULTISTEP_DEFAULT_STEPS),
                        guidance,
                        scheduler: sdxl_scheduler,
                        seed,
                    };
                    let out = if sdxl_low_memory() {
                        xl::generate_low_memory(&dir, &xreq)?
                    } else {
                        // One resident pipeline, one request at a time (the lock); loaded on first use.
                        let mut slot = xl::ENGINE
                            .lock()
                            .map_err(|_| "engine-lock-poisoned".to_string())?;
                        if slot.as_ref().is_some_and(|p| p.folder.dir != dir) {
                            *slot = None;
                        }
                        if slot.is_none() {
                            *slot = Some(xl::SdxlPipeline::load(&dir)?);
                        }
                        slot.as_ref().ok_or("engine-missing")?.generate(&xreq)?
                    };
                    Ok((out.pixels, out.model_sha256, Vec::new()))
                }
                Backend::Sana(dir) => {
                    use crate::image_diffusion_sana as sana;
                    // SECURITY: pick_backend never sends a starting picture here; refuse rather than ignore one (CWE-20).
                    if init_px.is_some() {
                        return Err("image-to-image-unsupported-by-sana-backend".into());
                    }
                    // OGEC-7: marks the engine in use now and when this request ends (idle release timer).
                    let _in_use = st
                        .generator_use
                        .touch_guard(crate::ogec_lazy::Kind::ImageSana);
                    // One resident pipeline, one request at a time (the lock); loaded on first use.
                    let mut slot = sana::ENGINE
                        .lock()
                        .map_err(|_| "engine-lock-poisoned".to_string())?;
                    if slot.as_ref().is_some_and(|p| p.dir != dir) {
                        *slot = None;
                    }
                    let sreq = sana::SanaRequest {
                        prompt: &prompt,
                        width: w,
                        height: h,
                        steps: req_steps.unwrap_or(sana::DEFAULT_STEPS),
                        guidance,
                        seed,
                    };
                    // LTX-E33 (opt-in, the same switch as for SD-Turbo): price the job first and refuse one that
                    // does not fit BEFORE about 6 GiB are loaded.
                    // SECURITY: CWE-400 - the refusal costs no memory.
                    if let Some(sw) = crate::media_plan_hook::switch() {
                        let out = crate::media_plan_hook::run_sana(
                            sw,
                            &crate::media_plan_route::state_path(&st.models_dir),
                            &mut slot,
                            &dir,
                            &sreq,
                            &mut crate::media_room::ServerRoom::new(&st),
                        )?;
                        return Ok((out.pixels, out.model_sha256, Vec::new()));
                    }
                    if slot.is_none() {
                        *slot = Some(sana::SanaPipeline::load(&dir)?);
                    }
                    let out = slot.as_ref().ok_or("engine-missing")?.generate(&sreq)?;
                    Ok((out.pixels, out.model_sha256, Vec::new()))
                }
            }
        },
    )
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "generation-task-failed".to_string(),
        )
    })?
    .map_err(generation_error)?;
    let (rgb, model_sha, used_adapters) = generated;
    // 3. Output gate on the pixels (the prompt gives the child-safety context).
    let registry = state.media_safety.read().await.registry.clone();
    let gate = state.content_gate.read().await.clone();
    let (rgb2, p2) = (rgb.clone(), req.prompt.clone());
    let decision = tokio::task::spawn_blocking(move || {
        gate.check_image_for_prompt(&registry, &rgb2, w, h, false, &p2)
    })
    .await
    .map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "content-blocked:ms-child-safety-block:gate-task-failed".to_string(),
        )
    })?;
    let checked_by = match decision {
        GateDecision::Allow { checked_by, .. } => checked_by,
        deny => return Err((StatusCode::FORBIDDEN, log_block(&deny, "production-image"))),
    };
    // 4. Encode, mark, store, link.
    let png = sd::encode_png_rgb(&rgb, w, h).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let record = finish_output(
        state,
        "image",
        "png",
        png,
        model_name,
        &model_sha,
        runtime_name,
        req.consent_id.as_deref(),
    )
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (dir2, id) = (state.models_dir.clone(), record.id.clone());
    let (_, stored) =
        tokio::task::spawn_blocking(move || crate::media_output_registry::read_output(&dir2, &id))
            .await
            .map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "stored-output-unreadable".to_string(),
                )
            })?
            .map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "stored-output-unreadable".to_string(),
                )
            })?;
    Ok(ImageOut {
        record,
        png: stored,
        seed,
        checked_by,
        adapters: used_adapters,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sdxl_req(w: u32, h: u32, steps: Option<u32>, guidance: Option<f64>) -> ImageRequest {
        ImageRequest {
            prompt: "a red fox".into(),
            width: w,
            height: h,
            steps,
            seed: Some(1),
            consent_id: None,
            init: None,
            strength: 0.5,
            negative: None,
            guidance,
            sampler: None,
            preview: false,
            instruct: None,
            adapters: Vec::new(),
            engine: None,
        }
    }

    #[test]
    fn sdxl_limits_allow_1024_and_refuse_out_of_range() {
        assert!(check_limits_sdxl(&sdxl_req(1024, 1024, None, None)).is_none());
        assert!(check_limits_sdxl(&sdxl_req(1024, 768, Some(30), Some(7.0))).is_none());
        assert!(check_limits_sdxl(&sdxl_req(1088, 1024, None, None))
            .unwrap()
            .starts_with("size-unsupported"));
        assert!(check_limits_sdxl(&sdxl_req(1000, 1024, None, None))
            .unwrap()
            .starts_with("size-unsupported"));
        assert!(check_limits_sdxl(&sdxl_req(512, 512, Some(0), None))
            .unwrap()
            .starts_with("steps-out-of-range"));
        assert!(check_limits_sdxl(&sdxl_req(512, 512, Some(101), None))
            .unwrap()
            .starts_with("steps-out-of-range"));
        assert!(check_limits_sdxl(&sdxl_req(512, 512, None, Some(f64::NAN)))
            .unwrap()
            .starts_with("guidance-out-of-range"));
        let mut r = sdxl_req(512, 512, None, None);
        r.prompt = " ".into();
        assert_eq!(
            check_limits_sdxl(&r).as_deref(),
            Some("prompt-length-invalid")
        );
    }

    /// LTX-E31: Sana-Sprint gets what it can do; everything else is refused by name (CWE-20).
    #[test]
    fn sana_limits_name_what_the_model_does_not_do() {
        assert!(check_limits_sana(&sdxl_req(1024, 1024, None, None)).is_none());
        assert!(check_limits_sana(&sdxl_req(512, 768, Some(4), Some(1.0))).is_none());
        let refused = |r: &ImageRequest, code: &str| {
            assert!(check_limits_sana(r).unwrap().starts_with(code), "{code}");
        };
        refused(&sdxl_req(1088, 1024, None, None), "size-unsupported");
        refused(&sdxl_req(512, 512, Some(20), None), "steps-out-of-range");
        refused(&sdxl_req(512, 512, None, Some(f64::NAN)), "guidance");
        let mut r = sdxl_req(512, 512, None, None);
        r.negative = Some("blurry".into());
        refused(&r, "negative-prompt-unsupported");
        r.negative = Some("  ".into());
        assert!(check_limits_sana(&r).is_none());
        r.sampler = Some("Euler".into());
        refused(&r, "sampler-unsupported");
        r.sampler = None;
        r.init = Some(InitSource::Output("x".into()));
        refused(&r, "image-to-image-unsupported");
    }

    #[test]
    fn sdxl_sampler_names_map_to_allow_listed_schedulers() {
        use crate::image_diffusion_sdxl::SdxlScheduler;
        assert_eq!(sdxl_scheduler_for(None), SdxlScheduler::Euler);
        assert_eq!(sdxl_scheduler_for(Some("Euler")), SdxlScheduler::Euler);
        assert_eq!(sdxl_scheduler_for(Some("DDIM")), SdxlScheduler::Ddim);
        assert_eq!(sdxl_scheduler_for(Some("UniPC")), SdxlScheduler::UniPc);
        assert_eq!(
            sdxl_scheduler_for(Some("DPM++ 2M; rm -rf /")),
            SdxlScheduler::Euler
        );
    }

    #[test]
    fn base64_matches_the_rfc_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn limits_are_named() {
        assert!(check_limits("a red cube", 512, 512, 1).is_none());
        assert!(check_limits("", 512, 512, 1)
            .unwrap()
            .starts_with("prompt-length-invalid"));
        assert!(check_limits("x", 500, 512, 1)
            .unwrap()
            .starts_with("size-unsupported"));
        assert!(check_limits("x", 1024, 512, 1)
            .unwrap()
            .starts_with("size-unsupported"));
        assert!(check_limits("x", 512, 512, 0)
            .unwrap()
            .starts_with("steps-out-of-range"));
        assert!(check_limits("x", 512, 512, 9)
            .unwrap()
            .starts_with("steps-out-of-range"));
        assert!(check_limits(&"x".repeat(2001), 512, 512, 1).is_some());
    }

    /// Copies a small folder of test files.
    fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap().flatten() {
            let target = to.join(e.file_name());
            if e.path().is_dir() {
                copy_tree(&e.path(), &target);
            } else {
                std::fs::copy(e.path(), target).unwrap();
            }
        }
    }

    fn req(steps: Option<u32>) -> ImageRequest {
        ImageRequest {
            prompt: "a lighthouse".into(),
            width: 512,
            height: 512,
            steps,
            seed: Some(1),
            consent_id: None,
            init: None,
            strength: 1.0,
            negative: None,
            guidance: None,
            sampler: None,
            preview: false,
            instruct: None,
            adapters: Vec::new(),
            engine: None,
        }
    }

    #[test]
    fn multistep_is_chosen_only_when_asked_for() {
        assert!(!wants_multistep(&req(None)));
        assert!(!wants_multistep(&req(Some(4))));
        assert!(wants_multistep(&req(Some(20))));
        let mut r = req(None);
        r.guidance = Some(7.0);
        assert!(wants_multistep(&r));
        let mut r = req(None);
        r.negative = Some("blurry".into());
        assert!(wants_multistep(&r));
        let mut r = req(None);
        r.sampler = Some("DDIM".into());
        assert!(wants_multistep(&r));
        // UNX-RUN-09 G4: LoRA adapters only exist on the multi-step backend.
        let mut r = req(None);
        r.adapters = vec![("style".into(), 0.8)];
        assert!(wants_multistep(&r));
        // Image-to-image always stays on SD-Turbo.
        let mut r = req(Some(30));
        r.init = Some(InitSource::Output("x".into()));
        assert!(!wants_multistep(&r));
    }

    #[test]
    fn samplers_map_to_the_two_native_schedulers() {
        assert_eq!(scheduler_for(Some("DDIM")), SdScheduler::Ddim);
        assert_eq!(scheduler_for(Some("Euler a")), SdScheduler::UniPc);
        assert_eq!(scheduler_for(None), SdScheduler::UniPc);
    }

    #[test]
    fn multistep_limits_are_named() {
        assert!(check_limits_multistep(&req(None)).is_none());
        assert!(check_limits_multistep(&req(Some(100))).is_none());
        assert!(check_limits_multistep(&req(Some(101)))
            .unwrap()
            .starts_with("steps-out-of-range"));
        assert!(check_limits_multistep(&req(Some(0)))
            .unwrap()
            .starts_with("steps-out-of-range"));
        for g in [0.5, 20.5, f64::NAN, f64::INFINITY] {
            let mut r = req(None);
            r.guidance = Some(g);
            assert!(
                check_limits_multistep(&r)
                    .unwrap()
                    .starts_with("guidance-out-of-range"),
                "{g}"
            );
        }
        let mut r = req(None);
        r.negative = Some("n".repeat(2001));
        assert_eq!(
            check_limits_multistep(&r).unwrap(),
            "negative-prompt-too-long"
        );
        let mut r = req(None);
        r.width = 520;
        assert!(check_limits_multistep(&r)
            .unwrap()
            .starts_with("size-unsupported"));
    }

    #[test]
    fn backend_choice_follows_the_installed_folders() {
        let d = std::env::temp_dir().join(format!("nexus_pick_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // Nothing installed: no backend.
        assert!(pick_backend(&d, &req(Some(20))).is_none());
        // A multi-step SD 2 folder alone serves every text-to-image request, but never image-to-image.
        let m = d.join("sd21-base");
        for f in [
            "text_encoder/model.fp16.safetensors",
            "unet/diffusion_pytorch_model.fp16.safetensors",
            "vae/diffusion_pytorch_model.fp16.safetensors",
            "tokenizer/vocab.json",
            "tokenizer/merges.txt",
        ] {
            std::fs::create_dir_all(m.join(f).parent().unwrap()).unwrap();
            std::fs::write(m.join(f), b"x").unwrap();
        }
        std::fs::write(
            m.join("unet/config.json"),
            br#"{"cross_attention_dim":1024}"#,
        )
        .unwrap();
        std::fs::create_dir_all(m.join("scheduler")).unwrap();
        std::fs::write(
            m.join("scheduler/scheduler_config.json"),
            br#"{"timestep_spacing":"leading"}"#,
        )
        .unwrap();
        assert!(matches!(
            pick_backend(&d, &req(None)),
            Some(Backend::MultiStep(_))
        ));
        assert!(matches!(
            pick_backend(&d, &req(Some(30))),
            Some(Backend::MultiStep(_))
        ));
        let mut r = req(None);
        r.init = Some(InitSource::Output("x".into()));
        assert!(
            pick_backend(&d, &r).is_none(),
            "image-to-image needs SD-Turbo"
        );
        // LTX-E12: with SD-Turbo beside it, the usual choice follows the request and a named engine comes first.
        let t = d.join("sd-turbo");
        copy_tree(&m, &t);
        for f in [
            "text_encoder/model.safetensors",
            "unet/diffusion_pytorch_model.safetensors",
            "vae/diffusion_pytorch_model.safetensors",
        ] {
            std::fs::write(t.join(f), b"x").unwrap();
        }
        std::fs::write(
            t.join("scheduler/scheduler_config.json"),
            br#"{"timestep_spacing":"trailing"}"#,
        )
        .unwrap();
        let name = |engine: Option<&str>, steps: Option<u32>| {
            let mut r = req(steps);
            r.engine = engine.map(str::to_string);
            pick_backend(&d, &r).unwrap().name()
        };
        assert_eq!(name(None, None), "sd-turbo");
        assert_eq!(name(None, Some(30)), "sd2");
        assert_eq!(name(Some("sd2"), None), "sd2");
        assert_eq!(name(Some("sd-turbo"), Some(4)), "sd-turbo");
        // What SD-Turbo can't do, an engine that is off and an unknown name leave the usual choice, which `run`
        // refuses for a request that names an engine.
        assert_eq!(name(Some("sd-turbo"), Some(30)), "sd2");
        assert_eq!(name(Some("sdxl"), None), "sd-turbo");
        assert_eq!(name(Some("../../etc"), None), "sd-turbo");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Passes every picture (test only): the real classifiers are model files this machine may not have; the gate
    /// order and the backend wiring are what this test checks.
    struct AllowAll;
    impl crate::media_content_gate::ImageClassifier for AllowAll {
        fn id(&self) -> &str {
            "test-allow-all"
        }
        fn classify_rgb(
            &self,
            _: &[u8],
            _: u32,
            _: u32,
        ) -> Result<Vec<crate::media_content_gate::Finding>, crate::media_content_gate::ClassifyError>
        {
            Ok(Vec::new())
        }
    }

    /// NRT-7 end to end on real weights (`NEXUS_REAL_SD2_DIR`, an SD 2.1-base diffusers folder): a request with
    /// guidance, a negative prompt and "DDIM" goes to the multi-step backend, passes the gates, is stored with its
    /// mark, and is recorded under the multi-step model name; a guidance above the cap is refused by name.
    #[tokio::test(flavor = "multi_thread")]
    async fn real_multistep_request_goes_through_the_gates() {
        let Ok(src) = std::env::var("NEXUS_REAL_SD2_DIR") else {
            eprintln!("skipped: NEXUS_REAL_SD2_DIR not set");
            return;
        };
        let base = std::env::temp_dir().join(format!("nexus_real_route_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let m = base.join("sd21-base");
        std::fs::create_dir_all(&m).unwrap();
        // The folder itself must be a real directory (symlinked model folders are skipped); its parts may link.
        for part in ["text_encoder", "tokenizer", "unet", "vae", "scheduler"] {
            #[cfg(unix)]
            std::os::unix::fs::symlink(std::path::Path::new(&src).join(part), m.join(part))
                .unwrap();
            #[cfg(windows)]
            std::os::windows::fs::symlink_dir(std::path::Path::new(&src).join(part), m.join(part))
                .unwrap();
        }
        let state = Arc::new(RuntimeAppState::new(&base, Some(2048)));
        {
            let mut g = state.content_gate.write().await;
            *g = g.clone().with_image_classifier(Arc::new(AllowAll));
        }
        assert!(backend_installed(&state));
        let mut r = req(Some(12));
        r.guidance = Some(7.5);
        r.negative = Some("blurry, low quality".into());
        r.sampler = Some("DDIM".into());
        let t0 = std::time::Instant::now();
        let out = produce_image(&state, r)
            .await
            .expect("a backend")
            .expect("generated");
        eprintln!(
            "multi-step route: 12 DDIM steps, guided, {:.1} s",
            t0.elapsed().as_secs_f64()
        );
        assert_eq!(out.record.model, "sd2-multistep");
        assert_eq!(out.record.backend, "candle-sd2-multistep");
        assert_eq!(out.seed, 1);
        assert!(out.png.starts_with(b"\x89PNG"), "a PNG comes back");
        assert!(
            out.checked_by.iter().any(|c| c == "test-allow-all"),
            "{:?}",
            out.checked_by
        );
        let mut bad = req(Some(20));
        bad.guidance = Some(25.0);
        let refused = produce_image(&state, bad).await.unwrap().err().unwrap();
        assert_eq!(refused.0, StatusCode::BAD_REQUEST);
        assert!(
            refused.1.starts_with("guidance-out-of-range"),
            "{}",
            refused.1
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// LTX-E30: a planner refusal is "try again later", an adapter problem is the caller's, the rest is ours.
    #[test]
    fn backend_errors_map_to_fixed_answers() {
        let refused = generation_error("media-plan-refused:wont_fit:fits-512".into());
        assert_eq!(refused.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(refused.1, "media-plan-refused:wont_fit:fits-512");
        assert_eq!(
            generation_error("adapter-missing:style".into()).0,
            StatusCode::BAD_REQUEST
        );
        let other = generation_error("weights-missing".into());
        assert_eq!(other.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(other.1, "generation-failed:weights-missing");
        // A code that only contains the refusal text somewhere inside is not a refusal.
        assert_eq!(
            generation_error("x media-plan-refused:".into()).0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    /// LTX-E30 end to end on real weights (`NEXUS_REAL_SD_TURBO_DIR`, an SD-Turbo diffusers folder): with the
    /// hook off a request runs as always and no planner state appears; with the hook on the same request is
    /// priced first, runs with the decoder the planner chose (the only one loaded), passes the same gates, and
    /// is learned from. On a machine where the job does not fit, the answer must be the fixed 503 refusal with
    /// nothing loaded; both outcomes are checked.
    // The guard only serialises this test with the one other test that sets the process-wide switch; no code
    // under test takes it, so holding it across an await cannot deadlock.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test(flavor = "multi_thread")]
    async fn real_turbo_request_runs_through_the_plan_hook() {
        use crate::image_diffusion_candle::VaeDecode;
        use crate::media_plan::{self, Mode};
        use crate::media_plan_hook::{self as hook, Switch};
        let Ok(src) = std::env::var("NEXUS_REAL_SD_TURBO_DIR") else {
            eprintln!("skipped: NEXUS_REAL_SD_TURBO_DIR not set");
            return;
        };
        let _switch = hook::TEST_SWITCH_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let base =
            std::env::temp_dir().join(format!("nexus_real_turbo_hook_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let m = base.join("sd-turbo");
        std::fs::create_dir_all(&m).unwrap();
        for part in ["text_encoder", "tokenizer", "unet", "vae", "scheduler"] {
            #[cfg(unix)]
            std::os::unix::fs::symlink(std::path::Path::new(&src).join(part), m.join(part))
                .unwrap();
            #[cfg(windows)]
            std::os::windows::fs::symlink_dir(std::path::Path::new(&src).join(part), m.join(part))
                .unwrap();
        }
        let state = Arc::new(RuntimeAppState::new(&base, Some(2048)));
        {
            let mut g = state.content_gate.write().await;
            *g = g.clone().with_image_classifier(Arc::new(AllowAll));
        }
        assert!(backend_installed(&state));
        let small = || {
            let mut r = req(Some(2));
            (r.width, r.height) = (256, 256);
            r
        };
        let plan_file = crate::media_plan_route::state_path(&state.models_dir);
        let loaded = |state: &RuntimeAppState| -> Option<[bool; 3]> {
            state.image_engine.lock().unwrap().as_ref().map(|e| {
                [
                    e.decoder_loaded(VaeDecode::Full),
                    e.decoder_loaded(VaeDecode::Banded),
                    e.decoder_loaded(VaeDecode::Tiny),
                ]
            })
        };

        // 1. Hook off (the default): the request runs and the planner is never touched.
        hook::force(None);
        let plain = produce_image(&state, small())
            .await
            .expect("a backend")
            .expect("generated");
        assert_eq!(plain.record.backend, "candle-sd-turbo");
        assert!(plain.png.starts_with(b"\x89PNG"));
        assert!(
            !plan_file.exists(),
            "the default path writes no planner state"
        );
        assert!(loaded(&state).is_some());

        // 2. Hook on, from a cold start.
        *state.image_engine.lock().unwrap() = None;
        hook::force(Some(Switch {
            mode: Mode::Cautious,
            confirmed: false,
            allow_sliced: false,
        }));
        let t0 = std::time::Instant::now();
        match produce_image(&state, small()).await.expect("a backend") {
            Ok(out) => {
                eprintln!(
                    "hook route: cold 256 px, 2 steps, {:.1} s",
                    t0.elapsed().as_secs_f64()
                );
                // The same gates and the same record as without the hook.
                assert_eq!(out.record.backend, "candle-sd-turbo");
                assert_eq!(out.record.model, plain.record.model);
                assert!(out.png.starts_with(b"\x89PNG"));
                assert!(out.checked_by.iter().any(|c| c == "test-allow-all"));
                // Exactly one decoder was loaded: the one the planner chose, and its job is a proof now.
                let l = loaded(&state).expect("the engine is loaded");
                assert_eq!(l.iter().filter(|&&x| x).count(), 1, "{l:?}");
                assert!(!l[2], "a picture is never decoded as a preview");
                let st = media_plan::State::load(&plan_file);
                let bucket = if l[0] {
                    "sd-turbo/full"
                } else {
                    "sd-turbo/banded"
                };
                assert_eq!(st.buckets[bucket].proven.len(), 1, "{:?}", st.buckets);
                assert!(st.pending.is_empty());
                assert!(!st.buckets[bucket].proven[0].resident);
                let k = st.calibration["sd-turbo"];
                assert_eq!(
                    (k.load.samples, k.step.samples, k.decode.samples),
                    (1, 1, 1)
                );
                // 3. The same request again, engine warm: a second timing, no second load.
                let again = produce_image(&state, small())
                    .await
                    .expect("a backend")
                    .expect("generated");
                assert!(again.png.starts_with(b"\x89PNG"));
                let st = media_plan::State::load(&plan_file);
                let k = st.calibration["sd-turbo"];
                assert_eq!((k.load.samples, k.decode.samples), (1, 2));
                assert!(st.pending.is_empty());
                assert_eq!(loaded(&state), Some(l), "no other decoder was loaded");
            }
            Err((code, text)) => {
                eprintln!("hook route: refused on this machine ({text})");
                assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
                assert!(text.starts_with(hook::REFUSED), "{text}");
                assert!(loaded(&state).is_none(), "a refusal loads nothing");
                assert!(media_plan::State::load(&plan_file).pending.is_empty());
            }
        }
        hook::unforce();
        let _ = std::fs::remove_dir_all(&base);
    }
}
