// =============================================================================
// File: crates/nexus-runtime/src/media_plan_hook.rs
// @security NIST SP 800-53 SC-5 / SC-6 / SI-10, CWE-20 / CWE-209 / CWE-400 / CWE-770 (detail below)
// Purpose: LTX-E30 (docs/roadmap/LTX-CONCEPTS-PLAN.md): the OPT-IN hook that puts the media job planner
//          (`media_plan.rs`) around a real SD-Turbo text-to-image job, and since LTX-E33 around a Sana-Sprint
//          one (which has one decoder and one attention kernel, so it only fits or does not). Before the job it asks the planner
//          whether the job fits in the memory that is free right now and lets it pick the decoder (full when
//          it fits, because it decodes faster; banded otherwise; both give the same pixels) and, when allowed,
//          the attention kernel (sliced when the whole kernel would not fit). A job that does not fit is refused
//          BEFORE anything is loaded. After the job the planner learns from it: the job becomes a proof for
//          this machine and its stage times correct the time estimates. Manual: docs/features/media-job-planner.md.
// Opt-in:  off unless `NEXUS_MEDIA_PLAN_HOOK` is `1`, `true`, `on` or `cautious` (Cautious mode) or `brave`
//          (Brave mode with the operator's standing yes). `NEXUS_MEDIA_PLAN_ALLOW_SLICED=1` also lets the
//          planner switch a job to sliced attention. With the hook off this file is never reached and the
//          picture path is byte for byte what it was.
// Scope:   SD-Turbo text-to-image and previews, Sana-Sprint pictures. Image-to-image jobs are not planned (their start-picture
//          encode was not measured) and run as before.
// Inputs:  width, height, steps and the preview flag of a request that already passed the route's own limits
//          (still UNTRUSTED here and checked again by `media_plan::validate`); the free memory reported by the
//          operating system; this machine's own state file.
// Outputs: the picture's pixels or a fixed error code; `<models>/media_plan/state.json` (mode 0600; `state-fast.json`
//          with `NEXUS_SD_KERNELS=fast`) is updated.
// Trust boundary: nothing in this file comes from the request except numbers and one boolean. The prompt is
//          passed through to the engine untouched and is never logged or stored here.
// Security controls:
//   - CWE-400 / CWE-770 (NIST SP 800-53 SC-5, SC-6): a job predicted not to fit is refused before the engine
//     or a decoder is loaded, so a request cannot push the machine into swap or the out-of-memory killer.
//   - CWE-20 (NIST SI-10): the job is validated by the planner against the engine's own limits; the switch
//     values are matched against fixed words and anything else leaves the hook off.
//   - CWE-209 / CWE-200: a refusal is `media-plan-refused:<verdict>` plus at most `:fits-<side>` (a number
//     the planner computed); no path, no prompt, no parser text. The log line carries numbers and the
//     planner's own fixed sentences only (CWE-117: nothing from the request is logged).
//   - CWE-22: the only path written is the server's own state file; the request names none.
//   - Fail closed: a planner choice the engine cannot serve is an error, never silently another choice; when
//     the free memory cannot be read the small fallback of `ram_ceiling` is used; a job whose process dies
//     stays an open attempt and becomes a recorded failure after its deadline.
//   - LTX-E6: before a refusal counts, idle engines are dropped and the planner is asked again, each step once
//     (`media_room.rs`).
//   - CPU only: no GPU is touched (owner GPU rule 2026-12-01).
// Dependencies: the crate's own planner, SD-Turbo and Sana engines; std. No new dependency.
// Removal: delete this file, its `pub mod` line and the two branches in `image_produce.rs`.
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Instant;

use crate::image_diffusion_candle::{
    Attention as EngineAttention, JobChoice, SdTurbo, UnetLoad, VaeDecode,
};
use crate::image_diffusion_sana::{SanaOutput, SanaPipeline, SanaRequest};
use crate::media_plan::{self, Attention, Decode, MediaJob, Mode, Options, Outcome, StageTimes};
use crate::media_room::{Room, Step};

/// The planner's id of SD-Turbo.
pub const TURBO: &str = "sd-turbo";
/// The planner's id of Sana-Sprint (LTX-E33).
pub const SANA: &str = "sana-sprint";

/// Prefix of every refusal this hook returns; `image_produce.rs` maps it to "try again later" (503).
pub const REFUSED: &str = "media-plan-refused:";

/// Seconds an open attempt may stay unreported before it counts as a failure, at the very least.
const MIN_DEADLINE_S: u64 = 900;

/// What the operator switched on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Switch {
    /// Cautious (only jobs that are proven or predicted to fit) or Brave.
    pub mode: Mode,
    /// Brave only: the operator's standing yes to jobs between the cautious budget and the hard wall. The
    /// hard wall and known failures still refuse.
    pub confirmed: bool,
    /// The planner may switch a job to sliced attention (the same picture up to float rounding).
    pub allow_sliced: bool,
}

// 0 = follow the environment, 1 = forced Cautious, 2 = forced Brave, 3 = forced off; bit 4 = allow sliced.
static FORCED: AtomicU8 = AtomicU8::new(0);

/// Turns the hook on or off for this process, whatever the environment says (embedders and tests).
pub fn force(switch: Option<Switch>) {
    let v = match switch {
        None => 3,
        Some(s) => {
            (if s.mode == Mode::Brave { 2 } else { 1 }) | (if s.allow_sliced { 4 } else { 0 })
        }
    };
    FORCED.store(v, Ordering::SeqCst);
}

/// Follows the environment again (the default).
pub fn unforce() {
    FORCED.store(0, Ordering::SeqCst);
}

/// Tests that call [`force`] hold this lock, so two of them never fight over the process-wide switch.
#[cfg(test)]
pub(crate) static TEST_SWITCH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Reads the two switch values. Pure, so the accepted words can be tested without touching the environment.
///
/// `hook`: `1`, `true`, `on`, `cautious` (Cautious) or `brave`; anything else, or nothing, is off.
/// `sliced`: `1`, `true` or `on` allows the sliced-attention rung.
///
/// Security: fixed allow-list (CWE-20); an unknown word never turns anything on.
pub fn switch_from(hook: Option<&str>, sliced: Option<&str>) -> Option<Switch> {
    let on = |v: Option<&str>| matches!(v.map(str::trim), Some("1" | "true" | "on"));
    let (mode, confirmed) = match hook.map(str::trim) {
        Some("1" | "true" | "on" | "cautious") => (Mode::Cautious, false),
        Some("brave") => (Mode::Brave, true),
        _ => return None,
    };
    Some(Switch {
        mode,
        confirmed,
        allow_sliced: on(sliced),
    })
}

/// The hook's switch right now: [`force`] when it was called, otherwise `NEXUS_MEDIA_PLAN_HOOK` and
/// `NEXUS_MEDIA_PLAN_ALLOW_SLICED`. `None` means the hook is off.
pub fn switch() -> Option<Switch> {
    match FORCED.load(Ordering::SeqCst) {
        0 => switch_from(
            std::env::var("NEXUS_MEDIA_PLAN_HOOK").ok().as_deref(),
            std::env::var("NEXUS_MEDIA_PLAN_ALLOW_SLICED")
                .ok()
                .as_deref(),
        ),
        3 => None,
        v => Some(Switch {
            mode: if v & 2 != 0 {
                Mode::Brave
            } else {
                Mode::Cautious
            },
            confirmed: v & 2 != 0,
            allow_sliced: v & 4 != 0,
        }),
    }
}

/// What the engine holds right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineView {
    /// `None` when the engine is not loaded; otherwise which decoders are in memory (full, banded, tiny).
    pub decoders_loaded: Option<[bool; 3]>,
    /// The engine can run sliced attention (or will be able to once loaded).
    pub sliced_available: bool,
}

/// The picture that was asked for, as far as the planner needs to know it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ask {
    /// The planner's engine id: [`TURBO`] or [`SANA`].
    pub engine: &'static str,
    pub width: u32,
    pub height: u32,
    pub steps: u32,
    /// The request asked for the tiny preview decoder.
    pub preview: bool,
    /// The decoder the operator named with `NEXUS_SD_DECODE`; `None` lets the planner choose between the two
    /// exact decoders.
    pub decode_named: Option<Decode>,
    /// `NEXUS_SD_ATTENTION=sliced`: sliced attention is the engine's default, not a change.
    pub sliced_default: bool,
}

/// An admitted job: what to run, and what to report back with [`finish`].
#[derive(Debug)]
pub struct Ticket {
    id: u64,
    state_path: PathBuf,
    job: MediaJob,
    /// The decoder the job runs with. Means nothing for an engine with one decoder.
    pub decode: Decode,
    /// True when the job runs with sliced attention.
    pub sliced: bool,
    /// The change to the request in the planner's words; `None` when it runs as asked.
    pub change: Option<String>,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn verdict_word(v: media_plan::Verdict) -> &'static str {
    use media_plan::Verdict::*;
    match v {
        Fits => "fits",
        FitsWithChange => "fits_with_change",
        OverBudget => "over_budget",
        WontFit => "wont_fit",
        Unmeasured => "unmeasured",
    }
}

/// Asks the planner about one job and, when it is admitted, opens an attempt in the state file.
///
/// Parameters: `sw` the switch; `state_path` this machine's planner state file; `view` what the engine holds;
/// `ask` the picture; `available` free memory in bytes; `now_unix` the time (a parameter so tests are exact).
/// Returns the ticket, or `media-plan-refused:<verdict>[:fits-<side>]` when the job may not start (the side
/// is the largest square the planner found to fit, when there is one), or `media-plan-invalid` for a job
/// outside the engine's limits.
///
/// Security: nothing is loaded and nothing but the state file is written (CWE-400); the error carries fixed
/// words and one computed number (CWE-209). A state file that cannot be written does not stop the job: the
/// plan stands, only the learning is lost.
pub fn begin(
    sw: Switch,
    state_path: &Path,
    view: EngineView,
    ask: Ask,
    available: u64,
    now_unix: u64,
) -> Result<Ticket, String> {
    let (job, opts) = question(sw, view, ask);
    let mut state = media_plan::State::load(state_path);
    // Attempts whose process died are failures by now.
    let expired = state.recover(now_unix);
    let plan = media_plan::plan(&job, opts, available, &state)
        .map_err(|_| "media-plan-invalid".to_string())?;
    if !plan.admit {
        if expired > 0 {
            let _ = state.save(state_path);
        }
        // SECURITY: numbers and the planner's own sentences only (CWE-117 / CWE-200).
        eprintln!(
            "[nexus] media plan: refused {}x{} steps {} ({}): {}",
            ask.width,
            ask.height,
            ask.steps,
            verdict_word(plan.verdict),
            plan.reasons.join(" ")
        );
        let hint = plan
            .largest_square_fit
            .map(|s| format!(":fits-{s}"))
            .unwrap_or_default();
        return Err(format!("{REFUSED}{}{hint}", verdict_word(plan.verdict)));
    }
    let run = plan.job.clone();
    let run_decode = run.decode.unwrap_or(Decode::Banded);
    let slot = match run_decode {
        Decode::Full => 0,
        Decode::Banded => 1,
        Decode::Tiny => 2,
    };
    let decoder_loaded = view.decoders_loaded.is_some_and(|l| l[slot]);
    let allowed_s = plan
        .eta
        .map_or(0.0, |e| e.high_s * 4.0)
        .clamp(0.0, 86_400.0) as u64;
    let deadline = now_unix.saturating_add(allowed_s.max(MIN_DEADLINE_S));
    let id = state.begin_at(
        &run,
        available,
        view.decoders_loaded.is_some(),
        decoder_loaded,
        deadline,
    );
    let _ = state.save(state_path);
    if let Some(change) = &plan.change {
        eprintln!(
            "[nexus] media plan: {}x{} steps {} runs with a change: {change}",
            ask.width, ask.height, ask.steps
        );
    }
    Ok(Ticket {
        id,
        state_path: state_path.to_path_buf(),
        sliced: run.sliced(),
        decode: run_decode,
        change: plan.change,
        job: run,
    })
}

/// What the planner is asked about a picture.
fn question(sw: Switch, view: EngineView, ask: Ask) -> (MediaJob, Options) {
    // The decoder asked for: the preview's tiny one, the operator's named one, else the full one. The planner
    // moves from full to banded by itself (the same pixels, less memory); it never moves to the tiny one here.
    // An engine with one decoder has nothing to choose.
    let choice = media_plan::engine(ask.engine).is_some_and(|e| !e.decodes.is_empty());
    let decode = if ask.preview {
        Some(Decode::Tiny)
    } else {
        choice.then(|| ask.decode_named.unwrap_or(Decode::Full))
    };
    let job = MediaJob {
        engine: ask.engine.into(),
        width: ask.width,
        height: ask.height,
        frames: 1,
        steps: ask.steps,
        decode,
        attention: ask.sliced_default.then_some(Attention::Sliced),
    };
    let opts = Options {
        mode: sw.mode,
        confirmed: sw.confirmed,
        // SECURITY: the hook never turns a picture into a preview on its own.
        allow_preview: false,
        resident: view.decoders_loaded.is_some(),
        allow_sliced: sw.allow_sliced && view.sliced_available,
        decoders_loaded: view.decoders_loaded,
    };
    (job, opts)
}

/// [`begin`], and when the job is refused for want of memory: give up what is idle and ask again (LTX-E6).
///
/// Parameters as for [`begin`]; `room` tells the free memory and gives idle engines and chat models up.
///
/// # Security
/// CWE-400: each step runs once, so the work before a refusal is bounded: at most three questions, and nothing is
/// loaded in between. The refusal the caller sees is the last one.
pub fn begin_with_room(
    sw: Switch,
    state_path: &Path,
    view: EngineView,
    ask: Ask,
    room: &mut dyn Room,
    now_unix: u64,
) -> Result<Ticket, String> {
    let mut answer = begin(sw, state_path, view, ask, room.available(), now_unix);
    for step in [Step::Engines, Step::Models] {
        if !matches!(&answer, Err(e) if e.starts_with(REFUSED)) {
            break;
        }
        let fits = |available: u64| {
            let (job, opts) = question(sw, view, ask);
            media_plan::plan(&job, opts, available, &media_plan::State::load(state_path))
                .is_ok_and(|p| p.admit)
        };
        if room.free(step, &fits) {
            answer = begin(sw, state_path, view, ask, room.available(), now_unix);
        }
    }
    answer
}

/// Reports how an admitted job ended. `Finished` makes the job a proof for this machine and, with `times`,
/// corrects the time estimates; `Failed` records a failure; `Withdrawn` (any error that says nothing about
/// memory) only closes the attempt.
///
/// Security: the state file is re-read first, so what another job learned in between is kept; it is written
/// with the planner's own atomic 0600 save.
pub fn finish(ticket: Ticket, outcome: Outcome, times: Option<StageTimes>) {
    let mut state = media_plan::State::load(&ticket.state_path);
    state.finish(ticket.id, outcome);
    if let (Outcome::Finished { .. }, Some(t)) = (outcome, times) {
        if let Some(law) = media_plan::validate(&ticket.job)
            .ok()
            .and_then(|(spec, _)| spec.law)
        {
            state.observe(&law, &ticket.job, &t);
        }
    }
    let _ = state.save(&ticket.state_path);
}

fn to_plan(d: VaeDecode) -> Decode {
    match d {
        VaeDecode::Full => Decode::Full,
        VaeDecode::Banded => Decode::Banded,
        VaeDecode::Tiny => Decode::Tiny,
    }
}

fn to_engine(d: Decode) -> VaeDecode {
    match d {
        Decode::Full => VaeDecode::Full,
        Decode::Banded => VaeDecode::Banded,
        Decode::Tiny => VaeDecode::Tiny,
    }
}

/// One planned SD-Turbo text-to-image job: plan, load what is missing, generate, report back.
///
/// Parameters: `sw` the switch ([`switch`]); `state_path` the planner state file; `slot` the server's engine
/// slot (the caller holds its lock, so one job runs at a time); `dir` the SD-Turbo folder; `prompt`, `width`,
/// `height`, `steps`, `seed` as for `SdTurbo::generate`; `preview` asks for the tiny decoder; `room` is the memory
/// the job may count on ([`crate::media_room`]).
/// Returns the RGB8 pixels.
///
/// # Errors
/// `media-plan-refused:...` (nothing was loaded), `media-plan-invalid`, or the engine's own error codes.
///
/// Security: see the file header. The engine is loaded WITHOUT a decoder and only the decoder the planner
/// chose is loaded, before the first step, so a missing decoder fails at once. An engine error closes the
/// attempt as withdrawn (it says nothing about memory); if the process dies instead, the attempt stays open
/// and becomes a failure after its deadline.
#[allow(clippy::too_many_arguments)]
pub fn run_turbo(
    sw: Switch,
    state_path: &Path,
    slot: &mut Option<SdTurbo>,
    dir: &Path,
    prompt: &str,
    width: u32,
    height: u32,
    steps: u32,
    seed: u64,
    preview: bool,
    room: &mut dyn Room,
) -> Result<Vec<u8>, String> {
    let view = match slot.as_ref() {
        Some(e) => EngineView {
            decoders_loaded: Some([
                e.decoder_loaded(VaeDecode::Full),
                e.decoder_loaded(VaeDecode::Banded),
                e.decoder_loaded(VaeDecode::Tiny),
            ]),
            sliced_available: e.sliced_available(),
        },
        None => EngineView {
            decoders_loaded: None,
            // The streamed loader (the default) always builds the sliced path.
            sliced_available: UnetLoad::from_env() == UnetLoad::Streamed,
        },
    };
    let ask = Ask {
        engine: TURBO,
        width,
        height,
        steps,
        preview,
        decode_named: VaeDecode::env_names_one().then(|| to_plan(VaeDecode::from_env())),
        sliced_default: EngineAttention::from_env() == EngineAttention::Sliced,
    };
    let ticket = begin_with_room(sw, state_path, view, ask, room, unix_now())?;
    let choice = JobChoice {
        decode: Some(to_engine(ticket.decode)),
        attention: Some(if ticket.sliced {
            EngineAttention::Sliced
        } else {
            EngineAttention::Whole
        }),
    };
    let mut times = None;
    let mut work = || -> Result<Vec<u8>, String> {
        let t0 = Instant::now();
        let loaded_now = slot.is_none();
        if loaded_now {
            *slot = Some(SdTurbo::load_without_decoder(dir)?);
        }
        let engine = slot.as_ref().ok_or("engine-missing")?;
        engine.ensure_decoder(to_engine(ticket.decode))?;
        let load_s = loaded_now.then(|| t0.elapsed().as_secs_f64());
        let mut marks: Vec<Instant> = Vec::with_capacity(steps as usize);
        let t1 = Instant::now();
        let pixels = engine.generate_planned(
            prompt,
            width,
            height,
            steps,
            seed,
            None,
            choice,
            &mut |_| marks.push(Instant::now()),
        )?;
        times = stage_times(load_s, t1, &marks, Instant::now());
        Ok(pixels)
    };
    let result = work();
    let outcome = if result.is_ok() {
        Outcome::Finished { peak: None }
    } else {
        Outcome::Withdrawn
    };
    finish(ticket, outcome, times);
    result
}

/// One planned Sana-Sprint job (LTX-E33): plan, load the engine if it is missing, paint, report back.
///
/// Parameters: `sw`, `state_path` and `slot` as for [`run_turbo`]; `dir` the Sana folder; `req` the picture;
/// `room` the memory the job may count on ([`crate::media_room`]).
///
/// # Errors
/// The request's own refusal first, then `media-plan-refused:...` (nothing was loaded), `media-plan-invalid`, or the
/// engine's error codes.
///
/// Security: CWE-400 - about 6 GiB are loaded only after the plan has admitted the job. An engine error closes the
/// attempt as withdrawn, as in [`run_turbo`].
pub fn run_sana(
    sw: Switch,
    state_path: &Path,
    slot: &mut Option<SanaPipeline>,
    dir: &Path,
    req: &SanaRequest<'_>,
    room: &mut dyn Room,
) -> Result<SanaOutput, String> {
    req.check()?;
    let view = EngineView {
        // Its one decoder is loaded with the rest.
        decoders_loaded: slot.is_some().then_some([true; 3]),
        sliced_available: false,
    };
    let ask = Ask {
        engine: SANA,
        width: req.width,
        height: req.height,
        steps: req.steps,
        preview: false,
        decode_named: None,
        sliced_default: false,
    };
    let ticket = begin_with_room(sw, state_path, view, ask, room, unix_now())?;
    let mut times = None;
    let mut work = || -> Result<SanaOutput, String> {
        let start = Instant::now();
        let cold = slot.is_none();
        if cold {
            *slot = Some(SanaPipeline::load(dir)?);
        }
        let engine = slot.as_ref().ok_or("engine-missing")?;
        let load_s = cold.then(|| start.elapsed().as_secs_f64());
        let mut marks: Vec<Instant> = Vec::with_capacity(req.steps as usize);
        let begun = Instant::now();
        let out = engine.generate_watched(req, &mut || marks.push(Instant::now()))?;
        times = stage_times(load_s, begun, &marks, Instant::now());
        Ok(out)
    };
    let result = work();
    let outcome = if result.is_ok() {
        Outcome::Finished { peak: None }
    } else {
        Outcome::Withdrawn
    };
    finish(ticket, outcome, times);
    result
}

/// The stage times of a finished job: `marks` holds the end of every step. `None` without a step.
fn stage_times(
    load_s: Option<f64>,
    begun: Instant,
    marks: &[Instant],
    end: Instant,
) -> Option<StageTimes> {
    let (first, last) = (marks.first()?, marks.last()?);
    Some(StageTimes {
        load_s,
        first_s: first.duration_since(begun).as_secs_f64(),
        step_s: (marks.len() > 1)
            .then(|| last.duration_since(*first).as_secs_f64() / (marks.len() - 1) as f64),
        decode_s: end.duration_since(*last).as_secs_f64(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media_plan::{State, CAUTIOUS_FRACTION, SANA_SPRINT_LAW, SD_TURBO_LAW};

    const GIB: u64 = 1 << 30;
    const NOW: u64 = 1_800_000_000;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nexus-media-hook-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        dir.join("media_plan").join("state.json")
    }

    fn cleanup(path: &Path) {
        if let Some(root) = path.parent().and_then(Path::parent) {
            let _ = std::fs::remove_dir_all(root);
        }
    }

    fn ask(side: u32) -> Ask {
        Ask {
            engine: TURBO,
            width: side,
            height: side,
            steps: 1,
            preview: false,
            decode_named: None,
            sliced_default: false,
        }
    }

    const CAUTIOUS: Switch = Switch {
        mode: Mode::Cautious,
        confirmed: false,
        allow_sliced: false,
    };
    const COLD: EngineView = EngineView {
        decoders_loaded: None,
        sliced_available: true,
    };

    fn job(side: u32, decode: Decode, sliced: bool) -> MediaJob {
        MediaJob {
            engine: "sd-turbo".into(),
            width: side,
            height: side,
            frames: 1,
            steps: 1,
            decode: Some(decode),
            attention: sliced.then_some(Attention::Sliced),
        }
    }

    #[test]
    fn the_switch_accepts_fixed_words_only() {
        assert_eq!(switch_from(None, None), None);
        for off in [
            "", "0", "off", "false", "no", "Brave", "CAUTIOUS", "1; rm", "yes",
        ] {
            assert_eq!(switch_from(Some(off), Some("1")), None, "{off:?}");
        }
        for on in ["1", "true", "on", "cautious", " on "] {
            assert_eq!(switch_from(Some(on), None), Some(CAUTIOUS), "{on:?}");
        }
        let brave = switch_from(Some("brave"), Some("on")).unwrap();
        assert_eq!(
            (brave.mode, brave.confirmed, brave.allow_sliced),
            (Mode::Brave, true, true)
        );
        // The sliced switch alone turns nothing on, and an unknown word leaves it off.
        assert_eq!(switch_from(None, Some("1")), None);
        assert!(!switch_from(Some("1"), Some("sliced")).unwrap().allow_sliced);
    }

    #[test]
    fn forcing_overrides_the_environment_both_ways() {
        let _switch = TEST_SWITCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        force(Some(Switch {
            mode: Mode::Brave,
            confirmed: true,
            allow_sliced: true,
        }));
        assert_eq!(
            switch(),
            Some(Switch {
                mode: Mode::Brave,
                confirmed: true,
                allow_sliced: true
            })
        );
        force(Some(CAUTIOUS));
        assert_eq!(switch(), Some(CAUTIOUS));
        force(None);
        assert_eq!(switch(), None);
        unforce();
    }

    #[test]
    fn a_job_that_fits_gets_the_full_decoder_and_is_learned_from() {
        let path = scratch("fits");
        let t = begin(CAUTIOUS, &path, COLD, ask(512), 64 * GIB, NOW).unwrap();
        assert_eq!(
            (t.decode, t.sliced, t.change.is_none()),
            (Decode::Full, false, true)
        );
        // The attempt is on disk while the job runs, with a deadline in the future.
        let open = State::load(&path);
        assert_eq!(open.pending.len(), 1);
        assert!(open.pending[0].deadline_unix >= NOW + MIN_DEADLINE_S);
        assert!(!open.pending[0].point.resident);
        let times = StageTimes {
            load_s: Some(6.0),
            first_s: 9.0,
            step_s: None,
            decode_s: 30.0,
        };
        finish(t, Outcome::Finished { peak: None }, Some(times));
        let done = State::load(&path);
        assert!(done.pending.is_empty());
        assert_eq!(done.buckets["sd-turbo/full"].proven.len(), 1);
        assert_eq!(done.calibration["sd-turbo"].load.samples, 1);
        // The same job with the same free memory is now proven here.
        let p = media_plan::plan(
            &job(512, Decode::Full, false),
            Options::default(),
            64 * GIB,
            &done,
        )
        .unwrap();
        assert_eq!(p.basis, media_plan::Basis::ProvenHere);
        cleanup(&path);
    }

    #[test]
    fn a_job_that_does_not_fit_is_refused_before_anything_is_written_or_loaded() {
        let path = scratch("refused");
        let e = begin(CAUTIOUS, &path, COLD, ask(768), GIB, NOW).unwrap_err();
        assert!(e.starts_with(REFUSED) && e.contains("wont_fit"), "{e}");
        // Fixed words and at most one number: no path, no space, nothing from a request.
        assert!(e
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-:_".contains(c)));
        assert!(
            !path.exists(),
            "a refusal with nothing to record writes no state"
        );
        // With room for a smaller picture the refusal names it.
        let l = SD_TURBO_LAW;
        let room = (l.need_bytes(&job(384, Decode::Banded, false), false) as f64
            / CAUTIOUS_FRACTION) as u64
            + GIB / 64;
        let e = begin(CAUTIOUS, &path, COLD, ask(768), room, NOW).unwrap_err();
        let side: u32 = e.rsplit("fits-").next().unwrap().parse().unwrap();
        assert!(e.starts_with(REFUSED) && (384..768).contains(&side), "{e}");
        // Out-of-range numbers are a fixed error, not a panic.
        let mut bad = ask(512);
        bad.width = 513;
        assert_eq!(
            begin(CAUTIOUS, &path, COLD, bad, 64 * GIB, NOW).unwrap_err(),
            "media-plan-invalid"
        );
        cleanup(&path);
    }

    #[test]
    fn the_decoder_follows_the_memory_and_the_operator() {
        let path = scratch("decoder");
        let l = SD_TURBO_LAW;
        // Engine loaded with the banded decoder only; room for a banded job, not for loading the full one.
        let warm = EngineView {
            decoders_loaded: Some([false, true, false]),
            sliced_available: true,
        };
        let nb = l.need_bytes_at(&job(512, Decode::Banded, false), true, true);
        let nf = l.need_bytes_at(&job(512, Decode::Full, false), true, false);
        let room = ((nb as f64 / CAUTIOUS_FRACTION) as u64 + GIB / 64)
            .min((nf as f64 / CAUTIOUS_FRACTION) as u64 - 1);
        let t = begin(CAUTIOUS, &path, warm, ask(512), room, NOW).unwrap();
        assert_eq!(t.decode, Decode::Banded);
        assert!(t.change.as_deref().is_some_and(|c| c.contains("banded")));
        let open = State::load(&path);
        assert!(open.pending[0].point.resident && !open.pending[0].point.decoder_pending);
        finish(t, Outcome::Withdrawn, None);
        // A withdrawn job teaches nothing and leaves no open attempt.
        let after = State::load(&path);
        assert!(after.pending.is_empty() && after.buckets.is_empty());
        // With plenty of room the full decoder is loaded for the job: recorded as "decoder still to load".
        let t = begin(CAUTIOUS, &path, warm, ask(512), 64 * GIB, NOW).unwrap();
        assert_eq!(t.decode, Decode::Full);
        assert!(State::load(&path).pending[0].point.decoder_pending);
        finish(t, Outcome::Withdrawn, None);
        // The operator's named decoder is kept even with plenty of room.
        let mut named = ask(512);
        named.decode_named = Some(Decode::Banded);
        let t = begin(CAUTIOUS, &path, COLD, named, 64 * GIB, NOW).unwrap();
        assert_eq!((t.decode, t.change.is_none()), (Decode::Banded, true));
        finish(t, Outcome::Withdrawn, None);
        // A preview asks for the tiny decoder; that is the request, not a change.
        let mut preview = ask(512);
        preview.preview = true;
        let t = begin(CAUTIOUS, &path, COLD, preview, 64 * GIB, NOW).unwrap();
        assert_eq!((t.decode, t.change.is_none()), (Decode::Tiny, true));
        finish(t, Outcome::Withdrawn, None);
        // A picture is never turned into a preview, however little memory there is.
        let nt = l.need_bytes_at(&job(768, Decode::Tiny, false), true, false);
        let tight = (nt as f64 / CAUTIOUS_FRACTION) as u64 + GIB / 64;
        if let Ok(t) = begin(CAUTIOUS, &path, warm, ask(768), tight, NOW) {
            assert_ne!(t.decode, Decode::Tiny);
            finish(t, Outcome::Withdrawn, None);
        }
        cleanup(&path);
    }

    #[test]
    fn sliced_attention_is_used_only_when_allowed_and_available() {
        let path = scratch("sliced");
        let l = SD_TURBO_LAW;
        let warm = EngineView {
            decoders_loaded: Some([false, true, false]),
            sliced_available: true,
        };
        let cut = l.need_bytes_at(&job(768, Decode::Banded, true), true, true);
        let whole = l.need_bytes_at(&job(768, Decode::Banded, false), true, true);
        let room = (cut as f64 / CAUTIOUS_FRACTION) as u64 + GIB / 64;
        assert!((room as f64 * CAUTIOUS_FRACTION) < whole as f64);
        // Not allowed: refused.
        assert!(begin(CAUTIOUS, &path, warm, ask(768), room, NOW).is_err());
        // Allowed: the job runs sliced with the loaded banded decoder.
        let allow = Switch {
            allow_sliced: true,
            ..CAUTIOUS
        };
        let t = begin(allow, &path, warm, ask(768), room, NOW).unwrap();
        assert!(t.sliced && t.decode == Decode::Banded);
        assert!(t.change.as_deref().is_some_and(|c| c.contains("sliced")));
        finish(t, Outcome::Finished { peak: None }, None);
        assert!(State::load(&path)
            .buckets
            .contains_key("sd-turbo/banded+sliced"));
        // Allowed but the engine cannot (buffered loader): refused, never a silent other choice.
        let no_sliced = EngineView {
            sliced_available: false,
            ..warm
        };
        assert!(begin(allow, &path, no_sliced, ask(768), room, NOW).is_err());
        // With room for the whole kernel it is used even when sliced is allowed (the identical picture).
        let t = begin(allow, &path, warm, ask(768), 64 * GIB, NOW).unwrap();
        assert!(!t.sliced);
        finish(t, Outcome::Withdrawn, None);
        // The operator's default of sliced attention is the request itself.
        let mut own = ask(768);
        own.sliced_default = true;
        let t = begin(CAUTIOUS, &path, warm, own, room, NOW).unwrap();
        assert!(t.sliced && t.change.as_deref().is_none_or(|c| !c.contains("sliced")));
        finish(t, Outcome::Withdrawn, None);
        cleanup(&path);
    }

    #[test]
    fn brave_tries_what_cautious_refuses_and_a_dead_job_becomes_a_failure() {
        let path = scratch("brave");
        let l = SD_TURBO_LAW;
        let named = Ask {
            decode_named: Some(Decode::Banded),
            ..ask(512)
        };
        let need = l.need_bytes(&job(512, Decode::Banded, false), false);
        let room = (need as f64 / 0.80) as u64; // over the cautious budget, under the hard wall
        let e = begin(CAUTIOUS, &path, COLD, named, room, NOW).unwrap_err();
        assert!(e.contains("over_budget"), "{e}");
        let brave = switch_from(Some("brave"), None).unwrap();
        let t = begin(brave, &path, COLD, named, room, NOW).unwrap();
        // The process "dies": the ticket is never finished.
        let deadline = State::load(&path).pending[0].deadline_unix;
        drop(t);
        // Before the deadline the attempt is still open; after it the next plan records the failure and
        // even Brave refuses the same job with the same free memory.
        let e = begin(brave, &path, COLD, named, room, deadline).unwrap_err();
        assert!(e.contains("wont_fit"), "{e}");
        let s = State::load(&path);
        assert!(s.pending.is_empty());
        assert_eq!(s.buckets["sd-turbo/banded"].failed.len(), 1);
        // Brave never passes the hard wall.
        assert!(begin(brave, &path, COLD, named, need, NOW).is_err());
        cleanup(&path);
    }

    /// LTX-E6: idle memory is given up in order, each kind once, and only for a job that is refused without it.
    #[test]
    fn ltx_e6_idle_memory_is_given_up_once_before_a_refusal() {
        /// Memory that grows with each step; `models` bytes are known beforehand, as in the server.
        struct Fake {
            free: u64,
            engines: u64,
            models: u64,
            asked: Vec<Step>,
        }
        impl Room for Fake {
            fn available(&self) -> u64 {
                self.free
            }
            fn free(&mut self, step: Step, fits: &dyn Fn(u64) -> bool) -> bool {
                self.asked.push(step);
                let part = match step {
                    Step::Engines => &mut self.engines,
                    Step::Models if fits(self.free + self.models) => &mut self.models,
                    Step::Models => return false,
                };
                let got = std::mem::take(part);
                self.free += got;
                got > 0
            }
        }
        let path = scratch("room");
        let need = SD_TURBO_LAW.need_bytes(&job(512, Decode::Banded, false), false);
        let want = (need as f64 / CAUTIOUS_FRACTION) as u64 + GIB / 64;
        let run = |free: u64, engines: u64, models: u64| {
            let mut r = Fake {
                free,
                engines,
                models,
                asked: Vec::new(),
            };
            let t = begin_with_room(CAUTIOUS, &path, COLD, ask(512), &mut r, NOW);
            let admitted = t.is_ok();
            if let Ok(t) = t {
                finish(t, Outcome::Withdrawn, None);
            }
            (admitted, r.asked, r.models)
        };
        use Step::{Engines, Models};
        // Enough memory: nothing is touched.
        assert_eq!(run(want, GIB, GIB), (true, vec![], GIB));
        // The idle engines are enough: the chat models stay.
        assert_eq!(
            run(want - GIB, GIB, 3 * GIB),
            (true, vec![Engines], 3 * GIB)
        );
        // Both are needed.
        assert_eq!(
            run(want - 2 * GIB, GIB, GIB),
            (true, vec![Engines, Models], 0)
        );
        // Not even everything is enough: the chat models are not given up for nothing, and nobody asks twice.
        assert_eq!(
            run(want - 3 * GIB, GIB, GIB),
            (false, vec![Engines, Models], GIB)
        );
        // A request outside the engine's limits is no question of memory.
        let mut r = Fake {
            free: 64 * GIB,
            engines: GIB,
            models: GIB,
            asked: Vec::new(),
        };
        let mut bad = ask(512);
        bad.width = 513;
        let e = begin_with_room(CAUTIOUS, &path, COLD, bad, &mut r, NOW).unwrap_err();
        assert_eq!((e.as_str(), r.asked.len()), ("media-plan-invalid", 0));
        cleanup(&path);
    }

    #[test]
    fn a_sana_job_without_room_is_refused_before_its_folder_is_opened() {
        let path = scratch("sana");
        let mut slot = None;
        let nowhere = Path::new("/nonexistent/sana");
        let mut req = SanaRequest {
            prompt: "a red boat",
            width: 1024,
            height: 1024,
            steps: 2,
            guidance: 4.5,
            seed: 7,
        };
        let mut run = |req: &SanaRequest<'_>, mut room: u64| {
            run_sana(CAUTIOUS, &path, &mut slot, nowhere, req, &mut room).unwrap_err()
        };
        let sana = |side: u32| MediaJob {
            engine: SANA.into(),
            decode: None,
            ..job(side, Decode::Full, false)
        };
        // Far too little memory, then room for a smaller picture: the refusal names a side that fits.
        assert_eq!(run(&req, 4 * GIB), format!("{REFUSED}wont_fit"));
        let need = SANA_SPRINT_LAW.need_bytes(&sana(512), false);
        let e = run(&req, (need as f64 / CAUTIOUS_FRACTION) as u64 + GIB / 64);
        let side: u32 = e.rsplit("fits-").next().unwrap().parse().unwrap();
        assert!(e.starts_with(REFUSED) && (512..1024).contains(&side), "{e}");
        assert!(!path.exists(), "a refusal writes no state");
        // With room the engine is asked for. Its error reaches the caller and teaches the planner nothing.
        let e = run(&req, 64 * GIB);
        assert!(!e.starts_with(REFUSED) && !e.contains("nonexistent"), "{e}");
        let after = State::load(&path);
        assert!(after.pending.is_empty() && after.buckets.is_empty());
        // The engine's own limits come first, with their own words.
        req.steps = 5;
        assert_eq!(run(&req, 64 * GIB), "steps-out-of-range:1..=4");
        cleanup(&path);
    }

    #[test]
    fn a_finished_sana_job_corrects_the_time_estimate() {
        let path = scratch("sana-times");
        let ask = Ask {
            engine: SANA,
            steps: 2,
            ..ask(1024)
        };
        let t = begin(CAUTIOUS, &path, COLD, ask, 64 * GIB, NOW).unwrap();
        assert!(!t.sliced && t.change.is_none());
        let begun = Instant::now();
        let at = |s| begun + std::time::Duration::from_secs(s);
        let times = stage_times(Some(56.0), begun, &[at(5), at(9)], at(24)).unwrap();
        let want = StageTimes {
            load_s: Some(56.0),
            first_s: 5.0,
            step_s: Some(4.0),
            decode_s: 15.0,
        };
        assert_eq!(times, want);
        assert!(stage_times(None, begun, &[], at(1)).is_none());
        finish(t, Outcome::Finished { peak: None }, Some(times));
        let done = State::load(&path);
        assert_eq!(done.buckets["sana-sprint/default"].proven.len(), 1);
        assert_eq!(done.calibration[SANA].load.samples, 1);
        cleanup(&path);
    }
}
