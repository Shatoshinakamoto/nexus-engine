// =============================================================================
// File: crates/nexus-runtime/src/media_plan.rs
// @security NIST SP 800-53 SI-10 / SC-5, CWE-20 / CWE-190 / CWE-400 / CWE-732 (detail below)
// Purpose: LTX-E1..E4 media job planner ("will this picture run on this machine, and how long will it take?").
//          Pure logic, no engine is touched and nothing is run. It prices a picture or video request in latent
//          cells, predicts its peak memory from a law fitted to measured real runs, compares that with the memory
//          that is free now, walks a short ladder of cheaper ways to run the same job, and gives a staged time
//          estimate. It also keeps this machine's proof frontier (job shapes that really finished or really died).
//          Plan: docs/roadmap/LTX-CONCEPTS-PLAN.md. Manual: docs/features/media-job-planner.md.
// Credit:  the ideas (price a job in cells, a memory law fitted to measured cells, Cautious and Brave modes, a
//          Pareto proof frontier, a time estimate corrected per stage) follow LTX Desktop by Lightricks
//          (Apache-2.0). Ideas only; no LTX code is used. See CREDITS.md.
// LTX-E28..E30 (2026-12-22): the law now knows the streamed load (a much lower load peak), sliced attention
//          (its own working-memory and step-time curves; a rung of the ladder only when the caller allows it)
//          and what a decoder costs when it is not loaded yet, so a caller that runs jobs (`media_plan_hook.rs`)
//          can let the planner pick the decoder and the attention kernel for each job.
// Inputs:  a job description (engine id, width, height, frames, steps, decoder, attention) from a client:
//          UNTRUSTED;
//          the free memory in bytes from the caller; this machine's state file (frontier and calibration).
// Outputs: a `Plan` (verdict, numbers, reasons, time estimate). Never a path, never a prompt.
// Security controls:
//   - CWE-20 / NIST SP 800-53 SI-10: every field is checked against the engine's own limits before any use;
//     unknown engines and unknown JSON fields are refused.
//   - CWE-190: all size arithmetic is in u64 from range-checked u32 values (largest product far below 2^63).
//   - CWE-400 / NIST SC-5: the planner exists so that a job that cannot fit is refused with numbers instead of
//     being started and killed by the operating system; the state file, its lists and the plan text are bounded.
//   - CWE-732 / CWE-367: the state file is written with mode 0600 (Unix) to a new temporary file and moved into
//     place; a damaged or oversized file is ignored (fail safe: no proofs), never trusted.
//   - Fail closed: Cautious admits only jobs that are proven or predicted to fit; Brave never passes the hard
//     wall or a known failure; a decoder that changes the picture is used only when the request allows it, and
//     so is sliced attention (its picture differs from the default one by float rounding).
// Dependencies: std, serde, serde_json (already in the crate). Removal: delete this file, `media_plan_route.rs`,
//          the two `pub mod` lines and the route line in server.rs.
// =============================================================================

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Version of the proofs. Raise it when an engine's memory behaviour changes: older proofs are then dropped.
/// 2 (2026-12-22, LTX-E28..E30): SD-Turbo loads with less memory and a decoder can be loaded on its own.
pub const EPOCH: u32 = 2;
/// Share of the free memory a Cautious job may use (the same ceiling as `ram_ceiling::CEILING_FRACTION`).
pub const CAUTIOUS_FRACTION: f64 = 0.70;
/// Share of the free memory no job may pass, even in Brave mode (the hard wall).
pub const BRAVE_WALL_FRACTION: f64 = 0.92;
/// Most proven and most failed points kept per engine and decoder.
pub const MAX_POINTS: usize = 32;
/// Most engine and decoder buckets, calibrations and open attempts kept.
pub const MAX_BUCKETS: usize = 32;
/// Most attempts that may be open at once.
pub const MAX_PENDING: usize = 16;
/// Largest state file that is read.
pub const MAX_STATE_BYTES: u64 = 256 * 1024;
/// Width of the time range (plus and minus) before this machine has finished a job of its own.
pub const UNCALIBRATED_SPREAD: f64 = 0.5;
/// Narrowest time range ever shown, however good the last estimates were.
pub const MIN_SPREAD: f64 = 0.10;
/// Weight of the newest finished job in a stage's correction factor.
const EWMA_ALPHA: f64 = 0.3;
/// Latent cells are 8 x 8 pixels in the Stable Diffusion family.
pub const LATENT_SCALE: u32 = 8;

/// How latents become pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decode {
    /// The whole picture at once (most memory).
    Full,
    /// NEXUS's banded decoder: the same pixels with less memory. The engine default.
    Banded,
    /// The tiny preview decoder: fast, little memory, a DIFFERENT (lower quality) picture.
    Tiny,
}

impl Decode {
    fn index(self) -> usize {
        match self {
            Decode::Full => 0,
            Decode::Banded => 1,
            Decode::Tiny => 2,
        }
    }
    /// Lower-case name used in bucket keys and messages.
    pub fn name(self) -> &'static str {
        ["full", "banded", "tiny"][self.index()]
    }
    /// True when this decoder gives exactly the picture the full decoder gives.
    pub fn exact(self) -> bool {
        self != Decode::Tiny
    }
}

/// How the denoiser computes attention (LTX-E29).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Attention {
    /// The whole tokens x tokens score matrix at once: working memory grows with the square of the cells.
    /// The engine default.
    #[default]
    Whole,
    /// A few query rows at a time: far less working memory. The picture differs from `Whole` only by float
    /// rounding (at most 1 of 255 per channel in the measured pictures).
    Sliced,
}

impl Attention {
    /// Lower-case name used in bucket keys and messages.
    pub fn name(self) -> &'static str {
        match self {
            Attention::Whole => "whole",
            Attention::Sliced => "sliced",
        }
    }
}

/// How close the planned picture is to the picture that was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Closeness {
    /// The same pixels, bit for bit.
    Identical,
    /// The same picture up to float rounding (sliced attention): at most 1 of 255 per channel when measured.
    Rounding,
    /// A different, lower quality picture (the tiny preview decoder).
    Preview,
}

/// How much risk the person accepts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Only jobs that are proven or predicted to fit under the cautious budget. The default.
    #[default]
    Cautious,
    /// May also try jobs between the cautious budget and the hard wall, and unmeasured jobs. Needs `confirmed`.
    Brave,
}

fn one() -> u32 {
    1
}

/// One picture or video request, as far as memory and time are concerned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaJob {
    /// Engine id from [`ENGINES`].
    pub engine: String,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Frames (1 for a picture).
    #[serde(default = "one")]
    pub frames: u32,
    /// Sampler steps.
    pub steps: u32,
    /// Decoder; `None` means the engine's default.
    #[serde(default)]
    pub decode: Option<Decode>,
    /// Attention kernel (LTX-E29); `None` means the engine's default (whole).
    #[serde(default)]
    pub attention: Option<Attention>,
}

impl MediaJob {
    /// True when the job runs with sliced attention.
    pub fn sliced(&self) -> bool {
        self.attention == Some(Attention::Sliced)
    }
}

/// `value = c0 + c1 * x + c2 * x^2`, never below zero.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Poly2 {
    pub c0: f64,
    pub c1: f64,
    pub c2: f64,
}

impl Poly2 {
    /// The value at `x` (clamped at zero so a fitted curve can never give a negative size or time).
    pub fn at(&self, x: f64) -> f64 {
        (self.c0 + self.c1 * x + self.c2 * x * x).max(0.0)
    }
}

/// Memory law and stage costs of one engine, fitted to measured runs (see `source`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Law {
    /// Bytes the loaded engine holds; indexed full, banded, tiny (each decoder keeps different parts loaded).
    pub resident_bytes: [u64; 3],
    /// Peak bytes while the engine loads.
    pub load_peak_bytes: u64,
    /// Bytes above the resident size at the peak of text encode and denoising, by latent cells.
    pub denoise_extra: Poly2,
    /// Bytes above the resident size at the decode peak, by pixels; indexed full, banded, tiny.
    pub decode_extra: [Poly2; 3],
    /// Bytes each decoder's own weights hold; indexed full, banded, tiny. A job that picks a decoder which is
    /// not loaded yet pays them out of the free memory (LTX-E30).
    pub decoder_bytes: [u64; 3],
    /// Bytes held on top of that only while a decoder loads (its weight file is read whole); same index.
    pub decoder_load_bytes: [u64; 3],
    /// Sliced attention (LTX-E29), when the engine offers it and it was measured.
    pub sliced: Option<SlicedLaw>,
    /// Safety share added to every predicted need (covers the worst under-prediction that was measured).
    pub margin: f64,
    /// Seconds to load the engine (files already in the operating system's cache).
    pub load_s: f64,
    /// Seconds for the text encode.
    pub encode_s: f64,
    /// Seconds for one denoise step, by latent cells.
    pub step_s: Poly2,
    /// Seconds for the decode, by pixels; indexed full, banded, tiny.
    pub decode_s: [Poly2; 3],
    /// Where the numbers come from.
    pub source: &'static str,
}

/// The two curves that change when the denoiser runs with sliced attention (LTX-E29).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SlicedLaw {
    /// Bytes above the resident size at the peak of text encode and denoising, by latent cells.
    pub denoise_extra: Poly2,
    /// Seconds for one denoise step, by latent cells.
    pub step_s: Poly2,
}

/// Limits of one engine, copied from the engine's own range checks.
#[derive(Clone, Copy, Debug)]
pub struct EngineSpec {
    pub id: &'static str,
    pub min_side: u32,
    pub max_side: u32,
    pub side_step: u32,
    pub min_frames: u32,
    pub max_frames: u32,
    pub max_steps: u32,
    /// Most latent cells times frames in one job.
    pub max_cells: u64,
    /// Decoders the engine offers; the first is its default. Empty = no choice (only `decode: null`).
    pub decodes: &'static [Decode],
    /// True when the engine offers sliced attention (LTX-E29).
    pub sliced: bool,
    /// The fitted law, when real runs of this engine were measured.
    pub law: Option<Law>,
}

/// SD-Turbo on the CPU, fitted on 2026-12-22 in the cloud container (4 cores, 15 GiB) to the measured cells in
/// the HistoryTest run named in docs/features/media-job-planner.md. Refit with `scripts/real/media_plan_cells.py`.
pub const SD_TURBO_LAW: Law = Law {
    resident_bytes: [5183242240, 5046642688, 4851511296],
    load_peak_bytes: 5518168064,
    denoise_extra: Poly2 {
        c0: 139248350.29032245,
        c1: 20163.468430315123,
        c2: 40.27374610803454,
    },
    decode_extra: [
        Poly2 {
            c0: 80789504.00000031,
            c1: 5716.937499999998,
            c2: 0.0,
        },
        Poly2 {
            c0: 123851168.54237263,
            c1: 2265.3801918420572,
            c2: 0.0,
        },
        Poly2 {
            c0: 40404699.42857138,
            c1: 1526.311224489796,
            c2: 0.0,
        },
    ],
    decoder_bytes: [334049280, 197287936, 2359296],
    decoder_load_bytes: [334479360, 334532608, 4728832],
    sliced: Some(SlicedLaw {
        denoise_extra: Poly2 {
            c0: 168796244.06841472,
            c1: 33300.675225193154,
            c2: 0.689018860154453,
        },
        step_s: Poly2 {
            c0: 2.3445906499429867,
            c1: 0.0007382053043966441,
            c2: 6.881697320032045e-08,
        },
    }),
    margin: 0.05,
    load_s: 6.357,
    encode_s: 0.689,
    step_s: Poly2 {
        c0: 2.3370661345496067,
        c1: 0.001016054631641992,
        c2: 9.68285495227891e-08,
    },
    decode_s: [
        Poly2 {
            c0: 4.024600000000068,
            c1: 5.879211425781181e-05,
            c2: 1.309439539909373e-10,
        },
        Poly2 {
            c0: 0.0,
            c1: 0.00012184309023659381,
            c2: 2.949609509290371e-11,
        },
        Poly2 {
            c0: 0.017400000000006816,
            c1: 8.127848307291602e-06,
            c2: 1.148631175359186e-12,
        },
    ],
    source: "measured 2026-12-22, cloud container (4 cores, 15 GiB), 25 real SD-Turbo pictures after LTX-E28..E30",
};

/// Bytes above the loaded engine at the peak of Sana-Sprint's decoder, by pixels.
const SANA_DECODE_EXTRA: Poly2 = Poly2 {
    c0: 55793082.64911316,
    c1: 1590.0944290982263,
    c2: 3.871164689709565e-05,
};
/// Seconds of Sana-Sprint's decoder, by pixels.
const SANA_DECODE_S: Poly2 = Poly2 {
    c0: 0.2870035477791035,
    c1: 1.4641967907784313e-05,
    c2: 0.0,
};

/// Sana-Sprint 0.6B on the CPU (LTX-E33), fitted on 2026-12-26 in the cloud container (4 cores, 15 GiB) to the measured
/// pictures in the HistoryTest run named in docs/features/media-job-planner.md. It has one decoder, loaded with the rest, so the numbers of the three
/// decoders are the same and a decoder never has to be loaded alone.
pub const SANA_SPRINT_LAW: Law = Law {
    resident_bytes: [6221312000; 3],
    // Its parts are read tensor by tensor, so loading never holds more than the loaded engine.
    load_peak_bytes: 6221312000,
    denoise_extra: Poly2 {
        c0: 37644032.15549738,
        c1: 7882.81289196505,
        c2: 0.0,
    },
    decode_extra: [SANA_DECODE_EXTRA; 3],
    decoder_bytes: [0; 3],
    decoder_load_bytes: [0; 3],
    sliced: None,
    margin: 0.05,
    load_s: 30.526,
    encode_s: 0.7,
    step_s: Poly2 {
        c0: 0.2358301505837087,
        c1: 0.00027670913113098577,
        c2: 0.0,
    },
    decode_s: [SANA_DECODE_S; 3],
    source: "measured 2026-12-26, cloud container (4 cores, 15 GiB), 10 real Sana-Sprint pictures",
};

/// The engines the planner knows. Limits mirror `image_diffusion_candle.rs`, `image_diffusion_sana.rs` and
/// `video_zero.rs`.
pub const ENGINES: &[EngineSpec] = &[
    EngineSpec {
        id: "sd-turbo",
        min_side: 64,
        max_side: 768,
        side_step: 64,
        min_frames: 1,
        max_frames: 1,
        max_steps: 8,
        max_cells: 96 * 96,
        decodes: &[Decode::Banded, Decode::Full, Decode::Tiny],
        sliced: true,
        law: Some(SD_TURBO_LAW),
    },
    EngineSpec {
        id: "sana-sprint",
        min_side: 256,
        max_side: 1024,
        side_step: 64,
        min_frames: 1,
        max_frames: 1,
        max_steps: 4,
        max_cells: 128 * 128,
        decodes: &[],
        sliced: false,
        law: Some(SANA_SPRINT_LAW),
    },
    // Text2Video-Zero on SD 2.1: limits known, no measured cells yet, so every answer is "unmeasured".
    EngineSpec {
        id: "video-zero",
        min_side: 64,
        max_side: 512,
        side_step: 64,
        min_frames: 2,
        max_frames: 16,
        max_steps: 100,
        max_cells: 16_384,
        decodes: &[],
        sliced: false,
        law: None,
    },
];

/// Why a request was not planned at all (HTTP 400).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invalid(pub String);

/// Looks an engine up by id.
pub fn engine(id: &str) -> Option<&'static EngineSpec> {
    ENGINES.iter().find(|e| e.id == id)
}

/// Checks `job` against its engine's limits and fills in the default decoder.
///
/// # Errors
/// [`Invalid`] with a short reason that names the limit; the text never echoes request strings.
///
/// # Security
/// CWE-20: allow-list of engines, range and step checks on every number, before any arithmetic on them.
pub fn validate(job: &MediaJob) -> Result<(&'static EngineSpec, MediaJob), Invalid> {
    let spec = engine(&job.engine).ok_or_else(|| {
        let ids: Vec<&str> = ENGINES.iter().map(|e| e.id).collect();
        Invalid(format!("unknown engine; known: {}", ids.join(", ")))
    })?;
    let side_ok =
        |v: u32| (spec.min_side..=spec.max_side).contains(&v) && v.is_multiple_of(spec.side_step);
    if !side_ok(job.width) || !side_ok(job.height) {
        return Err(Invalid(format!(
            "width and height must be multiples of {} inside {}..={}",
            spec.side_step, spec.min_side, spec.max_side
        )));
    }
    if !(spec.min_frames..=spec.max_frames).contains(&job.frames) {
        return Err(Invalid(format!(
            "frames must be {}..={}",
            spec.min_frames, spec.max_frames
        )));
    }
    if !(1..=spec.max_steps).contains(&job.steps) {
        return Err(Invalid(format!("steps must be 1..={}", spec.max_steps)));
    }
    let decode = match (job.decode, spec.decodes.first()) {
        (None, first) => first.copied(),
        (Some(d), _) if spec.decodes.contains(&d) => Some(d),
        (Some(_), _) => return Err(Invalid("this engine does not offer that decoder".into())),
    };
    // SECURITY: CWE-20 - sliced attention only where the engine has it.
    if job.sliced() && !spec.sliced {
        return Err(Invalid(
            "this engine does not offer sliced attention".into(),
        ));
    }
    let mut out = job.clone();
    out.decode = decode;
    if cells(&out) > spec.max_cells {
        return Err(Invalid(format!(
            "width/8 x height/8 x frames must not pass {}",
            spec.max_cells
        )));
    }
    Ok((spec, out))
}

/// Latent cells of the whole job: `width/8 x height/8 x frames`.
pub fn cells(job: &MediaJob) -> u64 {
    u64::from(job.width / LATENT_SCALE)
        * u64::from(job.height / LATENT_SCALE)
        * u64::from(job.frames)
}

/// Pixels of one frame.
pub fn pixels(job: &MediaJob) -> u64 {
    u64::from(job.width) * u64::from(job.height)
}

impl Law {
    /// The denoiser's working-memory curve for `job`: the sliced one when the job asks for sliced attention
    /// and it was measured, otherwise the whole-attention one (the larger of the two, so never too low).
    pub fn denoise_extra_for(&self, job: &MediaJob) -> Poly2 {
        match (job.sliced(), self.sliced) {
            (true, Some(s)) => s.denoise_extra,
            _ => self.denoise_extra,
        }
    }

    /// The step-time curve for `job` (see [`Law::denoise_extra_for`]).
    pub fn step_s_for(&self, job: &MediaJob) -> Poly2 {
        match (job.sliced(), self.sliced) {
            (true, Some(s)) => s.step_s,
            _ => self.step_s,
        }
    }

    /// Free memory a job needs right now, in bytes, with the safety margin.
    ///
    /// `resident` says the engine is already loaded with the job's decoder: its weights are then no longer
    /// part of the free memory, so only the working memory of the job counts. Otherwise the load peak or
    /// weights plus working memory count, whichever is larger.
    pub fn need_bytes(&self, job: &MediaJob, resident: bool) -> u64 {
        self.need_bytes_at(job, resident, true)
    }

    /// [`Law::need_bytes`] for an engine that may be loaded WITHOUT the job's decoder (LTX-E30).
    ///
    /// `decoder_loaded` only matters when `resident` is true. A decoder that is not loaded yet is loaded
    /// BEFORE the job's first step (so a missing decoder fails at once, not after the denoising): its
    /// weights then come out of the free memory for the whole job, and while it loads its weight file is
    /// held once more.
    pub fn need_bytes_at(&self, job: &MediaJob, resident: bool, decoder_loaded: bool) -> u64 {
        let d = job.decode.unwrap_or(Decode::Banded).index();
        let denoise = self.denoise_extra_for(job).at(cells(job) as f64);
        let decode = self.decode_extra[d].at(pixels(job) as f64);
        // The largest need above the weights when the decoder has to be loaded first.
        let with_load = denoise.max(decode).max(self.decoder_load_bytes[d] as f64);
        let raw = if !resident {
            (self.resident_bytes[d] as f64 + with_load).max(self.load_peak_bytes as f64)
        } else if decoder_loaded {
            denoise.max(decode)
        } else {
            self.decoder_bytes[d] as f64 + with_load
        };
        (raw * (1.0 + self.margin)).ceil() as u64
    }
}

// ----------------------------------------------------------------------------- frontier and calibration

/// One finished or failed job on this machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Point {
    /// Latent cells of the job (all frames).
    pub cells: u64,
    /// Pixels of one frame.
    pub pixels: u64,
    /// Frames.
    pub frames: u32,
    /// Free memory in bytes just before the job started.
    pub avail: u64,
    /// True when the engine was already loaded at that moment.
    pub resident: bool,
    /// LTX-E30: true when the engine was loaded but the job's decoder was not (it had to be loaded for this
    /// job, out of the free memory).
    #[serde(default)]
    pub decoder_pending: bool,
    /// Peak memory of the process in bytes, when it was measured.
    #[serde(default)]
    pub peak: Option<u64>,
}

impl Point {
    fn at_least(&self, o: &Point) -> bool {
        self.cells >= o.cells && self.pixels >= o.pixels && self.frames >= o.frames
    }
    /// How much was already in memory when the job started: 0 nothing, 1 the engine without the job's
    /// decoder, 2 the engine with it. More means the job needed less of the free memory.
    fn head_start(&self) -> u8 {
        match (self.resident, self.decoder_pending) {
            (false, _) => 0,
            (true, true) => 1,
            (true, false) => 2,
        }
    }
    /// A success `self` shows that job `j` fits: the proven job was at least as large, ran with no more free
    /// memory than there is now, and did not have a larger head start (engine or decoder already loaded).
    fn proves(&self, j: &Point) -> bool {
        self.at_least(j) && self.avail <= j.avail && self.head_start() <= j.head_start()
    }
    /// A failure `self` shows that job `j` fails: the failed job was no larger, had at least as much free
    /// memory, and `j` has no head start that the failed job lacked.
    fn dooms(&self, j: &Point) -> bool {
        j.at_least(self) && self.avail >= j.avail && self.head_start() >= j.head_start()
    }
}

/// Proven and failed points of one engine and decoder.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bucket {
    #[serde(default)]
    pub proven: Vec<Point>,
    #[serde(default)]
    pub failed: Vec<Point>,
}

/// Correction of one stage's time on this machine: measured divided by predicted, smoothed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct StageFactor {
    pub factor: f64,
    pub samples: u32,
    /// Smoothed relative miss of the corrected estimate (0.2 = 20 %).
    pub err: f64,
}

impl StageFactor {
    fn get(&self) -> f64 {
        if self.samples == 0 || !self.factor.is_finite() {
            1.0
        } else {
            self.factor.clamp(0.02, 50.0)
        }
    }
    fn observe(&mut self, predicted: f64, measured: f64) {
        if !(predicted > 0.0 && measured > 0.0 && predicted.is_finite() && measured.is_finite()) {
            return;
        }
        let ratio = (measured / predicted).clamp(0.02, 50.0);
        if self.samples == 0 {
            self.factor = ratio;
            self.err = UNCALIBRATED_SPREAD;
        } else {
            let miss = (ratio / self.get() - 1.0).abs().min(10.0);
            self.err = (1.0 - EWMA_ALPHA) * self.err + EWMA_ALPHA * miss;
            self.factor = (1.0 - EWMA_ALPHA) * self.get() + EWMA_ALPHA * ratio;
        }
        self.samples = self.samples.saturating_add(1);
    }
}

/// Per-stage corrections of one engine. Each stage is corrected alone: a machine with a slow disk and a fast
/// processor needs a large load factor and a small step factor, which one common factor cannot express.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Calibration {
    #[serde(default)]
    pub load: StageFactor,
    #[serde(default)]
    pub encode: StageFactor,
    #[serde(default)]
    pub step: StageFactor,
    #[serde(default)]
    pub decode: StageFactor,
}

/// Measured times of one finished job.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct StageTimes {
    /// Seconds to load the engine; `None` when it was already loaded.
    pub load_s: Option<f64>,
    /// Seconds from the start of the job to the end of the first denoise step (text encode + one step).
    pub first_s: f64,
    /// Seconds of one later denoise step; `None` for a one-step job.
    pub step_s: Option<f64>,
    /// Seconds from the last denoise step to the finished pixels.
    pub decode_s: f64,
}

/// An attempt that has started and not yet reported back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub id: u64,
    pub bucket: String,
    pub point: Point,
    /// Unix time after which a still open attempt counts as a failure (the process died during the job).
    pub deadline_unix: u64,
}

/// How an attempt ended.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Outcome {
    /// Finished; `peak` is the process's peak memory when known.
    Finished { peak: Option<u64> },
    /// The engine reported an allocation failure or the job was killed.
    Failed,
    /// Stopped for a reason that says nothing about memory (cancelled, bad prompt): nothing is learned.
    Withdrawn,
}

/// This machine's planner state: proofs, failures, corrections and open attempts.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub epoch: u32,
    #[serde(default)]
    pub buckets: BTreeMap<String, Bucket>,
    #[serde(default)]
    pub calibration: BTreeMap<String, Calibration>,
    #[serde(default)]
    pub pending: Vec<Pending>,
    #[serde(default)]
    pub next_id: u64,
}

fn bucket_key(job: &MediaJob) -> String {
    // Whole attention keeps the key it always had, so proofs from before LTX-E29 stay valid.
    format!(
        "{}/{}{}",
        job.engine,
        job.decode.map_or("default", Decode::name),
        if job.sliced() { "+sliced" } else { "" }
    )
}

fn point(job: &MediaJob, avail: u64, resident: bool, decoder_loaded: bool) -> Point {
    Point {
        cells: cells(job),
        pixels: pixels(job),
        frames: job.frames,
        avail,
        resident,
        decoder_pending: resident && !decoder_loaded,
        peak: None,
    }
}

fn push_bounded(list: &mut Vec<Point>, p: Point) {
    list.push(p);
    if list.len() > MAX_POINTS {
        // The oldest point goes first: newer proofs describe the machine as it is now.
        list.remove(0);
    }
}

impl State {
    /// A new, empty state of the current epoch.
    pub fn new() -> Self {
        State {
            epoch: EPOCH,
            ..State::default()
        }
    }

    /// Reads the state file. A missing, oversized, damaged or older-epoch file gives an empty state: the
    /// planner then simply has no proofs (fail safe), it never trusts a broken file.
    ///
    /// # Security
    /// CWE-400: size cap before reading and list caps after parsing. CWE-502: plain JSON into fixed types.
    pub fn load(path: &Path) -> Self {
        let ok = std::fs::metadata(path)
            .map(|m| m.is_file() && m.len() <= MAX_STATE_BYTES)
            .unwrap_or(false);
        let parsed = if ok {
            std::fs::read(path)
                .ok()
                .and_then(|b| serde_json::from_slice::<State>(&b).ok())
        } else {
            None
        };
        match parsed {
            Some(mut s) if s.epoch == EPOCH => {
                s.trim();
                s
            }
            _ => State::new(),
        }
    }

    /// Cuts every list to its cap (a hand-edited or damaged file cannot make the planner slow).
    fn trim(&mut self) {
        while self.buckets.len() > MAX_BUCKETS {
            self.buckets.pop_last();
        }
        while self.calibration.len() > MAX_BUCKETS {
            self.calibration.pop_last();
        }
        for b in self.buckets.values_mut() {
            b.proven.truncate(MAX_POINTS);
            b.failed.truncate(MAX_POINTS);
        }
        self.pending.truncate(MAX_PENDING);
    }

    /// Writes the state file: new temporary file with mode 0600 in the same folder, then a rename.
    ///
    /// # Errors
    /// The I/O error of the failing step; the old file is then still in place.
    ///
    /// # Security
    /// CWE-732: owner-only mode on Unix. CWE-367 / CWE-59: `create_new` on a fresh name, so an existing file or
    /// link is never written through, and readers never see half a file.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(dir)?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = path.with_extension(format!("tmp.{}.{nanos}", std::process::id()));
        let bytes = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let result = (|| {
            let mut f = opts.open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            std::fs::rename(&tmp, path)
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }

    /// Notes that `job` is about to start. Returns the attempt id for [`State::finish`].
    ///
    /// Save the state before the job starts: if the process is killed during the job, the attempt is still in
    /// the file, and [`State::recover`] turns it into a failure after `deadline_unix`.
    pub fn begin(&mut self, job: &MediaJob, avail: u64, resident: bool, deadline_unix: u64) -> u64 {
        self.begin_at(job, avail, resident, true, deadline_unix)
    }

    /// [`State::begin`] for an engine that may be loaded without the job's decoder (LTX-E30):
    /// `decoder_loaded` is false when the decoder has to be loaded for this job. It only matters when
    /// `resident` is true.
    pub fn begin_at(
        &mut self,
        job: &MediaJob,
        avail: u64,
        resident: bool,
        decoder_loaded: bool,
        deadline_unix: u64,
    ) -> u64 {
        self.epoch = EPOCH;
        self.next_id = self.next_id.wrapping_add(1);
        if self.pending.len() >= MAX_PENDING {
            self.pending.remove(0);
        }
        self.pending.push(Pending {
            id: self.next_id,
            bucket: bucket_key(job),
            point: point(job, avail, resident, decoder_loaded),
            deadline_unix,
        });
        self.next_id
    }

    /// Closes attempt `id`. An unknown id is ignored.
    pub fn finish(&mut self, id: u64, outcome: Outcome) {
        let Some(i) = self.pending.iter().position(|p| p.id == id) else {
            return;
        };
        let Pending {
            bucket, mut point, ..
        } = self.pending.remove(i);
        match outcome {
            Outcome::Finished { peak } => {
                point.peak = peak;
                self.record_proven(&bucket, point);
            }
            Outcome::Failed => self.record_failed(&bucket, point),
            Outcome::Withdrawn => {}
        }
    }

    /// Turns attempts whose deadline has passed into failures (the process died during the job). Returns how
    /// many were turned. Call it at start-up.
    pub fn recover(&mut self, now_unix: u64) -> usize {
        let (dead, live): (Vec<Pending>, Vec<Pending>) = std::mem::take(&mut self.pending)
            .into_iter()
            .partition(|p| p.deadline_unix <= now_unix);
        self.pending = live;
        let n = dead.len();
        for p in dead {
            self.record_failed(&p.bucket, p.point);
        }
        n
    }

    fn bucket_mut(&mut self, key: &str) -> Option<&mut Bucket> {
        if !self.buckets.contains_key(key) && self.buckets.len() >= MAX_BUCKETS {
            return None;
        }
        Some(self.buckets.entry(key.to_string()).or_default())
    }

    /// Adds a success and keeps the frontier small: points the new one makes redundant go, and so do failures
    /// the success contradicts (a wrongly recorded failure heals this way).
    fn record_proven(&mut self, key: &str, p: Point) {
        let Some(b) = self.bucket_mut(key) else {
            return;
        };
        b.failed.retain(|f| !(f.dooms(&p)));
        if b.proven.iter().any(|q| q.proves(&p)) {
            return;
        }
        b.proven.retain(|q| !p.proves(q));
        push_bounded(&mut b.proven, p);
    }

    /// Adds a failure unless a success already shows the opposite; redundant failures go.
    fn record_failed(&mut self, key: &str, p: Point) {
        let Some(b) = self.bucket_mut(key) else {
            return;
        };
        if b.proven.iter().any(|q| q.proves(&p)) || b.failed.iter().any(|f| f.dooms(&p)) {
            return;
        }
        b.failed.retain(|f| !p.dooms(f));
        push_bounded(&mut b.failed, p);
    }

    /// Learns this machine's speed from one finished job: each stage's factor moves toward measured / predicted.
    pub fn observe(&mut self, law: &Law, job: &MediaJob, times: &StageTimes) {
        if !self.calibration.contains_key(&job.engine) && self.calibration.len() >= MAX_BUCKETS {
            return;
        }
        let d = job.decode.unwrap_or(Decode::Banded).index();
        let step_pred = law.step_s_for(job).at(cells(job) as f64);
        let c = self.calibration.entry(job.engine.clone()).or_default();
        if let Some(load) = times.load_s {
            c.load.observe(law.load_s, load);
        }
        match times.step_s {
            Some(step) => {
                c.step.observe(step_pred, step);
                c.encode
                    .observe(law.encode_s, (times.first_s - step).max(0.0));
            }
            // One step: text encode and the step cannot be told apart, so both get the common ratio.
            None => {
                let both = law.encode_s + step_pred;
                c.step.observe(both, times.first_s);
                c.encode.observe(both, times.first_s);
            }
        }
        c.decode
            .observe(law.decode_s[d].at(pixels(job) as f64), times.decode_s);
    }
}

// ----------------------------------------------------------------------------- the plan

/// Staged time estimate in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct Eta {
    pub load_s: f64,
    pub encode_s: f64,
    pub denoise_s: f64,
    pub decode_s: f64,
    pub total_s: f64,
    /// Likely range around `total_s`.
    pub low_s: f64,
    pub high_s: f64,
    /// True when every stage of this estimate was corrected from jobs this machine finished.
    pub calibrated: bool,
}

/// The estimate for `job` (already validated) on this machine.
pub fn eta(law: &Law, job: &MediaJob, resident: bool, cal: Option<&Calibration>) -> Eta {
    let none = Calibration::default();
    let c = cal.unwrap_or(&none);
    let d = job.decode.unwrap_or(Decode::Banded).index();
    let load_s = if resident {
        0.0
    } else {
        law.load_s * c.load.get()
    };
    let encode_s = law.encode_s * c.encode.get();
    let denoise_s = f64::from(job.steps) * law.step_s_for(job).at(cells(job) as f64) * c.step.get();
    let decode_s = law.decode_s[d].at(pixels(job) as f64) * c.decode.get();
    let total_s = load_s + encode_s + denoise_s + decode_s;
    let mut used = vec![&c.encode, &c.step, &c.decode];
    if !resident {
        used.push(&c.load);
    }
    let calibrated = used.iter().all(|s| s.samples > 0);
    let spread = if calibrated {
        used.iter()
            .map(|s| s.err)
            .fold(0.0, f64::max)
            .clamp(MIN_SPREAD, 1.0)
    } else {
        UNCALIBRATED_SPREAD
    };
    Eta {
        load_s,
        encode_s,
        denoise_s,
        decode_s,
        total_s,
        low_s: total_s / (1.0 + spread),
        high_s: total_s * (1.0 + spread),
        calibrated,
    }
}

/// The answer in one word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Runs as asked under the cautious budget.
    Fits,
    /// Runs under the cautious budget with the change named in `change`.
    FitsWithChange,
    /// Over the cautious budget but under the hard wall: only Brave may try it.
    OverBudget,
    /// Over the hard wall, or a job this size already died here with this much free memory.
    WontFit,
    /// No measured law and no proof for this engine: the planner cannot tell.
    Unmeasured,
}

/// What the verdict rests on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    /// A job at least this large finished on this machine with no more free memory than now.
    ProvenHere,
    /// The fitted memory law.
    Law,
    /// A job no larger than this failed on this machine with at least as much free memory.
    FailedHere,
    /// Nothing is known.
    None,
}

/// Request options next to the job.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub mode: Mode,
    /// The person's explicit yes to a Brave attempt.
    pub confirmed: bool,
    /// The tiny preview decoder (a different picture) may be offered as a change.
    pub allow_preview: bool,
    /// The engine is already loaded.
    pub resident: bool,
    /// LTX-E29: sliced attention may be offered as a change (the picture then differs from the default one
    /// by float rounding). Off by default, so a caller that never asks gets the answers it always got.
    pub allow_sliced: bool,
    /// LTX-E30: which decoders a loaded engine holds right now; indexed full, banded, tiny. `None` means
    /// "whichever decoder the job names is loaded" (the meaning `resident` always had). Only read when
    /// `resident` is true.
    pub decoders_loaded: Option<[bool; 3]>,
}

impl Options {
    /// True when a loaded engine holds `job`'s decoder (always true for an engine that is not loaded: the
    /// cold formula then counts everything anyway).
    fn decoder_loaded(&self, job: &MediaJob) -> bool {
        let d = job.decode.unwrap_or(Decode::Banded).index();
        !self.resident || self.decoders_loaded.is_none_or(|l| l[d])
    }
}

/// The planner's answer.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Plan {
    pub verdict: Verdict,
    pub basis: Basis,
    pub mode: Mode,
    /// True when a caller that enforces the plan may start `job`.
    pub admit: bool,
    /// The job as it would run (default decoder filled in, decoder possibly changed).
    pub job: MediaJob,
    /// The change to the request, in words; `None` when the job runs as asked.
    pub change: Option<String>,
    /// False when the change gives a different picture (tiny decoder).
    pub exact: bool,
    /// How close the planned picture is to the one that was asked for (LTX-E29): `identical`, `rounding`
    /// (sliced attention was chosen for a job that did not ask for it) or `preview` (tiny decoder).
    pub closeness: Closeness,
    pub cells: u64,
    /// Predicted free memory the job needs now, in bytes (law with margin); `None` without a law.
    pub need_bytes: Option<u64>,
    pub available_bytes: u64,
    pub cautious_budget_bytes: u64,
    pub hard_wall_bytes: u64,
    pub eta: Option<Eta>,
    /// Largest square side that fits under the cautious budget for this engine and decoder, when the job as
    /// asked does not.
    pub largest_square_fit: Option<u32>,
    /// Short sentences with the numbers behind the verdict.
    pub reasons: Vec<String>,
}

fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / (1u64 << 30) as f64)
}

struct Assessed {
    verdict: Verdict,
    basis: Basis,
    need: Option<u64>,
}

fn assess(
    spec: &EngineSpec,
    job: &MediaJob,
    avail: u64,
    opts: &Options,
    state: &State,
) -> Assessed {
    let budget = (avail as f64 * CAUTIOUS_FRACTION) as u64;
    let wall = (avail as f64 * BRAVE_WALL_FRACTION) as u64;
    let (resident, decoder_loaded) = (opts.resident, opts.decoder_loaded(job));
    let me = point(job, avail, resident, decoder_loaded);
    let bucket = state.buckets.get(&bucket_key(job));
    let need = spec
        .law
        .map(|l| l.need_bytes_at(job, resident, decoder_loaded));
    // A known failure wins over the law: the law said it would fit once and the machine said no.
    if bucket.is_some_and(|b| b.failed.iter().any(|f| f.dooms(&me))) {
        return Assessed {
            verdict: Verdict::WontFit,
            basis: Basis::FailedHere,
            need,
        };
    }
    if bucket.is_some_and(|b| b.proven.iter().any(|p| p.proves(&me))) {
        return Assessed {
            verdict: Verdict::Fits,
            basis: Basis::ProvenHere,
            need,
        };
    }
    match need {
        None => Assessed {
            verdict: Verdict::Unmeasured,
            basis: Basis::None,
            need,
        },
        Some(n) => Assessed {
            verdict: if n <= budget {
                Verdict::Fits
            } else if n <= wall {
                Verdict::OverBudget
            } else {
                Verdict::WontFit
            },
            basis: Basis::Law,
            need,
        },
    }
}

/// Plans one job. Nothing is run and nothing is written.
///
/// Parameters: `job` the request (untrusted); `opts` mode and flags; `available_bytes` the memory that is free
/// right now; `state` this machine's proofs and corrections.
///
/// The ladder is tried in order and the first rung that fits under the cautious budget is taken:
///
/// 1. the job as asked;
/// 2. the banded decoder instead of the full one (same picture, less memory);
/// 3. only with `allow_sliced`, on an engine that has it: sliced attention (the picture differs by float
///    rounding), first with the decoder of rung 1, then with the banded one;
/// 4. only with `allow_preview`: the tiny decoder (a different picture), and with `allow_sliced` also the
///    tiny decoder with sliced attention.
///
/// If no rung fits, the answer describes the job as asked, and Brave with `confirmed` may still admit it when
/// it is under the hard wall and has not already failed here.
///
/// # Errors
/// [`Invalid`] when the job breaks its engine's limits.
///
/// # Security
/// CWE-20 validation first; CWE-400: the result is bounded (at most a handful of short reasons); fail closed
/// as described in the file header.
pub fn plan(
    job: &MediaJob,
    opts: Options,
    available_bytes: u64,
    state: &State,
) -> Result<Plan, Invalid> {
    let (spec, asked) = validate(job)?;
    let budget = (available_bytes as f64 * CAUTIOUS_FRACTION) as u64;
    let wall = (available_bytes as f64 * BRAVE_WALL_FRACTION) as u64;

    // The ladder: (job, description of the change).
    const BANDED: &str = "banded decoder instead of the full one (same picture, less memory)";
    const SLICED: &str =
        "sliced attention (the same picture up to float rounding, far less working memory)";
    const TINY: &str = "tiny preview decoder (a different, lower quality picture)";
    let mut rungs: Vec<(MediaJob, Option<String>)> = vec![(asked.clone(), None)];
    let with = |d: Decode, sliced: bool| MediaJob {
        decode: Some(d),
        attention: if sliced {
            Some(Attention::Sliced)
        } else {
            asked.attention
        },
        ..asked.clone()
    };
    let to_banded = asked.decode == Some(Decode::Full) && spec.decodes.contains(&Decode::Banded);
    // Sliced attention is a change only for a job that did not ask for it itself.
    let to_sliced = opts.allow_sliced && spec.sliced && !asked.sliced();
    let to_tiny = opts.allow_preview
        && asked.decode != Some(Decode::Tiny)
        && spec.decodes.contains(&Decode::Tiny);
    if to_banded {
        rungs.push((with(Decode::Banded, false), Some(BANDED.into())));
    }
    if to_sliced {
        if let Some(d) = asked.decode {
            rungs.push((with(d, true), Some(SLICED.into())));
        }
        if to_banded {
            rungs.push((
                with(Decode::Banded, true),
                Some(format!("{BANDED}; {SLICED}")),
            ));
        }
    }
    if to_tiny {
        rungs.push((with(Decode::Tiny, false), Some(TINY.into())));
        if to_sliced {
            rungs.push((with(Decode::Tiny, true), Some(format!("{TINY}; {SLICED}"))));
        }
    }

    let first = assess(spec, &asked, available_bytes, &opts, state);
    let mut chosen = (asked.clone(), None, first);
    if chosen.2.verdict != Verdict::Fits {
        for (j, change) in rungs.into_iter().skip(1) {
            let a = assess(spec, &j, available_bytes, &opts, state);
            if a.verdict == Verdict::Fits {
                chosen = (j, change, a);
                break;
            }
        }
    }
    let (run_job, change, a) = chosen;
    let verdict = match (a.verdict, &change) {
        (Verdict::Fits, Some(_)) => Verdict::FitsWithChange,
        (v, _) => v,
    };
    let brave_may = matches!(verdict, Verdict::OverBudget | Verdict::Unmeasured);
    let admit = match verdict {
        Verdict::Fits | Verdict::FitsWithChange => true,
        _ => brave_may && opts.mode == Mode::Brave && opts.confirmed,
    };

    let mut reasons = Vec::new();
    reasons.push(format!(
        "{} is free now; the cautious budget is {} and the hard wall is {}.",
        gib(available_bytes),
        gib(budget),
        gib(wall)
    ));
    if let Some(n) = a.need {
        reasons.push(format!(
            "The job needs about {} of free memory{} (measured law with a {:.0} % margin).",
            gib(n),
            if !opts.resident {
                " including loading the engine"
            } else if opts.decoder_loaded(&run_job) {
                " with the engine already loaded"
            } else {
                " with the engine already loaded and this decoder still to load"
            },
            spec.law.map_or(0.0, |l| l.margin * 100.0)
        ));
    }
    reasons.push(
        match a.basis {
            Basis::ProvenHere => "A job at least this large already finished on this machine with no more free memory than now.",
            Basis::FailedHere => "A job no larger than this already failed on this machine with at least this much free memory.",
            Basis::Law => "No job this large has finished on this machine yet, so the answer rests on the measured law.",
            Basis::None => "This engine has no measured cells yet, so the planner cannot say whether the job fits.",
        }
        .to_string(),
    );
    if brave_may && !admit {
        reasons.push(
            match opts.mode {
                Mode::Cautious => {
                    "Cautious mode does not start it. Brave mode may try it after an explicit yes."
                }
                Mode::Brave => "Brave mode needs an explicit yes (`confirmed: true`) for this job.",
            }
            .to_string(),
        );
    }
    if verdict == Verdict::WontFit {
        reasons.push("Brave mode does not lift this limit.".to_string());
    }

    // The largest square that would fit, as a way out, when the job as planned is not admitted by Cautious.
    let largest_square_fit = (!matches!(verdict, Verdict::Fits | Verdict::FitsWithChange))
        .then(|| {
            let d = if run_job.decode == Some(Decode::Full) {
                Some(Decode::Banded)
            } else {
                run_job.decode
            };
            (spec.min_side..=spec.max_side)
                .rev()
                .step_by(spec.side_step as usize)
                .filter(|s| s % spec.side_step == 0)
                .find(|&s| {
                    let j = MediaJob {
                        width: s,
                        height: s,
                        decode: d,
                        ..run_job.clone()
                    };
                    cells(&j) <= spec.max_cells
                        && assess(spec, &j, available_bytes, &opts, state).verdict == Verdict::Fits
                })
        })
        .flatten();
    if let Some(s) = largest_square_fit {
        reasons.push(format!("The largest square that fits now is {s} x {s}."));
    }

    let eta = spec.law.map(|l| {
        eta(
            &l,
            &run_job,
            opts.resident,
            state.calibration.get(&run_job.engine),
        )
    });
    Ok(Plan {
        verdict,
        basis: a.basis,
        mode: opts.mode,
        admit,
        exact: run_job.decode.is_none_or(Decode::exact),
        closeness: if !run_job.decode.is_none_or(Decode::exact) && asked.decode != run_job.decode {
            Closeness::Preview
        } else if run_job.sliced() && !asked.sliced() {
            Closeness::Rounding
        } else {
            Closeness::Identical
        },
        cells: cells(&run_job),
        job: run_job,
        change,
        need_bytes: a.need,
        available_bytes,
        cautious_budget_bytes: budget,
        hard_wall_bytes: wall,
        eta,
        largest_square_fit,
        reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    fn job(w: u32, h: u32, steps: u32, decode: Option<Decode>) -> MediaJob {
        MediaJob {
            engine: "sd-turbo".into(),
            width: w,
            height: h,
            frames: 1,
            steps,
            decode,
            attention: None,
        }
    }

    fn law() -> Law {
        SD_TURBO_LAW
    }

    #[test]
    fn the_shipped_law_is_fitted_and_sane() {
        let l = law();
        assert_ne!(l.source, "UNFITTED");
        assert!(l
            .resident_bytes
            .iter()
            .all(|&r| r > GIB && l.load_peak_bytes >= r));
        assert!(l.margin > 0.0 && l.margin < 0.5);
        // More cells never need less memory or time, for every decoder.
        let sizes = [64u32, 256, 384, 512, 640, 768];
        for d in [Decode::Full, Decode::Banded, Decode::Tiny] {
            let needs: Vec<u64> = sizes
                .iter()
                .map(|&s| l.need_bytes(&job(s, s, 1, Some(d)), true))
                .collect();
            assert!(needs.windows(2).all(|w| w[0] <= w[1]), "{d:?} {needs:?}");
            let times: Vec<f64> = sizes
                .iter()
                .map(|&s| eta(&l, &job(s, s, 2, Some(d)), true, None).total_s)
                .collect();
            assert!(times.windows(2).all(|w| w[0] <= w[1]), "{d:?} {times:?}");
        }
        // The banded decoder never needs more than the full one, and the tiny one never more than the banded.
        let big = |d| l.need_bytes(&job(768, 768, 1, Some(d)), true);
        assert!(
            big(Decode::Tiny) <= big(Decode::Banded) && big(Decode::Banded) <= big(Decode::Full)
        );
    }

    #[test]
    fn sana_sprint_is_planned_up_to_its_own_limits() {
        let sana = |side, steps, decode| MediaJob {
            engine: "sana-sprint".into(),
            ..job(side, side, steps, decode)
        };
        let l = SANA_SPRINT_LAW;
        assert_ne!(l.source, "UNFITTED");
        let needs: Vec<u64> = [256, 512, 768, 1024]
            .map(|s| l.need_bytes(&validate(&sana(s, 2, None)).unwrap().1, false))
            .to_vec();
        assert!(needs.windows(2).all(|w| w[0] <= w[1]), "{needs:?}");
        // The whole engine at 1,024 pixels was measured at 7.4 GiB; a warm engine needs only the working memory.
        assert!((7 * GIB..9 * GIB).contains(&needs[3]), "{needs:?}");
        assert!(l.need_bytes(&sana(1024, 2, None), true) < 2 * GIB);
        for (side, steps, decode) in [
            (192, 2, None),
            (1088, 2, None),
            (1000, 2, None),
            (512, 5, None),
            (512, 2, Some(Decode::Full)),
        ] {
            assert!(
                validate(&sana(side, steps, decode)).is_err(),
                "{side} {steps}"
            );
        }
    }

    #[test]
    fn requests_outside_the_engine_limits_are_refused() {
        let bad = [
            job(0, 512, 1, None),
            job(512, 513, 1, None),
            job(832, 512, 1, None),
            job(u32::MAX, u32::MAX, 1, None),
            job(512, 512, 0, None),
            job(512, 512, 9, None),
            MediaJob {
                frames: 2,
                ..job(512, 512, 1, None)
            },
            MediaJob {
                frames: 0,
                ..job(512, 512, 1, None)
            },
            MediaJob {
                engine: "../../etc/passwd".into(),
                ..job(512, 512, 1, None)
            },
        ];
        for j in bad {
            let e = plan(&j, Options::default(), 64 * GIB, &State::new()).unwrap_err();
            // The reason never echoes request text (CWE-200 / log injection).
            assert!(!e.0.contains("passwd"), "{}", e.0);
        }
        // The video engine has no decoder choice and its own cell cap.
        let v = |w, h, frames, decode| MediaJob {
            engine: "video-zero".into(),
            width: w,
            height: h,
            frames,
            steps: 20,
            decode,
            attention: None,
        };
        assert!(validate(&v(256, 256, 16, None)).is_ok());
        assert!(validate(&v(512, 512, 16, None)).is_err()); // 64 * 64 * 16 > 16,384
        assert!(validate(&v(256, 256, 1, None)).is_err());
        assert!(validate(&v(256, 256, 8, Some(Decode::Tiny))).is_err());
    }

    #[test]
    fn unknown_json_fields_are_refused() {
        let ok = r#"{"engine":"sd-turbo","width":512,"height":512,"steps":2}"#;
        let j: MediaJob = serde_json::from_str(ok).unwrap();
        assert_eq!((j.frames, j.decode), (1, None));
        let extra = r#"{"engine":"sd-turbo","width":512,"height":512,"steps":2,"path":"/etc"}"#;
        assert!(serde_json::from_str::<MediaJob>(extra).is_err());
    }

    #[test]
    fn default_decoder_is_filled_in_and_cells_are_counted() {
        let (_, j) = validate(&job(512, 768, 1, None)).unwrap();
        assert_eq!(j.decode, Some(Decode::Banded));
        assert_eq!(cells(&j), 64 * 96);
        assert_eq!(pixels(&j), 512 * 768);
    }

    #[test]
    fn verdict_follows_the_free_memory() {
        let j = job(512, 512, 2, None);
        let need = law().need_bytes(&validate(&j).unwrap().1, false);
        let s = State::new();
        // Plenty of memory: fits.
        let p = plan(&j, Options::default(), need * 4, &s).unwrap();
        assert_eq!(
            (p.verdict, p.basis, p.admit),
            (Verdict::Fits, Basis::Law, true)
        );
        assert_eq!(p.need_bytes, Some(need));
        assert!(p
            .eta
            .is_some_and(|e| !e.calibrated && e.low_s < e.total_s && e.total_s < e.high_s));
        // Between the cautious budget and the hard wall: only Brave with a yes.
        let avail = (need as f64 / 0.80) as u64;
        let p = plan(&j, Options::default(), avail, &s).unwrap();
        assert_eq!((p.verdict, p.admit), (Verdict::OverBudget, false));
        let brave = Options {
            mode: Mode::Brave,
            ..Options::default()
        };
        assert!(
            !plan(&j, brave, avail, &s).unwrap().admit,
            "Brave without a yes"
        );
        let yes = Options {
            confirmed: true,
            ..brave
        };
        assert!(plan(&j, yes, avail, &s).unwrap().admit);
        // `confirmed` alone does nothing in Cautious mode.
        let sneaky = Options {
            confirmed: true,
            ..Options::default()
        };
        assert!(!plan(&j, sneaky, avail, &s).unwrap().admit);
        // Over the hard wall: nobody may start it, and the numbers are in the reasons.
        let p = plan(&j, yes, need, &s).unwrap();
        assert_eq!((p.verdict, p.admit), (Verdict::WontFit, false));
        assert!(p.reasons.iter().any(|r| r.contains("GiB")));
        assert!(p.reasons.iter().any(|r| r.contains("does not lift")));
    }

    /// The first square job (largest first, engine loaded before cold start) where decoder `a` needs clearly more
    /// memory than decoder `b`: (side, resident, need with a, need with b). The measured law decides where that
    /// is, because at the largest sizes the denoiser's working memory is the peak whatever the decoder.
    fn where_decoders_differ(l: &Law, a: Decode, b: Decode) -> (u32, bool, u64, u64) {
        for resident in [true, false] {
            for side in (256..=768).rev().step_by(64) {
                let na = l.need_bytes(&job(side, side, 1, Some(a)), resident);
                let nb = l.need_bytes(&job(side, side, 1, Some(b)), resident);
                if na > nb + GIB / 32 {
                    return (side, resident, na, nb);
                }
            }
        }
        panic!("the law sees no difference between {a:?} and {b:?}");
    }

    #[test]
    fn the_ladder_prefers_the_same_picture_and_asks_before_changing_it() {
        let l = law();
        // Enough for banded, not for full: the banded decoder is taken and the picture stays exact.
        let (side, resident, nf, nb) = where_decoders_differ(&l, Decode::Full, Decode::Banded);
        let full = job(side, side, 1, Some(Decode::Full));
        let opts = Options {
            resident,
            ..Options::default()
        };
        let avail = ((nb as f64 / CAUTIOUS_FRACTION) as u64 + GIB / 64)
            .min((nf as f64 / CAUTIOUS_FRACTION) as u64 - 1);
        let p = plan(&full, opts, avail, &State::new()).unwrap();
        assert_eq!(p.verdict, Verdict::FitsWithChange);
        assert_eq!(p.job.decode, Some(Decode::Banded));
        assert!(p.exact && p.admit && p.change.is_some());
        // A job that asked for banded is never moved: there is no exact rung below it.
        let banded = job(side, side, 1, Some(Decode::Banded));
        let p = plan(&banded, opts, avail, &State::new()).unwrap();
        assert_eq!((p.verdict, p.change.is_none()), (Verdict::Fits, true));

        // Enough only for tiny: without permission the picture is never changed.
        let (side, resident, nb, nt) = where_decoders_differ(&l, Decode::Banded, Decode::Tiny);
        let full = job(side, side, 1, Some(Decode::Full));
        let opts = Options {
            resident,
            ..Options::default()
        };
        let avail = ((nt as f64 / CAUTIOUS_FRACTION) as u64 + GIB / 64)
            .min((nb as f64 / CAUTIOUS_FRACTION) as u64 - 1);
        let p = plan(&full, opts, avail, &State::new()).unwrap();
        assert!(!p.admit && p.job.decode == Some(Decode::Full) && p.change.is_none());
        let preview = Options {
            allow_preview: true,
            ..opts
        };
        let p = plan(&full, preview, avail, &State::new()).unwrap();
        assert_eq!(p.verdict, Verdict::FitsWithChange);
        assert!(!p.exact && p.job.decode == Some(Decode::Tiny));
    }

    #[test]
    fn a_refusal_names_the_largest_square_that_fits() {
        let j = job(768, 768, 1, None);
        let l = law();
        let avail = (l.need_bytes(&job(384, 384, 1, Some(Decode::Banded)), false) as f64
            / CAUTIOUS_FRACTION) as u64
            + GIB / 64;
        let p = plan(&j, Options::default(), avail, &State::new()).unwrap();
        assert!(!p.admit);
        let s = p.largest_square_fit.expect("a smaller size fits");
        assert!((384..768).contains(&s) && s.is_multiple_of(64));
        assert!(
            l.need_bytes(&job(s, s, 1, Some(Decode::Banded)), false) <= p.cautious_budget_bytes
        );
        // With almost no memory nothing fits and nothing is suggested.
        let p = plan(&j, Options::default(), GIB / 8, &State::new()).unwrap();
        assert_eq!((p.verdict, p.largest_square_fit), (Verdict::WontFit, None));
    }

    #[test]
    fn unmeasured_engines_say_so() {
        let v = MediaJob {
            engine: "video-zero".into(),
            width: 256,
            height: 256,
            frames: 8,
            steps: 20,
            decode: None,
            attention: None,
        };
        let p = plan(&v, Options::default(), 64 * GIB, &State::new()).unwrap();
        assert_eq!(
            (p.verdict, p.basis, p.admit),
            (Verdict::Unmeasured, Basis::None, false)
        );
        assert!(p.need_bytes.is_none() && p.eta.is_none());
        let yes = Options {
            mode: Mode::Brave,
            confirmed: true,
            ..Options::default()
        };
        assert!(plan(&v, yes, 64 * GIB, &State::new()).unwrap().admit);
        // After one finished job of that shape the same job is proven here.
        let mut s = State::new();
        let (_, vj) = validate(&v).unwrap();
        let id = s.begin(&vj, 20 * GIB, false, 100);
        s.finish(
            id,
            Outcome::Finished {
                peak: Some(9 * GIB),
            },
        );
        let p = plan(&v, Options::default(), 20 * GIB, &s).unwrap();
        assert_eq!(
            (p.verdict, p.basis, p.admit),
            (Verdict::Fits, Basis::ProvenHere, true)
        );
        // With less free memory than the proof had, it is unmeasured again.
        assert_eq!(
            plan(&v, Options::default(), 19 * GIB, &s).unwrap().verdict,
            Verdict::Unmeasured
        );
    }

    #[test]
    fn proofs_and_failures_dominate_correctly() {
        let mut s = State::new();
        let big = validate(&job(768, 768, 1, None)).unwrap().1;
        let small = validate(&job(512, 512, 1, None)).unwrap().1;
        // A cold success of the big job with 9 GiB free proves the small job cold or resident at >= 9 GiB.
        let id = s.begin(&big, 9 * GIB, false, 100);
        s.finish(id, Outcome::Finished { peak: None });
        let b = &s.buckets["sd-turbo/banded"];
        assert!(b.proven[0].proves(&point(&small, 9 * GIB, false, true)));
        assert!(b.proven[0].proves(&point(&small, 10 * GIB, true, true)));
        assert!(!b.proven[0].proves(&point(&small, 8 * GIB, false, true)));
        // A success made with the engine already loaded does not prove a cold start.
        let mut r = State::new();
        let id = r.begin(&big, 3 * GIB, true, 100);
        r.finish(id, Outcome::Finished { peak: None });
        let p = &r.buckets["sd-turbo/banded"].proven[0];
        assert!(
            p.proves(&point(&small, 3 * GIB, true, true))
                && !p.proves(&point(&small, 3 * GIB, false, true))
        );

        // A failure of the small job with 2 GiB free dooms the big job at <= 2 GiB, even in Brave mode.
        let id = s.begin(&small, 2 * GIB, false, 100);
        s.finish(id, Outcome::Failed);
        let yes = Options {
            mode: Mode::Brave,
            confirmed: true,
            ..Options::default()
        };
        let p = plan(&job(768, 768, 1, None), yes, 2 * GIB, &s).unwrap();
        assert_eq!(
            (p.verdict, p.basis, p.admit),
            (Verdict::WontFit, Basis::FailedHere, false)
        );
        // A later success under the same conditions removes the failure (a wrong mark heals).
        let id = s.begin(&small, 2 * GIB, false, 100);
        s.finish(id, Outcome::Finished { peak: None });
        assert!(s.buckets["sd-turbo/banded"].failed.is_empty());
        // A withdrawn attempt teaches nothing.
        let before = s.clone();
        let id = s.begin(&big, GIB, false, 100);
        s.finish(id, Outcome::Withdrawn);
        assert_eq!(s.buckets, before.buckets);
    }

    #[test]
    fn the_frontier_stays_small() {
        let mut s = State::new();
        // Many successes of growing size with the same free memory: only the largest stays.
        for side in (64..=768).step_by(64) {
            let j = validate(&job(side, side, 1, None)).unwrap().1;
            let id = s.begin(&j, 8 * GIB, false, 100);
            s.finish(id, Outcome::Finished { peak: None });
        }
        assert_eq!(s.buckets["sd-turbo/banded"].proven.len(), 1);
        // Unrelated points (bigger job needs more memory) pile up only to the cap.
        let mut t = State::new();
        for i in 0..(MAX_POINTS as u64 + 20) {
            let j = validate(&job(64, 64, 1, None)).unwrap().1;
            let mut p = point(&j, GIB + i, false, true);
            p.cells += i; // strictly larger job with strictly more memory: no point makes another redundant
            t.record_proven("sd-turbo/banded", p);
        }
        assert_eq!(t.buckets["sd-turbo/banded"].proven.len(), MAX_POINTS);
        // Open attempts are bounded too.
        for _ in 0..(MAX_PENDING + 5) {
            t.begin(&job(64, 64, 1, Some(Decode::Banded)), GIB, false, 100);
        }
        assert_eq!(t.pending.len(), MAX_PENDING);
    }

    #[test]
    fn an_attempt_that_never_reports_back_becomes_a_failure() {
        let mut s = State::new();
        let j = validate(&job(768, 768, 4, None)).unwrap().1;
        s.begin(&j, 6 * GIB, false, 1_000);
        assert_eq!(s.recover(999), 0, "still inside its deadline");
        assert_eq!(s.recover(1_000), 1);
        assert!(s.pending.is_empty());
        let p = plan(&job(768, 768, 4, None), Options::default(), 6 * GIB, &s).unwrap();
        assert_eq!(p.basis, Basis::FailedHere);
        // With more free memory than the failure had, the law decides again.
        assert_ne!(
            plan(&job(768, 768, 4, None), Options::default(), 64 * GIB, &s)
                .unwrap()
                .basis,
            Basis::FailedHere
        );
    }

    #[test]
    fn each_stage_is_corrected_alone() {
        let l = law();
        let j = validate(&job(512, 512, 4, None)).unwrap().1;
        let base = eta(&l, &j, false, None);
        // This machine loads 5 times slower (slow disk) and steps 2 times faster than the reference machine.
        let times = StageTimes {
            load_s: Some(base.load_s * 5.0),
            first_s: base.encode_s + base.denoise_s / 4.0 / 2.0,
            step_s: Some(base.denoise_s / 4.0 / 2.0),
            decode_s: base.decode_s,
        };
        let mut s = State::new();
        for _ in 0..4 {
            s.observe(&l, &j, &times);
        }
        let c = s.calibration["sd-turbo"];
        assert!((c.load.get() - 5.0).abs() < 1e-6 && (c.step.get() - 0.5).abs() < 1e-6);
        assert!((c.encode.get() - 1.0).abs() < 1e-6 && (c.decode.get() - 1.0).abs() < 1e-6);
        // A different job is now predicted right stage by stage: a resident 8-step job has no load at all.
        let other = validate(&job(512, 512, 8, None)).unwrap().1;
        let e = eta(&l, &other, true, Some(&c));
        let truth = base.encode_s + 8.0 * (base.denoise_s / 4.0 / 2.0) + base.decode_s;
        assert!(
            (e.total_s - truth).abs() / truth < 1e-6,
            "{} vs {truth}",
            e.total_s
        );
        assert!(e.calibrated && e.load_s == 0.0);
        // One common factor fitted on the first job (total measured / total predicted) misses the same job.
        let measured_total =
            times.load_s.unwrap() + times.first_s + 3.0 * times.step_s.unwrap() + times.decode_s;
        let single = eta(&l, &other, true, None).total_s * (measured_total / base.total_s);
        assert!(
            (single - truth).abs() / truth > 0.25,
            "single-factor miss {}",
            (single - truth).abs() / truth
        );
        // Steady measurements narrow the range down to the floor.
        assert!((e.high_s / e.total_s - 1.0) < UNCALIBRATED_SPREAD);
        // Nonsense measurements are ignored or clamped, never poison the factors.
        let mut bad = State::new();
        bad.observe(
            &l,
            &j,
            &StageTimes {
                load_s: Some(f64::NAN),
                first_s: -1.0,
                step_s: Some(f64::INFINITY),
                decode_s: 0.0,
            },
        );
        assert_eq!(bad.calibration["sd-turbo"], Calibration::default());
    }

    #[test]
    fn one_step_jobs_calibrate_encode_and_step_together() {
        let l = law();
        let j = validate(&job(512, 512, 1, None)).unwrap().1;
        let base = eta(&l, &j, true, None);
        let mut s = State::new();
        s.observe(
            &l,
            &j,
            &StageTimes {
                load_s: None,
                first_s: (base.encode_s + base.denoise_s) * 3.0,
                step_s: None,
                decode_s: base.decode_s * 3.0,
            },
        );
        let e = eta(&l, &j, true, s.calibration.get("sd-turbo"));
        assert!((e.total_s / base.total_s - 3.0).abs() < 1e-6);
        assert_eq!(s.calibration["sd-turbo"].load.samples, 0);
    }

    #[test]
    fn state_file_round_trip_and_fail_safe_loading() {
        let dir = std::env::temp_dir().join(format!(
            "nexus-media-plan-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("state.json");
        // Missing file: empty state of the current epoch.
        assert_eq!(State::load(&path), State::new());
        let mut s = State::new();
        let j = validate(&job(512, 512, 2, None)).unwrap().1;
        let id = s.begin(&j, 8 * GIB, false, 50);
        s.finish(
            id,
            Outcome::Finished {
                peak: Some(6 * GIB),
            },
        );
        s.begin(&j, 4 * GIB, true, 60);
        s.save(&path).unwrap();
        assert_eq!(State::load(&path), s);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Saving again replaces the file and leaves no temporary file behind.
        s.save(&path).unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        // Damaged, older-epoch and oversized files are ignored.
        std::fs::write(&path, b"{ not json").unwrap();
        assert_eq!(State::load(&path), State::new());
        let mut old = s.clone();
        old.epoch = EPOCH + 1;
        std::fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
        assert_eq!(State::load(&path), State::new());
        std::fs::write(&path, vec![b' '; MAX_STATE_BYTES as usize + 1]).unwrap();
        assert_eq!(State::load(&path), State::new());
        // A file with far too many entries is cut to the caps.
        let mut huge = State::new();
        let p = point(&j, GIB, false, true);
        huge.buckets.insert(
            "sd-turbo/banded".into(),
            Bucket {
                proven: vec![p.clone(); MAX_POINTS * 3],
                failed: vec![p; MAX_POINTS * 3],
            },
        );
        std::fs::write(&path, serde_json::to_vec(&huge).unwrap()).unwrap();
        let loaded = State::load(&path);
        assert_eq!(loaded.buckets["sd-turbo/banded"].proven.len(), MAX_POINTS);
        assert_eq!(loaded.buckets["sd-turbo/banded"].failed.len(), MAX_POINTS);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_plan_serialises_without_paths() {
        let p = plan(
            &job(512, 512, 2, None),
            Options::default(),
            32 * GIB,
            &State::new(),
        )
        .unwrap();
        let text = serde_json::to_string(&p).unwrap();
        assert!(text.contains("\"verdict\":\"fits\"") && text.contains("\"basis\":\"law\""));
        assert!(text.contains("\"closeness\":\"identical\""));
        assert!(!text.contains('/') || !text.contains("home"), "{text}");
    }

    fn sliced(w: u32, h: u32, steps: u32, decode: Option<Decode>) -> MediaJob {
        MediaJob {
            attention: Some(Attention::Sliced),
            ..job(w, h, steps, decode)
        }
    }

    /// LTX-E29: the sliced kernel is known to the law, needs less and is only offered where the engine has it.
    #[test]
    fn sliced_attention_is_priced_by_its_own_curves() {
        let l = law();
        assert!(
            l.sliced.is_some(),
            "the shipped law has measured sliced curves"
        );
        for side in [256u32, 384, 512, 640, 768] {
            for resident in [true, false] {
                let whole = l.need_bytes(&job(side, side, 2, Some(Decode::Banded)), resident);
                let cut = l.need_bytes(&sliced(side, side, 2, Some(Decode::Banded)), resident);
                assert!(cut <= whole, "{side} {resident}: {cut} > {whole}");
            }
        }
        // At the largest size the saving is large: the whole kernel's quadratic term is gone.
        let whole = l.need_bytes(&job(768, 768, 1, Some(Decode::Banded)), true);
        let cut = l.need_bytes(&sliced(768, 768, 1, Some(Decode::Banded)), true);
        assert!(cut * 2 < whole, "{cut} vs {whole}");
        // JSON: the field is optional, lower case, and anything else is refused.
        let j: MediaJob = serde_json::from_str(
            r#"{"engine":"sd-turbo","width":512,"height":512,"steps":2,"attention":"sliced"}"#,
        )
        .unwrap();
        assert!(j.sliced());
        assert!(serde_json::from_str::<MediaJob>(
            r#"{"engine":"sd-turbo","width":512,"height":512,"steps":2,"attention":"../x"}"#
        )
        .is_err());
        // An engine without the kernel refuses the request.
        let v = MediaJob {
            engine: "video-zero".into(),
            frames: 8,
            steps: 20,
            ..sliced(256, 256, 20, None)
        };
        assert!(validate(&v).is_err());
        // Whole attention keeps its old bucket; sliced proofs live in their own.
        let mut s = State::new();
        let a = validate(&job(512, 512, 1, None)).unwrap().1;
        let b = validate(&sliced(512, 512, 1, None)).unwrap().1;
        for j in [&a, &b] {
            let id = s.begin(j, 8 * GIB, false, 100);
            s.finish(id, Outcome::Finished { peak: None });
        }
        assert!(s.buckets.contains_key("sd-turbo/banded"));
        assert!(s.buckets.contains_key("sd-turbo/banded+sliced"));
        // The time estimate of a sliced job uses the sliced step curve.
        let (ew, es) = (eta(&l, &a, true, None), eta(&l, &b, true, None));
        assert!(es.denoise_s != ew.denoise_s && es.decode_s == ew.decode_s);
    }

    /// LTX-E29: the planner switches to sliced attention only when the caller allows it, and says so.
    #[test]
    fn the_sliced_rung_needs_permission_and_is_reported() {
        let l = law();
        let asked = job(768, 768, 1, Some(Decode::Banded));
        let (whole, cut) = (
            l.need_bytes(&asked, true),
            l.need_bytes(&sliced(768, 768, 1, Some(Decode::Banded)), true),
        );
        // Room for the sliced job under the cautious budget, not for the whole one.
        let avail = (cut as f64 / CAUTIOUS_FRACTION) as u64 + GIB / 64;
        assert!((avail as f64 * CAUTIOUS_FRACTION) < whole as f64);
        let warm = Options {
            resident: true,
            ..Options::default()
        };
        let p = plan(&asked, warm, avail, &State::new()).unwrap();
        assert!(!p.admit && p.job.attention.is_none() && p.change.is_none());
        let allowed = Options {
            allow_sliced: true,
            ..warm
        };
        let p = plan(&asked, allowed, avail, &State::new()).unwrap();
        assert_eq!(p.verdict, Verdict::FitsWithChange);
        assert_eq!(p.job.attention, Some(Attention::Sliced));
        assert_eq!(p.job.decode, Some(Decode::Banded));
        // The decoder is still an exact one; the closeness names the rounding.
        assert!(p.admit && p.exact && p.closeness == Closeness::Rounding);
        assert!(p.change.as_deref().is_some_and(|c| c.contains("sliced")));
        // With room for everything nothing is changed, allowed or not.
        let p = plan(&asked, allowed, 64 * GIB, &State::new()).unwrap();
        assert_eq!((p.verdict, p.job.attention), (Verdict::Fits, None));
        assert_eq!(p.closeness, Closeness::Identical);
        // A job that asks for sliced itself is not a change.
        let own = sliced(768, 768, 1, Some(Decode::Banded));
        let p = plan(&own, warm, avail, &State::new()).unwrap();
        assert_eq!(
            (p.verdict, p.closeness),
            (Verdict::Fits, Closeness::Identical)
        );
        assert!(p.change.is_none());
        // Full decoder asked, room only for banded + sliced: both changes are named, the picture stays exact
        // up to rounding. The tiny preview stays a separate permission.
        let full = job(768, 768, 1, Some(Decode::Full));
        let p = plan(&full, allowed, avail, &State::new()).unwrap();
        assert_eq!(p.verdict, Verdict::FitsWithChange);
        assert_eq!(
            (p.job.decode, p.job.attention),
            (Some(Decode::Banded), Some(Attention::Sliced))
        );
        assert!(p.exact && p.closeness == Closeness::Rounding);
        let preview = Options {
            allow_preview: true,
            ..warm
        };
        let tight = (l.need_bytes(&job(768, 768, 1, Some(Decode::Tiny)), true) as f64
            / CAUTIOUS_FRACTION) as u64
            + GIB / 64;
        let p = plan(&full, preview, tight.min(avail), &State::new()).unwrap();
        if p.admit {
            assert!(!p.exact && p.closeness == Closeness::Preview);
        }
    }

    /// LTX-E30: a decoder that is not in memory yet is paid for out of the free memory.
    #[test]
    fn a_decoder_that_is_not_loaded_yet_is_counted() {
        let l = law();
        for d in [Decode::Full, Decode::Banded, Decode::Tiny] {
            for side in [128u32, 512, 768] {
                let j = job(side, side, 1, Some(d));
                let (loaded, pending, cold) = (
                    l.need_bytes_at(&j, true, true),
                    l.need_bytes_at(&j, true, false),
                    l.need_bytes_at(&j, false, false),
                );
                assert!(
                    loaded < pending && pending < cold,
                    "{d:?} {side}: {loaded} {pending} {cold}"
                );
                // At least the decoder's own weights more than with the decoder loaded.
                assert!(pending - loaded >= l.decoder_bytes[d.index()] / 2);
                // `need_bytes` keeps its old meaning.
                assert_eq!(l.need_bytes(&j, true), loaded);
                assert_eq!(l.need_bytes(&j, false), cold);
            }
        }
        // The plan reads the loaded decoders from the options: full asked, only banded loaded.
        let j = job(512, 512, 1, Some(Decode::Full));
        let only_banded = Options {
            resident: true,
            decoders_loaded: Some([false, true, false]),
            ..Options::default()
        };
        let all = Options {
            resident: true,
            ..Options::default()
        };
        let (a, b) = (
            plan(&j, only_banded, 64 * GIB, &State::new()).unwrap(),
            plan(&j, all, 64 * GIB, &State::new()).unwrap(),
        );
        assert!(a.need_bytes > b.need_bytes);
        assert!(a.reasons.iter().any(|r| r.contains("still to load")));
        assert!(!b.reasons.iter().any(|r| r.contains("still to load")));
        // Just enough for the loaded banded decoder, not for loading the full one: the ladder takes banded.
        let nb = l.need_bytes_at(&job(512, 512, 1, Some(Decode::Banded)), true, true);
        let nf = l.need_bytes_at(&j, true, false);
        assert!(nb < nf);
        let avail = ((nb as f64 / CAUTIOUS_FRACTION) as u64 + GIB / 64)
            .min((nf as f64 / CAUTIOUS_FRACTION) as u64 - 1);
        let p = plan(&j, only_banded, avail, &State::new()).unwrap();
        assert_eq!(
            (p.verdict, p.job.decode),
            (Verdict::FitsWithChange, Some(Decode::Banded))
        );
        // `decoders_loaded` means nothing for an engine that is not loaded.
        let cold_a = Options {
            decoders_loaded: Some([false; 3]),
            ..Options::default()
        };
        assert_eq!(
            plan(&j, cold_a, 64 * GIB, &State::new())
                .unwrap()
                .need_bytes,
            plan(&j, Options::default(), 64 * GIB, &State::new())
                .unwrap()
                .need_bytes
        );
    }

    /// LTX-E30: a proof made with more already in memory does not prove a job that starts with less.
    #[test]
    fn proofs_respect_the_decoder_head_start() {
        let j = validate(&job(512, 512, 1, Some(Decode::Full))).unwrap().1;
        let (cold, pending, warm) = (
            point(&j, 4 * GIB, false, false),
            point(&j, 4 * GIB, true, false),
            point(&j, 4 * GIB, true, true),
        );
        assert!(!cold.decoder_pending && pending.decoder_pending && !warm.decoder_pending);
        // Less in memory at the start proves more in memory, never the other way round.
        assert!(cold.proves(&pending) && cold.proves(&warm) && pending.proves(&warm));
        assert!(!warm.proves(&pending) && !warm.proves(&cold) && !pending.proves(&cold));
        // A failure with more in memory dooms the same job with less.
        assert!(warm.dooms(&pending) && warm.dooms(&cold) && pending.dooms(&cold));
        assert!(!cold.dooms(&pending) && !cold.dooms(&warm) && !pending.dooms(&warm));
        // Through the state: a job that had to load its decoder is recorded as such and read back.
        let mut s = State::new();
        let id = s.begin_at(&j, 4 * GIB, true, false, 100);
        s.finish(id, Outcome::Finished { peak: None });
        let stored = &s.buckets["sd-turbo/full"].proven[0];
        assert!(stored.resident && stored.decoder_pending);
        let text = serde_json::to_string(&s).unwrap();
        assert_eq!(serde_json::from_str::<State>(&text).unwrap(), s);
        // A state file written before LTX-E30 has no such field: it reads as "decoder was loaded".
        let old = text.replace(",\"decoder_pending\":true", "");
        assert_ne!(old, text);
        let back: State = serde_json::from_str(&old).unwrap();
        assert!(!back.buckets["sd-turbo/full"].proven[0].decoder_pending);
        // With the decoder loaded the proof holds; for a cold start it does not.
        let warm_opts = Options {
            resident: true,
            ..Options::default()
        };
        assert_eq!(
            plan(&j, warm_opts, 4 * GIB, &s).unwrap().basis,
            Basis::ProvenHere
        );
        assert_ne!(
            plan(&j, Options::default(), 4 * GIB, &s).unwrap().basis,
            Basis::ProvenHere
        );
    }
}
