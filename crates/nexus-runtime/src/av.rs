//! `UNX-RUN-17`: audio encoders and video frame sampling as inputs to a
//! language model.
//!
//! Security: NIST SP 800-53 SI-10, CWE-20, CWE-400 (bounded media clips/frames/question length, digest-keyed handles).
//!
//! Like `UNX-RUN-16`, the decode half stays behind the engine boundary
//! (`UNX-D6`); what lands here is the **contract and the pure half**:
//!
//! - the **task contract** for the page-05 capabilities
//!   `audio-text-to-text` and `video-text-to-text` plus the two
//!   feature-extraction tasks, each with the honest statement of what
//!   decides it and when it can pass conformance;
//! - the **binding plan** in page-05 §7.1 vocabulary: components with
//!   roles, `bindings` with named checks (`width-equal`, `family-match`,
//!   and the video-only `frame-cap`/`pixel-budget`), pipelines with a
//!   capability and ordered steps - the audio shape is the libmtmd
//!   two-file form the catalog records (`UNX-D6` backend, `mmproj`
//!   projector + model, `UNX-RUN-05`'s declared `mmproj-projector-binding`
//!   feature); the video shape inserts the frame sampler before the
//!   vision encoder this engine already contracts for (`UNX-RUN-16`);
//! - the **frame-sampling policy and its pure math**: either a frame rate
//!   or a frame count, never both (the convention the public multimodal
//!   processors state verbatim), reconciled into a bounded frame count
//!   rounded to the pair factor, then uniform timestamps over the clip -
//!   deterministic, mirror-checked, no decoder run in the sandbox;
//! - the **request planner** (`plan_av_request`): media arrive as
//!   digest-keyed handles (`UNX-API-14`: bytes never cross a text stage),
//!   the plan records where each artifact comes from and what it awaits
//!   (the `UNX-RUN-07` state vocabulary), and every missing piece is a
//!   named refusal - never a silent degradation.
//!
//! Gates (`CWE-400`): clips and videos of bounded duration, at most four
//! audio files per request, at most 128 frames, question of bounded
//! length, handles validated in the digest-keyed form (never normalized),
//! every refusal named.

use crate::voice_cascade::ArtifactSource;
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Longest question text one request may carry (`CWE-400`).
pub const MAX_QUESTION_CHARS: usize = 4096;
/// Longest clip or video the plan accepts, in seconds.
pub const MAX_MEDIA_SECONDS: f64 = 600.0;
/// Most audio files one request may carry.
pub const MAX_AUDIO_FILES: usize = 4;
/// Most frames one sampled plan may carry.
pub const MAX_FRAMES: usize = 128;
/// Fewest frames a sampling plan keeps (the public default floor).
pub const MIN_FRAMES: usize = 4;
/// The default frame rate (the public processors' default).
pub const DEFAULT_FPS: f64 = 2.0;
/// Highest frame rate the plan accepts.
pub const MAX_FPS: f64 = 8.0;
/// Frames are processed in pairs (the public processors' pair factor).
pub const FRAME_FACTOR: usize = 2;

/// One task of the audio/video contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AvTask {
    /// The task id (the page-05 capability where one exists).
    pub task: &'static str,
    /// Which media the task consumes.
    pub media: &'static str,
    /// What decides conformance for this task.
    pub decider: &'static str,
    /// The honest statement of when the task can pass.
    pub when_it_passes: &'static str,
}

/// The declared tasks, in contract order.
pub fn av_tasks() -> &'static [AvTask] {
    static TASKS: &[AvTask] = &[
        AvTask {
            task: "audio-text-to-text",
            media: "audio clip(s) + a question",
            decider: "UNX-QA-03 suite audio-text-to-text (declared, blocked-without-model)",
            when_it_passes: "a conformant backend with the mmproj-style audio projector bound per page-05 section 7.1 answers about a clip in the suite (the catalog's libmtmd two-file form: model + projector, UNX-D6)",
        },
        AvTask {
            task: "video-text-to-text",
            media: "a short video + a question",
            decider: "UNX-QA-03 suite video-text-to-text (declared, blocked-without-model)",
            when_it_passes: "a conformant backend samples frames per the declared policy, encodes them through the bound vision encoder (UNX-RUN-16) and answers in the suite",
        },
        AvTask {
            task: "audio-feature-extraction",
            media: "audio clip(s)",
            decider: "UNX-QA-03 suite audio-feature-extraction (declared, blocked-without-model)",
            when_it_passes: "a conformant backend returns bounded embeddings for a clip (the embeddings-space feature, UNX-RUN-05)",
        },
        AvTask {
            task: "video-frame-sampling",
            media: "a short video + its duration",
            decider: "this module's pure math, pinned by unit tests and the Python mirror",
            when_it_passes: "today: the policy reconciliation and the uniform timestamps are deterministic pure functions",
        },
    ];
    TASKS
}

/// True when the id names a declared task.
pub fn is_declared_task(task: &str) -> bool {
    av_tasks().iter().any(|t| t.task == task)
}

/// The frame-sampling policy: a frame rate **or** a frame count, never
/// both - the either-or rule the public multimodal processors state and
/// enforce.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct SamplingPolicy {
    /// Frames per second (optional).
    pub fps: Option<f64>,
    /// Explicit frame count (optional).
    pub nframes: Option<usize>,
}

fn floor_by_factor(n: usize, factor: usize) -> usize {
    (n / factor) * factor
}

fn round_by_factor(n: usize, factor: usize) -> usize {
    ((n + factor / 2) / factor) * factor
}

/// Reconciles the policy into one bounded frame count: the fps form
/// yields `floor(duration * fps)` clamped to `[MIN_FRAMES, MAX_FRAMES]`,
/// the nframes form rounds to the pair factor, both are floored to the
/// pair factor, and asking for both is refused - never guessed.
pub fn resolve_nframes(policy: &SamplingPolicy, duration_secs: f64) -> Result<usize, String> {
    if policy.fps.is_some() && policy.nframes.is_some() {
        return Err("sampling-ambiguous:fps-and-nframes".to_string());
    }
    if let Some(fps) = policy.fps {
        if !fps.is_finite() || fps <= 0.0 {
            return Err(format!("fps-invalid:{fps}"));
        }
        if fps > MAX_FPS {
            return Err(format!("fps-too-high:{fps}>{MAX_FPS}"));
        }
        if !duration_secs.is_finite() || duration_secs <= 0.0 {
            return Err(format!("duration-invalid:{duration_secs}"));
        }
        let raw = (duration_secs * fps).floor() as usize;
        let clamped = raw.clamp(MIN_FRAMES, MAX_FRAMES);
        Ok(floor_by_factor(clamped, FRAME_FACTOR).max(FRAME_FACTOR))
    } else if let Some(nframes) = policy.nframes {
        if nframes < FRAME_FACTOR {
            return Err(format!("nframes-too-small:{nframes}<{FRAME_FACTOR}"));
        }
        if nframes > MAX_FRAMES {
            return Err(format!("nframes-too-large:{nframes}>{MAX_FRAMES}"));
        }
        Ok(round_by_factor(nframes, FRAME_FACTOR))
    } else {
        // The default frame rate.
        let raw = (duration_secs * DEFAULT_FPS).floor() as usize;
        let clamped = raw.clamp(MIN_FRAMES, MAX_FRAMES);
        Ok(floor_by_factor(clamped, FRAME_FACTOR).max(FRAME_FACTOR))
    }
}

/// The uniform sample timestamps over the clip: `nframes` evenly spaced
/// points on `[0, duration]` (the deterministic linspace the public
/// processors use), one frame when only one is resolved.
pub fn frame_timestamps(
    policy: &SamplingPolicy,
    duration_secs: f64,
) -> Result<(Vec<f64>, f64), String> {
    if !duration_secs.is_finite() || duration_secs <= 0.0 {
        return Err(format!("duration-invalid:{duration_secs}"));
    }
    if duration_secs > MAX_MEDIA_SECONDS {
        return Err(format!(
            "media-too-long:{duration_secs}>{}s",
            MAX_MEDIA_SECONDS
        ));
    }
    let nframes = resolve_nframes(policy, duration_secs)?;
    let timestamps: Vec<f64> = if nframes <= 1 {
        vec![0.0]
    } else {
        (0..nframes)
            .map(|i| i as f64 * duration_secs / (nframes - 1) as f64)
            .collect()
    };
    let sample_fps = if duration_secs > 0.0 {
        nframes as f64 / duration_secs
    } else {
        0.0
    };
    Ok((timestamps, sample_fps))
}

/// True when the mime type is one the audio tasks accept.
pub fn is_audio_mime(mime: &str) -> bool {
    matches!(
        mime,
        "audio/wav" | "audio/mpeg" | "audio/flac" | "audio/ogg" | "audio/mp4" | "audio/x-m4a"
    )
}

/// True when the mime type is one the video tasks accept.
pub fn is_video_mime(mime: &str) -> bool {
    matches!(mime, "video/mp4" | "video/webm" | "video/x-matroska")
}

/// One page-05 §7.1 binding row: `from` component output to `to`
/// component input, with the named checks the executor runs before use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AvBinding {
    /// The producer side (`component.output`).
    pub from: &'static str,
    /// The consumer side (`component.input`).
    pub to: &'static str,
    /// The named checks (page-05 §7.1 style).
    pub checks: &'static [&'static str],
}

/// One stage of the planned run (the `UNX-RUN-07` state vocabulary).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AvStage {
    /// Stage name.
    pub stage: &'static str,
    /// Where the stage's artifact comes from.
    pub source: ArtifactSource,
    /// What the stage awaits right now.
    pub awaits: &'static str,
    /// One-line detail (a handle, a count, the component).
    pub detail: String,
}

/// The planned run for one request.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AvPlan {
    /// The task the plan serves.
    pub task: String,
    /// The stages in execution order.
    pub stages: Vec<AvStage>,
    /// The page-05 bindings the executor must satisfy.
    pub bindings: Vec<AvBinding>,
    /// The pipeline steps (component order, page-05 §7.1).
    pub steps: Vec<&'static str>,
    /// The sampled frame table, for the sampling tasks.
    pub frame_table: Option<serde_json::Value>,
    /// Every refusal, named.
    pub refusals: Vec<String>,
    /// True when every stage has its final artifact now.
    pub complete: bool,
}

impl AvPlan {
    /// True when the plan names no refusal (the run may start).
    pub fn loadable(&self) -> bool {
        self.refusals.is_empty()
    }
}

/// One audio/video request.
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
pub struct AvRequest {
    /// The declared task id (required).
    pub task: Option<String>,
    /// Digest-keyed media handles for the audio clips (media bytes stay
    /// local; `UNX-API-14`).
    #[serde(default)]
    pub audio_handles: Vec<String>,
    /// Digest-keyed media handle for the video.
    pub video_handle: Option<String>,
    /// The question, for the text-to-text tasks.
    pub question: Option<String>,
    /// The sampling policy, for the video tasks.
    #[serde(default)]
    pub sampling: SamplingPolicy,
    /// The video duration in seconds (required for sampling).
    pub video_duration_secs: Option<f64>,
    /// The declared mime type of the primary media (validated, optional).
    pub mime: Option<String>,
}

/// Validates one media handle in the digest-keyed upload form; the value
/// is never normalized.
fn valid_handle(handle: &str) -> bool {
    let Some(rest) = handle.strip_prefix("media/uploads/") else {
        return false;
    };
    let Some((stem, ext)) = rest.rsplit_once('.') else {
        return false;
    };
    stem.len() == 32
        && stem.bytes().all(|b| b.is_ascii_hexdigit())
        && !ext.is_empty()
        && ext.len() <= 8
        && ext.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Checks the question field for the text-to-text tasks.
fn check_question(question: &Option<String>, refusals: &mut Vec<String>) -> bool {
    let Some(q) = question else {
        refusals.push("question-required-for-text-to-text".to_string());
        return false;
    };
    if q.trim().is_empty() {
        refusals.push("question-empty".to_string());
        return false;
    }
    if q.chars().count() > MAX_QUESTION_CHARS {
        refusals.push(format!(
            "question-too-long:{}>{}",
            q.chars().count(),
            MAX_QUESTION_CHARS
        ));
        return false;
    }
    if q.chars().any(|c| c.is_control()) {
        refusals.push("question-not-display-safe".to_string());
        return false;
    }
    true
}

/// Checks the audio handles of one request; the refusals accumulate.
fn check_audio_handles(handles: &[String], refusals: &mut Vec<String>) -> bool {
    if handles.is_empty() {
        refusals.push("audio-required-for-audio-task".to_string());
        return false;
    }
    if handles.len() > MAX_AUDIO_FILES {
        refusals.push(format!(
            "audio-files-cap-hit:{}>{}",
            handles.len(),
            MAX_AUDIO_FILES
        ));
        return false;
    }
    let mut ok = true;
    for h in handles {
        if !valid_handle(h) {
            refusals.push(format!("audio-handle-invalid:{h}"));
            ok = false;
        }
    }
    ok
}

/// The binding rows and steps for one task (page-05 §7.1 vocabulary).
fn binding_plan(task: &str) -> (Vec<AvBinding>, Vec<&'static str>) {
    match task {
        "audio-text-to-text" => (
            vec![AvBinding {
                from: "audio-encoder.embeddings",
                to: "llm.input-embeddings",
                checks: &["width-equal", "family-match"],
            }],
            vec!["audio-encoder", "llm"],
        ),
        "video-text-to-text" => (
            vec![
                AvBinding {
                    from: "frame-sampler.frames",
                    to: "vision-encoder.frames",
                    checks: &["frame-cap", "pixel-budget"],
                },
                AvBinding {
                    from: "vision-encoder.embeddings",
                    to: "llm.input-embeddings",
                    checks: &["width-equal", "family-match"],
                },
            ],
            vec!["frame-sampler", "vision-encoder", "llm"],
        ),
        "audio-feature-extraction" => (vec![], vec!["audio-encoder"]),
        _ => (vec![], vec![]),
    }
}

/// Plans one run: the stages, the page-05 bindings, the frame table and
/// every refusal. The plan is pure; the stages complete when a
/// conformant backend serves them.
pub fn plan_av_request(req: &AvRequest) -> Result<AvPlan, String> {
    let mut refusals: Vec<String> = Vec::new();
    let Some(task) = req.task.as_deref().map(str::trim).filter(|t| !t.is_empty()) else {
        return Err("task-required".to_string());
    };
    if !is_declared_task(task) {
        return Err(format!("task-unknown:{task}"));
    }

    // One media kind per request: an ambiguous input is a refusal.
    if !req.audio_handles.is_empty() && req.video_handle.is_some() {
        return Err("input-ambiguous:audio-and-video".to_string());
    }

    let mut stages: Vec<AvStage> = Vec::new();
    let mut frame_table: Option<serde_json::Value> = None;
    let (bindings, steps) = binding_plan(task);

    let text_to_text = task.ends_with("text-to-text");
    let mut media_ok = true;
    if task.contains("audio") && task != "video-frame-sampling" {
        media_ok &= check_audio_handles(&req.audio_handles, &mut refusals);
        for h in &req.audio_handles {
            if valid_handle(h) {
                stages.push(AvStage {
                    stage: "encode",
                    source: ArtifactSource::IsolatedWorker,
                    awaits: "awaiting-backend",
                    detail: format!("audio:{h}"),
                });
            }
        }
        if let Some(mime) = &req.mime {
            if !is_audio_mime(mime) {
                refusals.push(format!("mime-unsupported:{mime}"));
                media_ok = false;
            }
        }
    }
    if task.contains("video") {
        match &req.video_handle {
            Some(h) if valid_handle(h) => {
                if let Some(mime) = &req.mime {
                    if !is_video_mime(mime) {
                        refusals.push(format!("mime-unsupported:{mime}"));
                        media_ok = false;
                    }
                }
                if let Some(duration) = req.video_duration_secs {
                    match frame_timestamps(&req.sampling, duration) {
                        Ok((timestamps, sample_fps)) => {
                            frame_table = Some(json!({
                                "nframes": timestamps.len(),
                                "sample_fps": sample_fps,
                                "first": timestamps.first(),
                                "last": timestamps.last(),
                                "timestamps": timestamps,
                            }));
                            stages.push(AvStage {
                                stage: "sample",
                                source: ArtifactSource::Supplied,
                                awaits: "none",
                                detail: format!("{} frames over {}s", timestamps.len(), duration),
                            });
                            stages.push(AvStage {
                                stage: "encode",
                                source: ArtifactSource::IsolatedWorker,
                                awaits: "awaiting-backend",
                                detail: format!("video:{h}"),
                            });
                        }
                        Err(reason) => {
                            refusals.push(reason);
                            media_ok = false;
                        }
                    }
                } else {
                    refusals.push("duration-required-for-sampling".to_string());
                    media_ok = false;
                }
            }
            Some(h) => {
                refusals.push(format!("video-handle-invalid:{h}"));
                media_ok = false;
            }
            None => {
                refusals.push("video-required-for-video-task".to_string());
                media_ok = false;
            }
        }
    }
    if text_to_text {
        check_question(&req.question, &mut refusals);
        stages.push(AvStage {
            stage: "generate",
            source: ArtifactSource::NativeRoute,
            awaits: "awaiting-model",
            detail: "POST /v1/chat/completions".to_string(),
        });
    }

    // "Complete" means every stage has its final artifact now - a stage
    // that awaits a backend or a model is planned but unresolved (the
    // `UNX-RUN-07` honesty rule).
    let complete = media_ok && refusals.is_empty() && stages.iter().all(|s| s.awaits == "none");
    Ok(AvPlan {
        task: task.to_string(),
        stages,
        bindings,
        steps,
        frame_table,
        refusals,
        complete,
    })
}

/// The contract served on `GET /v1/nexus/av/contract`.
pub fn contract_json() -> serde_json::Value {
    json!({
        "tasks": av_tasks(),
        "sampling": {
            "either_fps_or_nframes": "the policy takes a frame rate or a frame count, never both - the rule the public multimodal processors state; asking for both is refused",
            "default_fps": DEFAULT_FPS,
            "max_fps": MAX_FPS,
            "min_frames": MIN_FRAMES,
            "max_frames": MAX_FRAMES,
            "frame_factor": FRAME_FACTOR,
            "timestamps": "nframes evenly spaced points on [0, duration] (uniform linspace), deterministic",
        },
        "bindings": {
            "vocabulary": "page-05 section 7.1: components with roles, bindings with named checks, pipelines with capability + ordered steps",
            "audio_text_to_text": {
                "bindings": [{ "from": "audio-encoder.embeddings", "to": "llm.input-embeddings", "checks": ["width-equal", "family-match"] }],
                "steps": ["audio-encoder", "llm"],
                "backend_form": "the catalog's libmtmd two-file form: model + mmproj-style projector (UNX-D6); the binding feature is UNX-RUN-05's declared mmproj-projector-binding",
            },
            "video_text_to_text": {
                "bindings": [
                    { "from": "frame-sampler.frames", "to": "vision-encoder.frames", "checks": ["frame-cap", "pixel-budget"] },
                    { "from": "vision-encoder.embeddings", "to": "llm.input-embeddings", "checks": ["width-equal", "family-match"] },
                ],
                "steps": ["frame-sampler", "vision-encoder", "llm"],
                "vision_encoder": "the UNX-RUN-16 contract serves the encoder half",
            },
        },
        "request_fields": {
            "task": "required: a declared task id",
            "audio_handles": "digest-keyed media handles (UNX-API-14: media bytes stay local); at most 4 per request",
            "video_handle": "one digest-keyed handle for the video",
            "question": "required for the text-to-text tasks",
            "sampling": "{ fps } or { nframes }, never both",
            "video_duration_secs": "required for sampling",
            "mime": "optional, validated against the audio/video mime sets when present",
        },
        "done_when": "a model with an audio encoder answers about a clip, and one with frame sampling about a short video, each through a conformant backend and bound as page-05 section 7.1 describes; the plan, the binding rows, the sampling math and every refusal are proven today",
    })
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sampling_reconciles_the_policy_like_the_public_processors() {
        // Default fps = 2 over a 10 s clip: 20 frames -> clamped, floored
        // to the pair factor.
        let (ts, fps) = frame_timestamps(&SamplingPolicy::default(), 10.0).expect("resolves");
        assert_eq!(ts.len(), 20);
        assert!((fps - 2.0).abs() < 1e-9);
        assert!((ts[0] - 0.0).abs() < 1e-9);
        assert!((ts[19] - 10.0).abs() < 1e-9);
        // The either-or rule: both is a refusal, not a guess.
        let both = SamplingPolicy {
            fps: Some(4.0),
            nframes: Some(16),
        };
        assert_eq!(
            resolve_nframes(&both, 10.0).unwrap_err(),
            "sampling-ambiguous:fps-and-nframes"
        );
        // nframes rounds to the pair factor.
        let n = resolve_nframes(
            &SamplingPolicy {
                fps: None,
                nframes: Some(9),
            },
            10.0,
        )
        .expect("resolves");
        assert_eq!(n, 10);
        // Over-cap fps and nframes are named refusals.
        assert!(resolve_nframes(
            &SamplingPolicy {
                fps: Some(64.0),
                nframes: None
            },
            10.0
        )
        .unwrap_err()
        .starts_with("fps-too-high:"));
        assert!(resolve_nframes(
            &SamplingPolicy {
                fps: None,
                nframes: Some(1)
            },
            10.0
        )
        .unwrap_err()
        .starts_with("nframes-too-small:"));
        // Over-cap duration is refused before any math.
        assert!(frame_timestamps(&SamplingPolicy::default(), 601.0)
            .unwrap_err()
            .starts_with("media-too-long:"));
        // At most MAX_FRAMES frames ever.
        let (ts, _) = frame_timestamps(
            &SamplingPolicy {
                fps: Some(8.0),
                nframes: None,
            },
            600.0,
        )
        .expect("resolves");
        assert_eq!(ts.len(), MAX_FRAMES);
    }

    #[test]
    fn the_binding_plans_use_the_page_05_vocabulary() {
        let (bindings, steps) = binding_plan("audio-text-to-text");
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].from, "audio-encoder.embeddings");
        assert_eq!(bindings[0].to, "llm.input-embeddings");
        assert_eq!(bindings[0].checks, &["width-equal", "family-match"]);
        assert_eq!(steps, vec!["audio-encoder", "llm"]);
        let (bindings, steps) = binding_plan("video-text-to-text");
        assert_eq!(bindings.len(), 2);
        assert_eq!(bindings[0].checks, &["frame-cap", "pixel-budget"]);
        assert_eq!(steps, vec!["frame-sampler", "vision-encoder", "llm"]);
        // The contract carries the same rows and the honest done-when.
        let contract = contract_json();
        assert!(contract["bindings"]["audio_text_to_text"]["backend_form"]
            .as_str()
            .unwrap()
            .contains("mmproj"));
        assert!(contract["done_when"].as_str().unwrap().contains("page-05"));
        assert!(contract["sampling"]["either_fps_or_nframes"]
            .as_str()
            .unwrap()
            .contains("never both"));
    }

    #[test]
    fn the_audio_plan_records_the_honest_awaits() {
        let req = AvRequest {
            task: Some("audio-text-to-text".to_string()),
            audio_handles: vec!["media/uploads/0123456789abcdef0123456789abcdef.wav".to_string()],
            question: Some("What does the speaker say about the deadline?".to_string()),
            ..Default::default()
        };
        let plan = plan_av_request(&req).expect("plans");
        assert!(plan.loadable());
        assert_eq!(plan.task, "audio-text-to-text");
        assert_eq!(plan.steps, vec!["audio-encoder", "llm"]);
        assert_eq!(plan.stages.len(), 2);
        assert_eq!(plan.stages[0].stage, "encode");
        assert_eq!(plan.stages[0].awaits, "awaiting-backend");
        assert_eq!(plan.stages[1].stage, "generate");
        assert_eq!(plan.stages[1].awaits, "awaiting-model");
        // A stage awaiting a backend means honestly not complete.
        assert!(!plan.complete);
        // Feature extraction without a question plans one stage.
        let req = AvRequest {
            task: Some("audio-feature-extraction".to_string()),
            audio_handles: vec!["media/uploads/0123456789abcdef0123456789abcdef.wav".to_string()],
            ..Default::default()
        };
        let plan = plan_av_request(&req).expect("plans");
        assert!(plan.loadable());
        assert_eq!(plan.stages.len(), 1);
        assert!(plan.bindings.is_empty());
    }

    #[test]
    fn every_missing_piece_is_a_named_refusal() {
        // No task at all.
        assert_eq!(
            plan_av_request(&AvRequest::default()).unwrap_err(),
            "task-required"
        );
        // An unknown task.
        assert_eq!(
            plan_av_request(&AvRequest {
                task: Some("smell-video".to_string()),
                ..Default::default()
            })
            .unwrap_err(),
            "task-unknown:smell-video"
        );
        // Both media kinds at once.
        assert_eq!(
            plan_av_request(&AvRequest {
                task: Some("audio-text-to-text".to_string()),
                audio_handles: vec![
                    "media/uploads/0123456789abcdef0123456789abcdef.wav".to_string()
                ],
                video_handle: Some(
                    "media/uploads/0123456789abcdef0123456789abcdef.mp4".to_string()
                ),
                question: Some("q".to_string()),
                ..Default::default()
            })
            .unwrap_err(),
            "input-ambiguous:audio-and-video"
        );
        // A malformed handle is refused with its value, never normalized.
        let plan = plan_av_request(&AvRequest {
            task: Some("audio-text-to-text".to_string()),
            audio_handles: vec!["../escape.wav".to_string()],
            question: Some("q".to_string()),
            ..Default::default()
        })
        .expect("plans");
        assert!(plan
            .refusals
            .iter()
            .any(|r| r == "audio-handle-invalid:../escape.wav"));
        // Video without a duration: sampling is refused, never guessed.
        let plan = plan_av_request(&AvRequest {
            task: Some("video-text-to-text".to_string()),
            video_handle: Some("media/uploads/0123456789abcdef0123456789abcdef.mp4".to_string()),
            question: Some("What happens?".to_string()),
            ..Default::default()
        })
        .expect("plans");
        assert!(plan
            .refusals
            .iter()
            .any(|r| r == "duration-required-for-sampling"));
        // A full video plan carries the frame table and the pipeline.
        let plan = plan_av_request(&AvRequest {
            task: Some("video-text-to-text".to_string()),
            video_handle: Some("media/uploads/0123456789abcdef0123456789abcdef.mp4".to_string()),
            question: Some("What happens?".to_string()),
            sampling: SamplingPolicy {
                fps: Some(2.0),
                nframes: None,
            },
            video_duration_secs: Some(8.0),
            ..Default::default()
        })
        .expect("plans");
        assert!(plan.loadable());
        let table = plan.frame_table.as_ref().expect("frame table");
        assert_eq!(table["nframes"], 16);
        assert_eq!(plan.steps, vec!["frame-sampler", "vision-encoder", "llm"]);
        assert_eq!(plan.stages[0].stage, "sample");
        assert_eq!(plan.stages[0].awaits, "none");
    }
}
