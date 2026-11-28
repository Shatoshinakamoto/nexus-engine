//! `UNX-RUN-10`: the video and audio-generation backend contract -
//! text to video, image to video, and text to audio (music or sound).
//!
//! Like `UNX-RUN-09`, what lands here is the **contract** (the page-03
//! §4.1/§9.2 generation tasks as a declared table with their conformance
//! deciders), the **bounded request schema** with named refusals, and the
//! **limits, documented** from the public pipeline references (the
//! Diffusers Stable Video Diffusion defaults - fps 7, 14/25 frames,
//! motion_bucket_id 0..=255, noise_aug_strength, the 1024x576 canvas; and
//! MusicGen's 30-second chunks at 32000 Hz) - plus the **worker dialect**
//! declared, never executed. The decode stays behind the engine boundary
//! (`UNX-D6`); the conformance of the tasks passes when a conformant
//! backend runs the suites (`UNX-QA-03`), and the image side's parts rule
//! (`UNX-RUN-09`'s G4 planner) gates the adapters these tasks allow.
//!
//! Gates (`CWE-400`): bounded prompts, bounded frames and durations,
//! digest-keyed init handles only (`UNX-API-14`), every refusal named.

use serde::{Deserialize, Serialize};
use serde_json::json;

/// Longest prompt or negative prompt one request may carry (`CWE-400`).
pub const MAX_PROMPT_CHARS: usize = 4096;
/// Largest width or height in pixels (multiples of 64 only).
pub const MAX_SIDE: u32 = 1920;
/// Smallest width or height in pixels.
pub const MIN_SIDE: u32 = 64;
/// Fewest frames one video request may ask for.
pub const MIN_FRAMES: u32 = 4;
/// Most frames one video request may ask for.
pub const MAX_FRAMES: u32 = 1024;
/// Frame-rate bounds (the SVD default fps 7 is documented in the contract).
pub const MAX_FPS: f64 = 30.0;
/// Most denoising steps one request may ask for (the SVD default 25 and
/// its "do not reduce below 25" note are documented in the contract).
pub const MAX_STEPS: u32 = 150;
/// Longest display-safe model name.
pub const MAX_NAME_CHARS: usize = 128;
/// Shortest and longest audio generation (MusicGen generates in chunks
/// up to 30 seconds; the documented cap).
pub const MIN_AUDIO_SECONDS: f64 = 0.5;
pub const MAX_AUDIO_SECONDS: f64 = 30.0;
/// The sample rate the audio generation contract declares (MusicGen's
/// documented 32000 Hz).
pub const AUDIO_SAMPLE_RATE: u32 = 32000;

/// One task of the video/audio-generation contract (page-03 §4.1/§9.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GenerationTask {
    /// The task id (the page-03 vocabulary).
    pub task: &'static str,
    /// What the task does, in plain words.
    pub summary: &'static str,
    /// What decides conformance for this task.
    pub decider: &'static str,
    /// The honest statement of when the task can pass.
    pub when_it_passes: &'static str,
}

/// The declared tasks, in page-03 order.
pub fn generation_tasks() -> &'static [GenerationTask] {
    static TASKS: &[GenerationTask] = &[
        GenerationTask {
            task: "text-to-video",
            summary: "text to video: a text-encoder with its tokenizer, a video denoiser, a video vae and a scheduler (page-03 section 9.2)",
            decider: "UNX-QA-03 suite text-to-video (declared; the schema support is pinned, not a live backend)",
            when_it_passes: "a conformant video backend (the Diffusers text-to-video worker per UNX-D6) renders the suite prompts and the suites run against it",
        },
        GenerationTask {
            task: "image-to-video",
            summary: "an init image (and optionally text) to video: a video denoiser, a video vae with its encoder half, and a conditioning vision-encoder (Stable Video Diffusion has no text encoder) or a text-encoder with a vision-encoder (Wan 2.1 image-to-video) (page-03 section 9.2)",
            decider: "UNX-QA-03 suite image-to-video (declared)",
            when_it_passes: "a conformant backend (per UNX-D6) accepts the digest-keyed init image and the suite passes against it",
        },
        GenerationTask {
            task: "image-text-to-video",
            summary: "image and text to video (page-03 section 4.1): the image-to-video kit with its text path bound",
            decider: "UNX-QA-03 suite image-text-to-video (declared)",
            when_it_passes: "a conformant backend (per UNX-D6) serves the bound kit and the suite passes against it",
        },
        GenerationTask {
            task: "text-to-audio",
            summary: "text to music or sound: the MusicGen-family text-to-audio generation (page-03 section 4.1)",
            decider: "UNX-QA-03 suite text-to-audio (declared)",
            when_it_passes: "a conformant audio backend (the AudioCraft/MusicGen worker per UNX-D6) renders the suite prompts and the suites run against it",
        },
    ];
    TASKS
}

/// True when the id names a declared generation task.
pub fn is_declared_generation_task(task: &str) -> bool {
    generation_tasks().iter().any(|t| t.task == task)
}

/// True when the task produces video (and so takes the video fields).
pub fn is_video_task(task: &str) -> bool {
    matches!(
        task,
        "text-to-video" | "image-to-video" | "image-text-to-video"
    )
}

/// True when the task produces audio (and so takes the audio fields).
pub fn is_audio_task(task: &str) -> bool {
    task == "text-to-audio"
}

/// True when the task needs a digest-keyed init image.
pub fn needs_init_image(task: &str) -> bool {
    matches!(task, "image-to-video" | "image-text-to-video")
}

/// One validated video or audio generation request (`UNX-RUN-10`).
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
pub struct GenerationRequest {
    /// The declared task id.
    pub task: Option<String>,
    /// The prompt.
    pub prompt: Option<String>,
    /// The negative prompt (video tasks).
    pub negative_prompt: Option<String>,
    /// Width in pixels (multiple of 64; the SVD canvas 1024x576 is
    /// documented in the contract).
    pub width: Option<u32>,
    /// Height in pixels (multiple of 64).
    pub height: Option<u32>,
    /// Frame count (4..=1024; the SVD frame counts 14 and 25 are
    /// documented in the contract).
    pub frames: Option<u32>,
    /// Frame rate (1.0..=30.0; the SVD default 7).
    pub fps: Option<f64>,
    /// The motion amount (0..=255; the SVD motion_bucket_id, default 127).
    pub motion_bucket_id: Option<u32>,
    /// The noise augmentation strength (0.0..=1.0; the SVD default 0.02).
    pub noise_aug_strength: Option<f64>,
    /// Denoising steps (1..=150; the SVD default 25).
    pub steps: Option<u32>,
    /// The classifier-free-guidance scale bounds (video: 1.0..=10.0).
    pub cfg_scale: Option<f64>,
    /// The seed (the `UNX-QA-05` reproducibility input).
    pub seed: Option<u64>,
    /// Audio duration in seconds (0.5..=30.0; MusicGen's documented
    /// chunk cap). Audio tasks only.
    pub duration_secs: Option<f64>,
    /// Audio temperature (0.0..=2.0; MusicGen default 1.0).
    pub temperature: Option<f64>,
    /// Audio top-k (1..=500; MusicGen default 250).
    pub top_k: Option<u32>,
    /// Display-safe model name the request targets.
    pub model: Option<String>,
    /// Digest-keyed init image handle (image-to-video tasks; `UNX-API-14`).
    pub init_image_handle: Option<String>,
}

fn check_name(name: &Option<String>, field: &str, refusals: &mut Vec<String>) {
    if let Some(n) = name {
        if n.trim().is_empty() {
            refusals.push(format!("{field}-empty"));
            return;
        }
        if n.chars().count() > MAX_NAME_CHARS {
            refusals.push(format!(
                "{field}-too-long:{}>{}",
                n.chars().count(),
                MAX_NAME_CHARS
            ));
        }
        if n.chars().any(|c| c.is_control()) {
            refusals.push(format!("{field}-not-display-safe"));
        }
    }
}

fn check_prompt(value: &Option<String>, field: &str, refusals: &mut Vec<String>) {
    if let Some(p) = value {
        if p.trim().is_empty() {
            refusals.push(format!("{field}-empty"));
        } else if p.chars().count() > MAX_PROMPT_CHARS {
            refusals.push(format!(
                "{field}-too-long:{}>{MAX_PROMPT_CHARS}",
                p.chars().count()
            ));
        }
        if p.chars().any(|c| c.is_control()) {
            refusals.push(format!("{field}-not-display-safe"));
        }
    }
}

/// True when the handle looks like a digest key: 64 lowercase hex
/// characters (the `UNX-API-14` digest-keyed file handles).
fn is_digest_handle(handle: &str) -> bool {
    handle.len() == 64
        && handle
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validates one request against the bounded schema; the refusals
/// accumulate and are all named.
pub fn validate_generation_request(req: &GenerationRequest) -> Vec<String> {
    let mut refusals = Vec::new();
    let Some(task) = req.task.as_deref().map(str::trim).filter(|t| !t.is_empty()) else {
        refusals.push("task-required".to_string());
        return refusals;
    };
    if !is_declared_generation_task(task) {
        refusals.push(format!("task-unknown:{task}"));
    }
    let Some(prompt) = &req.prompt else {
        refusals.push("prompt-required".to_string());
        return refusals;
    };
    check_prompt(&Some(prompt.clone()), "prompt", &mut refusals);
    check_prompt(&req.negative_prompt, "negative-prompt", &mut refusals);

    if is_video_task(task) {
        for (side, field) in [(req.width, "width"), (req.height, "height")] {
            if let Some(v) = side {
                if !(MIN_SIDE..=MAX_SIDE).contains(&v) {
                    refusals.push(format!(
                        "{field}-out-of-range:{v} ({MIN_SIDE}..={MAX_SIDE})"
                    ));
                } else if v % 64 != 0 {
                    refusals.push(format!("{field}-not-multiple-of-64:{v}"));
                }
            }
        }
        if let Some(f) = req.frames {
            if !(MIN_FRAMES..=MAX_FRAMES).contains(&f) {
                refusals.push(format!(
                    "frames-out-of-range:{f} ({MIN_FRAMES}..={MAX_FRAMES})"
                ));
            }
        }
        if let Some(fps) = req.fps {
            if !fps.is_finite() || !(1.0..=MAX_FPS).contains(&fps) {
                refusals.push(format!("fps-out-of-range:{fps} (1.0..={MAX_FPS})"));
            }
        }
        if let Some(m) = req.motion_bucket_id {
            if m > 255 {
                refusals.push(format!("motion-bucket-out-of-range:{m} (0..=255)"));
            }
        }
        if let Some(n) = req.noise_aug_strength {
            if !n.is_finite() || !(0.0..=1.0).contains(&n) {
                refusals.push(format!("noise-aug-strength-out-of-range:{n}"));
            }
        }
        if let Some(d) = req.duration_secs {
            refusals.push(format!("duration-not-allowed-for-video:{task}"));
            let _ = d;
        }
        // The init image: required for image(-text)-to-video, refused for
        // text-to-video, and always a digest key (`UNX-API-14`).
        match &req.init_image_handle {
            Some(handle) if !is_digest_handle(handle) => {
                refusals.push("init-handle-not-digest-keyed:the handle must be a 64-hex digest key (UNX-API-14)".to_string());
            }
            Some(_) if task == "text-to-video" => {
                refusals.push("init-handle-not-allowed-for-text-to-video".to_string());
            }
            None if needs_init_image(task) => {
                refusals.push("init-handle-required:image-to-video tasks need a digest-keyed init image (UNX-API-14)".to_string());
            }
            _ => {}
        }
    }
    if is_audio_task(task) {
        if let Some(d) = req.duration_secs {
            if !d.is_finite() || !(MIN_AUDIO_SECONDS..=MAX_AUDIO_SECONDS).contains(&d) {
                refusals.push(format!(
                    "duration-out-of-range:{d} ({MIN_AUDIO_SECONDS}..={MAX_AUDIO_SECONDS}; MusicGen generates in chunks up to 30 seconds)"
                ));
            }
        }
        if let Some(t) = req.temperature {
            if !t.is_finite() || !(0.0..=2.0).contains(&t) {
                refusals.push(format!("temperature-out-of-range:{t} (0.0..=2.0)"));
            }
        }
        if let Some(k) = req.top_k {
            if k == 0 || k > 500 {
                refusals.push(format!("top-k-out-of-range:{k} (1..=500)"));
            }
        }
        for (value, field) in [
            (req.frames.map(|v| v.to_string()), "frames"),
            (req.fps.map(|v| v.to_string()), "fps"),
            (req.motion_bucket_id.map(|v| v.to_string()), "motion-bucket"),
        ] {
            if let Some(v) = value {
                refusals.push(format!("{field}-not-allowed-for-audio:{v}"));
            }
        }
    }
    if let Some(steps) = req.steps {
        if steps == 0 || steps > MAX_STEPS {
            refusals.push(format!("steps-out-of-range:{steps} (1..={MAX_STEPS})"));
        }
    }
    if let Some(cfg) = req.cfg_scale {
        if !cfg.is_finite() || !(1.0..=10.0).contains(&cfg) {
            refusals.push(format!("cfg-scale-out-of-range:{cfg} (1.0..=10.0)"));
        }
    }
    check_name(&req.model, "model", &mut refusals);
    refusals
}

/// The fixed honest refusal for a generation render until a backend
/// serves it (`UNX-D6`); the contract, the validation and the limits
/// stay real.
pub fn render_refusal() -> &'static str {
    "the video/audio generation render needs a loaded backend (UNX-D6); the contract, the validation and the limits are real"
}

/// The worker dialect the video/audio backends serve (declared, never
/// executed here; the pinned installs are `UNX-RUN-23`).
pub fn worker_dialect() -> serde_json::Value {
    json!({
        "video_worker": "the Diffusers text-to-video / image-to-video pipelines (Stable Video Diffusion: one image 1024x576, num_frames 14 or 25, num_inference_steps 25, fps 7, motion_bucket_id 127 (0..=255), noise_aug_strength 0.02, min_guidance_scale 1.0, max_guidance_scale 3.0; Wan 2.1 image-to-video adds the text path), digest-pinned at install (UNX-RUN-23)",
        "audio_worker": "the AudioCraft/MusicGen worker (facebook/musicgen-*): set_generation_params(duration=..<=30, top_k=250, temperature=1.0, cfg_coef=3.0), output at 32000 Hz; melody-conditioned generation through the melody model",
        "comfyui_alternative": "the ComfyUI worker (pinned in the catalog) runs the video tasks as workflow graphs; the contract here is worker-agnostic - the task table, the validation and the limits are the same",
        "answer": "the runtime stores the rendered bytes through the streamed media upload (UNX-API-14) and answers a digest-keyed file handle plus its generation record (UNX-SEC-08), never raw bytes",
    })
}

/// The documented limits (the acceptance's "limits documented" half).
pub fn limits_json() -> serde_json::Value {
    json!({
        "prompt_chars": { "max": MAX_PROMPT_CHARS },
        "video": {
            "side": { "min": MIN_SIDE, "max": MAX_SIDE, "multiple_of": 64 },
            "frames": { "min": MIN_FRAMES, "max": MAX_FRAMES, "worker_note": "Stable Video Diffusion accepts 14 (SVD) or 25 (SVD-XT); the worker validates its own frame counts" },
            "fps": { "min": 1.0, "max": MAX_FPS, "worker_note": "the SVD default is 7" },
            "motion_bucket_id": { "min": 0, "max": 255, "worker_note": "the SVD default is 127" },
            "noise_aug_strength": { "min": 0.0, "max": 1.0, "worker_note": "the SVD default is 0.02" },
            "steps": { "min": 1, "max": MAX_STEPS, "worker_note": "the SVD default is 25 and its guide advises not to reduce below 25" },
            "cfg_scale": { "min": 1.0, "max": 10.0, "worker_note": "the SVD guidance scales are 1.0 and 3.0" },
        },
        "audio": {
            "duration_secs": { "min": MIN_AUDIO_SECONDS, "max": MAX_AUDIO_SECONDS, "worker_note": "MusicGen generates in chunks up to 30 seconds" },
            "sample_rate": AUDIO_SAMPLE_RATE,
            "temperature": { "min": 0.0, "max": 2.0, "worker_note": "MusicGen default 1.0" },
            "top_k": { "min": 1, "max": 500, "worker_note": "MusicGen default 250" },
            "cfg_scale": { "min": 1.0, "max": 10.0, "worker_note": "MusicGen cfg_coef default 3.0" },
        },
    })
}

/// The contract served on `GET /v1/nexus/video/contract` and
/// `GET /v1/nexus/audio/contract` (the audio one hides the video fields).
pub fn contract_json(audio_only: bool) -> serde_json::Value {
    let tasks: Vec<&GenerationTask> = generation_tasks()
        .iter()
        .filter(|t| {
            if audio_only {
                is_audio_task(t.task)
            } else {
                is_video_task(t.task)
            }
        })
        .collect();
    json!({
        "tasks": tasks,
        "request_fields": {
            "task": "required: text-to-video | image-to-video | image-text-to-video | text-to-audio",
            "prompt": "required, at most 4096 chars, display-safe",
            "negative_prompt": "optional (video), same bounds",
            "width": "optional (video), multiple of 64, 64..=1920",
            "height": "optional (video), multiple of 64, 64..=1920",
            "frames": "optional (video), 4..=1024",
            "fps": "optional (video), 1.0..=30.0",
            "motion_bucket_id": "optional (video), 0..=255",
            "noise_aug_strength": "optional (video), 0.0..=1.0",
            "steps": "optional, 1..=150",
            "cfg_scale": "optional, 1.0..=10.0",
            "seed": "optional u64; fixed seed + fixed engine version = the UNX-QA-05 reproducibility contract",
            "duration_secs": "audio only, 0.5..=30.0",
            "temperature": "audio only, 0.0..=2.0",
            "top_k": "audio only, 1..=500",
            "model": "optional, display-safe",
            "init_image_handle": "required for image-to-video and image-text-to-video: a 64-hex digest key from the streamed upload (UNX-API-14)",
        },
        "limits": limits_json(),
        "worker_dialect": worker_dialect(),
        "job_integration": "generation rides the UNX-RUN-08 queue (the routes declare POST /v1/nexus/jobs/video and /v1/nexus/jobs/audio; UNX-API-09 wires the job records and the realtime channel)",
        "adapters": "adapters and control parts ride the UNX-RUN-09 G4 planner - only parts that fit the chosen base are offered",
        "done_when": "conformance passes (the UNX-QA-03 suites against a conformant backend) and the limits are documented here",
    })
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn video_request() -> GenerationRequest {
        GenerationRequest {
            task: Some("image-to-video".to_string()),
            prompt: Some("a slow pan over a mountain lake".to_string()),
            negative_prompt: None,
            width: Some(1024),
            height: Some(576),
            frames: Some(25),
            fps: Some(7.0),
            motion_bucket_id: Some(127),
            noise_aug_strength: Some(0.02),
            steps: Some(25),
            cfg_scale: Some(3.0),
            seed: Some(42),
            duration_secs: None,
            temperature: None,
            top_k: None,
            model: Some("svd-xt".to_string()),
            init_image_handle: Some("a".repeat(64)),
        }
    }

    #[test]
    fn the_request_validation_names_every_refusal() {
        // A valid image-to-video request names nothing.
        assert!(validate_generation_request(&video_request()).is_empty());
        // Sides, frames, fps, motion, noise, steps bounds.
        let mut req = video_request();
        req.width = Some(500);
        req.frames = Some(2);
        req.fps = Some(60.0);
        req.motion_bucket_id = Some(300);
        req.noise_aug_strength = Some(2.0);
        req.steps = Some(0);
        let refusals = validate_generation_request(&req);
        for needle in [
            "width-not-multiple-of-64:500",
            "frames-out-of-range:2",
            "fps-out-of-range:60",
            "motion-bucket-out-of-range:300",
            "noise-aug-strength-out-of-range:2",
            "steps-out-of-range:0",
        ] {
            assert!(refusals.iter().any(|r| r.contains(needle)), "{refusals:?}");
        }
        // The init handle rules: required for image-to-video, refused for
        // text-to-video, must be a digest key.
        let mut req = video_request();
        req.init_image_handle = Some("not-a-digest".to_string());
        assert!(validate_generation_request(&req)
            .iter()
            .any(|r| r.contains("init-handle-not-digest-keyed")));
        let mut req = video_request();
        req.task = Some("text-to-video".to_string());
        assert!(validate_generation_request(&req)
            .iter()
            .any(|r| r.contains("init-handle-not-allowed-for-text-to-video")));
        let mut req = video_request();
        req.task = Some("image-to-video".to_string());
        req.init_image_handle = None;
        assert!(validate_generation_request(&req)
            .iter()
            .any(|r| r.contains("init-handle-required")));
        // Audio: duration bounds, the video fields refused, MusicGen
        // defaults documented.
        let mut req = video_request();
        req.task = Some("text-to-audio".to_string());
        req.prompt = Some("a calm synthwave loop".to_string());
        req.init_image_handle = None;
        req.duration_secs = Some(45.0);
        req.temperature = Some(2.5);
        req.top_k = Some(0);
        req.frames = Some(25);
        let refusals = validate_generation_request(&req);
        for needle in [
            "duration-out-of-range:45",
            "temperature-out-of-range:2.5",
            "top-k-out-of-range:0",
            "frames-not-allowed-for-audio:25",
        ] {
            assert!(refusals.iter().any(|r| r.contains(needle)), "{refusals:?}");
        }
        // An unknown task and a missing prompt are named.
        let mut req = video_request();
        req.task = Some("smell-o-vision".to_string());
        req.prompt = None;
        let refusals = validate_generation_request(&req);
        assert!(refusals.iter().any(|r| r == "task-unknown:smell-o-vision"));
        assert!(refusals.iter().any(|r| r == "prompt-required"));
        // The contracts carry the documented limits and the honest
        // done-when; the audio contract hides the video tasks.
        let video = contract_json(false);
        assert!(video["done_when"]
            .as_str()
            .unwrap()
            .contains("limits are documented"));
        assert_eq!(video["limits"]["audio"]["duration_secs"]["max"], 30.0);
        assert_eq!(video["limits"]["audio"]["sample_rate"], AUDIO_SAMPLE_RATE);
        assert!(video["limits"]["video"]["frames"]["worker_note"]
            .as_str()
            .unwrap()
            .contains("14 (SVD) or 25"));
        assert!(video["worker_dialect"]["video_worker"]
            .as_str()
            .unwrap()
            .contains("motion_bucket_id 127"));
        assert!(video["worker_dialect"]["answer"]
            .as_str()
            .unwrap()
            .contains("UNX-SEC-08"));
        let audio = contract_json(true);
        let task_ids: Vec<&str> = audio["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["task"].as_str().unwrap())
            .collect();
        assert_eq!(task_ids, vec!["text-to-audio"]);
        assert_eq!(generation_tasks().len(), 4);
    }

    #[test]
    fn the_task_table_covers_the_page03_generation_tasks() {
        let tasks = generation_tasks();
        assert_eq!(
            tasks.iter().map(|t| t.task).collect::<Vec<_>>(),
            vec![
                "text-to-video",
                "image-to-video",
                "image-text-to-video",
                "text-to-audio"
            ]
        );
        for t in tasks {
            assert!(t.decider.contains("UNX-QA-03"), "{}", t.task);
            assert!(t.when_it_passes.contains("UNX-D6"), "{}", t.task);
        }
        assert!(is_declared_generation_task("text-to-audio"));
        assert!(!is_declared_generation_task("make-tea"));
        assert!(needs_init_image("image-text-to-video"));
        assert!(!needs_init_image("text-to-audio"));
    }
}
